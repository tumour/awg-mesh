package node

import (
	"context"
	"path/filepath"
	"testing"
	"time"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
	"github.com/tumour/awg-mesh/internal/gossip"
	"github.com/tumour/awg-mesh/internal/state"
)

// pusherWithAcks — pusher, у которого каждый пир (по mesh-IP) отвечает ack'ом
// адоптировавшей ноды с заданным digest.
func pusherWithAcks(store *state.Store, digestByIP map[string]func(awgparams.Params) string) *paramPusher {
	return &paramPusher{
		store: store, selfPub: "SELF",
		push: func(_ context.Context, ip string, push gossip.ParamPush) (gossip.ParamAck, error) {
			ack := ackFor(1, push)
			if d := digestByIP[ip]; d != nil {
				ack.Digest = d(push.Pending.Params)
			}
			return ack, nil
		},
		grace: 30 * time.Second, abortMargin: time.Second, log: quietLogger(),
		acks: map[string]uint64{}, commitAcks: map[string]uint64{},
	}
}

func digestOf(p awgparams.Params) string { return awgparams.Digest(p) }

// noDigest — ack старой ноды: поля digest она не знает.
func noDigest(awgparams.Params) string { return "" }

// strippedDigest — ack ноды, у которой набор обрезан (поля защит выброшены).
func strippedDigest(p awgparams.Params) string {
	return awgparams.Digest(awgtest.StrippedByOldNode(p))
}

func protectedAnnounce() *state.PendingParams {
	return &state.PendingParams{Params: awgtest.Protected(16), Version: 2}
}

// ПРАВИЛО №1: набор с защитами не коммитится, пока хоть одна нода не подтвердила ИМЕННО
// его — старая нода, подтвердившая версию без digest, на флипе осталась бы без ключа
// заголовка и потеряла бы связь со всеми.
func TestParamPusher_ProtectedNeedsDigestFromEveryone(t *testing.T) {
	cases := map[string]struct {
		b    func(awgparams.Params) string
		want bool // ждём commit
	}{
		"B — старая нода без digest": {noDigest, false},
		"B — обрезанный набор":       {strippedDigest, false},
		"все подтвердили набор":      {digestOf, true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			store := seedStore(t, protectedAnnounce())
			p := pusherWithAcks(store, map[string]func(awgparams.Params) string{
				"100.64.0.2": digestOf, "100.64.0.3": c.b,
			})
			p.tick(context.Background(), time.Now().UTC())
			s, _ := store.Read()
			if committed := !s.Pending.ApplyAt.IsZero(); committed != c.want {
				t.Fatalf("commit = %v, want %v (%+v)", committed, c.want, s.Pending)
			}
		})
	}
}

// Легаси-набор (без защит, jc >= 1) старая нода применит так же — её ack без digest
// засчитывается, flag-day в смешанном mesh работает как раньше.
func TestParamPusher_LegacyAcceptsOldAcks(t *testing.T) {
	store := seedStore(t, announced())
	p := pusherWithAcks(store, map[string]func(awgparams.Params) string{
		"100.64.0.2": noDigest, "100.64.0.3": noDigest,
	})
	p.tick(context.Background(), time.Now().UTC())
	s, _ := store.Read()
	if s.Pending.ApplyAt.IsZero() {
		t.Fatalf("легаси-набор со старыми ack'ами не закоммичен: %+v", s.Pending)
	}
}

// Commit уже назначен, но B держит обрезанный набор: arm-гейт его не засчитывает →
// abort (переанонс), а не флип с потерей B.
func TestParamPusher_ProtectedAbortsOnStrippedCommitAck(t *testing.T) {
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	pending := protectedAnnounce()
	pending.ApplyAt = now
	store := seedStore(t, pending)
	p := pusherWithAcks(store, map[string]func(awgparams.Params) string{
		"100.64.0.2": digestOf, "100.64.0.3": strippedDigest,
	})
	p.abortMargin = time.Minute
	p.tick(context.Background(), now)
	s, _ := store.Read()
	if s.Pending == nil || s.Pending.Version != 3 || !s.Pending.ApplyAt.IsZero() {
		t.Fatalf("B держит обрезанный набор → abort (v3 announced), got %+v", s.Pending)
	}
}

// Join объявляет seed'у, какую схему params понимает: иначе seed сети с защитами не
// отличит её от старого meshd и откажет.
func TestJoinHelloAdvertisesSchema(t *testing.T) {
	req := helloRequest(JoinParams{Label: "n", PublicEndpoint: "1.2.3.4:51820"}, "PUB")
	if req.ParamsSchema != awgparams.SupportedSchema {
		t.Fatalf("ParamsSchema = %d, want %d", req.ParamsSchema, awgparams.SupportedSchema)
	}
	if req.Label != "n" || req.PublicKey != "PUB" || req.Endpoint != "1.2.3.4:51820" {
		t.Fatalf("hello собран неверно: %+v", req)
	}
}

// Новая сеть (init) — сразу с защитами.
func TestInitProtectedByDefault(t *testing.T) {
	sf := filepath.Join(t.TempDir(), "state.json")
	if _, err := Init(InitParams{Label: "seed", ListenPort: 51820, PublicEndpoint: "1.2.3.4:51820", CIDR: "100.64.0.0/24", StateFile: sf}); err != nil {
		t.Fatal(err)
	}
	s, err := state.Load(sf)
	if err != nil {
		t.Fatal(err)
	}
	if s.AwgParams.LegacyCompatible() {
		t.Fatalf("init создал сеть без защит: %+v", s.AwgParams)
	}
	if err := awgparams.Validate(s.AwgParams); err != nil {
		t.Fatalf("init: невалидный набор: %v", err)
	}
}
