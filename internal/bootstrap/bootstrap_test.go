package bootstrap

import (
	"context"
	"crypto/rand"
	"io"
	"log/slog"
	"net"
	"path/filepath"
	"testing"
	"time"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
	"github.com/tumour/awg-mesh/internal/proto"
	"github.com/tumour/awg-mesh/internal/state"
	"github.com/tumour/awg-mesh/internal/wgkey"
)

func genKey(t *testing.T) (wgkey.Private, wgkey.Public) {
	t.Helper()
	priv, err := wgkey.GeneratePrivate()
	if err != nil {
		t.Fatalf("GeneratePrivate: %v", err)
	}
	return priv, priv.Public()
}

// startSeed поднимает bootstrap-listener на loopback с готовым seed-state и
// возвращает его адрес, psk и pubkey для клиентского Join.
func startSeed(t *testing.T) (addr string, psk []byte, seedPub wgkey.Public) {
	t.Helper()
	return startSeedWith(t, awgtest.Valid(16))
}

// startSeedWith — то же для сети с набором params.
func startSeedWith(t *testing.T, params awgparams.Params) (addr string, psk []byte, seedPub wgkey.Public) {
	t.Helper()
	return startSeedPending(t, params, nil)
}

// startSeedPending — seed с идущим flag-day (pending анонсирован, но не применён).
func startSeedPending(t *testing.T, params awgparams.Params, pending *state.PendingParams) (addr string, psk []byte, seedPub wgkey.Public) {
	t.Helper()
	seedPriv, seedPub := genKey(t)
	psk = make([]byte, 32)
	if _, err := rand.Read(psk); err != nil {
		t.Fatalf("rand: %v", err)
	}

	path := filepath.Join(t.TempDir(), "state.json")
	st := &state.State{
		NodeLabel:   "seed",
		NetworkCIDR: "100.64.0.0/24",
		PrivateKey:  seedPriv.String(),
		PublicKey:   seedPub.String(),
		NodeIP:      "100.64.0.1",
		IsSeed:      true,
		AwgParams:   params,
		Pending:     pending,
		Peers: []state.Peer{
			{Label: "seed", PublicKey: seedPub.String(), NodeIP: "100.64.0.1", IsSeed: true, Endpoint: "1.2.3.4:51820"},
		},
		// Отозванная нода — новичок должен получить её tombstone в HelloResponse.
		Tombstones: []state.Tombstone{{PublicKey: "GONEPUB", Label: "gone"}},
	}
	if err := st.Save(path); err != nil {
		t.Fatalf("save state: %v", err)
	}
	store := state.NewStore(path)

	// Свободный порт на loopback (pick-then-close — стандартный паттерн для теста).
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	addr = ln.Addr().String()
	_ = ln.Close()

	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	go func() { _ = Serve(ctx, addr, store, seedPriv, seedPub, psk, nil, logger) }()

	// Ждём готовности listener'а (throwaway-коннект → handleConn получит EOF).
	deadline := time.Now().Add(2 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, 100*time.Millisecond)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("seed did not start listening")
		}
		time.Sleep(10 * time.Millisecond)
	}
	return addr, psk, seedPub
}

// Честный join: Noise-ключ совпадает с заявленным pubkey → seed выдаёт IP.
func TestBootstrapHonestJoin(t *testing.T) {
	addr, psk, seedPub := startSeed(t)

	cPriv, cPub := genKey(t)
	resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
		Version:   proto.ProtoVersion,
		Label:     "client",
		PublicKey: cPub.String(),
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	if resp.Status != "ok" {
		t.Fatalf("want ok, got %q (%s)", resp.Status, resp.Error)
	}
	if resp.YourIP == "" {
		t.Fatal("seed did not assign an IP")
	}
}

// HelloResponse несёт tombstones — новичок при join сразу получает список отозванных
// (иначе подхватил бы отозванного peer'а от отстающей ноды в переходном окне).
// node.Join кладёт resp.Tombstones в свой state.
func TestBootstrapJoinReceivesTombstones(t *testing.T) {
	addr, psk, seedPub := startSeed(t)

	cPriv, cPub := genKey(t)
	resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
		Version:   proto.ProtoVersion,
		Label:     "client",
		PublicKey: cPub.String(),
	})
	if err != nil {
		t.Fatalf("Join: %v", err)
	}
	found := false
	for _, ts := range resp.Tombstones {
		if ts.PublicKey == "GONEPUB" {
			found = true
		}
	}
	if !found {
		t.Fatalf("HelloResponse должен нести tombstones seed'а, got %+v", resp.Tombstones)
	}
}

// Identity binding: Noise аутентифицирует ключ A, но HelloRequest заявляет чужой
// pubkey B → регистрация отвергнута (нельзя вписать фантомный ключ).
func TestBootstrapRejectsIdentityMismatch(t *testing.T) {
	addr, psk, seedPub := startSeed(t)

	cPriv, cPub := genKey(t) // Noise аутентифицирует ЭТОТ ключ
	_, otherPub := genKey(t) // а заявим ЧУЖОЙ pubkey

	resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
		Version:   proto.ProtoVersion,
		Label:     "evil",
		PublicKey: otherPub.String(), // ≠ аутентифицированный cPub
	})
	if err != nil {
		t.Fatalf("Join transport: %v", err)
	}
	if resp.Status != "error" {
		t.Fatalf("want rejection, got status %q ip=%q", resp.Status, resp.YourIP)
	}
	if resp.Error != "identity mismatch" {
		t.Fatalf("want 'identity mismatch', got %q", resp.Error)
	}
}

// Нода без поддержки защит (старый meshd: ParamsSchema не шлёт) в сеть с защитами не
// допускается — она выбросила бы ключ заголовка и не связалась бы ни с кем. Отказ ДО
// регистрации: в peer-list её нет, IP не выделен.
func TestBootstrapRejectsOldJoinerIntoProtectedNetwork(t *testing.T) {
	cases := map[string]struct {
		params  awgparams.Params
		pending *state.PendingParams
	}{
		"сеть с защитами": {awgtest.Protected(16), nil},
		// Иначе старая нода войдёт посреди flag-day и застопорит его (её ack не совпадёт)
		// — или, хуже, войдёт после commit'а.
		"защиты в анонсе flag-day": {awgtest.Valid(16), &state.PendingParams{Version: 2, Params: awgtest.Protected(16)}},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			addr, psk, seedPub := startSeedPending(t, c.params, c.pending)
			cPriv, cPub := genKey(t)
			resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
				Version: proto.ProtoVersion, Label: "old", PublicKey: cPub.String(),
			})
			if err == nil && resp.Status == "ok" {
				t.Fatalf("старый клиент принят: %+v", resp)
			}
			if resp != nil && resp.YourIP != "" {
				t.Fatalf("старому клиенту выдан IP %s", resp.YourIP)
			}
			// Отказ ДО регистрации: первый IP свободен для следующего (нового) клиента.
			nPriv, nPub := genKey(t)
			resp, err = Join(addr, psk, nPriv, nPub, seedPub[:], proto.HelloRequest{
				Version: proto.ProtoVersion, Label: "new", PublicKey: nPub.String(),
				ParamsSchema: awgparams.SupportedSchema,
			})
			if err != nil || resp.Status != "ok" {
				t.Fatalf("новый клиент: resp=%+v err=%v", resp, err)
			}
			if resp.YourIP != "100.64.0.2" {
				t.Fatalf("новому выдан %s, want 100.64.0.2: старый успел зарегистрироваться", resp.YourIP)
			}
		})
	}
}

// Старый клиент (без схемы) в легаси-сеть входит как раньше — смешанный mesh на раскатке.
func TestBootstrapOldJoinerIntoLegacyNetwork(t *testing.T) {
	addr, psk, seedPub := startSeedWith(t, awgtest.Valid(16))
	cPriv, cPub := genKey(t)
	resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
		Version: proto.ProtoVersion, Label: "old", PublicKey: cPub.String(),
	})
	if err != nil || resp.Status != "ok" {
		t.Fatalf("старый клиент не принят в легаси-сеть: resp=%+v err=%v", resp, err)
	}
}

// Клиент, понимающий защиты, в такую сеть входит и получает набор целиком.
func TestBootstrapProtectedJoin(t *testing.T) {
	prot := awgtest.Protected(16)
	addr, psk, seedPub := startSeedWith(t, prot)
	cPriv, cPub := genKey(t)
	resp, err := Join(addr, psk, cPriv, cPub, seedPub[:], proto.HelloRequest{
		Version: proto.ProtoVersion, Label: "new", PublicKey: cPub.String(),
		ParamsSchema: awgparams.SupportedSchema,
	})
	if err != nil || resp.Status != "ok" {
		t.Fatalf("join: resp=%+v err=%v", resp, err)
	}
	if resp.AwgParams != prot {
		t.Fatalf("набор пришёл не целиком: %+v", resp.AwgParams)
	}
}
