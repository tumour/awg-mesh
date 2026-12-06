package node

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
	"github.com/tumour/awg-mesh/internal/state"
	"github.com/tumour/awg-mesh/internal/wg"
	"github.com/tumour/awg-mesh/internal/wgkey"
)

const hardenSecret = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

// На старте device получает ровно Harden(state.AwgParams, state.ClusterSecret): этот же
// вывод сделает любая другая нода сети, поэтому они понимают друг друга без обмена.
func TestRun_ConfiguresHardenedWire(t *testing.T) {
	params := awgtest.Legacy()
	_, dev := runOnce(t, &state.State{NodeLabel: "t", AwgParams: params, ClusterSecret: hardenSecret})
	if want := awgparams.Harden(params, hardenSecret); dev.configuredWire != want {
		t.Fatalf("Configure получил\n %+v\nwant\n %+v", dev.configuredWire, want)
	}
}

// MTU считается от S4, который реально уйдёт в device (поднятого Harden), а не от state:
// иначе каждый data-пакет на 12 байт длиннее расчёта → PMTU-блэкхол на крупном TCP.
func TestRun_MTUFromHardenedS4(t *testing.T) {
	params := awgtest.Valid(0) // S4=0 → в device уйдёт 12
	_, _, mtu := runOnceMTU(t, &state.State{NodeLabel: "t", AwgParams: params, ClusterSecret: hardenSecret})
	want := wg.TunMTU(awgparams.Harden(params, hardenSecret).Params.S4)
	if mtu != want || mtu == wg.TunMTU(0) {
		t.Fatalf("MTU=%d, want %d (TunMTU(0)=%d)", mtu, want, wg.TunMTU(0))
	}
}

// Откат watchdog'а на 0.8.0 обязан вернуть ноду в старую сеть: защищённый набор НЕ пишется
// в state — там остаётся ровно то, что было (0.8.0 прочитает его как раньше).
func TestRun_StateKeepsBaseParams(t *testing.T) {
	params := awgtest.Valid(4)
	// С пустым local_obf старт сам пишет state (backfill I1) — и этот Save не должен
	// унести в файл защищённый набор.
	for name, lo := range map[string]awgparams.LocalObf{"backfill": {}, "без записи": awgparams.DefaultLocalObf()} {
		t.Run(name, func(t *testing.T) {
			store, _ := runOnce(t, &state.State{NodeLabel: "t", AwgParams: params, ClusterSecret: hardenSecret, LocalObf: lo})
			s, err := store.Read()
			if err != nil {
				t.Fatal(err)
			}
			if s.AwgParams != params {
				t.Fatalf("state.AwgParams изменён стартом: %+v, want %+v", s.AwgParams, params)
			}
			if s.Version != 2 {
				t.Fatalf("state.Version=%d: 0.8.0 отвергает схему новее 2 — откат не поднимется", s.Version)
			}
		})
	}
}

// state, который писала прошлая версия, включая легаси v1 (H — одиночные числа, нет
// s3/s4/local_obf): нода стартует, и в device уходит набор, который он примет.
func TestRun_LegacyV1StateStarts(t *testing.T) {
	priv, err := wgkey.GeneratePrivate()
	if err != nil {
		t.Fatal(err)
	}
	raw := map[string]any{
		"version": 1, "node_label": "old", "cluster_secret": hardenSecret,
		"awg_params": map[string]any{
			"jc": 4, "jmin": 40, "jmax": 70, "s1": 3, "s2": 59,
			"h1": 3908512031, "h2": 2147483648, "h3": 77123456, "h4": 4294967295,
		},
		"network_cidr": "100.64.0.0/24", "private_key": priv.String(), "public_key": priv.Public().String(),
		"node_ip": "127.0.0.1", "listen_port": 0, "is_seed": false, "peers": []any{},
	}
	b, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "state.json")
	if err := os.WriteFile(path, b, 0o600); err != nil {
		t.Fatal(err)
	}
	dev := &fakeDevice{name: "awgtest0"}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := Run(ctx, Options{
		StateFile: path, Interface: "awg0",
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		NewDevice: func(string, int, int, int) (Device, error) { return dev, nil },
		Linker:    &fakeLinker{},
	}); err != nil {
		t.Fatalf("легаси-state не стартует: %v", err)
	}
	if err := dev.configuredWire.CheckDeviceLimits(); err != nil {
		t.Fatalf("device получит набор, который отвергнет: %v (%+v)", err, dev.configuredWire)
	}
	if dev.configuredWire.Protection.HeaderKey == ([32]byte{}) {
		t.Fatal("легаси-state стартовал без защит")
	}
}

// flag-day (--regenerate на сети 0.9.0): в device уходит защищённый НОВЫЙ набор (ключ
// выводится из новых params), а в state — базовый, как и раньше.
func TestApplyIfDue_AppliesHardenedPending(t *testing.T) {
	now := time.Now().UTC()
	applyAt := now.Add(-time.Minute)
	next := awgtest.Valid(17)
	store := storeWithPending(t, &state.PendingParams{Params: next, Version: 2, ApplyAt: applyAt})
	if _, err := store.Update(func(s *state.State) error { s.ClusterSecret = hardenSecret; return nil }); err != nil {
		t.Fatal(err)
	}
	dev := &fakeDevice{}
	f := flipperFor(store, dev, time.Minute, time.Hour, 2, applyAt.Add(-time.Hour))
	f.applyIfDue(now)
	if want := awgparams.Harden(next, hardenSecret); dev.appliedWire != want {
		t.Fatalf("ApplyParams получил\n %+v\nwant\n %+v", dev.appliedWire, want)
	}
	s, err := store.Read()
	if err != nil {
		t.Fatal(err)
	}
	if s.AwgParams != next {
		t.Fatalf("в state ушёл не базовый набор: %+v", s.AwgParams)
	}
}
