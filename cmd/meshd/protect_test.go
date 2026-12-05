package main

import (
	"path/filepath"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/state"
)

func seedWith(t *testing.T, p awgparams.Params) string {
	t.Helper()
	sf := filepath.Join(t.TempDir(), "seed.json")
	if err := (&state.State{NodeLabel: "s", IsSeed: true, ParamsVersion: 2, AwgParams: p}).Save(sf); err != nil {
		t.Fatal(err)
	}
	return sf
}

func pendingOf(t *testing.T, sf string) awgparams.Params {
	t.Helper()
	s, err := state.Load(sf)
	if err != nil {
		t.Fatal(err)
	}
	if s.Pending == nil || s.Pending.Version != 3 || !s.Pending.ApplyAt.IsZero() {
		t.Fatalf("flag-day не анонсирован: %+v", s.Pending)
	}
	return s.Pending.Params
}

// --protect on: защиты поверх текущего набора одним flag-day; S поднимаются до >= 12
// (validCur: S4=8), H сохраняются.
func TestCmdSetParams_ProtectOn(t *testing.T) {
	cur := validCur()
	sf := seedWith(t, cur)
	if err := cmdSetParams([]string{"--state-file", sf, "--protect", "on"}); err != nil {
		t.Fatal(err)
	}
	p := pendingOf(t, sf)
	if p.LegacyCompatible() || p.HeaderKey == "" || p.Jc != 0 {
		t.Fatalf("защиты не включены: %+v", p)
	}
	if err := awgparams.Validate(p); err != nil {
		t.Fatalf("невалидный набор: %v", err)
	}
	if p.S4 < 12 || p.H1 != cur.H1 {
		t.Fatalf("S4=%d (ждали >= 12), H1=%v (ждали %v)", p.S4, p.H1, cur.H1)
	}
}

// --protect off: снимает защиты, набор применит и старая нода.
func TestCmdSetParams_ProtectOff(t *testing.T) {
	on, err := awgparams.Protect(validCur())
	if err != nil {
		t.Fatal(err)
	}
	sf := seedWith(t, on)
	if err := cmdSetParams([]string{"--state-file", sf, "--protect", "off"}); err != nil {
		t.Fatal(err)
	}
	if p := pendingOf(t, sf); !p.LegacyCompatible() {
		t.Fatalf("защиты не сняты: %+v", p)
	}
}

// Явные поля накладываются поверх --protect; итог всё равно проходит Validate.
func TestCmdSetParams_ProtectWithOverride(t *testing.T) {
	sf := seedWith(t, validCur())
	if err := cmdSetParams([]string{"--state-file", sf, "--protect", "on", "--s4", "20"}); err != nil {
		t.Fatal(err)
	}
	if p := pendingOf(t, sf); p.S4 != 20 || p.HeaderKey == "" {
		t.Fatalf("override поверх защит: %+v", p)
	}
	// Override, ломающий защиту (S4 < 12 при ключе), — отказ до анонса.
	sf = seedWith(t, validCur())
	if err := cmdSetParams([]string{"--state-file", sf, "--protect", "on", "--s4", "8"}); err == nil {
		t.Fatal("hp при S4=8 анонсирован")
	}
}

func TestCmdSetParams_ProtectBadValue(t *testing.T) {
	sf := seedWith(t, validCur())
	// С валидным override: отказ может дать только само значение --protect.
	if err := cmdSetParams([]string{"--state-file", sf, "--protect", "max", "--s4", "20"}); err == nil {
		t.Fatal("--protect max принят")
	}
	s, _ := state.Load(sf)
	if s.Pending != nil {
		t.Fatalf("при ошибке анонс создан: %+v", s.Pending)
	}
}
