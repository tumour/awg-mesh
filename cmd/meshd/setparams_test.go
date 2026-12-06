package main

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/state"
)

// validCur — заведомо валидный текущий набор params (база для override-тестов).
func validCur() awgparams.Params {
	return awgparams.Params{
		Jc: 5, Jmin: 40, Jmax: 120, S1: 30, S2: 40, S3: 20, S4: 8,
		H1: awgparams.HeaderRange{Min: 10, Max: 20},
		H2: awgparams.HeaderRange{Min: 30, Max: 40},
		H3: awgparams.HeaderRange{Min: 50, Max: 60},
		H4: awgparams.HeaderRange{Min: 70, Max: 80},
	}
}

func TestCmdSetParams(t *testing.T) {
	dir := t.TempDir()

	t.Run("--regenerate анонсирует flag-day (Pending версии+1, ApplyAt не назначен)", func(t *testing.T) {
		sf := filepath.Join(dir, "seed.json")
		if err := (&state.State{NodeLabel: "s", IsSeed: true, ParamsVersion: 2}).Save(sf); err != nil {
			t.Fatal(err)
		}
		if err := cmdSetParams([]string{"--state-file", sf, "--regenerate"}); err != nil {
			t.Fatalf("cmdSetParams --regenerate: %v", err)
		}
		s, err := state.Load(sf)
		if err != nil {
			t.Fatal(err)
		}
		if s.Pending == nil {
			t.Fatal("Pending не установлен")
		}
		if s.Pending.Version != 3 {
			t.Errorf("Version = %d, want 3 (current+1)", s.Pending.Version)
		}
		if !s.Pending.ApplyAt.IsZero() {
			t.Errorf("ApplyAt = %v должен быть нулевым (announced, не закоммичен)", s.Pending.ApplyAt)
		}
		if err := awgparams.Validate(s.Pending.Params); err != nil {
			t.Errorf("--regenerate выдал невалидный набор: %v", err)
		}
	})

	// Ручная подстройка обфускации убрана: защиты встроены, набор делает только
	// --regenerate. Флаг, которого больше нет, — ошибка, а не тихий анонс flag-day'я.
	for _, args := range [][]string{
		{"--s1", "30"}, {"--s2", "40"}, {"--s3", "20"}, {"--s4", "16"},
		{"--jc", "4"}, {"--jmin", "40"}, {"--jmax", "90"},
		{"--h1", "10-20"}, {"--h2", "100-150"}, {"--h3", "5"}, {"--h4", "7"},
		{"--protect", "on"},
	} {
		t.Run("ручное поле "+args[0]+" не принимается", func(t *testing.T) {
			sf := filepath.Join(t.TempDir(), "seed.json")
			if err := (&state.State{NodeLabel: "s", IsSeed: true, ParamsVersion: 1, AwgParams: validCur()}).Save(sf); err != nil {
				t.Fatal(err)
			}
			if err := cmdSetParams(append([]string{"--state-file", sf}, args...)); err == nil {
				t.Fatalf("%v принят", args)
			}
			if s, _ := state.Load(sf); s.Pending != nil {
				t.Fatalf("%v анонсировал flag-day: %+v", args, s.Pending)
			}
		})
	}

	t.Run("без полей/sni/regenerate — ошибка", func(t *testing.T) {
		sf := filepath.Join(dir, "seednoop.json")
		if err := (&state.State{NodeLabel: "s", IsSeed: true, ParamsVersion: 1, AwgParams: validCur()}).Save(sf); err != nil {
			t.Fatal(err)
		}
		if err := cmdSetParams([]string{"--state-file", sf}); err == nil {
			t.Fatal("ожидалась ошибка: нечего менять")
		}
	})

	t.Run("seed --sni задаёт obf-политику, бампит версию и применяет свой I1", func(t *testing.T) {
		sf := filepath.Join(dir, "seedobf.json")
		if err := (&state.State{NodeLabel: "s", IsSeed: true}).Save(sf); err != nil {
			t.Fatal(err)
		}
		if err := cmdSetParams([]string{"--state-file", sf, "--sni", "example.com"}); err != nil {
			t.Fatalf("cmdSetParams --sni: %v", err)
		}
		s, err := state.Load(sf)
		if err != nil {
			t.Fatal(err)
		}
		if s.ObfPolicy == nil || s.ObfPolicy.SNI != "example.com" || s.ObfPolicy.Version != 1 {
			t.Fatalf("obf-политика не задана корректно: %+v", s.ObfPolicy)
		}
		if s.ObfVersion != 1 {
			t.Errorf("ObfVersion = %d, want 1", s.ObfVersion)
		}
		// seed применяет СВОЙ I1 сразу — это валидный QUIC-мимик spec.
		if !strings.HasPrefix(s.LocalObf.I1, "<b 0x") {
			t.Fatalf("seed I1 не сгенерён: %q", s.LocalObf.I1)
		}

		// Повторный set-params --sni → версия монотонно растёт (1 → 2).
		if err := cmdSetParams([]string{"--state-file", sf, "--sni", "example.com"}); err != nil {
			t.Fatalf("второй cmdSetParams --sni: %v", err)
		}
		if s, _ = state.Load(sf); s.ObfPolicy.Version != 2 || s.ObfVersion != 2 {
			t.Fatalf("версия не бампнулась: policy=%+v obfVer=%d", s.ObfPolicy, s.ObfVersion)
		}
	})

	t.Run("regular-нода отказывает", func(t *testing.T) {
		rf := filepath.Join(dir, "reg.json")
		if err := (&state.State{NodeLabel: "r", IsSeed: false}).Save(rf); err != nil {
			t.Fatal(err)
		}
		if err := cmdSetParams([]string{"--state-file", rf, "--regenerate"}); err == nil {
			t.Fatal("ожидалась ошибка: set-params не на seed")
		}
	})
}

// set-params --i1: сырой I1-spec оператора раздаётся всем нодам как есть (тот же
// active-push, что и --sni). Кривой spec отвергается ДО записи в state.
func TestCmdSetParams_RawI1(t *testing.T) {
	const raw = "<r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>"

	t.Run("валидный --i1 бампит политику и применяет seed'у", func(t *testing.T) {
		sf := filepath.Join(t.TempDir(), "seed.json")
		st0 := &state.State{NodeLabel: "s", IsSeed: true, AwgParams: validCur(),
			ObfPolicy: &state.ObfPolicy{SNI: "7-zip.org", Version: 4}, ObfVersion: 4}
		st0.LocalObf.I1 = "<b 0xquic>"
		if err := st0.Save(sf); err != nil {
			t.Fatal(err)
		}
		if err := cmdSetParams([]string{"--state-file", sf, "--i1", raw}); err != nil {
			t.Fatalf("cmdSetParams --i1: %v", err)
		}
		s, _ := state.Load(sf)
		if s.ObfPolicy == nil || s.ObfPolicy.I1 != raw || s.ObfPolicy.SNI != "" || s.ObfPolicy.Version != 5 {
			t.Fatalf("ObfPolicy = %+v, want {I1:raw SNI:\"\" Version:5}", s.ObfPolicy)
		}
		if s.LocalObf.I1 != raw || s.ObfVersion != 5 {
			t.Errorf("seed не применил себе: LocalObf.I1=%q ObfVersion=%d", s.LocalObf.I1, s.ObfVersion)
		}
		if s.Pending != nil {
			t.Errorf("--i1 не должен анонсировать flag-day: Pending=%+v", s.Pending)
		}
	})

	t.Run("невалидный --i1 отвергается, state не тронут", func(t *testing.T) {
		sf := filepath.Join(t.TempDir(), "seed.json")
		st0 := &state.State{NodeLabel: "s", IsSeed: true, AwgParams: validCur(),
			ObfPolicy: &state.ObfPolicy{SNI: "7-zip.org", Version: 4}, ObfVersion: 4}
		st0.LocalObf.I1 = "<b 0xquic>"
		if err := st0.Save(sf); err != nil {
			t.Fatal(err)
		}
		err := cmdSetParams([]string{"--state-file", sf, "--i1", "<x 5>"})
		if err == nil || !strings.Contains(err.Error(), "I1") {
			t.Fatalf("ожидал отказ по невалидному I1, получил: %v", err)
		}
		s, _ := state.Load(sf)
		if s.ObfPolicy.Version != 4 || s.ObfPolicy.SNI != "7-zip.org" || s.LocalObf.I1 != "<b 0xquic>" || s.ObfVersion != 4 {
			t.Fatalf("state изменён после отказа: policy=%+v local=%q ver=%d", s.ObfPolicy, s.LocalObf.I1, s.ObfVersion)
		}
	})

	t.Run("--i1 и --sni взаимоисключающи", func(t *testing.T) {
		sf := filepath.Join(t.TempDir(), "seed.json")
		if err := (&state.State{NodeLabel: "s", IsSeed: true, AwgParams: validCur()}).Save(sf); err != nil {
			t.Fatal(err)
		}
		err := cmdSetParams([]string{"--state-file", sf, "--i1", raw, "--sni", "7-zip.org"})
		if err == nil {
			t.Fatal("ожидал ошибку на --i1 вместе с --sni")
		}
		s, _ := state.Load(sf)
		if s.ObfPolicy != nil {
			t.Fatalf("политика записана несмотря на конфликт флагов: %+v", s.ObfPolicy)
		}
	})
}
