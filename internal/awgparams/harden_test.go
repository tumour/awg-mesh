package awgparams_test

import (
	"encoding/hex"
	"strings"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
)

// goldenSecret — cluster-secret из байт 0..31 в каноническом виде (base32, нижний регистр).
const goldenSecret = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

func goldenParams() awgparams.Params {
	return awgparams.Params{
		Jc: 5, Jmin: 40, Jmax: 120,
		S1: 30, S2: 40, S3: 8, S4: 4,
		H1: awgparams.HeaderRange{Min: 10, Max: 20},
		H2: awgparams.HeaderRange{Min: 30, Max: 40},
		H3: awgparams.HeaderRange{Min: 50, Max: 60},
		H4: awgparams.HeaderRange{Min: 70, Max: 80},
	}
}

func mustKey(t *testing.T, s string) [32]byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil || len(b) != 32 {
		t.Fatalf("bad key literal %q", s)
	}
	var k [32]byte
	copy(k[:], b)
	return k
}

// Эталон посчитан независимо (HKDF-SHA256 на Python из спецификации вывода): ключ и
// набор обязаны совпадать на любой арке и в любой будущей версии, иначе ноды разных
// сборок одной сети не поймут друг друга. Менять вектор = ломать совместимость.
func TestHarden_GoldenVector(t *testing.T) {
	got := awgparams.Harden(goldenParams(), goldenSecret)
	want := awgparams.Wire{
		Params: awgparams.Params{
			Jc: 0, Jmin: 0, Jmax: 0,
			S1: 30, S2: 40, S3: 20, S4: 16,
			H1: awgparams.HeaderRange{Min: 10, Max: 20},
			H2: awgparams.HeaderRange{Min: 30, Max: 40},
			H3: awgparams.HeaderRange{Min: 50, Max: 60},
			H4: awgparams.HeaderRange{Min: 70, Max: 80},
		},
		Protection: awgparams.Protection{
			HeaderKey:      mustKey(t, "2a25ba7fbaf36142d5c8a0292c9a7d4825a61638ac9afcc9530f9fcf07d5a5c4"),
			RandomTrailers: true,
			Padding:        awgparams.UintRange{Min: 0, Max: 128},
			RekeyAfter:     awgparams.UintRange{Min: 90, Max: 150},
			Keepalive:      awgparams.UintRange{Min: 5, Max: 15},
		},
	}
	if got != want {
		t.Fatalf("Harden:\n got %+v\nwant %+v", got, want)
	}
}

func TestHarden_Deterministic(t *testing.T) {
	for _, p := range []awgparams.Params{goldenParams(), awgtest.Legacy(), awgtest.Valid(7)} {
		if a, b := awgparams.Harden(p, goldenSecret), awgparams.Harden(p, goldenSecret); a != b {
			t.Fatalf("два вызова на одном входе дали разное:\n%+v\n%+v", a, b)
		}
	}
}

// Ключ меняется от секрета и от КАЖДОГО поля params: --regenerate ротирует и ключ, а две
// сети с одним набором, но разными секретами, не делят ключ.
func TestHarden_KeyDependsOnSecretAndEveryParam(t *testing.T) {
	base := awgparams.Harden(goldenParams(), goldenSecret).Protection.HeaderKey
	other := strings.Repeat("b", 52)
	if awgparams.Harden(goldenParams(), other).Protection.HeaderKey == base {
		t.Fatal("другой секрет — тот же ключ")
	}
	muts := map[string]func(*awgparams.Params){
		"jc": func(p *awgparams.Params) { p.Jc++ }, "jmin": func(p *awgparams.Params) { p.Jmin++ },
		"jmax": func(p *awgparams.Params) { p.Jmax++ }, "s1": func(p *awgparams.Params) { p.S1++ },
		"s2": func(p *awgparams.Params) { p.S2++ }, "s3": func(p *awgparams.Params) { p.S3++ },
		"s4":    func(p *awgparams.Params) { p.S4++ },
		"h1min": func(p *awgparams.Params) { p.H1.Min++ }, "h1max": func(p *awgparams.Params) { p.H1.Max++ },
		"h2min": func(p *awgparams.Params) { p.H2.Min++ }, "h2max": func(p *awgparams.Params) { p.H2.Max++ },
		"h3min": func(p *awgparams.Params) { p.H3.Min++ }, "h3max": func(p *awgparams.Params) { p.H3.Max++ },
		"h4min": func(p *awgparams.Params) { p.H4.Min++ }, "h4max": func(p *awgparams.Params) { p.H4.Max++ },
	}
	for name, mut := range muts {
		p := goldenParams()
		mut(&p)
		if awgparams.Harden(p, goldenSecret).Protection.HeaderKey == base {
			t.Errorf("%s: ключ не изменился", name)
		}
	}
}

// Секрет мог попасть на ноду в другой записи (join-token руками, верхний регистр,
// дефисы) — clusterkey.Parse такие принимает; ключ обязан совпасть.
func TestHarden_SecretSpellingsGiveSameKey(t *testing.T) {
	want := awgparams.Harden(goldenParams(), goldenSecret).Protection.HeaderKey
	for _, s := range []string{
		strings.ToUpper(goldenSecret),
		goldenSecret[:20] + "-" + goldenSecret[20:],
		goldenSecret[:10] + " " + goldenSecret[10:],
	} {
		if got := awgparams.Harden(goldenParams(), s).Protection.HeaderKey; got != want {
			t.Errorf("%q: ключ %x, ждём %x", s, got, want)
		}
	}
}

// Старт не строже 0.8.0: state с секретом, который не парсится (или пустым), обязан
// подниматься. Ключ тогда выводится из байт строки как есть — детерминированно.
func TestHarden_UnparsableSecretStillDerives(t *testing.T) {
	want := mustKey(t, "634f95a1aaa883796263b043864a79d29d495a600665580184ad4d5b004b369c")
	if got := awgparams.Harden(goldenParams(), "not-base32!").Protection.HeaderKey; got != want {
		t.Fatalf("ключ %x, ждём %x", got, want)
	}
	empty := awgparams.Harden(goldenParams(), "")
	if empty.Protection.HeaderKey == ([32]byte{}) {
		t.Fatal("пустой секрет дал нулевой ключ — это «защита выключена»")
	}
	if empty != awgparams.Harden(goldenParams(), "") {
		t.Fatal("пустой секрет: недетерминированно")
	}
}

func TestHarden_RaisesPaddingsBelowNonce(t *testing.T) {
	for _, c := range []struct{ in, want int }{
		{0, 12}, {1, 13}, {11, 23}, {12, 12}, {13, 13}, {65535, 65535},
	} {
		p := goldenParams()
		p.S3, p.S4 = c.in, c.in
		w := awgparams.Harden(p, goldenSecret)
		if w.Params.S3 != c.want || w.Params.S4 != c.want {
			t.Errorf("S=%d: S3=%d S4=%d, ждём %d", c.in, w.Params.S3, w.Params.S4, c.want)
		}
	}
	// S1/S2 тоже: подъём на одинаковую величину не трогает их различие.
	p := goldenParams()
	p.S1, p.S2 = 0, 11
	if w := awgparams.Harden(p, goldenSecret); w.Params.S1 != 12 || w.Params.S2 != 23 {
		t.Errorf("S1/S2 = %d/%d, ждём 12/23", w.Params.S1, w.Params.S2)
	}
}

// padded init и response одного размера библиотека не различит. Подъём S может такое
// совпадение создать; легаси-набор мог прийти с ним. Разводим детерминированно: S1+1.
func TestHarden_SeparatesInitAndResponseSizes(t *testing.T) {
	for _, c := range []struct {
		name         string
		s1, s2       int
		wantS1, want int
	}{
		{"создано подъёмом", 4, 72, 17, 72}, // 148+16 == 92+72
		{"было во входе", 20, 76, 21, 76},
	} {
		p := goldenParams()
		p.S1, p.S2 = c.s1, c.s2
		w := awgparams.Harden(p, goldenSecret)
		if w.Params.S1 != c.wantS1 || w.Params.S2 != c.want {
			t.Errorf("%s: S1/S2 = %d/%d, ждём %d/%d", c.name, w.Params.S1, w.Params.S2, c.wantS1, c.want)
		}
	}
}

// H не трогаем (легаси одиночные H по всему uint32 device принимает); junk выключен.
func TestHarden_LegacyKeepsHeadersAndPassesDevice(t *testing.T) {
	in := awgtest.Legacy()
	w := awgparams.Harden(in, goldenSecret)
	if w.Params.H1 != in.H1 || w.Params.H2 != in.H2 || w.Params.H3 != in.H3 || w.Params.H4 != in.H4 {
		t.Fatalf("H изменились: %+v", w.Params)
	}
	if w.Params.Jc != 0 || w.Params.Jmin != 0 || w.Params.Jmax != 0 {
		t.Fatalf("junk не выключен: %+v", w.Params)
	}
	if err := w.CheckDeviceLimits(); err != nil {
		t.Fatalf("легаси-набор после Harden: %v", err)
	}
}

func TestWireCheckDeviceLimits(t *testing.T) {
	ok := awgparams.Harden(goldenParams(), goldenSecret)
	if err := ok.CheckDeviceLimits(); err != nil {
		t.Fatalf("валидный wire: %v", err)
	}
	bad := map[string]func(*awgparams.Wire){
		"ключ при S4<12":    func(w *awgparams.Wire) { w.Params.S4 = 11 },
		"ключ при S1<12":    func(w *awgparams.Wire) { w.Params.S1 = 0 },
		"padding min>max":   func(w *awgparams.Wire) { w.Protection.Padding = awgparams.UintRange{Min: 5, Max: 1} },
		"rekey min>max":     func(w *awgparams.Wire) { w.Protection.RekeyAfter = awgparams.UintRange{Min: 5, Max: 1} },
		"keepalive min>max": func(w *awgparams.Wire) { w.Protection.Keepalive = awgparams.UintRange{Min: 5, Max: 1} },
		"сетевая часть":     func(w *awgparams.Wire) { w.Params.H2 = w.Params.H1 },
	}
	for name, mut := range bad {
		w := ok
		mut(&w)
		if err := w.CheckDeviceLimits(); err == nil {
			t.Errorf("%s: принято", name)
		}
	}
	// Нулевой ключ = защита выключена: S<12 тогда законны.
	off := ok
	off.Protection.HeaderKey = [32]byte{}
	off.Params.S4 = 0
	if err := off.CheckDeviceLimits(); err != nil {
		t.Errorf("нулевой ключ и S4=0: %v", err)
	}
}

// Всё, что device принял бы от 0.8.0 (CheckDeviceLimits), после Harden тоже принимается:
// иначе нода, стартовавшая на прошлой версии, не стартует на новой.
func FuzzHarden_DeviceAcceptedStaysAccepted(f *testing.F) {
	add := func(p awgparams.Params, secret string) {
		f.Add(p.Jc, p.Jmin, p.Jmax, p.S1, p.S2, p.S3, p.S4,
			p.H1.Min, p.H1.Max, p.H2.Min, p.H2.Max, p.H3.Min, p.H3.Max, p.H4.Min, p.H4.Max, secret)
	}
	add(goldenParams(), goldenSecret)
	add(awgtest.Legacy(), "")
	add(awgtest.Valid(0), "x")
	f.Fuzz(func(t *testing.T, jc, jmin, jmax, s1, s2, s3, s4 int,
		h1a, h1b, h2a, h2b, h3a, h3b, h4a, h4b uint32, secret string) {
		p := awgparams.Params{Jc: jc, Jmin: jmin, Jmax: jmax, S1: s1, S2: s2, S3: s3, S4: s4,
			H1: awgparams.HeaderRange{Min: h1a, Max: h1b}, H2: awgparams.HeaderRange{Min: h2a, Max: h2b},
			H3: awgparams.HeaderRange{Min: h3a, Max: h3b}, H4: awgparams.HeaderRange{Min: h4a, Max: h4b}}
		if awgparams.CheckDeviceLimits(p) != nil {
			return
		}
		w := awgparams.Harden(p, secret)
		if err := w.CheckDeviceLimits(); err != nil {
			t.Fatalf("Harden(%+v): %v", p, err)
		}
		if 148+w.Params.S1 == 92+w.Params.S2 {
			t.Fatalf("init/response одного размера: %+v", w.Params)
		}
	})
}
