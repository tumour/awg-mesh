package awgparams

import (
	"encoding/json"
	"strings"
	"testing"
)

// testHeaderKey — валидный ключ шифрования заголовков (32 байта hex).
const testHeaderKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// protectedParams — набор со всеми защитами AWG 3, проходящий Validate.
func protectedParams() Params {
	p := validParams()
	p.S1, p.S2, p.S3, p.S4 = 30, 40, 20, 16 // все >= 12: header protection их требует
	p.Jc, p.Jmin, p.Jmax = 0, 0, 0
	p.HeaderKey = testHeaderKey
	p.RandomTrailers = true
	p.Padding = UintRange{Min: 0, Max: 128}
	p.RekeyAfter = UintRange{Min: 90, Max: 150}
	p.Keepalive = UintRange{Min: 5, Max: 15}
	return p
}

// legacyJSON — JSON набора validParams() в том виде, в каком его пишет и шлёт meshd
// без защит (v0.8.0 и раньше). Контракт между версиями: digest и ack старой ноды
// сравниваются с ним — новые поля в легаси-наборе появляться НЕ должны.
const legacyJSON = `{"jc":5,"jmin":40,"jmax":120,"s1":30,"s2":40,"s3":20,"s4":16,` +
	`"h1":{"min":10,"max":20},"h2":{"min":30,"max":40},"h3":{"min":50,"max":60},"h4":{"min":70,"max":80}}`

// sha256(legacyJSON): формат digest — контракт провода между версиями meshd.
const legacyDigest = "d64d86a1c51fa9cf3c5c0d936c783e05def87c376336aa7c60437571d7e21461"

func TestParamsJSON_LegacyUnchanged(t *testing.T) {
	b, err := json.Marshal(validParams())
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != legacyJSON {
		t.Fatalf("JSON легаси-набора изменился (старые ноды/digest разойдутся):\n got %s\nwant %s", b, legacyJSON)
	}
}

func TestParamsJSON_ProtectedRoundTrip(t *testing.T) {
	want := protectedParams()
	b, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	var got Params
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("round-trip потерял поля:\n got %+v\nwant %+v", got, want)
	}
}

func TestDigest_LegacyMatchesContract(t *testing.T) {
	if got := Digest(validParams()); got != legacyDigest {
		t.Fatalf("Digest легаси-набора = %s, want %s", got, legacyDigest)
	}
}

// Digest обязан различать любое поле защит: иначе нода с обрезанным набором (старая
// версия выкинула незнакомое поле) подтвердит flag-day как «тот же набор».
func TestDigest_ChangesWithEveryProtectionField(t *testing.T) {
	base := protectedParams()
	for name, mut := range map[string]func(*Params){
		"header-key":  func(p *Params) { p.HeaderKey = "" },
		"trailers":    func(p *Params) { p.RandomTrailers = false },
		"padding":     func(p *Params) { p.Padding = UintRange{} },
		"padding-max": func(p *Params) { p.Padding.Max = 64 },
		"rekey":       func(p *Params) { p.RekeyAfter = UintRange{} },
		"keepalive":   func(p *Params) { p.Keepalive = UintRange{Min: 5, Max: 14} },
		"jc":          func(p *Params) { p.Jc = 1 },
		"s4":          func(p *Params) { p.S4++ },
	} {
		t.Run(name, func(t *testing.T) {
			p := base
			mut(&p)
			if Digest(p) == Digest(base) {
				t.Fatalf("Digest не заметил изменение %s", name)
			}
		})
	}
	if Digest(base) != Digest(protectedParams()) {
		t.Fatal("Digest равных наборов различается")
	}
}

// LegacyCompatible — набор, который нода без защит (v0.8.0, библиотека 0.2.x) применит
// так же, как новая: ни одного поля защит и Jc >= 1 (jc=0 линейка 0.2.x отвергает).
func TestLegacyCompatible(t *testing.T) {
	if !validParams().LegacyCompatible() {
		t.Fatal("легаси-набор не признан совместимым")
	}
	for name, mut := range map[string]func(*Params){
		"header-key": func(p *Params) { p.HeaderKey = testHeaderKey },
		"trailers":   func(p *Params) { p.RandomTrailers = true },
		"padding":    func(p *Params) { p.Padding = UintRange{Min: 0, Max: 1} },
		"rekey":      func(p *Params) { p.RekeyAfter = UintRange{Min: 90, Max: 90} },
		"keepalive":  func(p *Params) { p.Keepalive = UintRange{Min: 5, Max: 5} },
		"jc=0":       func(p *Params) { p.Jc = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			p := validParams()
			mut(&p)
			if p.LegacyCompatible() {
				t.Fatalf("%s: набор с этим полем старая нода применит неверно, а признан совместимым", name)
			}
		})
	}
}

func TestValidate_AcceptsProtected(t *testing.T) {
	if err := Validate(protectedParams()); err != nil {
		t.Fatalf("набор с защитами отвергнут: %v", err)
	}
}

// Политика защит: всё, что device отвергнет, и всё, что device примет, но сеть
// положит (ключи протухают раньше смены, нулевой ключ = «защита выключена» под
// видом включённой).
func TestValidate_RejectsBadProtection(t *testing.T) {
	for name, mut := range map[string]func(*Params){
		"hp-S1=11":       func(p *Params) { p.S1 = 11 },
		"hp-S2=11":       func(p *Params) { p.S2 = 11 },
		"hp-S3=11":       func(p *Params) { p.S3 = 11 },
		"hp-S4=11":       func(p *Params) { p.S4 = 11 },
		"key-short":      func(p *Params) { p.HeaderKey = testHeaderKey[:62] },
		"key-long":       func(p *Params) { p.HeaderKey = testHeaderKey + "00" },
		"key-not-hex":    func(p *Params) { p.HeaderKey = "zz" + testHeaderKey[2:] },
		"key-upper":      func(p *Params) { p.HeaderKey = strings.ToUpper(testHeaderKey) },
		"key-zero":       func(p *Params) { p.HeaderKey = strings.Repeat("0", 64) },
		"pad-inverted":   func(p *Params) { p.Padding = UintRange{Min: 10, Max: 9} },
		"pad-too-big":    func(p *Params) { p.Padding = UintRange{Min: 0, Max: 1025} },
		"rekey-inverted": func(p *Params) { p.RekeyAfter = UintRange{Min: 120, Max: 100} },
		"rekey-low":      func(p *Params) { p.RekeyAfter = UintRange{Min: 29, Max: 100} },
		"rekey-high":     func(p *Params) { p.RekeyAfter = UintRange{Min: 90, Max: 151} },
		"ka-inverted":    func(p *Params) { p.Keepalive = UintRange{Min: 10, Max: 9} },
		"ka-low":         func(p *Params) { p.Keepalive = UintRange{Min: 1, Max: 10} },
		"ka-high":        func(p *Params) { p.Keepalive = UintRange{Min: 5, Max: 21} },
		"jc0-jmin>jmax":  func(p *Params) { p.Jmin, p.Jmax = 9, 8 },
	} {
		t.Run(name, func(t *testing.T) {
			p := protectedParams()
			mut(&p)
			if Validate(p) == nil {
				t.Fatalf("%s должно отвергаться", name)
			}
		})
	}
}

// Граничные значения политики включительны: строже — отрезали бы законный ввод.
func TestValidate_AcceptsProtectionBoundaries(t *testing.T) {
	for name, mut := range map[string]func(*Params){
		"S=12":        func(p *Params) { p.S1, p.S2, p.S3, p.S4 = 12, 13, 12, 12 },
		"pad-max":     func(p *Params) { p.Padding = UintRange{Min: 1024, Max: 1024} },
		"rekey-edges": func(p *Params) { p.RekeyAfter = UintRange{Min: 30, Max: 150} },
		"ka-edges":    func(p *Params) { p.Keepalive = UintRange{Min: 2, Max: 20} },
		"no-hp-S<12":  func(p *Params) { p.HeaderKey, p.S3, p.S4 = "", 8, 4 },
		"jc0-sizes":   func(p *Params) { p.Jmin, p.Jmax = 40, 120 },
	} {
		t.Run(name, func(t *testing.T) {
			p := protectedParams()
			mut(&p)
			if err := Validate(p); err != nil {
				t.Fatalf("%s должно приниматься: %v", name, err)
			}
		})
	}
}

// CheckDeviceLimits по новым полям — ровно правила библиотеки (см. fuzz в internal/wg).
func TestCheckDeviceLimits_Protection(t *testing.T) {
	reject := map[string]func(*Params){
		"hp-S3=11":       func(p *Params) { p.S3 = 11 },
		"hp-S1=0":        func(p *Params) { p.S1 = 0 },
		"key-short":      func(p *Params) { p.HeaderKey = testHeaderKey[:62] },
		"key-odd":        func(p *Params) { p.HeaderKey = testHeaderKey[:63] },
		"key-not-hex":    func(p *Params) { p.HeaderKey = "zz" + testHeaderKey[2:] },
		"pad-inverted":   func(p *Params) { p.Padding = UintRange{Min: 10, Max: 9} },
		"rekey-inverted": func(p *Params) { p.RekeyAfter = UintRange{Min: 120, Max: 100} },
		"ka-inverted":    func(p *Params) { p.Keepalive = UintRange{Min: 10, Max: 9} },
	}
	for name, mut := range reject {
		t.Run("reject/"+name, func(t *testing.T) {
			p := protectedParams()
			mut(&p)
			if CheckDeviceLimits(p) == nil {
				t.Fatalf("%s: device отвергнет, CheckDeviceLimits пропустил", name)
			}
		})
	}
	accept := map[string]func(*Params){
		"key-zero-S<12": func(p *Params) { p.HeaderKey, p.S3, p.S4 = strings.Repeat("0", 64), 8, 4 },
		"key-upper":     func(p *Params) { p.HeaderKey = strings.ToUpper(testHeaderKey) },
		"pad-huge":      func(p *Params) { p.Padding = UintRange{Min: 0, Max: 1 << 31} },
		"rekey-huge":    func(p *Params) { p.RekeyAfter = UintRange{Min: 1, Max: 100000} },
		"ka-zero":       func(p *Params) { p.Keepalive = UintRange{} },
	}
	for name, mut := range accept {
		t.Run("accept/"+name, func(t *testing.T) {
			p := protectedParams()
			mut(&p)
			if err := CheckDeviceLimits(p); err != nil {
				t.Fatalf("%s: device примет, CheckDeviceLimits строже: %v", name, err)
			}
		})
	}
}

// Новая сеть (init) — сразу с максимумом защит.
func TestGenerate_Protected(t *testing.T) {
	keys := map[string]bool{}
	for i := 0; i < 200; i++ {
		p, err := Generate()
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("Generate выдал невалидный набор: %v (%+v)", err, p)
		}
		if p.HeaderKey == "" || !p.RandomTrailers || p.Padding.IsZero() || p.RekeyAfter.IsZero() || p.Keepalive.IsZero() {
			t.Fatalf("Generate без защит: %+v", p)
		}
		if p.Jc != 0 || p.Jmin != 0 || p.Jmax != 0 {
			t.Fatalf("Generate с junk: Jc=%d Jmin=%d Jmax=%d", p.Jc, p.Jmin, p.Jmax)
		}
		keys[p.HeaderKey] = true
	}
	if len(keys) != 200 {
		t.Fatalf("ключи заголовка повторяются: %d уникальных из 200", len(keys))
	}
}

// Protect поверх старого набора: S поднимаются до >= 12, init/resp различимы,
// H сохраняются, если валидны по политике, набор проходит Validate.
//
// S2=100: поднятый S1 (случайный в 15..150) совпадает с ним по размеру padded-сообщения
// при S1=44 — шанс 1/136 на прогон; 3000 прогонов делают пропуск этого случая
// невероятным (~e^-22), так что разведение S1/S2 проверяется всегда.
func TestProtect_FromLegacy(t *testing.T) {
	for i := 0; i < 3000; i++ {
		base := validParams()
		base.S1, base.S2, base.S3, base.S4 = 5, 100, 8, 4
		p, err := Protect(base)
		if err != nil {
			t.Fatal(err)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("Protect выдал невалидный набор: %v (%+v)", err, p)
		}
		if p.H1 != base.H1 || p.H2 != base.H2 || p.H3 != base.H3 || p.H4 != base.H4 {
			t.Fatalf("Protect поменял валидные H: %+v", p)
		}
		if p.S2 != base.S2 {
			t.Fatalf("Protect поменял S2, который уже >= 12: %d → %d", base.S2, p.S2)
		}
		if p.LegacyCompatible() {
			t.Fatal("Protect выдал набор без защит")
		}
	}
}

// Легаси-H (AWG-1.0, вне политики) Protect заменяет: иначе set-params --protect на
// такой сети всегда отказывал бы на Validate.
func TestProtect_ReplacesLegacyHeaders(t *testing.T) {
	legacy := Params{
		Jc: 3, Jmin: 50, Jmax: 1000, S1: 60, S2: 4, S3: 0, S4: 0,
		H1: HeaderRange{Min: 3_908_512_031, Max: 3_908_512_031},
		H2: HeaderRange{Min: 2_147_483_648, Max: 2_147_483_648},
		H3: HeaderRange{Min: 77_123_456, Max: 77_123_456},
		H4: HeaderRange{Min: 4_294_967_295, Max: 4_294_967_295},
	}
	p, err := Protect(legacy)
	if err != nil {
		t.Fatal(err)
	}
	if err := Validate(p); err != nil {
		t.Fatalf("Protect легаси-набора невалиден: %v (%+v)", err, p)
	}
}

// Unprotect возвращает набор, который применит и нода без защит.
func TestUnprotect(t *testing.T) {
	for i := 0; i < 100; i++ {
		p, err := Unprotect(protectedParams())
		if err != nil {
			t.Fatal(err)
		}
		if !p.LegacyCompatible() {
			t.Fatalf("Unprotect оставил защиты: %+v", p)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("Unprotect выдал невалидный набор: %v (%+v)", err, p)
		}
		if p.S4 != 16 || p.H1 != protectedParams().H1 {
			t.Fatalf("Unprotect поменял S/H: %+v", p)
		}
	}
	// Уже без защит и с junk — junk не трогаем.
	p, err := Unprotect(validParams())
	if err != nil || p != validParams() {
		t.Fatalf("Unprotect легаси-набора изменил его: %+v err=%v", p, err)
	}
}
