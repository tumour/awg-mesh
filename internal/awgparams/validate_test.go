package awgparams

import "testing"

// validParams — заведомо корректный набор (база, которую тесты ломают по одному полю).
func validParams() Params {
	return Params{
		Jc: 5, Jmin: 40, Jmax: 120,
		S1: 30, S2: 40, S3: 20, S4: 16, // 148+30=178 != 92+40=132 → ок
		H1: HeaderRange{Min: 10, Max: 20},
		H2: HeaderRange{Min: 30, Max: 40},
		H3: HeaderRange{Min: 50, Max: 60},
		H4: HeaderRange{Min: 70, Max: 80},
	}
}

// Generate ОБЯЗАН давать набор, проходящий Validate (один источник истины о валидности).
func TestValidate_GenerateIsValid(t *testing.T) {
	for i := 0; i < 64; i++ {
		p, err := Generate()
		if err != nil {
			t.Fatalf("Generate: %v", err)
		}
		if err := Validate(p); err != nil {
			t.Fatalf("Generate выдал невалидный набор: %v (%+v)", err, p)
		}
	}
}

func TestValidate_AcceptsValid(t *testing.T) {
	if err := Validate(validParams()); err != nil {
		t.Fatalf("валидный набор отвергнут: %v", err)
	}
}

// Главный брик-констрейнт: padded init (148+S1) == response (92+S2) → amneziawg отвергнет
// IpcSet → Configure падает на КАЖДОЙ ноде → ВСЯ сеть лежит. Должно ловиться ДО анонса.
func TestValidate_RejectsEqualPaddedSizes(t *testing.T) {
	p := validParams()
	p.S1, p.S2 = 30, 30+56 // 148+30 == 92+86
	if Validate(p) == nil {
		t.Fatal("совпадение padded init/response должно отвергаться (брик всей сети)")
	}
}

// H-диапазоны: пересечение → получатель не различит message-type'ы → сеть не сходится.
func TestValidate_RejectsOverlappingHeaders(t *testing.T) {
	p := validParams()
	p.H2 = HeaderRange{Min: 15, Max: 35} // пересекается с H1 [10,20]
	if Validate(p) == nil {
		t.Fatal("пересекающиеся H-диапазоны должны отвергаться")
	}
}

// H-диапазон ниже допустимого минимума (Min<=4) — невалиден.
func TestValidate_RejectsLowHeader(t *testing.T) {
	p := validParams()
	p.H1 = HeaderRange{Min: 3, Max: 100}
	if Validate(p) == nil {
		t.Fatal("H Min<=4 должен отвергаться")
	}
}

// Перевёрнутый диапазон (Min>Max) — невалиден.
func TestValidate_RejectsInvertedHeader(t *testing.T) {
	p := validParams()
	p.H3 = HeaderRange{Min: 200, Max: 100}
	if Validate(p) == nil {
		t.Fatal("H Min>Max должен отвергаться")
	}
}

// Отрицательные S/junk и пустой junk-диапазон (Jmax<Jmin) — невалидны.
func TestValidate_RejectsNegativeAndEmptyJunk(t *testing.T) {
	for name, mut := range map[string]func(*Params){
		"S1<0":      func(p *Params) { p.S1 = -1 },
		"S4<0":      func(p *Params) { p.S4 = -1 },
		"Jc<0":      func(p *Params) { p.Jc = -1 },
		"Jmax<Jmin": func(p *Params) { p.Jmin, p.Jmax = 80, 40 },
	} {
		t.Run(name, func(t *testing.T) {
			p := validParams()
			mut(&p)
			if Validate(p) == nil {
				t.Fatalf("%s должно отвергаться", name)
			}
		})
	}
}

// amneziawg-go v3 парсит s1-s4 как uint16: S > 65535 → IpcErrorInvalid → Configure
// падает на КАЖДОЙ ноде (params общие). Validate обязан ловить это ДО анонса flag-day.
func TestValidate_RejectsSAboveUint16(t *testing.T) {
	for name, mut := range map[string]func(*Params){
		"S1=65536": func(p *Params) { p.S1 = 65536 },
		"S2=65536": func(p *Params) { p.S2 = 65536 },
		"S3=65536": func(p *Params) { p.S3 = 65536 },
		"S4=65536": func(p *Params) { p.S4 = 65536 },
		"S4=1<<20": func(p *Params) { p.S4 = 1 << 20 },
	} {
		t.Run(name, func(t *testing.T) {
			p := validParams()
			mut(&p)
			if Validate(p) == nil {
				t.Fatalf("%s должно отвергаться (device не примет S > 65535)", name)
			}
		})
	}
}

// Граница включительная: 65535 — последнее значение, которое device принимает.
// Off-by-one в сторону «строже» отрезал бы законный набор оператора.
func TestValidate_AcceptsSAtUint16Max(t *testing.T) {
	for name, mut := range map[string]func(*Params){
		"S1=65535": func(p *Params) { p.S1 = 65535 },
		"S2=65535": func(p *Params) { p.S2 = 65535 },
		"S3=65535": func(p *Params) { p.S3 = 65535 },
		"S4=65535": func(p *Params) { p.S4 = 65535 },
	} {
		t.Run(name, func(t *testing.T) {
			p := validParams()
			mut(&p)
			if err := Validate(p); err != nil {
				t.Fatalf("%s должно приниматься: %v", name, err)
			}
		})
	}
}

// Junk выключен (Jc=0) — законно: v3 так понимает «без junk». Раньше Validate это
// запрещал из-за нод на библиотеке 0.2.x (она jc=0 отвергает); теперь такой набор —
// не легаси (LegacyCompatible=false), и flag-day не коммитится, пока все ноды не
// подтвердят его digest, то есть не обновятся. Jc > 0 с нулевым размером — опечатка.
func TestValidate_ZeroJunk(t *testing.T) {
	for name, c := range map[string]struct {
		mut func(*Params)
		ok  bool
	}{
		"Jc=0":             {func(p *Params) { p.Jc = 0 }, true},
		"all-zero":         {func(p *Params) { p.Jc, p.Jmin, p.Jmax = 0, 0, 0 }, true},
		"Jc>0,Jmin=0":      {func(p *Params) { p.Jmin = 0 }, false},
		"Jc>0,Jmin=Jmax=0": {func(p *Params) { p.Jmin, p.Jmax = 0, 0 }, false},
		"Jc=0,Jmin<0":      {func(p *Params) { p.Jc, p.Jmin = 0, -1 }, false},
	} {
		t.Run(name, func(t *testing.T) {
			p := validParams()
			c.mut(&p)
			if err := Validate(p); (err == nil) != c.ok {
				t.Fatalf("%s: Validate=%v, ждали ok=%v", name, err, c.ok)
			}
		})
	}
}

// Вырожденный, но законный junk: Jmin == Jmax (фиксированный размер) — принимается
// обеими версиями; Validate не должен быть строже библиотеки без причины.
func TestValidate_AcceptsJminEqualsJmax(t *testing.T) {
	p := validParams()
	p.Jmin, p.Jmax = 64, 64
	if err := Validate(p); err != nil {
		t.Fatalf("Jmin==Jmax должно приниматься: %v", err)
	}
}
