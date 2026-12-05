// Package awgtest — фикстуры сетевых AWG-params для тестов других пакетов (по образцу
// net/http/httptest). Один источник «какой набор валиден, какой нет», чтобы тесты
// gossip/node/mesh/wg не держали свои копии и не закрепляли наборы, которые настоящий
// device отвергнет (нулевые H-диапазоны пересекаются — такой набор не применится).
package awgtest

import (
	"strings"

	"github.com/tumour/awg-mesh/internal/awgparams"
)

// HeaderKey — валидный ключ шифрования заголовков (32 байта hex, нижний регистр).
const HeaderKey = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

// Valid — набор, проходящий И политику (awgparams.Validate), И лимиты device
// (awgparams.CheckDeviceLimits). s4 — чтобы тест мог различать «старый» и «новый» набор.
func Valid(s4 int) awgparams.Params {
	return awgparams.Params{
		Jc: 5, Jmin: 40, Jmax: 120,
		S1: 30, S2: 40, S3: 20, S4: s4, // 148+30 != 92+40
		H1: awgparams.HeaderRange{Min: 10, Max: 20},
		H2: awgparams.HeaderRange{Min: 30, Max: 40},
		H3: awgparams.HeaderRange{Min: 50, Max: 60},
		H4: awgparams.HeaderRange{Min: 70, Max: 80},
	}
}

// Protected — набор со всеми защитами AWG 3 (шифрование заголовков, хвосты, добавка,
// разброс таймеров, без junk), проходящий политику и лимиты device. s4 >= 12.
func Protected(s4 int) awgparams.Params {
	p := Valid(s4)
	p.Jc, p.Jmin, p.Jmax = 0, 0, 0
	p.HeaderKey = HeaderKey
	p.RandomTrailers = true
	p.Padding = awgparams.UintRange{Min: 0, Max: 128}
	p.RekeyAfter = awgparams.UintRange{Min: 90, Max: 150}
	p.Keepalive = awgparams.UintRange{Min: 5, Max: 15}
	return p
}

// Legacy — набор как у mesh, созданного на AWG-1.0 и пережившего миграцию v1→v2:
// одиночные H по всему uint32 (в т.ч. выше 2^31-1). Вне политики Validate, но device его
// принимает — нода с таким state обязана стартовать и принимать flag-day.
func Legacy() awgparams.Params {
	return awgparams.Params{
		Jc: 3, Jmin: 50, Jmax: 1000, S1: 60, S2: 4, S3: 0, S4: 0,
		H1: awgparams.HeaderRange{Min: 3_908_512_031, Max: 3_908_512_031},
		H2: awgparams.HeaderRange{Min: 2_147_483_648, Max: 2_147_483_648},
		H3: awgparams.HeaderRange{Min: 77_123_456, Max: 77_123_456},
		H4: awgparams.HeaderRange{Min: 4_294_967_295, Max: 4_294_967_295},
	}
}

// DeviceInvalid — наборы, которые device ОТВЕРГНЕТ на IpcSet, по одному на каждое правило
// библиотеки. Построены из base порчей одного поля.
func DeviceInvalid(base awgparams.Params) map[string]awgparams.Params {
	mut := func(f func(p *awgparams.Params)) awgparams.Params {
		p := base
		f(&p)
		return p
	}
	return map[string]awgparams.Params{
		"jmin>jmax":   mut(func(p *awgparams.Params) { p.Jmin = p.Jmax + 1 }),
		"S4>uint16":   mut(func(p *awgparams.Params) { p.S4 = 65536 }),
		"S1<0":        mut(func(p *awgparams.Params) { p.S1 = -1 }),
		"Jc<0":        mut(func(p *awgparams.Params) { p.Jc = -1 }),
		"H-inverted":  mut(func(p *awgparams.Params) { p.H3 = awgparams.HeaderRange{Min: p.H3.Max, Max: p.H3.Min - 1} }),
		"H-overlap":   mut(func(p *awgparams.Params) { p.H2 = p.H1 }),
		"zero-value":  {},
		"only-S4-set": {S4: 16},
		"H-all-zero": mut(func(p *awgparams.Params) {
			p.H1, p.H2, p.H3, p.H4 = awgparams.HeaderRange{}, awgparams.HeaderRange{}, awgparams.HeaderRange{}, awgparams.HeaderRange{}
		}),
		"H-touch-edges": mut(func(p *awgparams.Params) { p.H2 = awgparams.HeaderRange{Min: p.H1.Max, Max: p.H1.Max + 5} }),
		// header protection требует S1-S4 >= 12 — отказ ПОСЛЕ записи H (полуприменение).
		"hp-S3<12":           mut(func(p *awgparams.Params) { p.HeaderKey, p.S3 = HeaderKey, 11 }),
		"hp-bad-hex":         mut(func(p *awgparams.Params) { p.HeaderKey = "zz" + HeaderKey[2:] }),
		"hp-short":           mut(func(p *awgparams.Params) { p.HeaderKey = HeaderKey[:62] }),
		"padding-inverted":   mut(func(p *awgparams.Params) { p.Padding = awgparams.UintRange{Min: 10, Max: 9} }),
		"rekey-inverted":     mut(func(p *awgparams.Params) { p.RekeyAfter = awgparams.UintRange{Min: 120, Max: 100} }),
		"keepalive-inverted": mut(func(p *awgparams.Params) { p.Keepalive = awgparams.UintRange{Min: 10, Max: 9} }),
	}
}

// OutsidePolicyDeviceValid — наборы вне политики Validate, которые device ПРИМЕТ.
// Отказ от них где-либо, кроме ввода оператора, = быть строже device (нода откажется от
// набора, который применил весь mesh, или не стартует после апгрейда).
func OutsidePolicyDeviceValid(base awgparams.Params) map[string]awgparams.Params {
	mut := func(f func(p *awgparams.Params)) awgparams.Params {
		p := base
		f(&p)
		return p
	}
	return map[string]awgparams.Params{
		"legacy-AWG1": Legacy(),
		// Jc=0 (junk выключен) теперь политика; пустые junk-пакеты при Jc>0 — нет.
		"J-empty-packets": mut(func(p *awgparams.Params) { p.Jmin, p.Jmax = 0, 0 }),
		"S1/S2-collide":   mut(func(p *awgparams.Params) { p.S2 = p.S1 + 56 }),
		"H-below-5":       mut(func(p *awgparams.Params) { p.H1 = awgparams.HeaderRange{Min: 1, Max: 2} }),
		// Нулевой ключ device понимает как «защита выключена» — S < 12 тогда законны.
		"hp-zero-key": mut(func(p *awgparams.Params) { p.HeaderKey = strings.Repeat("0", 64) }),
		"hp-upper-key": mut(func(p *awgparams.Params) {
			p.HeaderKey = strings.ToUpper(HeaderKey)
			p.S1, p.S2, p.S3, p.S4 = max(p.S1, 12), max(p.S2, 12), max(p.S3, 12), max(p.S4, 12)
		}),
		"padding-huge": mut(func(p *awgparams.Params) { p.Padding = awgparams.UintRange{Min: 0, Max: 1 << 31} }),
		"rekey-wild":   mut(func(p *awgparams.Params) { p.RekeyAfter = awgparams.UintRange{Min: 1, Max: 100000} }),
	}
}

// StrippedByOldNode — во что превращает набор meshd без поддержки защит: незнакомые
// поля JSON выброшены молча, остальное (в т.ч. jc=0) как было. Единственная модель
// старой ноды для тестов flag-day во всех пакетах.
func StrippedByOldNode(p awgparams.Params) awgparams.Params {
	p.HeaderKey, p.RandomTrailers = "", false
	p.Padding, p.RekeyAfter, p.Keepalive = awgparams.UintRange{}, awgparams.UintRange{}, awgparams.UintRange{}
	return p
}
