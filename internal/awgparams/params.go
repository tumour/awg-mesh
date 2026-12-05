// Package awgparams — генерация и сериализация AmneziaWG-обфускационных
// параметров.
//
// Параметры делятся на две группы по тому, как amneziawg-go их использует
// (проверено по device/uapi.go + noise-protocol.go v0.2.19):
//
//   - Params — СЕТЕВЫЕ (flag-day): S1-S4 (padding init/response/cookie/transport)
//     и H1-H4 (magic-header диапазоны, message-type'ы). Применяются и на send,
//     и на receive (отправитель добавляет/паддит, получатель срезает/матчит),
//     поэтому ОБЯЗАНЫ совпадать у обеих сторон. Раздаются через bootstrap при
//     join, хранятся в state. Сюда же Jc/Jmin/Jmax — junk-пакеты; формально они
//     initiator-local, но раздаём как общий baseline (менять без flag-day всё
//     равно можно). Смена S/H — flag-day на всю сеть.
//   - LocalObf — ПО-НОДНЫЕ (initiator-local): I1-I5 (CPS-пакеты, маскирующие
//     старт потока под легитимный протокол — DNS/QUIC). Отправляются только
//     инициатором перед handshake, получатель их игнорит как мусор → совпадение
//     НЕ требуется, крутятся под конкретный ISP БЕЗ flag-day. НЕ раздаются.
package awgparams

import (
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
)

// HeaderRange — диапазон значений одного magic-header'а (H1..H4). amneziawg-go
// на каждый пакет выбирает случайное значение из [Min, Max] (device/magic-header.go
// GenSpec="min-max"). Min==Max → фиксированное значение (поведение AWG-1.0).
type HeaderRange struct {
	Min uint32 `json:"min"`
	Max uint32 `json:"max"`
}

// UnmarshalJSON читает H как объект {"min":..,"max":..} (схема v2) ИЛИ как
// одиночное число (схема v1) → вырожденный диапазон {n,n}. Это и есть бесшумная
// миграция v1→v2 на слое чтения: старый state.json дочитывается без отдельного
// migrate-кода, новые поля (s3/s4/local_obf) дефолтятся нулями штатным json.
func (h *HeaderRange) UnmarshalJSON(data []byte) error {
	// v2: объект. Если data — число, Unmarshal в структуру вернёт ошибку → ниже.
	var obj struct {
		Min *uint32 `json:"min"`
		Max *uint32 `json:"max"`
	}
	if err := json.Unmarshal(data, &obj); err == nil && obj.Min != nil && obj.Max != nil {
		h.Min, h.Max = *obj.Min, *obj.Max
		return nil
	}
	// v1: одиночное число → {n,n} (на проводе идентично старому фикс. header'у).
	var n uint32
	if err := json.Unmarshal(data, &n); err != nil {
		return fmt.Errorf("header: want number (v1) or {min,max} (v2), got %s", data)
	}
	h.Min, h.Max = n, n
	return nil
}

// Params — СЕТЕВЫЕ AmneziaWG-параметры. ОДИНАКОВЫ на всех нодах mesh.
//
// Рекомендованные диапазоны (docs.amnezia.org + полевые гайды 2026):
//
//	Jc:    4-12    (количество junk-пакетов перед handshake)
//	Jmin:  40-80   (минимальный размер junk-пакета, байты)
//	Jmax:  Jmin+50..+250
//	S1:    15-150  (padding handshake-init;  init+S1 != response+S2)
//	S2:    15-150  (padding handshake-response)
//	S3:    8-55    (padding cookie-reply) — AWG-2.0
//	S4:    4-27    (padding КАЖДОГО transport-пакета) — AWG-2.0, ключ против
//	              flow-анализа всей сессии
//	H1-H4: непересекающиеся диапазоны uint32 в [5, 2^31-1] (safe-half для
//	              совместимости с Windows-клиентами)
type Params struct {
	Jc   int         `json:"jc"`
	Jmin int         `json:"jmin"`
	Jmax int         `json:"jmax"`
	S1   int         `json:"s1"`
	S2   int         `json:"s2"`
	S3   int         `json:"s3"`
	S4   int         `json:"s4"`
	H1   HeaderRange `json:"h1"`
	H2   HeaderRange `json:"h2"`
	H3   HeaderRange `json:"h3"`
	H4   HeaderRange `json:"h4"`

	// Защиты AWG 3 (amneziawg-go v3, см. protect.go). Нулевое значение = выключено;
	// omitzero держит JSON набора без защит байт-в-байт прежним: его digest и ack
	// старых нод сравниваются с ним.
	HeaderKey      string    `json:"header_key,omitzero"`
	RandomTrailers bool      `json:"random_trailers,omitzero"`
	Padding        UintRange `json:"content_padding,omitzero"`
	RekeyAfter     UintRange `json:"rekey_after,omitzero"`
	Keepalive      UintRange `json:"keepalive_timeout,omitzero"`
}

// LocalObf — ПО-НОДНЫЕ initiator-local CPS-пакеты I1-I5 (obf-chain spec в
// синтаксисе amneziawg-go: "<b 0xHEX>" литерал, "<c>" счётчик, "<t>" timestamp,
// "<r N>" N случайных байт). Пустая строка = не слать соответствующий I-пакет.
// Подбираются эмпирически под путь/ISP (напр. QUIC-мимик до дата-центра).
type LocalObf struct {
	I1 string `json:"i1,omitempty"`
	I2 string `json:"i2,omitempty"`
	I3 string `json:"i3,omitempty"`
	I4 string `json:"i4,omitempty"`
	I5 string `json:"i5,omitempty"`
}

// DefaultI1 — дефолтный CPS-пакет (I1): мимикрия под QUIC Initial. Цель — чтобы
// ТСПУ по первым байтам потока классифицировал его как QUIC (разрешённый
// протокол), а не как VPN, и пропустил всю сессию. Раскладка пакета:
//
//	<b 0xc30000000108>  long-header, type=Initial, QUIC v1 (0x00000001), DCID-len=8
//	<r 8>               случайный DCID (8 байт)
//	<b 0x08>            SCID-len=8
//	<r 8>               случайный SCID
//	<b 0x0045dc>        token-len=0 + length-varint
//	<t>                 timestamp (packet-number/энтропия)
//	<r 16>              случайный payload
//
// Грамматика obf-chain amneziawg-go (device/obf.go): билдеры b/t/r/rc/rd; токены
// <r> генерят свежий рандом на КАЖДЫЙ пакет, так что два пакета не совпадают.
// I1 — initiator-local, получателем игнорируется → одинаковый дефолт на всех
// нодах безопасен; под упрямый ISP меняется отдельно (см. README/тюнинг).
const DefaultI1 = "<b 0xc30000000108><r 8><b 0x08><r 8><b 0x0045dc><t><r 16>"

// DefaultLocalObf — обфускация по умолчанию для новой ноды (init/join). Только
// I1 (QUIC-мимик); I2-I5 пусты — одного «первого впечатления» для DPI достаточно.
func DefaultLocalObf() LocalObf {
	return LocalObf{I1: DefaultI1}
}

// IsEmpty — у ноды не задан ни один из I1-I5 (нет initiator-обфускации). Так
// выглядят мигрированные с v1 ноды: миграция оставляла local_obf пустым ради
// wire-identical апгрейда. Демон backfill'ит таким DefaultLocalObf при старте.
func (o LocalObf) IsEmpty() bool {
	return o.I1 == "" && o.I2 == "" && o.I3 == "" && o.I4 == "" && o.I5 == ""
}

// Размеры стандартных WG-handshake-сообщений (amneziawg-go/device/noise-protocol.go:
// MessageInitiationSize=148, MessageResponseSize=92). Нужны для S1/S2-констрейнта ниже.
const (
	wgInitMsgSize     = 148
	wgResponseMsgSize = 92

	// safeHeaderMax — потолок magic-header'ов. Держим в нижней половине uint32
	// ([5, 2^31-1]): amneziawg-go под Windows исторически ломался на значениях
	// со старшим битом, и гайды 2026 рекомендуют генерить в safe-half.
	safeHeaderMax = 1<<31 - 1

	// maxPadding — потолок S1-S4: amneziawg-go парсит padding'и как uint16.
	maxPadding = 1<<16 - 1
)

// validPadding — S-значение, которое device примет: [0, maxPadding].
func validPadding(s int) bool { return s >= 0 && s <= maxPadding }

// Generate возвращает СЕТЕВЫЕ Params для новой сети (`meshd init`): случайные
// AWG-2.0-значения из рекомендованных диапазонов плюс все защиты AWG 3 (Protect).
//
// Жёсткие констрейнты amneziawg-go (нарушение → IpcErrorInvalid на IpcSet →
// device.Configure падает → нода не поднимает awg0; а params общие на весь mesh,
// так что ломается ВСЯ сеть):
//   - padded init и response обязаны различаться по размеру:
//     wgInitMsgSize+S1 != wgResponseMsgSize+S2 (разница 56);
//   - каждый H-диапазон в [5, safeHeaderMax], Min<=Max, и диапазоны H1-H4
//     попарно НЕ пересекаются (иначе получатель не отличит message-type'ы);
//   - ключ заголовков требует S1-S4 >= 12 (Protect поднимает).
func Generate() (Params, error) {
	jc, jmin, jmax, err := generateJunk()
	if err != nil {
		return Params{}, err
	}

	// S1/S2: перегенерируем, пока padded init и response не разойдутся по размеру.
	var s1, s2 int
	for {
		if s1, err = randIntRange(15, 150); err != nil {
			return Params{}, err
		}
		if s2, err = randIntRange(15, 150); err != nil {
			return Params{}, err
		}
		if wgInitMsgSize+s1 != wgResponseMsgSize+s2 {
			break
		}
	}

	s3, err := randIntRange(8, 55)
	if err != nil {
		return Params{}, err
	}
	s4, err := randIntRange(4, 27)
	if err != nil {
		return Params{}, err
	}
	hs, err := generateHeaderRanges()
	if err != nil {
		return Params{}, err
	}
	return Protect(Params{
		Jc: jc, Jmin: jmin, Jmax: jmax,
		S1: s1, S2: s2, S3: s3, S4: s4,
		H1: hs[0], H2: hs[1], H3: hs[2], H4: hs[3],
	})
}

// generateJunk — junk-пакеты из рекомендованных диапазонов (для набора без защит).
func generateJunk() (jc, jmin, jmax int, err error) {
	if jc, err = randIntRange(4, 12); err != nil {
		return 0, 0, 0, err
	}
	if jmin, err = randIntRange(40, 80); err != nil {
		return 0, 0, 0, err
	}
	// Jmax > Jmin — иначе диапазон рандомизации junk-пакетов схлопывается в
	// фиксированный размер, обфускация теряет смысл.
	if jmax, err = randIntRange(jmin+50, jmin+250); err != nil {
		return 0, 0, 0, err
	}
	return jc, jmin, jmax, nil
}

// generateHeaderRanges — H1-H4: непересекающиеся диапазоны. Ширина ~16-256; в
// пространстве 2^31 коллизии астрономически редки, так что цикл «перегенери при
// пересечении» почти всегда проходит с первого раза.
func generateHeaderRanges() ([4]HeaderRange, error) {
	var hs [4]HeaderRange
	for {
		for i := range hs {
			h, err := randHeaderRange()
			if err != nil {
				return hs, err
			}
			hs[i] = h
		}
		if validHeaderRanges(hs) {
			return hs, nil
		}
	}
}

// Validate проверяет СЕТЕВЫЕ Params на жёсткие констрейнты amneziawg-go. Нарушение
// любого → IpcErrorInvalid на IpcSet → Configure падает на КАЖДОЙ ноде (params общие
// на весь mesh) → рушится ВСЯ сеть. Поэтому набор, заданный оператором явными
// аргументами set-params, обязан пройти Validate ДО анонса flag-day.
//
// Проверяется:
//   - S1-S4 в [0, maxPadding]: device парсит их как uint16, больше → IpcSet отвергнут;
//   - junk: Jc=0 (выключен) или Jc/Jmin/Jmax >= 1 и Jmax >= Jmin. Jc=0 линейка
//     amneziawg-go 0.2.x отвергает — такой набор не LegacyCompatible, и flag-day его
//     не закоммитит, пока все ноды не подтвердят его digest'ом (см. mesh.AckMatches);
//   - padded init и response различаются по размеру (wgInitMsgSize+S1 !=
//     wgResponseMsgSize+S2) — иначе amneziawg не различит их длины;
//   - H1-H4 валидны (Min in [5, safeHeaderMax], Min<=Max) и попарно не пересекаются;
//   - защиты AWG 3 — validateProtection.
//
// Сверх жёсткого потолка uint16 S не ограничиваем: огромный S4 раздувает per-packet
// padding и сжимает MTU (см. wg.TunMTU) — это операционный footgun, не крах Configure;
// значения оператор берёт из рекомендованных диапазонов (см. Generate).
func Validate(p Params) error {
	if !validPadding(p.S1) || !validPadding(p.S2) || !validPadding(p.S3) || !validPadding(p.S4) {
		return fmt.Errorf("S1-S4 должны быть в [0, %d]: S1=%d S2=%d S3=%d S4=%d", maxPadding, p.S1, p.S2, p.S3, p.S4)
	}
	if err := validateJunk(p); err != nil {
		return err
	}
	if wgInitMsgSize+p.S1 == wgResponseMsgSize+p.S2 {
		return fmt.Errorf("padded init (148+S1=%d) и response (92+S2=%d) совпали по размеру — amneziawg отвергнет: задай разные S1/S2", wgInitMsgSize+p.S1, wgResponseMsgSize+p.S2)
	}
	if !validHeaderRanges([4]HeaderRange{p.H1, p.H2, p.H3, p.H4}) {
		return fmt.Errorf("H1-H4 должны быть в [5, %d], Min<=Max и попарно не пересекаться: H1=%v H2=%v H3=%v H4=%v", safeHeaderMax, p.H1, p.H2, p.H3, p.H4)
	}
	return validateProtection(p)
}

// validateJunk — junk выключен целиком (Jc=0: так шлёт набор с защитами, junk-пачка
// перед рукопожатием и есть главный признак для DPI) или Jc/Jmin/Jmax >= 1 и
// Jmax >= Jmin. Jc>0 с Jmin=0 — пустые junk-пакеты, смысла нет.
func validateJunk(p Params) error {
	if p.Jc < 0 || p.Jmin < 0 || p.Jmax < 0 {
		return fmt.Errorf("Jc/Jmin/Jmax не могут быть отрицательными: Jc=%d Jmin=%d Jmax=%d", p.Jc, p.Jmin, p.Jmax)
	}
	if p.Jc > 0 && (p.Jmin < 1 || p.Jmax < 1) {
		return fmt.Errorf("при Jc=%d Jmin/Jmax должны быть >= 1: Jmin=%d Jmax=%d", p.Jc, p.Jmin, p.Jmax)
	}
	if p.Jmax < p.Jmin {
		return fmt.Errorf("Jmax (%d) < Jmin (%d): диапазон junk-пакетов пуст", p.Jmax, p.Jmin)
	}
	return nil
}

// maxJunk — потолок Jc/Jmin/Jmax: device парсит их как uint32.
const maxJunk = 1<<32 - 1

// CheckDeviceLimits — РОВНО те правила, по которым amneziawg-go отвергает сетевые params
// на IpcSet: S1-S4 в [0, 65535], Jc/Jmin/Jmax в [0, 2^32-1] и Jmin <= Jmax, каждый
// H-диапазон Min <= Max, H1-H4 попарно не пересекаются, защиты — checkProtectionLimits.
//
// Это НЕ политика (политика — Validate, она строже и применяется к вводу оператора).
// Зачем отдельно: device применяет набор не атомарно (H/S пишутся до отказа на jmin>jmax),
// поэтому перед живым ApplyParams нужна проверка, которая отсеет всё, что device
// отвергнет, — и при этом не отсеет ничего, что он примет (легаси-state, набор от seed'а
// другой версии). Совпадение с библиотекой в обе стороны держит fuzz-тест в internal/wg.
func CheckDeviceLimits(p Params) error {
	if !validPadding(p.S1) || !validPadding(p.S2) || !validPadding(p.S3) || !validPadding(p.S4) {
		return fmt.Errorf("S1-S4 должны быть в [0, %d]: S1=%d S2=%d S3=%d S4=%d", maxPadding, p.S1, p.S2, p.S3, p.S4)
	}
	if !validJunk(p.Jc) || !validJunk(p.Jmin) || !validJunk(p.Jmax) {
		return fmt.Errorf("Jc/Jmin/Jmax должны быть в [0, %d]: Jc=%d Jmin=%d Jmax=%d", uint64(maxJunk), p.Jc, p.Jmin, p.Jmax)
	}
	if p.Jmin > p.Jmax {
		return fmt.Errorf("Jmin (%d) > Jmax (%d)", p.Jmin, p.Jmax)
	}
	hs := [4]HeaderRange{p.H1, p.H2, p.H3, p.H4}
	for i, h := range hs {
		if h.Min > h.Max {
			return fmt.Errorf("H%d: Min %d > Max %d", i+1, h.Min, h.Max)
		}
	}
	if i, j, ok := firstOverlap(hs); ok {
		return fmt.Errorf("H%d %v пересекается с H%d %v", i+1, hs[i], j+1, hs[j])
	}
	return checkProtectionLimits(p)
}

// validJunk — J-значение, которое device распарсит (uint32). int64 — чтобы сравнение
// с 2^32-1 компилировалось и на 32-битных арках (armv7/mips), где int 32-битный.
func validJunk(j int) bool { return j >= 0 && int64(j) <= maxJunk }

// randHeaderRange — случайный H-диапазон [Min, Min+width] в safe-half, Min>4.
func randHeaderRange() (HeaderRange, error) {
	width, err := randIntRange(16, 256)
	if err != nil {
		return HeaderRange{}, err
	}
	min, err := randIntRange(5, safeHeaderMax-width)
	if err != nil {
		return HeaderRange{}, err
	}
	return HeaderRange{Min: uint32(min), Max: uint32(min + width)}, nil
}

// validHeaderRanges — каждый диапазон валиден (Min>4, Min<=Max<=safeHeaderMax)
// И диапазоны H1-H4 попарно не пересекаются.
func validHeaderRanges(hs [4]HeaderRange) bool {
	for _, h := range hs {
		if h.Min <= 4 || h.Min > h.Max || h.Max > safeHeaderMax {
			return false
		}
	}
	_, _, overlap := firstOverlap(hs)
	return !overlap
}

// firstOverlap — первая пара H-диапазонов (i > j), которые пересекаются. Границы
// включительные: [10,20] и [20,25] пересекаются (device их не различит). Единственное
// место этого правила — и для политики, и для лимитов device.
func firstOverlap(hs [4]HeaderRange) (i, j int, found bool) {
	for i := range hs {
		for j := 0; j < i; j++ {
			if hs[i].Min <= hs[j].Max && hs[j].Min <= hs[i].Max {
				return i, j, true
			}
		}
	}
	return 0, 0, false
}

// randIntRange — случайное целое в диапазоне [min, max] включительно.
func randIntRange(min, max int) (int, error) {
	if min > max {
		return 0, fmt.Errorf("min > max: %d > %d", min, max)
	}
	span := uint32(max - min + 1)
	v, err := randUint32()
	if err != nil {
		return 0, err
	}
	return min + int(v%span), nil
}

func randUint32() (uint32, error) {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}
