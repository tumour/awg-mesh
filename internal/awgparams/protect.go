package awgparams

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
)

// Защиты AWG 3 (amneziawg-go v3.1). Что они меняют на проводе и кому нужны
// (проверено по device/{uapi,send,receive}.go):
//
//   - HeaderKey (header_protection_key) — шифрует 4 байта заголовка каждого
//     сообщения; ОБЩИЙ для сети: без ключа получатель не узнает тип сообщения.
//     Nonce берётся из padding'а сообщения, поэтому ненулевой ключ требует
//     S1-S4 >= 12 — иначе device отвергает весь набор (уже записав H).
//   - RandomTrailers (random_trailers) — случайный хвост у init/response/cookie;
//     ОБЩИЙ: получатель принимает рукопожатие длиннее ожидаемого только с флагом.
//     Хвост ограничен самым большим пакетом, уже прошедшим туннель (udpWindow), —
//     за MTU не выходит.
//   - Padding (content_padding_addition) — случайная добавка внутрь шифрованных
//     данных вместо кратности 16; нужна только отправителю (получатель режет по
//     длине IP-пакета), тоже в пределах udpWindow.
//   - RekeyAfter / Keepalive (rekey_after_time / keepalive_timeout) — разброс
//     таймеров вместо ровных 120/10 с; локальные. Нулевой диапазон = значение
//     библиотеки по умолчанию.
//
// Всё это раздаётся как СЕТЕВЫЕ params через flag-day: включается и выключается
// разом на всей сети. Нода без поддержки защит (meshd до этой версии) выбрасывает
// незнакомые поля молча — поэтому ack flag-day'я сверяется по Digest набора, а не по
// номеру версии (см. mesh.AckMatches).

// UintRange — диапазон [Min, Max]; нулевой — выключено (значение по умолчанию).
type UintRange struct {
	Min uint32 `json:"min"`
	Max uint32 `json:"max"`
}

// IsZero — диапазон не задан.
func (r UintRange) IsZero() bool { return r == UintRange{} }

const (
	// SchemaLegacy — набор без защит: так же применит и meshd без их поддержки.
	SchemaLegacy = 1
	// SupportedSchema — схема params, которую понимает эта сборка (защиты AWG 3).
	SupportedSchema = 2
)

const (
	// headerNonceSize — HeaderCipherNonceSize библиотеки: минимум S1-S4 при ключе.
	headerNonceSize = 12
	headerKeySize   = 32

	// Политика защит (Validate). Device примет и больше, но:
	maxContentPadding = 1024 // добавка сверх килобайта — трафик без пользы
	// смена ключей обязана успеть до reject-after-time (180 с): иначе ключ протухает
	// раньше, чем сменится, и туннель периодически рвётся.
	minRekeySec, maxRekeySec = 30, 150
	// keepalive_timeout + rekey_timeout — через сколько молчания нода считает пира
	// пропавшим и рехендшейкается; меньше 2 с — флуд рукопожатий, больше 20 — долгие
	// провалы после потери пакета.
	minKeepaliveSec, maxKeepaliveSec = 2, 20
)

// Значения «максимума» для новой сети и set-params --protect (проверены стендом).
var (
	defaultPadding   = UintRange{Min: 0, Max: 128}
	defaultRekey     = UintRange{Min: 90, Max: 150}
	defaultKeepalive = UintRange{Min: 5, Max: 15}
)

// LegacyCompatible — набор, который нода без поддержки защит применит так же, как
// эта сборка: ни одного поля защит и Jc >= 1 (jc=0 линейка amneziawg-go 0.2.x
// отвергает). Только такой набор можно подтверждать ack'ом без digest и отдавать
// при join клиенту, не объявившему схему.
func (p Params) LegacyCompatible() bool {
	return p.HeaderKey == "" && !p.RandomTrailers && p.Padding.IsZero() &&
		p.RekeyAfter.IsZero() && p.Keepalive.IsZero() && p.Jc >= 1
}

// Schema — минимальная схема, которую должна понимать нода, чтобы применить набор.
func (p Params) Schema() int {
	if p.LegacyCompatible() {
		return SchemaLegacy
	}
	return SupportedSchema
}

// Digest — отпечаток набора: sha256 его JSON (hex). JSON набора без защит совпадает с
// тем, что писали прежние версии, — формат digest и есть контракт между версиями.
func Digest(p Params) string {
	// Params — только числа, строка и bool: Marshal не может вернуть ошибку.
	b, _ := json.Marshal(p)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// NewHeaderKey — свежий случайный ключ шифрования заголовков (hex, нижний регистр).
func NewHeaderKey() (string, error) {
	var k [headerKeySize]byte
	if _, err := rand.Read(k[:]); err != nil {
		return "", fmt.Errorf("header key: %w", err)
	}
	return hex.EncodeToString(k[:]), nil
}

// Protect включает все защиты поверх p — «максимум» по замерам детектора: шифрование
// заголовков (свежий ключ), хвосты, добавка, разброс таймеров, без junk. S1-S4 < 12
// поднимаются (ключ их требует), H, невалидные по политике (легаси AWG-1.0),
// перегенерируются, остальное сохраняется.
func Protect(p Params) (Params, error) {
	key, err := NewHeaderKey()
	if err != nil {
		return Params{}, err
	}
	if err := raisePaddings(&p); err != nil {
		return Params{}, err
	}
	if !validHeaderRanges([4]HeaderRange{p.H1, p.H2, p.H3, p.H4}) {
		hs, err := generateHeaderRanges()
		if err != nil {
			return Params{}, err
		}
		p.H1, p.H2, p.H3, p.H4 = hs[0], hs[1], hs[2], hs[3]
	}
	p.Jc, p.Jmin, p.Jmax = 0, 0, 0
	p.HeaderKey = key
	p.RandomTrailers = true
	p.Padding, p.RekeyAfter, p.Keepalive = defaultPadding, defaultRekey, defaultKeepalive
	return p, nil
}

// Unprotect снимает защиты: набор снова применит и нода без их поддержки. Выключенный
// junk (jc=0) заменяется случайным из рекомендованных диапазонов; S/H не трогаем.
func Unprotect(p Params) (Params, error) {
	if p.LegacyCompatible() {
		return p, nil
	}
	p.HeaderKey, p.RandomTrailers = "", false
	p.Padding, p.RekeyAfter, p.Keepalive = UintRange{}, UintRange{}, UintRange{}
	if p.Jc < 1 {
		jc, jmin, jmax, err := generateJunk()
		if err != nil {
			return Params{}, err
		}
		p.Jc, p.Jmin, p.Jmax = jc, jmin, jmax
	}
	return p, nil
}

// raisePaddings поднимает S1-S4 ниже headerNonceSize в рекомендованные диапазоны и
// разводит padded init/response, если они совпали.
func raisePaddings(p *Params) error {
	for _, s := range []struct {
		v      *int
		lo, hi int
	}{{&p.S1, 15, 150}, {&p.S2, 15, 150}, {&p.S3, headerNonceSize, 55}, {&p.S4, headerNonceSize, 27}} {
		if *s.v >= headerNonceSize {
			continue
		}
		v, err := randIntRange(s.lo, s.hi)
		if err != nil {
			return err
		}
		*s.v = v
	}
	for wgInitMsgSize+p.S1 == wgResponseMsgSize+p.S2 {
		v, err := randIntRange(15, 150)
		if err != nil {
			return err
		}
		p.S1 = v
	}
	return nil
}

// validateProtection — политика защит (часть Validate): всё, что device отвергнет, и
// то, что он примет, но сеть положит.
func validateProtection(p Params) error {
	if p.HeaderKey != "" {
		if err := policyHeaderKey(p.HeaderKey); err != nil {
			return err
		}
		if err := paddingsForHeaderKey(p); err != nil {
			return err
		}
	}
	if p.Padding.Min > p.Padding.Max || p.Padding.Max > maxContentPadding {
		return fmt.Errorf("content padding %d-%d: нужно 0 <= min <= max <= %d", p.Padding.Min, p.Padding.Max, maxContentPadding)
	}
	if err := policyRange("rekey after", p.RekeyAfter, minRekeySec, maxRekeySec); err != nil {
		return err
	}
	return policyRange("keepalive timeout", p.Keepalive, minKeepaliveSec, maxKeepaliveSec)
}

// checkProtectionLimits — ровно правила, по которым device отвергает защиты
// (часть CheckDeviceLimits).
func checkProtectionLimits(p Params) error {
	if p.HeaderKey != "" {
		key, err := hex.DecodeString(p.HeaderKey)
		if err != nil || len(key) != headerKeySize {
			return fmt.Errorf("header key: ждём %d байт hex", headerKeySize)
		}
		if !allZero(key) {
			if err := paddingsForHeaderKey(p); err != nil {
				return err
			}
		}
	}
	for _, r := range []struct {
		name string
		r    UintRange
	}{{"content padding", p.Padding}, {"rekey after", p.RekeyAfter}, {"keepalive timeout", p.Keepalive}} {
		if r.r.Min > r.r.Max {
			return fmt.Errorf("%s: min %d > max %d", r.name, r.r.Min, r.r.Max)
		}
	}
	return nil
}

// policyHeaderKey — ключ в каноническом виде (64 hex нижнего регистра: от него зависит
// digest) и не нулевой (нулевой device понимает как «защита выключена» — включённая на
// бумаге защита была бы выключена на деле).
func policyHeaderKey(k string) error {
	key, err := hex.DecodeString(k)
	if err != nil || len(key) != headerKeySize || hex.EncodeToString(key) != k {
		return fmt.Errorf("header key: ждём %d байт hex в нижнем регистре", headerKeySize)
	}
	if allZero(key) {
		return errors.New("header key нулевой — это «защита выключена»: уберите ключ или задайте случайный")
	}
	return nil
}

func paddingsForHeaderKey(p Params) error {
	for i, s := range []int{p.S1, p.S2, p.S3, p.S4} {
		if s < headerNonceSize {
			return fmt.Errorf("шифрование заголовков требует S1-S4 >= %d: S%d=%d", headerNonceSize, i+1, s)
		}
	}
	return nil
}

// policyRange — нулевой диапазон (значение по умолчанию) или [lo, hi] целиком.
func policyRange(name string, r UintRange, lo, hi uint32) error {
	if r.IsZero() {
		return nil
	}
	if r.Min > r.Max || r.Min < lo || r.Max > hi {
		return fmt.Errorf("%s %d-%d: нужно %d <= min <= max <= %d", name, r.Min, r.Max, lo, hi)
	}
	return nil
}

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
