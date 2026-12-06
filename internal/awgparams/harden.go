package awgparams

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"

	"github.com/tumour/awg-mesh/internal/clusterkey"
)

// Защиты AWG 3 (amneziawg-go v3.1) встроены: нода ВСЕГДА шлёт в device набор Harden(state),
// без переключателя и без flag-day. Что они меняют на проводе (device/{uapi,send,receive}.go):
//
//   - header_protection_key — шифрует 4 байта заголовка каждого сообщения; общий для
//     сети. Nonce берётся из padding'а сообщения → ненулевой ключ требует S1-S4 >= 12;
//   - random_trailers — случайный хвост у init/response/cookie; общий;
//   - content_padding_addition — случайная добавка внутри шифрованных данных; нужна
//     только отправителю. Хвосты и добавка ограничены пакетами, уже прошедшими туннель;
//   - rekey_after_time / keepalive_timeout — разброс таймеров вместо ровных 120/10 с;
//   - junk выключен (jc=0): пачка junk перед рукопожатием — главный признак для DPI.
//
// Защищённый набор НЕ хранится в state, а выводится из того, что у всех нод сети и так
// одинаковое: сетевых params и cluster-secret. Поэтому:
//   - каждая нода сама получает тот же набор, обмен и ожидание не нужны;
//   - state остаётся прежним → откат бинаря на версию без защит возвращает ноду в
//     старую сеть, а не оставляет её с поднятыми S и без junk ни там, ни там.
// Цена — несовместимость по туннелю с версиями без защит (proto.ProtoVersion).

// headerKeyInfo — контекст HKDF. Смена ломает совместимость между версиями (намеренно).
const headerKeyInfo = "awg-mesh/header-key/v1"

// headerNonceSize — HeaderCipherNonceSize библиотеки: минимум S1-S4 при ненулевом ключе.
const headerNonceSize = 12

// Константы защит (проверены стендом детектора): с ними поток не узнаётся.
var (
	hardenPadding   = UintRange{Min: 0, Max: 128}
	hardenRekey     = UintRange{Min: 90, Max: 150}
	hardenKeepalive = UintRange{Min: 5, Max: 15}
)

// UintRange — диапазон [Min, Max]; нулевой — значение библиотеки по умолчанию.
type UintRange struct {
	Min uint32
	Max uint32
}

// Protection — защиты AWG 3 в device. Нулевое значение — защиты выключены.
type Protection struct {
	HeaderKey      [32]byte // нулевой — шифрование заголовков выключено
	RandomTrailers bool
	Padding        UintRange
	RekeyAfter     UintRange
	Keepalive      UintRange
}

// Wire — ровно то, что уходит в device: сетевые params и защиты.
type Wire struct {
	Params     Params
	Protection Protection
}

// Harden выводит из сетевых params и cluster-secret защищённый набор для device.
// Детерминирована и не падает: любой state, на котором нода стартовала раньше, даёт
// набор (старт не строже прошлой версии). Сетевую часть, которую device отверг бы и
// раньше, ловит CheckDeviceLimits — Harden её не чинит.
func Harden(p Params, clusterSecret string) Wire {
	key := deriveHeaderKey(p, clusterSecret)
	p.Jc, p.Jmin, p.Jmax = 0, 0, 0
	p.S1, p.S2, p.S3, p.S4 = raisePadding(p.S1), raisePadding(p.S2), raisePadding(p.S3), raisePadding(p.S4)
	if wgInitMsgSize+p.S1 == wgResponseMsgSize+p.S2 {
		// S2 = S1+56 <= maxPadding, поэтому S1+1 в пределах uint16.
		p.S1++
	}
	return Wire{
		Params: p,
		Protection: Protection{
			HeaderKey:      key,
			RandomTrailers: true,
			Padding:        hardenPadding,
			RekeyAfter:     hardenRekey,
			Keepalive:      hardenKeepalive,
		},
	}
}

// raisePadding поднимает S ниже nonce ключа заголовков на одну и ту же величину: если
// подняты оба S1 и S2, их разница (и различие padded init/response) сохраняется.
func raisePadding(s int) int {
	if s >= 0 && s < headerNonceSize {
		return s + headerNonceSize
	}
	return s
}

// deriveHeaderKey — HKDF-SHA256(секрет, salt = params). Секрет берём в каноническом
// виде (как его понимает clusterkey.Parse: регистр, пробелы, дефисы не важны); не
// парсится — сырые байты строки: у всех нод сети она одна и та же, вывод совпадёт.
func deriveHeaderKey(p Params, clusterSecret string) [32]byte {
	ikm := []byte(clusterSecret)
	if k, err := clusterkey.Parse(clusterSecret); err == nil {
		ikm = k[:]
	}
	var key [32]byte
	r := hkdf.New(sha256.New, ikm, paramsSalt(p), []byte(headerKeyInfo))
	if _, err := io.ReadFull(r, key[:]); err != nil {
		// HKDF-SHA256 отдаёт до 255*32 байт; 32 не может не прочитаться.
		panic(fmt.Sprintf("hkdf: %v", err))
	}
	return key
}

// paramsSalt — фиксированная бинарная запись params (int64 и uint32 big-endian, порядок
// полей ниже). Не JSON: новое поле в Params не должно молча менять ключ между версиями.
func paramsSalt(p Params) []byte {
	b := make([]byte, 0, 7*8+8*4)
	for _, v := range []int{p.Jc, p.Jmin, p.Jmax, p.S1, p.S2, p.S3, p.S4} {
		b = binary.BigEndian.AppendUint64(b, uint64(int64(v)))
	}
	for _, h := range [4]HeaderRange{p.H1, p.H2, p.H3, p.H4} {
		b = binary.BigEndian.AppendUint32(b, h.Min)
		b = binary.BigEndian.AppendUint32(b, h.Max)
	}
	return b
}

// CheckDeviceLimits — РОВНО правила, по которым device отвергнет w: сетевая часть
// (awgparams.CheckDeviceLimits) плюс защиты. Совпадение с библиотекой держит fuzz в wg.
func (w Wire) CheckDeviceLimits() error {
	if err := CheckDeviceLimits(w.Params); err != nil {
		return err
	}
	pr := w.Protection
	if pr.HeaderKey != ([32]byte{}) {
		p := w.Params
		for i, s := range []int{p.S1, p.S2, p.S3, p.S4} {
			if s < headerNonceSize {
				return fmt.Errorf("шифрование заголовков требует S1-S4 >= %d: S%d=%d", headerNonceSize, i+1, s)
			}
		}
	}
	for _, r := range []struct {
		name string
		r    UintRange
	}{{"content padding", pr.Padding}, {"rekey after", pr.RekeyAfter}, {"keepalive timeout", pr.Keepalive}} {
		if r.r.Min > r.r.Max {
			return fmt.Errorf("%s: min %d > max %d", r.name, r.r.Min, r.r.Max)
		}
	}
	return nil
}
