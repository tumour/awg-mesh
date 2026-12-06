package wg

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
	"github.com/amnezia-vpn/amneziawg-go/v3/device"
	"github.com/amnezia-vpn/amneziawg-go/v3/tun/tuntest"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
)

// testSecret — cluster-secret тестовой сети (канонический base32 32 байт).
const testSecret = "aaaqeayeaudaocajbifqydiob4ibceqtcqkrmfyydenbwha5dypq"

// hardened — то, что нода шлёт в device для сетевых params p (продуктовая Harden).
func hardened(p awgparams.Params) awgparams.Wire { return awgparams.Harden(p, testSecret) }

// Защиты — ВСЕ ключи всегда, явными значениями: IpcSet начинает с текущих значений
// device, и пропущенный ключ оставил бы прежний (горячая смена набора недоприменилась бы).
func TestProtectionUAPI(t *testing.T) {
	var key [32]byte
	for i := range key {
		key[i] = byte(i)
	}
	got := ProtectionUAPI(awgparams.Protection{
		HeaderKey:      key,
		RandomTrailers: true,
		Padding:        awgparams.UintRange{Min: 0, Max: 128},
		RekeyAfter:     awgparams.UintRange{Min: 90, Max: 150},
		Keepalive:      awgparams.UintRange{Min: 7, Max: 7},
	})
	want := "header_protection_key=" + hex.EncodeToString(key[:]) + "\n" +
		"random_trailers=true\n" +
		"content_padding_addition=0-128\n" +
		"rekey_after_time=90-150\n" +
		"keepalive_timeout=7\n"
	if got != want {
		t.Fatalf("ProtectionUAPI:\n got %q\nwant %q", got, want)
	}
}

// Две ноды 0.9.0 одной сети: каждая сама выводит защищённый набор из ОБЩЕГО state
// (params + секрет) — без какого-либо обмена. Трафик в обе стороны, device показывает
// ровно выведенный набор. Это и есть «обновилась — сразу видит соседа на 0.9.0».
func TestTunnel_HardenedPairFromSameState(t *testing.T) {
	for name, p := range map[string]awgparams.Params{
		"generate":    mustGenerate(t),
		"legacy-AWG1": awgtest.Legacy(),
		"small-S":     awgtest.Valid(0),
	} {
		t.Run(name, func(t *testing.T) {
			w := hardened(p)
			nat, pub := natPair(t, w, awgparams.DefaultLocalObf(), awgparams.LocalObf{})
			if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
				t.Fatal("ноды на одном state не видят друг друга")
			}
			assertDeviceParams(t, nat, w, "nat")
			assertDeviceParams(t, pub, w, "pub")
		})
	}
}

// Несовместимость с 0.8.0 — намеренная и задокументированная: нода 0.8.0 шлёт тот же
// state без защит (с junk, без ключа). Её пакеты новая нода отбрасывает, и наоборот.
func TestTunnel_Pre090NodeCannotTalkToHardened(t *testing.T) {
	p := mustGenerate(t)
	old := awgparams.Wire{Params: p} // ровно то, что device получал от 0.8.0
	nat := newTNode(t, "nat", "100.64.0.10")
	pub := newTNode(t, "pub", "100.64.0.11")
	pub.configureUp(t, hardened(p), awgparams.LocalObf{}, nat.asPeer(t, false))
	nat.configureUp(t, old, awgparams.LocalObf{}, pub.asPeer(t, true))
	handshakeRejected(t, nat, pub)
}

// --regenerate на сети 0.9.0: обе ноды выводят новый набор (и новый ключ — он зависит
// от params). Одна сторона перешла — рассинхрон; обе — связь вернулась без рестарта.
func TestTunnel_RegenerateFlipHardened(t *testing.T) {
	p1, p2 := mustGenerate(t), mustGenerate(t)
	w1, w2 := hardened(p1), hardened(p2)
	if w1.Protection.HeaderKey == w2.Protection.HeaderKey {
		t.Fatal("новый набор — тот же ключ")
	}
	nat, pub := natPair(t, w1, awgparams.DefaultLocalObf(), awgparams.LocalObf{})
	if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
		t.Fatal("до flip туннель не поднялся")
	}
	if err := nat.dev.ApplyParams(w2); err != nil {
		t.Fatalf("ApplyParams nat: %v", err)
	}
	notDelivered(t, nat, pub)
	if err := pub.dev.ApplyParams(w2); err != nil {
		t.Fatalf("ApplyParams pub: %v", err)
	}
	if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
		t.Fatal("обе стороны на новом наборе, а трафик не идёт")
	}
	assertDeviceParams(t, nat, w2, "после flip")
}

// Только ключ разный (params одинаковые) — трафика нет: ключ реально доезжает до device.
func TestTunnel_HeaderKeyMismatchBreaksTraffic(t *testing.T) {
	w := hardened(mustGenerate(t))
	other := w
	other.Protection.HeaderKey[0] ^= 0xff
	nat := newTNode(t, "nat", "100.64.0.10")
	pub := newTNode(t, "pub", "100.64.0.11")
	pub.configureUp(t, w, awgparams.LocalObf{}, nat.asPeer(t, false))
	nat.configureUp(t, other, awgparams.LocalObf{}, pub.asPeer(t, true))
	handshakeRejected(t, nat, pub)
}

// Отвергнутый wire не применяется наполовину: библиотека пишет хвосты и добавку сразу,
// а ключ отвергает позже (S < 12) — без проверки до IpcSet device остался бы с хвостами
// без ключа, рассинхрон со всей сетью.
func TestApplyParams_RejectedWireLeavesDeviceUntouched(t *testing.T) {
	good := hardened(awgtest.Valid(16))
	bad := hardened(mustGenerate(t))
	bad.Params.S3 = 11
	n := newTNode(t, "n", "100.64.0.20")
	n.configureUp(t, good, awgparams.LocalObf{})
	if err := n.dev.ApplyParams(bad); err == nil {
		t.Fatal("ApplyParams принял ключ при S3=11")
	}
	assertDeviceParams(t, n, good, "после отвергнутого wire")
}

// Wire.CheckDeviceLimits отвергает РОВНО то, что отвергает device (защитная часть;
// сетевую держит FuzzDeviceLimitsMatchDevice).
func FuzzWireLimitsMatchDevice(f *testing.F) {
	f.Add(true, 12, 12, 12, 12, uint32(0), uint32(128), uint32(90), uint32(150), uint32(5), uint32(15), true)
	f.Add(true, 11, 12, 12, 12, uint32(0), uint32(128), uint32(90), uint32(150), uint32(5), uint32(15), false)
	f.Add(false, 0, 0, 0, 0, uint32(0), uint32(0), uint32(0), uint32(0), uint32(0), uint32(0), false)
	f.Add(true, 30, 40, 20, 16, uint32(9), uint32(1), uint32(90), uint32(150), uint32(5), uint32(15), true)
	f.Add(true, 30, 40, 20, 16, uint32(0), uint32(128), uint32(200), uint32(100), uint32(5), uint32(15), true)
	f.Add(true, 30, 40, 20, 16, uint32(0), uint32(128), uint32(90), uint32(150), uint32(15), uint32(5), true)
	f.Fuzz(func(t *testing.T, withKey bool, s1, s2, s3, s4 int, padA, padB, rkA, rkB, kaA, kaB uint32, trailers bool) {
		w := hardened(awgtest.Valid(16))
		w.Params.S1, w.Params.S2, w.Params.S3, w.Params.S4 = s1, s2, s3, s4
		if !withKey {
			w.Protection.HeaderKey = [32]byte{}
		}
		w.Protection.RandomTrailers = trailers
		w.Protection.Padding = awgparams.UintRange{Min: padA, Max: padB}
		w.Protection.RekeyAfter = awgparams.UintRange{Min: rkA, Max: rkB}
		w.Protection.Keepalive = awgparams.UintRange{Min: kaA, Max: kaB}
		ctun := tuntest.NewChannelTUN()
		dev := device.NewDevice(ctun.TUN(), conn.NewDefaultBind(), device.NewLogger(device.LogLevelSilent, ""))
		defer dev.Close()
		devErr := dev.IpcSet(NetParamsUAPI(w.Params) + ProtectionUAPI(w.Protection))
		limErr := w.CheckDeviceLimits()
		if (devErr == nil) != (limErr == nil) {
			t.Fatalf("Wire.CheckDeviceLimits разошлась с device: device=%v limits=%v\n%+v", devErr, limErr, w)
		}
	})
}

// Device v3 показывает ключ в IpcGet только ненулевым; сверяем, что ключ доехал байт-в-байт.
func TestConfigure_HeaderKeyReachesDevice(t *testing.T) {
	w := hardened(mustGenerate(t))
	n := newTNode(t, "n", "100.64.0.20")
	n.configureUp(t, w, awgparams.LocalObf{})
	got, ok := uapiValue(n.uapi(t), "header_protection_key")
	if !ok || !strings.EqualFold(got, hex.EncodeToString(w.Protection.HeaderKey[:])) {
		t.Fatalf("header_protection_key=%q (ok=%v), want %x", got, ok, w.Protection.HeaderKey)
	}
}

// I1 — единственный обход DPI, который реально помогал, — обязан уходить и с защитами:
// junk выключен (jc=0), а библиотека шлёт I-пакеты отдельно от junk. Проверка по проводу:
// первая датаграмма, пришедшая публичной ноде, — I1 (её литеральное начало из spec).
func TestTunnel_I1SentWithHardenedWire(t *testing.T) {
	spec := awgparams.DefaultI1
	lit, ok := strings.CutPrefix(spec, "<b 0x")
	if !ok {
		t.Fatalf("DefaultI1 начинается не с литерала: %q", spec)
	}
	prefix, err := hex.DecodeString(lit[:strings.IndexByte(lit, '>')])
	if err != nil {
		t.Fatal(err)
	}
	nat, pub := natPair(t, hardened(mustGenerate(t)), awgparams.LocalObf{I1: spec}, awgparams.LocalObf{})
	if !reachable(t, nat, pub, upWithin) {
		t.Fatal("туннель не поднялся")
	}
	first := pub.first.Load()
	if first == nil || !bytes.HasPrefix(*first, prefix) {
		t.Fatalf("первая датаграмма не I1: %x, ждём начало %x", deref(first), prefix)
	}
}

func deref(b *[]byte) []byte {
	if b == nil {
		return nil
	}
	return *b
}

// Ни одна датаграмма не уходит в провод без обфускации: рукопожатие с открытым заголовком
// WireGuard (тип 1 и три нулевых байта) — готовая сигнатура для DPI. Библиотека применяет
// S/H/ключ в КОНЦЕ IpcSet, а пиры из той же операции стартуют и шлют рукопожатие сразу,
// если device уже поднят, — с прежними (нулевыми) параметрами.
func TestConfigure_NoPlainHandshakeOnStart(t *testing.T) {
	w := hardened(mustGenerate(t))
	nat := newTNode(t, "nat", "100.64.0.10")
	pub := newTNode(t, "pub", "100.64.0.11")
	other := newTNode(t, "other", "100.64.0.12")
	pub.configureUp(t, w, awgparams.LocalObf{}, nat.asPeer(t, false))
	// pub — НЕ последний пир: библиотека стартует пира при переходе к следующему, а
	// параметры device применяет в конце операции (у живой ноды пиров много).
	nat.configureUp(t, w, awgparams.DefaultLocalObf(), pub.asPeer(t, true), other.asPeer(t, false))
	if !reachable(t, nat, pub, upWithin) {
		t.Fatal("туннель не поднялся")
	}
	plain := []byte{1, 0, 0, 0}
	for i, d := range pub.log.snapshot() {
		if bytes.HasPrefix(d, plain) || len(d) == 148 {
			t.Fatalf("датаграмма #%d (%d байт) — открытое рукопожатие WireGuard: %x", i, len(d), d[:min(len(d), 16)])
		}
	}
}
