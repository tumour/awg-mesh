package wg

import (
	"strings"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
)

// Защиты AWG 3 — в том же UAPI-тексте, что и S/H (один сериализатор для Configure,
// flag-day и interop-тестов). Выключенная защита шлётся явным сбросом: иначе flip
// «защиты → без защит» оставил бы на device прежний ключ/хвосты.
func TestNetParamsUAPI_Protection(t *testing.T) {
	on := NetParamsUAPI(awgtest.Protected(16))
	for _, want := range []string{
		"header_protection_key=" + awgtest.HeaderKey + "\n",
		"random_trailers=true\n",
		"content_padding_addition=0-128\n",
		"rekey_after_time=90-150\n",
		"keepalive_timeout=5-15\n",
		"jc=0\n",
	} {
		if !strings.Contains(on, want) {
			t.Errorf("нет %q в\n%s", want, on)
		}
	}
	off := NetParamsUAPI(awgtest.Valid(16))
	for _, want := range []string{
		"header_protection_key=" + strings.Repeat("0", 64) + "\n",
		"random_trailers=false\n",
		"content_padding_addition=0\n",
		"rekey_after_time=0\n",
		"keepalive_timeout=0\n",
	} {
		if !strings.Contains(off, want) {
			t.Errorf("легаси-набор без сброса %q:\n%s", want, off)
		}
	}
}

// Старт на легаси-state (без защит) после апгрейда: сбросы в UAPI device принимает, и
// выглядит он ровно как раньше — без ключа, хвостов, добавки, своих таймеров.
func TestConfigure_LegacyStateHasNoProtection(t *testing.T) {
	for name, p := range map[string]awgparams.Params{"valid": awgtest.Valid(16), "legacy-AWG1": awgtest.Legacy()} {
		t.Run(name, func(t *testing.T) {
			n := newTNode(t, "n", "100.64.0.20")
			n.configureUp(t, p, awgparams.LocalObf{})
			assertDeviceParams(t, n, p, "Configure легаси")
			uapi := n.uapi(t)
			for _, k := range []string{"header_protection_key", "content_padding_addition", "rekey_after_time", "keepalive_timeout"} {
				if v, ok := uapiValue(uapi, k); ok {
					t.Errorf("легаси-device показывает %s=%s", k, v)
				}
			}
		})
	}
}

// Полный набор защит на настоящих device: трафик в обе стороны, device показывает
// ровно заданное.
func TestTunnel_ProtectedBidirectional(t *testing.T) {
	p := awgtest.Protected(16)
	nat, pub := natPair(t, p, awgparams.DefaultLocalObf(), awgparams.LocalObf{})
	if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
		t.Fatal("туннель с защитами не пропускает трафик")
	}
	assertDeviceParams(t, nat, p, "nat")
	assertDeviceParams(t, pub, p, "pub")
}

// Включение и выключение защит flag-day'ем на живом туннеле: одна сторона — рассинхрон
// (ключ заголовка не совпал), обе — связь вернулась; и обратно.
func TestTunnel_ProtectFlipLive(t *testing.T) {
	legacy := mustGenerateLegacy(t)
	protected, err := awgparams.Protect(legacy)
	if err != nil {
		t.Fatal(err)
	}
	nat, pub := natPair(t, legacy, awgparams.DefaultLocalObf(), awgparams.LocalObf{})
	if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
		t.Fatal("до включения защит туннель не поднялся")
	}
	for _, step := range []struct {
		name string
		p    awgparams.Params
	}{{"включение", protected}, {"выключение", legacy}} {
		if err := nat.dev.ApplyParams(step.p); err != nil {
			t.Fatalf("%s: ApplyParams nat: %v", step.name, err)
		}
		notDelivered(t, nat, pub)
		if err := pub.dev.ApplyParams(step.p); err != nil {
			t.Fatalf("%s: ApplyParams pub: %v", step.name, err)
		}
		if !reachable(t, nat, pub, upWithin) || !reachable(t, pub, nat, upWithin) {
			t.Fatalf("%s: обе стороны на одном наборе, а трафик не идёт", step.name)
		}
		assertDeviceParams(t, nat, step.p, step.name)
	}
}

// Отвергнутый набор с защитами не применяется наполовину: библиотека пишет хвосты и
// добавку сразу при разборе строки, а ключ отвергает позже (S < 12) — без проверки до
// IpcSet device остался бы с хвостами без ключа (рассинхрон со всем mesh).
func TestApplyParams_RejectedProtectionLeavesDeviceUntouched(t *testing.T) {
	good := awgtest.Valid(16)
	bad := awgtest.Protected(16)
	bad.S3 = 11
	n := newTNode(t, "n", "100.64.0.20")
	n.configureUp(t, good, awgparams.LocalObf{})
	if err := n.dev.ApplyParams(bad); err == nil {
		t.Fatal("ApplyParams принял hp при S3=11")
	}
	assertDeviceParams(t, n, good, "после отвергнутого набора с защитами")
}

// mustGenerateLegacy — случайный набор без защит (как у сети до включения защит).
func mustGenerateLegacy(t testing.TB) awgparams.Params {
	t.Helper()
	p, err := awgparams.Unprotect(mustGenerate(t))
	if err != nil {
		t.Fatal(err)
	}
	return p
}
