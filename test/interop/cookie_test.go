package interop

import (
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tumour/awg-mesh/internal/awgparams"
)

// Защита WireGuard от handshake-флуда: нода «под нагрузкой» на initiation без верного
// MAC2 отвечает cookie-reply, и инициатор обязан повторить initiation с MAC2, посчитанным
// из cookie. Это отдельный тип пакета (S3/H3), обычный трафик его не задействует. В
// смешанном mesh обмен cookie обязан работать между версиями библиотеки.
//
// Нагрузка выставляется в состоянии device (forceUnderLoad), а не настоящим флудом: флуд
// держит её урывками (пробелы до секунд), в пробел initiation принимается без проверки
// MAC2, и тест зеленеет, ничего не доказав.

var cookieCombos = [][2]string{{"old", "new"}, {"new", "old"}, {"new", "new"}, {"old", "old"}}

// cookiePair: pub на pubParams, nat на natParams; load — держать pub под нагрузкой.
// Счётчик cookie у nat ищет пакеты в формате ОТПРАВИТЕЛЯ (pub).
func cookiePair(t *testing.T, natLib, pubLib string, natParams, pubParams awgparams.Params, load bool) (nat, pub *node) {
	t.Helper()
	nat = newNode(t, natLib, "nat", "100.64.0.10")
	pub = newNode(t, pubLib, "pub", "100.64.0.11")
	pub.configure(t, pubParams, awgparams.LocalObf{}, peerUAPI(t, nat, ""))
	port := pub.port(t)
	if load {
		forceUnderLoad(t, pub)
	}
	shape := pubParams
	nat.cookieShape.Store(&shape)
	nat.configure(t, natParams, awgparams.DefaultLocalObf(), peerUAPI(t, pub, fmt.Sprintf("127.0.0.1:%d", port)))
	return nat, pub
}

// handshakeDone — принял ли device хоть один handshake (состояние, а не таймаут).
func handshakeDone(t *testing.T, n *node) bool {
	t.Helper()
	s, err := n.d.IpcGet()
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(s, "\n") {
		if v, ok := strings.CutPrefix(line, "last_handshake_time_sec="); ok && v != "0" {
			return true
		}
	}
	return false
}

// Контроль: без нагрузки cookie не появляется. Иначе счётчик cookie считает не то.
func TestInterop_NoCookieWithoutLoad(t *testing.T) {
	for _, c := range cookieCombos {
		t.Run(c[0]+"-nat/"+c[1]+"-pub", func(t *testing.T) {
			t.Parallel()
			p := generate(t)
			nat, pub := cookiePair(t, c[0], c[1], p, p, false)
			if !reachable(t, nat, pub, upWithin) {
				t.Fatal("без нагрузки не связались")
			}
			if n := nat.cookies.Load(); n != 0 {
				t.Fatalf("без нагрузки пришло cookie: %d", n)
			}
		})
	}
}

// Под нагрузкой пара связывается через cookie. Нагрузка не прерывается, значит принятый
// handshake прошёл проверку MAC2.
func TestInterop_CookieReplyUnderLoad(t *testing.T) {
	for _, c := range cookieCombos {
		t.Run(c[0]+"-nat/"+c[1]+"-pub", func(t *testing.T) {
			t.Parallel()
			p := generate(t)
			nat, pub := cookiePair(t, c[0], c[1], p, p, true)
			// Повтор с MAC2 идёт по таймеру REKEY_TIMEOUT (5 с).
			if !reachable(t, nat, pub, 30*time.Second) {
				t.Fatalf("под нагрузкой не связались (cookie получено: %d)", nat.cookies.Load())
			}
			if nat.cookies.Load() == 0 {
				t.Fatal("связались без cookie — нагрузка не действовала")
			}
			if !pub.d.IsUnderLoad() {
				t.Fatal("нагрузка кончилась раньше теста — MAC2 мог не проверяться")
			}
			if !reachable(t, pub, nat, upWithin) {
				t.Fatal("обратно трафик не идёт")
			}
		})
	}
}

// Сторож: S3 влияет только на cookie. При разном S3 инициатор не разберёт cookie, поэтому
// под нагрузкой handshake не должен пройти никогда, а без нагрузки — обязан. Ждём не время,
// а событие: вторая cookie значит, что и повтор отвергнут по MAC2.
func TestInterop_CookieHarnessDependsOnCookie(t *testing.T) {
	for _, c := range cookieCombos {
		t.Run(c[0]+"-nat/"+c[1]+"-pub", func(t *testing.T) {
			t.Parallel()
			pubP := generate(t)
			natP := pubP
			natP.S3++

			nat, pub := cookiePair(t, c[0], c[1], natP, pubP, false)
			if !reachable(t, nat, pub, upWithin) {
				t.Fatal("контроль: без нагрузки разный S3 не должен мешать связи")
			}

			nat, pub = cookiePair(t, c[0], c[1], natP, pubP, true)
			deadline := time.Now().Add(30 * time.Second)
			for nat.cookies.Load() < 2 {
				if time.Now().After(deadline) {
					t.Fatalf("под нагрузкой пришло cookie: %d, нужно 2 — отказ повтору не доказан", nat.cookies.Load())
				}
				if reachable(t, nat, pub, 200*time.Millisecond) {
					t.Fatal("связались, хотя инициатор не может разобрать cookie — MAC2 не проверялся")
				}
			}
			if handshakeDone(t, pub) {
				t.Fatal("pub приняла handshake без верного MAC2")
			}
		})
	}
}

// Поле библиотеки переименуют или сменят тип — тесты обязаны упасть, а не работать впустую.
func TestUnderLoadField_FailsLoudly(t *testing.T) {
	type noRate struct{ x int }
	type noField struct{ rate struct{ other atomic.Int64 } }
	type wrongType struct {
		rate struct{ underLoadUntil int64 }
	}
	for name, d := range map[string]any{
		"нет rate": &noRate{}, "нет поля": &noField{}, "другой тип": &wrongType{},
		"не указатель": noRate{}, "nil": nil,
	} {
		if f, err := underLoadField(d); err == nil || f != nil {
			t.Errorf("%s: ошибки нет", name)
		}
	}
	for _, lib := range []string{"old", "new"} {
		if f, err := underLoadField(newNode(t, lib, "n", "100.64.0.20").d); err != nil || f == nil {
			t.Errorf("%s: поле не найдено: %v", lib, err)
		}
	}
}
