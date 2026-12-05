package mesh

import (
	"testing"
	"time"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
	"github.com/tumour/awg-mesh/internal/state"
)

// Старая нода (без защит) выбрасывает незнакомые поля набора и подтверждает flag-day
// по номеру версии. Ack по версии для набора с защитами — потеря ноды на флипе
// (без ключа заголовка она не услышит никого). Поэтому ack сверяется по digest набора.

var stripped = awgtest.StrippedByOldNode

func TestAckMatches(t *testing.T) {
	prot, legacy := awgtest.Protected(16), awgtest.Valid(16)
	cases := []struct {
		name   string
		digest string
		p      awgparams.Params
		want   bool
	}{
		{"digest совпал, защиты", awgparams.Digest(prot), prot, true},
		{"digest совпал, легаси", awgparams.Digest(legacy), legacy, true},
		{"старая нода, легаси-набор", "", legacy, true},
		{"старая нода, набор с защитами", "", prot, false},
		{"старая нода, только jc=0", "", func() awgparams.Params { p := legacy; p.Jc = 0; return p }(), false},
		{"обрезанный набор", awgparams.Digest(stripped(prot)), prot, false},
		{"чужой digest на легаси", awgparams.Digest(prot), legacy, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := AckMatches(c.digest, c.p); got != c.want {
				t.Fatalf("AckMatches = %v, want %v", got, c.want)
			}
		})
	}
}

// HeldDigest — digest набора той версии, о которой нода отчитывается announce-ack'ом:
// принятого Pending, а если его нет (или он старее применённого) — применённого.
func TestHeldDigest(t *testing.T) {
	applied, next := awgtest.Valid(16), awgtest.Protected(16)
	cases := []struct {
		name string
		s    state.State
		want awgparams.Params
	}{
		{"нет pending", state.State{AwgParams: applied, ParamsVersion: 3}, applied},
		{"pending новее", state.State{AwgParams: applied, ParamsVersion: 3, Pending: pend(4, time.Time{}, next)}, next},
		{"pending устарел", state.State{AwgParams: applied, ParamsVersion: 4, Pending: pend(4, time.Time{}, next)}, applied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := HeldDigest(&c.s); got != awgparams.Digest(c.want) {
				t.Fatalf("HeldDigest = %s, want digest %+v", got, c.want)
			}
		})
	}
}

// Pull-канал: commit той же версии поверх нашего анонса принимается, только если набор
// тот же. Иначе старая нода, разносящая обрезанный набор, подменила бы настоящий —
// и флип применил бы набор без ключа заголовка.
func TestAdoptPending_CommitMustCarrySameSet(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	prot := awgtest.Protected(16)
	cases := []struct {
		name          string
		local, remote *state.PendingParams
		want          bool
	}{
		{"тот же набор", pend(5, time.Time{}, prot), pend(5, at, prot), true},
		{"обрезанный commit поверх настоящего анонса", pend(5, time.Time{}, prot), pend(5, at, stripped(prot)), false},
		{"настоящий commit поверх обрезанного анонса", pend(5, time.Time{}, stripped(prot)), pend(5, at, prot), false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := AdoptPending(4, c.local, c.remote)
			if err != nil {
				t.Fatal(err)
			}
			if got != c.want {
				t.Fatalf("adopt = %v, want %v", got, c.want)
			}
		})
	}
}

// Push от seed авторитетен: тот же номер версии, но другой набор поверх НЕ закоммиченного
// локального — заменяем. Так лечится нода, принявшая обрезанный набор до апгрейда (или
// от старого пира), иначе flag-day висел бы вечно. Закоммиченный не трогаем.
func TestAdoptPushedPending(t *testing.T) {
	at := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	prot := awgtest.Protected(16)
	bad := prot
	bad.S3 = 11 // device отвергнет (hp требует S >= 12)
	cases := []struct {
		name          string
		local, remote *state.PendingParams
		want, err     bool
	}{
		{"обрезанный анонс → настоящий анонс", pend(5, time.Time{}, stripped(prot)), pend(5, time.Time{}, prot), true, false},
		{"обрезанный анонс → настоящий commit", pend(5, time.Time{}, stripped(prot)), pend(5, at, prot), true, false},
		{"тот же анонс повторно", pend(5, time.Time{}, prot), pend(5, time.Time{}, prot), false, false},
		{"commit тем же набором", pend(5, time.Time{}, prot), pend(5, at, prot), true, false},
		{"закоммиченный не перезаписываем", pend(5, at, stripped(prot)), pend(5, at, prot), false, false},
		{"другой набор, но device его отвергнет", pend(5, time.Time{}, stripped(prot)), pend(5, time.Time{}, bad), false, true},
		{"новее — как раньше", pend(5, time.Time{}, prot), pend(6, time.Time{}, prot), true, false},
		{"не новее применённого", nil, pend(4, time.Time{}, prot), false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := AdoptPushedPending(4, c.local, c.remote)
			if (err != nil) != c.err {
				t.Fatalf("err = %v, ждали ошибку=%v", err, c.err)
			}
			if got != c.want {
				t.Fatalf("adopt = %v, want %v", got, c.want)
			}
		})
	}
}
