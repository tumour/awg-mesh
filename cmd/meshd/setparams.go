package main

import (
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/mesh"
	"github.com/tumour/awg-mesh/internal/state"
	"github.com/tumour/awg-mesh/internal/wg"
)

// cmdSetParams — ЕДИНАЯ команда конфигурирования mesh, запускается ТОЛЬКО на seed
// (он authoritative по всему раздаваемому конфигу). Раздаёт заданное всем нодам; ноды
// только применяют присланное. Два класса:
//
//   - obf-обход (--sni / --i1): seed бампит политику, применяет свой I1 и active-push'ем
//     раздаёт per-node I1 всем. I1 не рвёт туннель → применяется сразу, без flip;
//   - --regenerate: свежий случайный набор сетевых params (и с ним — новый ключ
//     заголовков, он выводится из params, см. awgparams.Harden). Рвёт туннель →
//     confirm-then-flip: Pending без ApplyAt раздаётся, момент flip seed назначит сам,
//     когда ВСЕ подтвердят приём (ни одна нода не теряется).
//
// Ручной подстройки полей обфускации нет: защиты встроены и выводятся из набора, ручки
// давали только способ собрать слабый или несовместимый набор.
func cmdSetParams(args []string) error {
	fs := flag.NewFlagSet("set-params", flag.ContinueOnError)
	stateFlag := fs.String("state-file", state.DefaultPath, "path to state file")
	sni := fs.String("sni", "", "обход DPI: домен для per-node I1 (QUIC-мимик); seed раздаёт всем нодам")
	rawI1 := fs.String("i1", "", "обход DPI: сырой I1-spec (CPS: <b 0x..><r N>...), раздаётся всем нодам как есть; взаимоисключим с --sni")
	regenerate := fs.Bool("regenerate", false, "сгенерировать свежий случайный набор сетевых params (ротация всего, включая ключ заголовков)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil // flag уже напечатал usage
		}
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("лишние аргументы: %v", fs.Args())
	}

	store := state.NewStore(*stateFlag)
	s, err := store.Read()
	if err != nil {
		return err
	}
	if !s.IsSeed {
		return fmt.Errorf("set-params запускается только на seed (конфиг раздаёт seed) — эта нода regular")
	}

	// obf-обход: SNI → seed генерит per-node QUIC-мимик I1; --i1 → сырой spec оператора
	// как есть. В обоих случаях seed бампит политику, применяет I1 себе и раздаёт всем
	// нодам (active-push). I1 не рвёт туннель → strand невозможен.
	if *sni != "" && *rawI1 != "" {
		return fmt.Errorf("--sni и --i1 взаимоисключающи: либо генерация из SNI, либо сырой spec")
	}
	if *sni != "" {
		version, err := setObfPolicy(store, *sni, rand.Reader)
		if err != nil {
			return err
		}
		fmt.Printf("✓ obf-обход обновлён (версия %d) → seed раздаёт per-node I1 всем нодам (active-push, ретрай до подтверждения)\n", version)
		return nil
	}
	if *rawI1 != "" {
		version, err := setObfPolicyRaw(store, *rawI1)
		if err != nil {
			return err
		}
		fmt.Printf("✓ obf-обход обновлён (версия %d) → seed раздаёт этот I1 всем нодам как есть (active-push, ретрай до подтверждения)\n", version)
		return nil
	}

	if !*regenerate {
		return fmt.Errorf("нечего менять: задайте --regenerate, --sni или --i1")
	}

	var pending *state.PendingParams
	if _, err := store.Update(func(st *state.State) error {
		params, err := awgparams.Generate()
		if err != nil {
			return fmt.Errorf("generate params: %w", err)
		}
		// Жёсткая проверка ДО анонса: невалидный набор положил бы Configure на КАЖДОЙ
		// ноде (params общие на весь mesh) — отказываем здесь, сеть не трогаем.
		if err := awgparams.Validate(params); err != nil {
			return fmt.Errorf("новый набор params невалиден (отказ до анонса): %w", err)
		}
		// NewPending — поверх версии И висящего Pending → строго монотонно (повторный
		// set-params поверх активного flip остаётся корректным).
		pending = mesh.NewPending(st.ParamsVersion, st.Pending, params)
		st.Pending = pending
		return nil
	}); err != nil {
		return err
	}

	fmt.Printf(`✓ flag-day анонсирован
  версия params:  %d → %d
  применить в:     будет назначено, когда ВСЕ ноды подтвердят приём (active-push + ack)
  раздача:         seed POST'ит Pending каждой ноде; flip синхронный, связь кратко прервётся в окне применения
`, s.ParamsVersion, pending.Version)
	return nil
}

// setObfPolicy бампит obf-политику (новый SNI) монотонно и сразу применяет seed'у его
// СОБСТВЕННЫЙ per-node I1 (reconciler доведёт до device). Остальным нодам per-node I1
// раздаст seed-push-цикл (obfPusher). Возвращает новую версию политики.
func setObfPolicy(store *state.Store, sni string, rng io.Reader) (uint64, error) {
	i1, err := awgparams.GenerateQUICInitialObf(sni, rng)
	if err != nil {
		return 0, fmt.Errorf("generate obf I1: %w", err)
	}
	return bumpObfPolicy(store, state.ObfPolicy{SNI: sni}, i1)
}

// setObfPolicyRaw — политика «сырой I1 оператора»: раздаётся всем как есть. Spec
// проверяется настоящим парсером amneziawg-go ДО записи: кривой I1 в state seed'а
// ушёл бы push'ем всем нодам и уронил Configure на их следующем рестарте.
func setObfPolicyRaw(store *state.Store, i1 string) (uint64, error) {
	if err := wg.ValidateObfSpec(i1); err != nil {
		return 0, fmt.Errorf("--i1 отвергнут (I1 невалиден, state не тронут): %w", err)
	}
	return bumpObfPolicy(store, state.ObfPolicy{I1: i1}, i1)
}

// bumpObfPolicy монотонно бампит версию политики и сразу применяет seed'у его собственный
// I1 (reconciler доведёт до device). Остальным раздаст obfPusher.
func bumpObfPolicy(store *state.Store, pol state.ObfPolicy, selfI1 string) (uint64, error) {
	var version uint64
	if _, err := store.Update(func(st *state.State) error {
		version = 1
		if st.ObfPolicy != nil {
			version = st.ObfPolicy.Version + 1
		}
		pol.Version = version
		st.ObfPolicy = &pol
		st.LocalObf.I1 = selfI1
		st.ObfVersion = version
		return nil
	}); err != nil {
		return 0, err
	}
	return version, nil
}
