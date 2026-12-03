package interop

import (
	"errors"
	"fmt"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"
)

// underLoadField — поле device, по которому библиотека решает «я под нагрузкой»
// (Device.rate.underLoadUntil, одинаковое в обеих версиях). Публичного способа выставить
// нагрузку у библиотеки нет. Поле исчезло или сменило тип — ошибка, а не тихий пропуск.
func underLoadField(d any) (*atomic.Int64, error) {
	v := reflect.ValueOf(d)
	if v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return nil, errors.New("нужен указатель на device")
	}
	rate := v.Elem().FieldByName("rate")
	if !rate.IsValid() || rate.Kind() != reflect.Struct {
		return nil, fmt.Errorf("%T: нет поля rate", d)
	}
	f := rate.FieldByName("underLoadUntil")
	if !f.IsValid() {
		return nil, fmt.Errorf("%T: нет поля rate.underLoadUntil", d)
	}
	if f.Type() != reflect.TypeFor[atomic.Int64]() {
		return nil, fmt.Errorf("%T: rate.underLoadUntil имеет тип %s, нужен atomic.Int64", d, f.Type())
	}
	return (*atomic.Int64)(unsafe.Pointer(f.UnsafeAddr())), nil
}

// forceUnderLoad держит device под нагрузкой до конца теста: без флуда, таймеров и
// зависимости от числа ядер.
func forceUnderLoad(t *testing.T, n *node) {
	t.Helper()
	f, err := underLoadField(n.d)
	if err != nil {
		t.Fatal(err)
	}
	f.Store(time.Now().Add(time.Hour).UnixNano())
	if !n.d.IsUnderLoad() {
		t.Fatalf("%s(%s): нагрузка не выставилась", n.name, n.lib)
	}
}
