package state

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
)

// Набор с защитами (и в применённых params, и в Pending) переживает Save→Load без
// потерь: потерянный ключ заголовка = нода после рестарта не слышит никого.
func TestSaveLoad_ProtectedParams(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	prot := awgtest.Protected(16)
	in := &State{NodeLabel: "n", AwgParams: prot, ParamsVersion: 3,
		Pending: &PendingParams{Version: 4, Params: prot}}
	if err := in.Save(path); err != nil {
		t.Fatal(err)
	}
	out, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if out.AwgParams != prot || out.Pending == nil || out.Pending.Params != prot {
		t.Fatalf("защиты потеряны:\n got %+v / %+v\nwant %+v", out.AwgParams, out.Pending, prot)
	}
}

// state.json, записанный meshd без защит, читается новой версией как легаси-набор:
// ни одного поля защит, LegacyCompatible — старт как раньше.
func TestLoad_StateWithoutProtectionFields(t *testing.T) {
	path := filepath.Join(t.TempDir(), "state.json")
	raw := `{"version":2,"node_label":"n","awg_params":{"jc":5,"jmin":40,"jmax":120,` +
		`"s1":30,"s2":40,"s3":20,"s4":16,"h1":{"min":10,"max":20},"h2":{"min":30,"max":40},` +
		`"h3":{"min":50,"max":60},"h4":{"min":70,"max":80}},"peers":[]}`
	if err := os.WriteFile(path, []byte(raw), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if s.AwgParams != awgtest.Valid(16) || !s.AwgParams.LegacyCompatible() {
		t.Fatalf("легаси-state прочитан как %+v", s.AwgParams)
	}
}
