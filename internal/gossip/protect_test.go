package gossip

import (
	"encoding/json"
	"net/http"
	"testing"

	"github.com/tumour/awg-mesh/internal/awgparams"
	"github.com/tumour/awg-mesh/internal/awgparams/awgtest"
	"github.com/tumour/awg-mesh/internal/state"
)

func decodeAck(t *testing.T, body []byte) ParamAck {
	t.Helper()
	var ack ParamAck
	if err := json.Unmarshal(body, &ack); err != nil {
		t.Fatalf("decode ack: %v", err)
	}
	return ack
}

// Ack несёт digest набора, который нода держит: по нему seed отличает ноду, понявшую
// набор целиком, от старой, выбросившей поля защит.
func TestHandleParams_AckCarriesDigest(t *testing.T) {
	store := saveState(t, &state.State{
		NetworkCIDR: "100.64.0.0/24", PublicKey: "SELF", NodeIP: "100.64.0.2",
		ParamsVersion: 4, AwgParams: awgtest.Valid(16), Peers: seedPeers("100.64.0.1", "SELF", "100.64.0.2"),
	})
	srv := NewServer("100.64.0.2", DefaultPort, store, discardLogger())
	prot := awgtest.Protected(16)
	rec := pushParamsReq(t, srv, "100.64.0.1", ParamPush{Pending: &state.PendingParams{Version: 5, Params: prot}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if ack := decodeAck(t, rec.Body.Bytes()); ack.Digest != awgparams.Digest(prot) {
		t.Fatalf("ack.Digest = %q, want digest набора с защитами", ack.Digest)
	}
	s, _ := store.Read()
	if s.Pending == nil || s.Pending.Params != prot {
		t.Fatalf("набор с защитами сохранён не целиком: %+v", s.Pending)
	}
}

// Нода держит обрезанный набор той же версии (приняла его до апгрейда или от старого
// пира). Push от seed с настоящим набором его заменяет, ack — с настоящим digest.
func TestHandleParams_PushHealsStrippedPending(t *testing.T) {
	prot := awgtest.Protected(16)
	cut := awgtest.StrippedByOldNode(prot)
	store := saveState(t, &state.State{
		NetworkCIDR: "100.64.0.0/24", PublicKey: "SELF", NodeIP: "100.64.0.2",
		ParamsVersion: 4, AwgParams: awgtest.Valid(16),
		Pending: &state.PendingParams{Version: 5, Params: cut},
		Peers:   seedPeers("100.64.0.1", "SELF", "100.64.0.2"),
	})
	srv := NewServer("100.64.0.2", DefaultPort, store, discardLogger())
	rec := pushParamsReq(t, srv, "100.64.0.1", ParamPush{Pending: &state.PendingParams{Version: 5, Params: prot}})
	if rec.Code != http.StatusOK {
		t.Fatalf("status %d: %s", rec.Code, rec.Body)
	}
	if ack := decodeAck(t, rec.Body.Bytes()); ack.Digest != awgparams.Digest(prot) {
		t.Fatalf("ack.Digest = %q: нода осталась на обрезанном наборе", ack.Digest)
	}
	s, _ := store.Read()
	if s.Pending.Params != prot {
		t.Fatalf("обрезанный набор не заменён: %+v", s.Pending.Params)
	}
}

// Ack старой ноды (без digest) разбирается: поле пустое, а не ошибка.
func TestParamAck_OldWireFormat(t *testing.T) {
	ack := decodeAck(t, []byte(`{"announce":5,"commit":4}`))
	if ack.Announce != 5 || ack.Commit != 4 || ack.Digest != "" {
		t.Fatalf("старый ack разобран неверно: %+v", ack)
	}
}
