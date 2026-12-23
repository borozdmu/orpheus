package codex

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestModelFailureEvidence(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		want harness.ModelFailure
	}{
		{`{"code":"model_unavailable"}`, harness.ModelUnavailable},
		{`{"codexErrorInfo":{"httpConnectionFailed":{"httpStatusCode":503}}}`, harness.ModelTransient},
		{`{"codexErrorInfo":{"responseStreamDisconnected":{"httpStatusCode":null}}}`, harness.ModelTransient},
		{`{"codexErrorInfo":{"httpConnectionFailed":{"httpStatusCode":403}}}`, harness.NoModelFailure},
		{`{"message":"model_not_found"}`, harness.NoModelFailure},
		{`{"code":"model_not_found","codexErrorInfo":{"httpConnectionFailed":{"httpStatusCode":403}}}`, harness.NoModelFailure},
		{`{"message":"authentication failed","code":"model_not_found"}`, harness.NoModelFailure},
		{`{"code":"permission_denied","codexErrorInfo":{"httpConnectionFailed":{"httpStatusCode":503}}}`, harness.NoModelFailure},
	} {
		native := NativeTurn{ID: "turn", Status: "failed", Error: json.RawMessage(tc.raw)}
		got := Normalize(Thread{Turns: []NativeTurn{native}}, nil, nil, 1024, nil, nil).Turns[0]
		if got.ModelFailure != tc.want {
			t.Fatal(tc.raw, got.ModelFailure)
		}
	}
}
func TestModelRefusalOnlyBeforeAcceptedTurn(t *testing.T) {
	for _, reject := range []string{"turn/start", "thread/inject_items"} {
		t.Run(reject, func(t *testing.T) {
			rpc, _ := newRPC(t, func(req map[string]json.RawMessage) any {
				var method string
				_ = json.Unmarshal(req["method"], &method)
				if method == reject {
					return map[string]any{"id": req["id"], "error": map[string]any{"code": -32602, "message": "invalid", "data": map[string]string{"code": "model_not_found"}}}
				}
				return map[string]any{"id": req["id"], "result": map[string]any{}}
			})
			d := &Driver{rpc: rpc}
			_, err := d.Start(t.Context(), session.AgentConfiguration{}, "thread", []string{"first", "second"})
			refusal, ok := errors.AsType[*harness.ModelRejection](err)
			if ok != (reject == "turn/start") || ok && refusal.Failure != harness.ModelUnavailable {
				t.Fatal(err)
			}
		})
	}
}
func TestModelSnapshotMustMatchRequestedThread(t *testing.T) {
	d, _, _ := fixtureDriver(t, &Thread{ID: "different", Turns: []NativeTurn{{ID: "turn", Status: "completed"}}})
	_, err := d.Snapshot(t.Context(), "expected", nil, 0)
	if failure, ok := errors.AsType[*harness.ExecutionError](err); !ok || failure.Code != "context_lost" {
		t.Fatal(err)
	}
}

func TestModelSnapshotKeepsUnidentifiedHistoryReadOnly(t *testing.T) {
	d, _, _ := fixtureDriver(t, &Thread{Turns: []NativeTurn{{ID: "turn", Status: "completed"}}})
	got, err := d.Snapshot(t.Context(), "expected", nil, 0)
	if err != nil || !got.UnverifiedThread || len(got.Turns) != 1 || got.Turns[0].NativeID != "turn" {
		t.Fatal(got, err)
	}
}
