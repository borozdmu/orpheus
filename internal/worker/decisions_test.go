package worker

import (
	"crypto/sha256"
	"encoding/json"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness/codex"
)

func TestDecisionActionNoPrivateArguments(t *testing.T) {
	for _, tc := range []struct{ method, raw, kind, action string }{
		{"item/commandExecution/requestApproval", `{"command":"echo private-argument","cwd":"/private/path"}`, "command", "execute"},
		{"item/fileChange/requestApproval", `{"changes":[{"kind":{"type":"update","move_path":"private/target"},"path":"private","diff":"private edit"}]}`, "file", "update+move"},
		{"item/fileChange/requestApproval", `{"changes":[{"kind":{"type":"private"}}]}`, "", ""},
		{"item/fileChange/requestApproval", `{"changes":[]}`, "", ""},
		{"item/commandExecution/requestApproval", `{"command":"1","command":"2"}`, "", ""},
		{"unknown", `{}`, "", ""},
	} {
		req := codex.ServerRequest{Method: tc.method, ParamsSHA256: sha256.Sum256([]byte(tc.raw))}
		if kind, action := decisionAction(req, json.RawMessage(tc.raw)); kind != tc.kind || action != tc.action {
			t.Errorf("unexpected operation type %q, action %q", kind, action)
		}
		if kind, action := decisionAction(req, json.RawMessage(tc.raw+" ")); kind != "" || action != "" {
			t.Fatal("request binding changed")
		}
	}
}
