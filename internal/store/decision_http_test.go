//go:build integration

package store_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/httpserver"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestCodexDecisionHTTP(t *testing.T) {
	s, a, credential, reply := store.DecisionHTTPFixture(t)
	s.Settings.PublicAPIKeys = []string{"fixture"}
	handler, err := httpserver.Handler(s, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	post := func(path string, data any, want int) []byte {
		t.Helper()
		b, err := json.Marshal(data)
		if err != nil {
			t.Fatal(err)
		}
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/v1/agent-access/"+path, bytes.NewReader(b))
		req.Header.Set("Authorization", "Bearer fixture")
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		if w.Code != want {
			t.Fatalf("%s: got %d want %d", path, w.Code, want)
		}
		return w.Body.Bytes()
	}
	key := strings.Repeat("a", 64)
	decision := map[string]any{"phase": "request", "operation": key, "credential_id": credential, "source": "crm", "tool": "GqlExecuteOperation", "target": "edit_order:651", "expires": time.Now().Unix() + 60}
	body := map[string]any{"invocation_id": a.InvocationID, "assignment_digest": a.Confirmation.Digest, "mcp_decision": decision}
	post("confirm", body, 202) // discard the response
	decision["phase"] = "poll"
	var pending map[string]string
	if err := json.Unmarshal(post("confirm", body, 202), &pending); err != nil || len(pending) != 1 || pending["pending"] != key {
		t.Fatal("not the same question", err)
	}
	var questions agentcontract.DecisionResponse
	if err := json.Unmarshal(post("requests", reply(uuid.Nil, ""), 200), &questions); err != nil || len(questions.Requests) != 1 {
		t.Fatal("question missing", err)
	}
	if questions.Requests[0].Action != "Изменить заказ №651 · crm · GqlExecuteOperation · "+key[:16] {
		t.Fatal("unexpected object in consent prompt")
	}
	post("requests/reply", reply(questions.Requests[0].ID, "accept"), 200)
	post("confirm", body, 200)
	decision["phase"] = "consume"
	decision["target"] = "edit_order:652"
	post("confirm", body, 403)
	decision["target"] = "edit_order:651"
	post("confirm", body, 200)
	post("confirm", body, 403)
}
