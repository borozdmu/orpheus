package servicecredentials

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestContinuousAssignment(t *testing.T) {
	key := strings.Repeat("w", 40)
	t.Setenv("TEST_WINDOW_KEY", key)
	user := agentcontract.Principal{Namespace: "tg:test", ID: "1", PrincipalID: "4"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: user, Readers: []agentcontract.Principal{user}, Text: "prepare the workbook", RunWindowSeconds: 7200,
		Delivery:     agentcontract.Route{Connector: "telegram", Source: "test", Chat: "-7", Thread: uuid.NewString(), Message: "1"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-7", ChannelType: "telegram-managed", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC().Add(-time.Minute), Epoch: 1, Revision: "v1"}}
	access := session.AccessContext{InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: user.Namespace, ID: user.ID}}
	seal := func() {
		t.Helper()
		if err := task.Seal(key); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		access.Assignment = new(json.RawMessage(raw))
		access.ContextObservedAt = task.Confirmation.ObservedAt
	}
	seal()
	var denied atomic.Bool
	var issued, renewals atomic.Int32
	var overrun atomic.Bool
	mux := http.NewServeMux()
	mux.Handle("/audience", agentcontract.Handler(func() string { return key }, func(context.Context, agentcontract.Assignment) error {
		if denied.Load() {
			return errors.New("audience changed")
		}
		return nil
	}))
	start := task.Confirmation.ObservedAt
	grant := testGrant()
	grant.RunExpiresAt = start.Add(2 * time.Hour)
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
			return
		}
		switch b["operation"] {
		case "issue_assignment":
			if b["retain_assignment"] != true || b["run_window_seconds"] != float64(7200) {
				t.Error("missing window or signed admission")
			}
			issued.Add(1)
		case "renew":
			renewals.Add(1)
		default:
			t.Error("wrong operation")
		}
		out := grant
		if overrun.Load() {
			out.RunExpiresAt = out.RunExpiresAt.Add(time.Minute)
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: server.URL + "/provider", SecretEnv: "TEST_WINDOW_KEY", AudienceEndpoint: server.URL + "/audience", AudienceSecretEnv: "TEST_WINDOW_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: server.Client()}
	if _, err := c.Issue(t.Context(), cfg, "kord", access); err == nil || issued.Load() != 0 {
		t.Fatal("unsigned request reached the provider")
	}
	for _, code := range []string{"kord", "google", "marketing-google"} {
		g, err := c.IssueForRequest(t.Context(), cfg, code, access, true)
		if err != nil || !g.RunExpiresAt.Equal(grant.RunExpiresAt) {
			t.Fatal(code, err)
		}
		if _, err = c.RenewConfirmed(t.Context(), cfg, code, access, g, true); err != nil {
			t.Fatal(code, err)
		}
	}
	overrun.Store(true)
	if _, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true); err == nil {
		t.Fatal("longer grant accepted")
	}
	if _, err := c.RenewConfirmed(t.Context(), cfg, "kord", access, grant, true); err == nil {
		t.Fatal("deadline moved on renewal")
	}
	overrun.Store(false)
	task.Confirmation.ObservedAt = start.Add(-time.Hour)
	seal()
	if err := c.ConfirmStoredAssignment(cfg, access, task.Confirmation.Digest); err != nil {
		t.Fatal("active run failed after 20 minutes", err)
	}
	if err := c.Confirm(t.Context(), cfg, "kord", access); err != nil {
		t.Fatal("active disclosure failed", err)
	}
	if _, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true); err == nil || issued.Load() != 4 {
		t.Fatal("stale admission accepted")
	}
	denied.Store(true)
	if _, err := c.RenewConfirmed(t.Context(), cfg, "kord", access, grant, true); err == nil || renewals.Load() != 4 {
		t.Fatal("renewed after audience changed")
	}
}
