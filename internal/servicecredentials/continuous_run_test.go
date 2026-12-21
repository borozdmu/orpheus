package servicecredentials

import (
	"context"
	"encoding/json"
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

func TestRollingLeaseIsBoundToOneSignedAdmission(t *testing.T) {
	key := strings.Repeat("c", 40)
	t.Setenv("ROLLING_KEY", key)
	user := agentcontract.Principal{Namespace: "mm", ID: "1", PrincipalID: "4"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "finance", Author: user,
		ContinuousRun: true, Readers: []agentcontract.Principal{user}, Text: "task",
		Delivery:     agentcontract.Route{Connector: "mattermost", Source: "test", Chat: "room", Thread: "thread", Message: "post"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "room", ChannelType: "P", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Epoch: 1, Revision: "v1"}}
	access := session.AccessContext{InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: user.Namespace, ID: user.ID}}
	seal := func() {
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
	var witnesses, issues, renewals atomic.Int32
	var mode atomic.Int32
	mux := http.NewServeMux()
	mux.Handle("/audience", agentcontract.Handler(func() string { return key }, func(context.Context, agentcontract.Assignment) error {
		witnesses.Add(1)
		return nil
	}))
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var b map[string]any
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			t.Error(err)
			return
		}
		out := testGrant()
		out.ContinuousRun = true
		switch b["operation"] {
		case "issue_assignment":
			if b["retain_assignment"] != true || b["continuous_run"] != true || b["run_window_seconds"] != nil {
				t.Error("wrong wire request")
			}
			issues.Add(1)
			out.ExpiresAt = time.Now().Add(25 * time.Second)
		case "renew":
			renewals.Add(1)
		default:
			t.Error("unexpected operation")
		}
		out.RunExpiresAt = out.ExpiresAt.Add(900 * time.Second)
		switch mode.Load() {
		case 1:
			out.ContinuousRun = false
		case 2:
			out.RunExpiresAt = out.RunExpiresAt.Add(time.Hour)
		case 3:
			out.ScopeKey = "other"
		case 4:
			out.AccessToken = "other"
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := Config{Endpoint: server.URL + "/provider", Protocol: agentcontract.Version, SecretEnv: "ROLLING_KEY", AudienceEndpoint: server.URL + "/audience", AudienceSecretEnv: "ROLLING_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: server.Client()}
	if _, err := c.Issue(t.Context(), cfg, "kord", access); err == nil || issues.Load() != 0 {
		t.Fatal("unsigned admission accepted")
	}
	grant, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true)
	if err != nil || issues.Load() != 1 {
		t.Fatal("signed assignment failed", err)
	}
	seen := witnesses.Load()
	next, err := c.RenewConfirmed(t.Context(), cfg, "kord", access, grant, true)
	if err != nil || !next.RunExpiresAt.After(grant.RunExpiresAt) || !next.ExpiresAt.After(grant.ExpiresAt) || witnesses.Load() != seen || renewals.Load() != 1 {
		t.Fatal("renewal must keep its original audience", err)
	}
	for i := int32(1); i <= 4; i++ {
		mode.Store(i)
		if _, err := c.RenewConfirmed(t.Context(), cfg, "kord", access, grant, true); err == nil {
			t.Fatal("accepted altered renewal", i)
		}
	}
	if witnesses.Load() != seen || issues.Load() != 1 {
		t.Fatal("run was re-admitted")
	}
	task.Confirmation.ObservedAt = time.Now().Add(-24 * time.Hour)
	seal()
	if err := c.ConfirmStoredAssignment(cfg, access, task.Confirmation.Digest); err != nil {
		t.Fatal(err)
	}
	if _, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true); err == nil || issues.Load() != 1 {
		t.Fatal("stale admission reached issuer")
	}
	state := State{RetainedAssignment: true, Context: access, Entries: map[string]Entry{"kord": {Config: cfg, Grant: next}}}
	if !state.ContinuousRun() {
		t.Fatal("lost continuous grant")
	}
	state.Entries["legacy"] = Entry{Config: cfg, Grant: testGrant()}
	if state.ContinuousRun() {
		t.Fatal("legacy provider waived its deadline")
	}
	state.Entries = nil
	if state.ContinuousRun() {
		t.Fatal("waived deadline without credentials")
	}
}
