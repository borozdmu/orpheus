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

func TestCorporateIssueRenewReconfirmAndRevoke(t *testing.T) {
	key := strings.Repeat("k", 32)
	t.Setenv("TEST_CORPORATE_KEY", key)
	reader := agentcontract.Principal{Namespace: "mm:test", ID: "a", PrincipalID: "1"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: reader, Readers: []agentcontract.Principal{reader}, ProviderContext: map[string]json.RawMessage{"agent_id": json.RawMessage(`"mark"`)}, Text: "private text must not reach provider", Audience: agentcontract.Audience{Kind: "exact", Instance: "mm-test", ChannelID: "c", ChannelType: "P", Complete: true}, Delivery: agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "c", Message: "m"}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Revision: "role-1"}}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	var denied atomic.Bool
	var confirmations atomic.Int32
	var issues atomic.Int32
	var revokeIDs []string
	witness := agentcontract.Handler(func() string { return key }, func(context.Context, agentcontract.Assignment) error {
		confirmations.Add(1)
		if denied.Load() {
			return errors.New("card removed")
		}
		return nil
	})
	grant := testGrant()
	mux := http.NewServeMux()
	mux.Handle("/audience", witness)
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]json.RawMessage
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		if strings.Contains(string(raw), task.Text) || strings.Contains(string(raw), "attachments") || strings.Contains(string(raw), "delivery") {
			t.Error("private task data sent to provider")
		}
		var op string
		_ = json.Unmarshal(body["operation"], &op)
		if op == "issue_assignment" {
			issues.Add(1)
		}
		if op == "revoke" {
			var id string
			_ = json.Unmarshal(body["request_id"], &id)
			revokeIDs = append(revokeIDs, id)
			_, _ = w.Write([]byte(`{"revoked":true}`))
			return
		}
		_ = json.NewEncoder(w).Encode(grant)
	})
	server := httptest.NewTLSServer(mux)
	defer server.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: server.URL + "/provider", SecretEnv: "TEST_CORPORATE_KEY", AudienceEndpoint: server.URL + "/audience", AudienceSecretEnv: "TEST_CORPORATE_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: server.Client()}
	raw, _ := json.Marshal(task)
	a := session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: reader.Namespace, ID: reader.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: task.Confirmation.ObservedAt}
	got, err := c.Issue(t.Context(), cfg, "kord", a)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.RenewConfirmed(t.Context(), cfg, "kord", a, got, false); err != nil {
		t.Fatal(err)
	}
	denied.Store(true)
	if _, err = c.RenewConfirmed(t.Context(), cfg, "kord", a, got, false); err == nil {
		t.Fatal("renewed after account card denial")
	}
	if issues.Load() != 1 || confirmations.Load() != 3 {
		t.Fatal("incorrect confirmation lifecycle")
	}
	for range 2 {
		if err = c.Revoke(t.Context(), cfg, "kord", a.InvocationID, got); err != nil {
			t.Fatal(err)
		}
	}
	if len(revokeIDs) != 2 || revokeIDs[0] != revokeIDs[1] {
		t.Fatal("revocation is not idempotent")
	}
	cfg.AudienceEndpoint = "http://untrusted.invalid"
	before := confirmations.Load()
	if c.Confirm(t.Context(), cfg, "kord", a) == nil || confirmations.Load() != before {
		t.Fatal("invalid configuration reached connector")
	}
}

func TestRetainedMarkAssignmentUsesOneAdmissionAndKeepsDisclosureChecks(t *testing.T) {
	key := strings.Repeat("x", 40)
	t.Setenv("MARK_TEST_KEY", key)
	author := agentcontract.Principal{Namespace: "tg:test", ID: "5", PrincipalID: "5"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark",
		Author: author, Readers: []agentcontract.Principal{author}, Text: "Find the registration source",
		ProviderContext: map[string]json.RawMessage{"agent_id": json.RawMessage(`"mark"`)},
		Audience:        agentcontract.Audience{Kind: "exact", Instance: "test", ChannelID: "-1001", ChannelType: "telegram-managed", Complete: true},
		Delivery:        agentcontract.Route{Connector: "telegram", Source: "test", Chat: "-1001", Thread: "thread", Message: "17"},
		Confirmation:    agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Revision: "v1"}}
	var calls atomic.Int32
	var retained atomic.Int32
	stable := testGrant()
	mux := http.NewServeMux()
	mux.Handle("/audience", agentcontract.Handler(func() string { return key }, func(context.Context, agentcontract.Assignment) error {
		if calls.Add(1) > 1 {
			return errors.New("source offline")
		}
		return nil
	}))
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["operation"] == "issue_assignment" && body["retain_assignment"] == true {
			retained.Add(1)
		}
		_ = json.NewEncoder(w).Encode(stable)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: srv.URL + "/provider", SecretEnv: "MARK_TEST_KEY",
		AudienceEndpoint: srv.URL + "/audience", AudienceSecretEnv: "MARK_TEST_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: srv.Client()}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	access := session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: task.InvocationID,
		Subject: session.AccessSubject{Namespace: author.Namespace, ID: author.ID}, ContextObservedAt: task.Confirmation.ObservedAt}
	grant, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true)
	if err != nil {
		t.Fatal(err)
	}
	for _, service := range []string{"kord", "marketing-google"} {
		if err := c.ConfirmLease(t.Context(), cfg, service, access, true); err != nil {
			t.Fatal(err)
		}
		if _, err := c.RenewConfirmed(t.Context(), cfg, service, access, grant, true); err != nil {
			t.Fatal(err)
		}
	}
	if calls.Load() != 1 || retained.Load() != 1 {
		t.Fatalf("audience calls %d, retained admissions %d", calls.Load(), retained.Load())
	}
	if c.Confirm(t.Context(), cfg, "kord", access) == nil {
		t.Fatal("fresh disclosure must still check its audience")
	}
	if c.ConfirmStoredAssignment(cfg, access, strings.Repeat("a", 64)) == nil {
		t.Fatal("unbound digest")
	}
	access.Subject.ID = "different"
	if c.ConfirmStoredAssignment(cfg, access, task.Confirmation.Digest) == nil {
		t.Fatal("unbound subject")
	}
	access.Subject.ID = author.ID
	access.InvocationID = uuid.New()
	if c.ConfirmStoredAssignment(cfg, access, task.Confirmation.Digest) == nil {
		t.Fatal("other invocation")
	}
	task.ReportJob = &agentcontract.ReportJob{}
	if task.RetainsPermissions() {
		t.Fatal("ordinary lease must not replace a report grant")
	}
	task.ReportJob = nil
	task.ProviderContext["mcp_parent"] = json.RawMessage(`{}`)
	if task.RetainsPermissions() {
		t.Fatal("must not replace parent permission")
	}
}

func TestPrivateGroupSendsChosenGroupToProviderOnce(t *testing.T) {
	key := strings.Repeat("x", 40)
	t.Setenv("MARK_TEST_KEY", key)
	owner := agentcontract.Principal{ID: "10", PrincipalID: "21", Namespace: "telegram:dm"}
	member := owner
	member.Namespace = "telegram:team"
	peer := agentcontract.Principal{ID: "11", PrincipalID: "31", Namespace: member.Namespace}
	group := agentcontract.PrivateGroup{UpdateID: 88, Author: member, Readers: []agentcontract.Principal{peer, member}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-managed", ChannelID: "-70", Complete: true}}
	task := agentcontract.Assignment{PrivateGroup: &group, Schema: agentcontract.Version, Agent: "mark", InvocationID: uuid.New(), Author: owner, Readers: []agentcontract.Principal{owner},
		Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true}, Delivery: agentcontract.Route{Connector: "telegram", Source: "bot", Chat: "10", Thread: uuid.NewString(), Message: "100"}, Text: "lookup", Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC(), Revision: "r"}}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(task)
	access := session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: owner.Namespace, ID: owner.ID}, ContextObservedAt: task.Confirmation.ObservedAt}
	stable := testGrant()
	var checks, issues atomic.Int32
	mux := http.NewServeMux()
	mux.Handle("/audience", agentcontract.ConnectorHandler(func() string { return key }, nil, nil, func(context.Context, agentcontract.Assignment) error { checks.Add(1); return nil }))
	mux.HandleFunc("/provider", func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Operation  string
			Retain     bool `json:"retain_assignment"`
			Assignment struct {
				Author   agentcontract.Principal
				Audience agentcontract.Audience
				Readers  []agentcontract.Principal
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body.Operation == "issue_assignment" {
			issues.Add(1)
			if !body.Retain || body.Assignment.Author != member || body.Assignment.Audience.ChannelID != group.Audience.ChannelID || len(body.Assignment.Readers) != 2 || body.Assignment.Readers[0] != peer {
				t.Error("wrong group provider scope")
			}
		}
		_ = json.NewEncoder(w).Encode(stable)
	})
	srv := httptest.NewTLSServer(mux)
	defer srv.Close()
	cfg := Config{Protocol: agentcontract.Version, Endpoint: srv.URL + "/provider", SecretEnv: "MARK_TEST_KEY", AudienceEndpoint: srv.URL + "/audience", AudienceSecretEnv: "MARK_TEST_KEY", TokenFile: "~/.kord/run.token"}
	c := Client{HTTP: srv.Client()}
	g, err := c.IssueForRequest(t.Context(), cfg, "kord", access, true)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.RenewConfirmed(t.Context(), cfg, "kord", access, g, true); err != nil {
		t.Fatal(err)
	}
	if issues.Load() != 1 || checks.Load() != 1 {
		t.Fatalf("issues %d confirmations %d", issues.Load(), checks.Load())
	}
}
