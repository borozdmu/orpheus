//go:build integration

package worker

import (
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
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func workerCredentials(t *testing.T, s *store.Store, a session.Acceptance, grant servicecredentials.Grant, cfg servicecredentials.Config) servicecredentials.State {
	t.Helper()
	state := servicecredentials.State{Context: session.AccessContext{InvocationID: uuid.New(), Subject: session.AccessSubject{Namespace: "scheduler", ID: "nightly"}, ScopeContext: session.AccessScopeContext{"schedule": json.RawMessage(`"nightly"`)}, ContextObservedAt: time.Now()}, Entries: map[string]servicecredentials.Entry{"kord": {Grant: grant, Config: cfg}}}
	workerCredentialState(t, s, a, state)
	return state
}

func workerCredentialState(t *testing.T, s *store.Store, a session.Acceptance, state servicecredentials.State) {
	t.Helper()
	raw, _ := json.Marshal(state)
	token, err := s.Cipher.EncryptCredentials(a.SessionID, a.RunID, string(raw))
	if err != nil {
		t.Fatal(err)
	}
	access, _ := json.Marshal(state.Context)
	scopes, _ := json.Marshal(state.Scopes())
	err = db.New(s.Pool).InsertServiceCredentials(t.Context(), db.InsertServiceCredentialsParams{RunID: a.RunID, InvocationID: state.Context.InvocationID, AccessContext: access, Scopes: scopes, Ciphertext: *token})
	if err != nil {
		t.Fatal(err)
	}
}
func TestContinuousWorkerKeepsOneTurnAndPublishesRenewals(t *testing.T) {
	s, r, a, e := setup(t)
	key := strings.Repeat("x", 40)
	t.Setenv("WORKER_PROVIDER_KEY", key)
	var renewals atomic.Int32
	var refused atomic.Bool
	now := time.Now().UTC()
	grant := servicecredentials.Grant{ContinuousRun: true, CredentialID: "lease", AccessToken: "test-private", ScopeKey: "scope",
		ExpiresAt: now.Add(290 * time.Second), RunExpiresAt: now.Add(1190 * time.Second)}
	renewed := grant
	renewed.ExpiresAt = renewed.ExpiresAt.Add(5 * time.Second)
	renewed.RunExpiresAt = renewed.RunExpiresAt.Add(5 * time.Second)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var input map[string]any
		_ = json.NewDecoder(req.Body).Decode(&input)
		if input["operation"] != "renew" {
			t.Error("unexpected re-admission")
			w.WriteHeader(403)
			return
		}
		renewals.Add(1)
		if refused.Load() {
			w.WriteHeader(403)
			return
		}
		_ = json.NewEncoder(w).Encode(renewed)
	}))
	defer srv.Close()
	cfg := servicecredentials.Config{Endpoint: srv.URL, Protocol: agentcontract.Version, SecretEnv: "WORKER_PROVIDER_KEY",
		AudienceEndpoint: srv.URL + "/audience", AudienceSecretEnv: "WORKER_PROVIDER_KEY", TokenFile: "~/.kord/run.token"}
	s.CredentialClient = servicecredentials.Client{HTTP: srv.Client()}
	state := workerCredentials(t, s, a, grant, cfg)
	user := agentcontract.Principal{Namespace: "mm", ID: "person", PrincipalID: "5"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: state.Context.InvocationID, ContinuousRun: true,
		Agent: "finance", Author: user, Readers: []agentcontract.Principal{user}, Text: "task",
		Delivery:     agentcontract.Route{Connector: "mattermost", Source: "test", Chat: "room", Thread: "thread", Message: "post"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "room", ChannelType: "P", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: now.Add(-3 * time.Hour), Epoch: 1, Revision: "version"}}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(task)
	if err != nil {
		t.Fatal(err)
	}
	state.Context.Assignment = new(json.RawMessage(raw))
	state.Context.Subject = session.AccessSubject{Namespace: user.Namespace, ID: user.ID}
	state.RetainedAssignment = true
	save := func() {
		if err := s.SaveServiceCredentials(t.Context(), a.SessionID, a.RunID, state); err != nil {
			t.Fatal(err)
		}
	}
	save()
	var deadlines []time.Time
	keys := 0
	r.credentialWrite = func(path string, data []byte) error {
		if strings.HasSuffix(path, "/run.token") {
			keys++
			return nil
		}
		var metadata credentialMetadata
		if err := json.Unmarshal(data, &metadata); err != nil {
			return err
		}
		if !metadata.ContinuousRun {
			return errors.New("missing confirmed renewal mode")
		}
		deadlines = append(deadlines, metadata.RunExpiresAt)
		return nil
	}
	r.credentialCommands = func(command string) ([]byte, error) {
		if strings.Contains(command, "mktemp") {
			return []byte("/home/template/.kord/.run.fixture"), nil
		}
		return []byte("/home/template/workspace"), nil
	}
	tick(t, e)
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.DeadlineAt != nil || r.starts != 1 || keys != 1 {
		t.Fatal("unexpected first dispatch", err, run.DeadlineAt, r.starts, keys)
	}
	if err := s.ConfirmInvocation(t.Context(), task.InvocationID, &task.Confirmation.Digest, nil, nil); err != nil {
		t.Fatal(err)
	}
	// Usage can cross multiple session windows while a protected turn is active.
	// Do not reset counters or ask the model to execute the request again.
	for _, total := range []int64{config.DefaultMaxSessionTokens, 2*config.DefaultMaxSessionTokens + 1} {
		report := harness.UsageReport{ContextID: "thread", TurnID: "turn-1", Total: session.Usage{OutputTokens: 1}}
		report.Total.TotalTokens = total
		report.Total.InputTokens = total - 1
		r.usage = []harness.UsageReport{report}
		tick(t, e)
		current, err := s.Run(t.Context(), a.SessionID, a.RunID)
		if err != nil || current.Usage.TotalTokens != total || current.Status != session.Running || r.starts != 1 || r.cancels != 0 {
			t.Fatal("continuous assignment interrupted or replayed", err, current, r.starts, r.cancels)
		}
	}
	// Advance the persisted lease into its normal renewal period without
	// sleeping. The worker must refresh metadata without sending another turn.
	nearExpiry := func() {
		short := grant
		short.ExpiresAt = now.Add(40 * time.Second)
		short.RunExpiresAt = now.Add(940 * time.Second)
		state.Entries["kord"] = servicecredentials.Entry{Config: cfg, Grant: short}
		save()
	}
	nearExpiry()
	tick(t, e)
	if r.starts != 1 || keys != 1 || renewals.Load() != 1 || len(deadlines) != 2 || !deadlines[1].Equal(renewed.RunExpiresAt) {
		t.Fatal("renewal changed work or metadata", r.starts, keys, renewals.Load(), deadlines)
	}
	e.Disconnect()
	e = executor(a.SessionID, s, r)
	t.Cleanup(e.Disconnect)
	tick(t, e)
	if r.starts != 1 || renewals.Load() != 1 || keys != 2 {
		t.Fatal("restart replayed work")
	}
	refused.Store(true)
	nearExpiry()
	tick(t, e)
	run, err = s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Failed || run.Error == nil || run.Error.Code != "service_credentials_expired" || r.starts != 1 {
		t.Fatal("refusal did not stop the original task", run, err)
	}
	if err := s.ConfirmInvocation(t.Context(), task.InvocationID, &task.Confirmation.Digest, nil, nil); err == nil {
		t.Fatal("terminal invocation confirmed")
	}
}

func TestWorkerCredentialLifecycle(t *testing.T) {
	s, r, a, e := setup(t)
	t.Setenv("WORKER_PROVIDER_KEY", strings.Repeat("k", 32))
	var renewals atomic.Int32
	now := time.Now().UTC()
	grant := servicecredentials.Grant{CredentialID: "grant", AccessToken: "worker-private-token", ScopeKey: "scope", ExpiresAt: now.Add(20 * time.Second), RunExpiresAt: now.Add(1190 * time.Second)}
	renewed := grant
	renewed.ExpiresAt = now.Add(290 * time.Second)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		var in map[string]any
		_ = json.NewDecoder(req.Body).Decode(&in)
		if in["operation"] != "renew" {
			t.Error("worker called issue")
		}
		renewals.Add(1)
		_ = json.NewEncoder(w).Encode(renewed)
	}))
	defer server.Close()
	cfg := servicecredentials.Config{Endpoint: server.URL, SecretEnv: "WORKER_PROVIDER_KEY", ContextFields: []string{"subject", "scope_context", "context_observed_at"}, TokenFile: "~/.kord/run.token"}
	s.CredentialClient = servicecredentials.Client{HTTP: server.Client()}
	issued := workerCredentials(t, s, a, grant, cfg)
	writes, removes := 0, 0
	checkWrite := func(path string, raw []byte) {
		t.Helper()
		switch path {
		case "/home/template/.kord/.run.fixture/run.token":
			if string(raw) != grant.AccessToken {
				t.Error("wrong token staging")
			}
		case "/home/template/.kord/.run.fixture/run.json":
			var metadata credentialMetadata
			if err := json.Unmarshal(raw, &metadata); err != nil || metadata.RunID != a.RunID || metadata.InvocationID != issued.Context.InvocationID || !metadata.RunExpiresAt.Equal(grant.RunExpiresAt) || strings.Contains(string(raw), grant.AccessToken) {
				t.Error("deadline changed or leaked private grant", err)
			}
		default:
			t.Error("wrong credential staging path", path)
		}
	}
	r.credentialWrite = func(path string, raw []byte) error {
		checkWrite(path, raw)
		if r.starts != 0 || r.launches != 0 {
			t.Error("token installed after model started")
		}
		writes++
		return nil
	}
	r.credentialCommands = func(command string) ([]byte, error) {
		if strings.Contains(command, grant.AccessToken) || strings.Contains(command, strings.Repeat("k", 32)) {
			t.Error("secret in shell command")
		}
		if strings.Contains(command, "mktemp") {
			if !strings.Contains(command, "umask 077") || !strings.Contains(command, "chmod 700") {
				t.Error("unsafe staging")
			}
			return []byte("/home/template/.kord/.run.fixture\n"), nil
		}
		if strings.Contains(command, `"$d/run.token"`) {
			if !strings.Contains(command, `"$d/run.json"`) {
				t.Error("metadata not removed with token")
			}
			removes++
		}
		return []byte("/home/template/workspace"), nil
	}
	tick(t, e)
	if writes != 2 || r.starts != 1 || renewals.Load() != 1 {
		t.Fatal("not prepared before launch", writes, r.starts, renewals.Load())
	}
	state, err := s.ServiceCredentials(t.Context(), a.SessionID, a.RunID)
	if err != nil || !state.Entries["kord"].Grant.ExpiresAt.Equal(renewed.ExpiresAt) {
		t.Fatal("renewal was not persisted", err)
	}
	// A restarted worker restores the same bearer without calling issue or renew.
	e.Disconnect()
	e = executor(a.SessionID, s, r)
	t.Cleanup(e.Disconnect)
	r.credentialWrite = func(path string, raw []byte) error {
		checkWrite(path, raw)
		writes++
		return nil
	}
	tick(t, e)
	if writes != 4 || renewals.Load() != 1 || r.starts != 1 {
		t.Fatal("restart split run", writes, renewals.Load(), r.starts)
	}
	if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
		t.Fatal(err)
	}
	tick(t, e)
	if renewals.Load() != 1 || removes == 0 {
		t.Fatal("cancel did not remove credential/stop renew")
	}
}
func TestExpiredCredentialNeverLaunchesOrReissues(t *testing.T) {
	for _, started := range []bool{false, true} {
		t.Run(map[bool]string{false: "before preparation", true: "during execution"}[started], func(t *testing.T) {
			s, r, a, e := setup(t)
			if started {
				tick(t, e)
			}
			removes := 0
			r.credentialCommands = func(command string) ([]byte, error) {
				if strings.Contains(command, `"$d/run.token"`) {
					if !strings.Contains(command, `"$d/run.json"`) {
						t.Error("expiry left deadline metadata behind")
					}
					removes++
				}
				return []byte("/home/template/workspace"), nil
			}
			now := time.Now().UTC()
			cfg := servicecredentials.Config{Endpoint: "https://provider.invalid", SecretEnv: "WORKER_PROVIDER_KEY", ContextFields: []string{"subject", "scope_context", "context_observed_at"}, TokenFile: "~/.kord/run.token"}
			workerCredentials(t, s, a, servicecredentials.Grant{CredentialID: "grant", AccessToken: "private", ScopeKey: "scope", ExpiresAt: now.Add(-time.Second), RunExpiresAt: now.Add(10 * time.Minute)}, cfg)
			starts := r.starts
			tick(t, e)
			run, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Status != session.Failed || run.Error.Code != "service_credentials_expired" || r.starts != starts {
				t.Fatal("expired grant executed", run, err)
			}
			if started && (r.pauses == 0 || removes == 0) {
				t.Fatal("live sandbox was not stopped")
			}
			tick(t, e)
		})
	}
}
func TestCredentialWriteFailurePreventsModelStart(t *testing.T) {
	for _, filename := range []string{"run.token", "run.json"} {
		t.Run(filename, func(t *testing.T) {
			s, r, a, e := setup(t)
			now := time.Now().UTC()
			cfg := servicecredentials.Config{Endpoint: "https://provider.invalid", SecretEnv: "WORKER_PROVIDER_KEY", ContextFields: []string{"subject", "scope_context", "context_observed_at"}, TokenFile: "~/.kord/run.token"}
			workerCredentials(t, s, a, servicecredentials.Grant{CredentialID: "grant", AccessToken: "private", ScopeKey: "scope", ExpiresAt: now.Add(4 * time.Minute), RunExpiresAt: now.Add(15 * time.Minute)}, cfg)
			r.credentialCommands = func(command string) ([]byte, error) {
				if strings.Contains(command, "mktemp") {
					return []byte("/home/template/.kord/.run.fixture"), nil
				}
				return []byte("/home/template/workspace"), nil
			}
			r.credentialWrite = func(path string, _ []byte) error {
				if strings.HasSuffix(path, "/"+filename) {
					return errors.New("write failed")
				}
				return nil
			}
			if err := e.Tick(t.Context()); err == nil || r.starts != 0 || r.launches != 0 {
				t.Fatal("model launched without token", err, r.starts, r.launches)
			}
		})
	}
}
