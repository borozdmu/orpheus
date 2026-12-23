//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Core admission's authenticated owner transition is covered by the signed
// HTTP PostgreSQL fixture. Here the real worker and PostgreSQL exercise the
// resulting independent sessions with equal scopes and its normal revocation.
func TestSameScopeActorsKeepDistinctSandboxGrants(t *testing.T) {
	s, firstBox, first, e1 := setupSession(t, false, session.SandboxInput{Template: "codex"}, nil)
	firstBox.sandboxID = "first-actor-sandbox"
	secret := strings.Repeat("w", 40)
	t.Setenv("ACTOR_WITNESS_FIXTURE", secret)
	t.Setenv("ACTOR_ISSUER_FIXTURE", strings.Repeat("i", 40))
	revoked := make(chan string, 2)
	mux := http.NewServeMux()
	mux.Handle("/owner", agentcontract.ConnectorHandler(func() string { return secret }, func(context.Context, agentcontract.Assignment) error { return nil }, nil, nil))
	mux.HandleFunc("/issuer", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Operation    string `json:"operation"`
			CredentialID string `json:"credential_id"`
		}
		if json.NewDecoder(r.Body).Decode(&input) != nil || input.Operation != "revoke" || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("i", 40) {
			w.WriteHeader(403)
			return
		}
		revoked <- input.CredentialID
		_ = json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
	})
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	s.CredentialClient.HTTP = issuer.Client()
	cfg := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issuer", SecretEnv: "ACTOR_ISSUER_FIXTURE", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"telegram/bot": {Endpoint: issuer.URL + "/owner", SecretEnv: "ACTOR_WITNESS_FIXTURE"}}}
	grant := func(a session.Acceptance, id, token string) servicecredentials.State {
		t.Helper()
		subject := agentcontract.Principal{Namespace: "telegram:team", ID: id, PrincipalID: id}
		task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "analysis", Author: subject, Readers: []agentcontract.Principal{subject}, Delivery: agentcontract.Route{Connector: "telegram", Source: "bot", Chat: "-10", Thread: uuid.NewString(), Message: "100"}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "-10", ChannelType: "telegram-managed", Complete: true}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, Text: "synthetic"}
		if err := task.Seal(secret); err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(task)
		if err != nil {
			t.Fatal(err)
		}
		state := servicecredentials.State{Context: session.AccessContext{InvocationID: task.InvocationID, Subject: session.AccessSubject{Namespace: subject.Namespace, ID: subject.ID}, Assignment: new(json.RawMessage(raw)), ScopeContext: session.AccessScopeContext{}, ContextObservedAt: task.Confirmation.ObservedAt}, Entries: map[string]servicecredentials.Entry{"kord": {Config: cfg, Grant: servicecredentials.Grant{CredentialID: uuid.NewString(), AccessToken: token, ScopeKey: "identical-scope", ExpiresAt: time.Now().Add(4 * time.Minute), RunExpiresAt: time.Now().Add(15 * time.Minute)}}}}
		workerCredentialState(t, s, a, state)
		return state
	}
	capture := func(box *remote) *string {
		var installed string
		box.credentialCommands = func(cmd string) ([]byte, error) {
			if strings.Contains(cmd, "mktemp") {
				return []byte("/home/template/.kord/.run.fixture\n"), nil
			}
			return []byte("/home/template/workspace"), nil
		}
		box.credentialWrite = func(path string, b []byte) error {
			if strings.HasSuffix(path, "/run.token") {
				installed = string(b)
			}
			return nil
		}
		return &installed
	}
	firstState, firstToken := grant(first, "10", "fixture-old-actor-token"), capture(firstBox)
	tick(t, e1)
	if *firstToken != "fixture-old-actor-token" || firstBox.starts != 1 {
		t.Fatal("first actor did not start with its own grant")
	}
	complete(firstBox)
	tickUntil(t, e1, func() bool { r, _, err := s.Read(t.Context(), first.SessionID); return err == nil && !r.SlotReserved })
	if firstBox.deletes != 1 || firstBox.pauses != 0 {
		t.Fatal("old single-run sandbox was merely suspended")
	}
	if err := s.RevokeTerminalCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	select {
	case id := <-revoked:
		if id != firstState.Entries["kord"].Grant.CredentialID {
			t.Fatal("wrong grant revoked")
		}
	default:
		t.Fatal("issuer never received revocation")
	}
	if _, err := db.New(s.Pool).InvocationRun(t.Context(), firstState.Context.InvocationID); err == nil {
		t.Fatal("old grant still resolves")
	}
	second, err := s.Admit(t.Context(), store.Admission{Key: uuid.New(), Create: &session.CreateSession{Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "p"}, Sandbox: session.SandboxInput{Template: "codex"}, Limits: session.Limits{RunTimeoutSeconds: 3600}}, Messages: []session.TextMessage{{Text: "second actor"}}}})
	if err != nil {
		t.Fatal(err)
	}
	secondBox := &remote{sandboxID: "second-actor-sandbox"}
	secondState, secondToken := grant(second, "11", "fixture-fresh-actor-token"), capture(secondBox)
	e2 := executor(second.SessionID, s, secondBox)
	defer e2.Disconnect()
	tick(t, e2)
	one, two := firstState.Entries["kord"].Grant, secondState.Entries["kord"].Grant
	if one.ScopeKey != two.ScopeKey || one.CredentialID == two.CredentialID || second.SessionID == first.SessionID || firstBox.ID() == secondBox.ID() || secondBox.creates != 1 || secondBox.resumes != 0 || *secondToken != "fixture-fresh-actor-token" || *firstToken != "fixture-old-actor-token" {
		t.Fatal("equal policy scope reused the prior actor's sandbox or credential")
	}
}
