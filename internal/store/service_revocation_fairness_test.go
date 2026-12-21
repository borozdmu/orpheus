//go:build integration

package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func TestCredentialSweepRevokesOrdinaryDespiteOverOneHundredOlderTypedFailures(t *testing.T) {
	s := fixture(t)
	s.Settings.MaxConcurrentSessions = 256
	t.Setenv("TEST_REVOKE_FAIRNESS_KEY", strings.Repeat("q", 40))
	var typedCalls, ordinaryCalls atomic.Int32
	issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input map[string]any
		if json.NewDecoder(r.Body).Decode(&input) != nil || r.Header.Get("Authorization") != "Bearer "+strings.Repeat("q", 40) || input["operation"] != "revoke" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if input["cleanup_pending"] != nil {
			typedCalls.Add(1)
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		ordinaryCalls.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
	}))
	defer issuer.Close()
	s.CredentialClient = servicecredentials.Client{HTTP: issuer.Client()}
	cfg := servicecredentials.Config{Endpoint: issuer.URL, Protocol: agentcontract.Version, SecretEnv: "TEST_REVOKE_FAIRNESS_KEY", TokenFile: "~/.kord/run.token", AudienceEndpoint: issuer.URL, AudienceSecretEnv: "TEST_REVOKE_FAIRNESS_KEY", ScheduleCompletionIssuer: "fixture"}
	q := db.New(s.Pool)
	seed := func(typed bool) session.Acceptance {
		t.Helper()
		a, err := s.Admit(t.Context(), request())
		if err != nil {
			t.Fatal(err)
		}
		invocation := uuid.New()
		state := servicecredentials.State{Context: session.AccessContext{InvocationID: invocation}, Entries: map[string]servicecredentials.Entry{"kord": {Config: cfg, Grant: servicecredentials.Grant{CredentialID: uuid.NewString(), ScopeKey: "fixture"}}}}
		if typed {
			workspace := uuid.NewString()
			human := agentcontract.Principal{Namespace: "source", ID: "1", PrincipalID: "1"}
			signed := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: invocation, Agent: "agent", Author: human, Readers: []agentcontract.Principal{human}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "1", ChannelType: "telegram-private", Complete: true}, Delivery: agentcontract.Route{Connector: "telegram", Source: "owner", Chat: "1", Thread: "thread", Message: "message"}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, Text: "brief", ScheduledText: &agentcontract.ScheduledText{Schema: agentcontract.ScheduledFullTextSchema, WorkspaceID: workspace, ScheduleID: uuid.NewString(), OccurrenceID: invocation.String(), BriefSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte("brief")))}}
			if err := signed.Seal(strings.Repeat("w", 40)); err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(signed)
			if err != nil {
				t.Fatal(err)
			}
			state.Context.Assignment = new(json.RawMessage(encoded))
			state.ScheduleProof = &servicecredentials.ScheduleAdmissionProof{Version: 2, FullText: true, SessionID: a.SessionID, RunID: a.RunID, Connector: "telegram", Source: "owner", RequestSHA256: strings.Repeat("1", 64), Binding: servicecredentials.ScheduleBinding{Schema: "schedule-agent-binding.v2", KeyID: "fixture", WorkspaceID: workspace, InstanceID: uuid.NewString(), GenerationID: uuid.NewString(), PolicyAgent: signed.Agent, DeploymentID: uuid.NewString(), OperatorBindingID: uuid.NewString(), InvocationID: invocation.String(), AssignmentDigest: signed.Confirmation.Digest}}
		}
		token, err := s.sealCredentials(a.SessionID, a.RunID, state)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := json.Marshal(state.Context)
		if err != nil {
			t.Fatal(err)
		}
		if err := q.InsertServiceCredentials(t.Context(), db.InsertServiceCredentialsParams{RunID: a.RunID, InvocationID: invocation, AccessContext: raw, Scopes: json.RawMessage(`{}`), Ciphertext: *token}); err != nil {
			t.Fatal(err)
		}
		if err := s.Mutate(t.Context(), a.SessionID, false, func(tx pgx.Tx, _ *SessionRecord) error {
			run, err := GetRun(t.Context(), tx, a.SessionID, a.RunID)
			if err != nil {
				return err
			}
			run.Status = session.Completed
			return SaveRun(t.Context(), tx, &run)
		}); err != nil {
			t.Fatal(err)
		}
		return a
	}
	for range 105 {
		seed(true)
	}
	ordinary := seed(false)
	if err := s.RevokeTerminalCredentials(t.Context()); err == nil {
		t.Fatal("fixture did not exercise unreachable typed cleanup")
	}
	revoked, err := q.GetServiceCredentials(t.Context(), ordinary.RunID)
	if err != nil || revoked.RevokedAt == nil || ordinaryCalls.Load() != 1 || typedCalls.Load() == 0 {
		t.Fatalf("ordinary grant was not revoked in the first sweep, ordinary=%d typed=%d err=%v", ordinaryCalls.Load(), typedCalls.Load(), err)
	}
	remaining, err := q.PendingCredentialRevocations(t.Context(), true)
	if err != nil || len(remaining) == 0 {
		t.Fatalf("old failed rows did not give way to the next batch: %d, %v", len(remaining), err)
	}
	var deferred int
	if err := s.Pool.QueryRow(t.Context(), "SELECT count(*) FROM run_service_credentials WHERE revoked_at IS NULL AND revocation_retry_at > now()").Scan(&deferred); err != nil || deferred == 0 {
		t.Fatalf("failed attempts did not persist backoff: %d, %v", deferred, err)
	}
}
