//go:build integration

package httpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/schedulewire"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// The synthetic CI runner must provision the root-owned file described in
// docs/run-authority.md and set ORPHEUS_TEST_SCHEDULE_ANCHOR=1. Skipping this
// test is not evidence that the admission path works.
func TestScheduleAdmissionRealAnchorAndPostgres(t *testing.T) {
	if os.Getenv("ORPHEUS_TEST_SCHEDULE_ANCHOR") != "1" {
		t.Skip("requires synthetic CI root-owned operator anchor")
	}
	server, s := testServer(t)
	secret := strings.Repeat("w", 40)
	t.Setenv("SCHEDULE_TEST_OWNER", secret)
	t.Setenv("SCHEDULE_TEST_ISSUER", strings.Repeat("i", 40))
	mux := http.NewServeMux()
	witness := func(context.Context, agentcontract.Assignment) error { return nil }
	mux.Handle("/owner", agentcontract.ConnectorHandler(func() string { return secret }, witness, nil, witness))
	mux.HandleFunc("/issue", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: "55555555-5555-4555-8555-555555555555", AccessToken: "synthetic-token", ScopeKey: "fixed", ExpiresAt: time.Now().Add(280 * time.Second), RunExpiresAt: time.Now().Add(1000 * time.Second)})
	})
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	s.CredentialClient.HTTP = issuer.Client()
	cfg := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "SCHEDULE_TEST_ISSUER", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"telegram/bot": {Endpoint: issuer.URL + "/owner", SecretEnv: "SCHEDULE_TEST_OWNER"}}}
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "Kord", Description: "Synthetic", Provider: &cfg}}
	s.RunAuthority = &store.RunAuthorityConfig{AgentProfiles: map[string]string{"mark": "default"}}
	actor := agentcontract.Principal{Namespace: "telegram:dm", ID: "10", PrincipalID: "21"}
	a := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: "mark", Author: actor, Readers: []agentcontract.Principal{actor}, Delivery: agentcontract.Route{Connector: "telegram", Source: "bot", Chat: "10", Thread: uuid.NewString(), Message: "100"}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "10", ChannelType: "telegram-private", Complete: true}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}, Text: "synthetic"}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	assignment, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	rawAssignment := json.RawMessage(assignment)
	b := servicecredentials.ScheduleBinding{Schema: "schedule-agent-binding.v2", WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstanceID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GenerationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PolicyAgent: "mark", DeploymentID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", OperatorBindingID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", InvocationID: a.InvocationID.String(), AssignmentDigest: a.Confirmation.Digest}
	body := map[string]any{"configuration": map[string]any{"agent": map[string]string{"profile": "default"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "limits": map[string]int{"run_timeout_seconds": 1200}}, "messages": []map[string]string{{"text": "synthetic"}}, "access_context": session.AccessContext{Assignment: &rawAssignment, InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}, "schedule_agent_binding": b}
	encoded, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()
	mk := func(data []byte, id string) *http.Request {
		r, e := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/api/v1/sessions", bytes.NewReader(data))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer key")
		r.Header.Set("Idempotency-Key", id)
		return r
	}
	original := mk(encoded, key)
	if err := agentcontract.SignAssignmentRequest(original, secret); err != nil {
		t.Fatal(err)
	}
	send := func(r *http.Request, want int) []byte {
		resp, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != want {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		return out
	}
	unsigned := mk(encoded, key)
	send(unsigned, 403)
	changed := mk(bytes.Replace(encoded, []byte(b.GenerationID), []byte("11111111-1111-4111-8111-111111111111"), 1), key)
	changed.Header.Set(agentcontract.AssignmentRequestHeader, original.Header.Get(agentcontract.AssignmentRequestHeader))
	send(changed, 403)
	altered := mk(bytes.Replace(encoded, []byte(b.GenerationID), []byte("11111111-1111-4111-8111-111111111111"), 1), uuid.NewString())
	if err := agentcontract.SignAssignmentRequest(altered, secret); err != nil {
		t.Fatal(err)
	}
	send(altered, 403)
	out := send(original, 202)
	var accepted session.Acceptance
	if err := json.Unmarshal(out, &accepted); err != nil {
		t.Fatal(err)
	}
	replay := mk(encoded, key)
	if err := agentcontract.SignAssignmentRequest(replay, secret); err != nil {
		t.Fatal(err)
	}
	var repeated session.Acceptance
	if err := json.Unmarshal(send(replay, 202), &repeated); err != nil || repeated != accepted {
		t.Fatal("replay did not recover accepted run")
	}
	state, err := s.ServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID)
	if err != nil || state.ScheduleProof == nil {
		t.Fatalf("proof not persisted: %v", err)
	}
	if state.ScheduleProof.Binding != b || state.ScheduleProof.SessionID != accepted.SessionID || state.ScheduleProof.RunID != accepted.RunID {
		t.Fatal("wrong proof")
	}
	if err := s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, e := store.GetRun(t.Context(), tx, accepted.SessionID, accepted.RunID)
		if e != nil {
			return e
		}
		run.Status = session.Running
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	var challenge [32]byte
	challenge[0] = 1
	req := store.LocalScheduleSnapshotRequest{RequestID: uuid.New(), Challenge: challenge, Purpose: store.LocalScheduleAssignmentSnapshotPurpose, InvocationID: a.InvocationID, CredentialID: "55555555-5555-4555-8555-555555555555", Credential: "synthetic-token", AssignmentDigest: a.Confirmation.Digest}
	snapshot, err := s.SnapshotLocalScheduleAssignment(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if snapshot.OperatorBinding != b || snapshot.Delivery.Actor != snapshot.Policy.Actor {
		t.Fatal("incorrect snapshot")
	}
	wire, err := schedulewire.FromLocalSnapshotV2(snapshot)
	if err != nil {
		t.Fatal(err)
	}
	encodedWire, err := schedulewire.EncodeV2(wire)
	if err != nil {
		t.Fatal(err)
	}
	decodedWire, err := schedulewire.DecodeV2(encodedWire)
	if err != nil || decodedWire.OperatorBinding.WorkspaceID != b.WorkspaceID || decodedWire.OperatorBinding.GenerationID != b.GenerationID {
		t.Fatal("wire lost operator binding")
	}
	req.Credential = "wrong"
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("wrong bearer accepted")
	}
	req.Credential = "synthetic-token"
	if err := db.New(s.Pool).MarkCredentialsRevoked(t.Context(), accepted.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("revoked grant accepted")
	}
	// A private delivery has a separate group policy actor and audience.
	a.InvocationID = uuid.New()
	a.Delivery.Thread = uuid.NewString()
	groupActor := actor
	groupActor.Namespace = "telegram:team"
	a.PrivateGroup = &agentcontract.PrivateGroup{Author: groupActor, Readers: []agentcontract.Principal{groupActor}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelID: "-70", ChannelType: "telegram-managed", Complete: true}, UpdateID: 88}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	privateRaw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	rawAssignment = json.RawMessage(privateRaw)
	b.InvocationID = a.InvocationID.String()
	b.AssignmentDigest = a.Confirmation.Digest
	body["access_context"] = session.AccessContext{Assignment: &rawAssignment, InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
	body["schedule_agent_binding"] = b
	body["external_key"] = a.Delivery.Thread
	body["allow_multiple_runs"] = false
	encoded, err = json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	privateRequest := mk(encoded, uuid.NewString())
	if err := agentcontract.SignAssignmentRequest(privateRequest, secret); err != nil {
		t.Fatal(err)
	}
	var privateAccepted session.Acceptance
	if err := json.Unmarshal(send(privateRequest, 202), &privateAccepted); err != nil {
		t.Fatal(err)
	}
	if err := s.Mutate(t.Context(), privateAccepted.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, e := store.GetRun(t.Context(), tx, privateAccepted.SessionID, privateAccepted.RunID)
		if e != nil {
			return e
		}
		run.Status = session.Running
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	req.InvocationID = a.InvocationID
	req.AssignmentDigest = a.Confirmation.Digest
	privateSnapshot, err := s.SnapshotLocalScheduleAssignment(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if privateSnapshot.Kind != "private_group" || privateSnapshot.Delivery.Audience.ChannelID != "10" || privateSnapshot.Policy.Audience.ChannelID != "-70" || privateSnapshot.Delivery.Actor.Namespace == privateSnapshot.Policy.Actor.Namespace {
		t.Fatal("policy and delivery conflated")
	}
}
