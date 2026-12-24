//go:build linux && integration && schedulefixture && authorityfixture

package httpserver

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls"
	"github.com/orpheus-agents/orpheus/internal/runauthoritytls/testfixture"
	"github.com/orpheus-agents/orpheus/internal/schedulewire"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// The synthetic CI runner must provision the root-owned file described in
// docs/run-authority.md and set ORPHEUS_TEST_SCHEDULE_ANCHOR=1. Skipping this
// test is not evidence that the admission path works. The ordinary and private
// entries use key IDs schedule-test-ordinary and schedule-test-private.
// Four ORPHEUS_TEST_SCHEDULE_*_KEY_FILE variables designate protected raw files
// containing 40 repetitions of s, p, w, and r for purpose, private, bearer, rotation.
func TestScheduleAdmissionRealAnchorAndPostgres(t *testing.T) {
	if os.Getenv("ORPHEUS_TEST_SCHEDULE_ANCHOR") != "1" {
		t.Fatal("required synthetic CI root-owned operator anchor is missing")
	}
	server, s := testServer(t)
	secret := strings.Repeat("w", 40)
	t.Setenv("SCHEDULE_TEST_OWNER", secret)
	scheduleSecret := strings.Repeat("s", 40)
	privateSecret := strings.Repeat("p", 40)
	purposeFile, privateFile := os.Getenv("ORPHEUS_TEST_SCHEDULE_KEY_FILE"), os.Getenv("ORPHEUS_TEST_SCHEDULE_PRIVATE_KEY_FILE")
	bearerFile, rotatedFile := os.Getenv("ORPHEUS_TEST_SCHEDULE_BEARER_KEY_FILE"), os.Getenv("ORPHEUS_TEST_SCHEDULE_ROTATED_KEY_FILE")
	if purposeFile == "" || privateFile == "" || bearerFile == "" || rotatedFile == "" {
		t.Fatal("synthetic CI must provision four protected purpose key files")
	}
	t.Setenv("SCHEDULE_TEST_ISSUER", strings.Repeat("i", 40))
	mux := http.NewServeMux()
	witness := func(context.Context, agentcontract.Assignment) error { return nil }
	mux.Handle("/owner", agentcontract.ConnectorHandler(func() string { return secret }, witness, nil, witness))
	fullScope := agentcontract.OccurrenceWitnessConfig{Source: "bot", WorkspaceID: "12121212-1212-4121-8121-121212121212", KeyID: "fulltext-witness", Key: [32]byte([]byte(strings.Repeat("q", 32)))}
	mux.Handle("/internal/audience/confirm", agentcontract.ConnectorHandlerWithScheduledText(func() string { return secret }, witness, nil, witness,
		func(context.Context, agentcontract.OccurrenceWitnessProof) (agentcontract.OccurrenceWitnessConfig, error) {
			return fullScope, nil
		},
		func(_ context.Context, _ agentcontract.OccurrenceWitnessConfig, a agentcontract.Assignment) error {
			if a.ScheduledText == nil || a.ScheduledText.WorkspaceID != fullScope.WorkspaceID {
				return fmt.Errorf("unexpected fixture scope")
			}
			return nil
		}))
	const genericAgent = "Проект α"
	genericProfile := strings.Repeat("α", 65)
	genericAudienceInstance := strings.Repeat("α", 128)
	const genericToken = "independently-issued-generic-fixture-token"
	const genericCredentialID = "abababab-abab-4aba-8aba-abababababab"
	completedRevokes := make(chan servicecredentials.ScheduleCompletion, 3)
	pendingRevokes := make(chan servicecredentials.ScheduleCleanupPending, 3)
	var lifecycleIDs sync.Map

	var scheduledCleanup atomic.Bool
	var adverseScheduledRevokes atomic.Int32
	var dropTypedPending, keepTypedPending atomic.Bool
	issuedGeneric := make(chan map[string]any, 1)
	var issueCalls atomic.Int32
	mux.HandleFunc("/issue", func(w http.ResponseWriter, r *http.Request) {
		var issue map[string]any
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("i", 40) || json.NewDecoder(r.Body).Decode(&issue) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if issue["operation"] == "revoke" {
			ack := map[string]any{"revoked": true}
			if metadata, ok := issue["cleanup_pending"]; ok {
				var pending servicecredentials.ScheduleCleanupPending
				b, err := json.Marshal(metadata)
				if err != nil || json.Unmarshal(b, &pending) != nil || pending.Schema != "schedule-cleanup-pending.v1" || pending.CredentialID != issue["credential_id"] || pending.InvocationID != issue["invocation_id"] || pending.Source != "bot" || pending.IntentSHA256 == "" {
					w.WriteHeader(403)
					return
				}
				if _, present := issue["completion"]; present {
					w.WriteHeader(403)
					return
				}
				existing, found := lifecycleIDs.LoadOrStore(pending.InvocationID, issue["request_id"])
				if found && existing != issue["request_id"] {
					w.WriteHeader(403)
					return
				}
				if !found {
					pendingRevokes <- pending
				}
				if dropTypedPending.CompareAndSwap(true, false) {
					// Simulate a committed pending update with no usable HTTP ACK.
					conn, _, err := http.NewResponseController(w).Hijack()
					if err != nil {
						w.WriteHeader(503)
					} else {
						_ = conn.Close()
					}
					return
				}
				ack["cleanup"] = "pending"
			} else if metadata, ok := issue["completion"]; ok {
				var comp servicecredentials.ScheduleCompletion
				b, err := json.Marshal(metadata)
				if err != nil || json.Unmarshal(b, &comp) != nil || comp.CredentialID != issue["credential_id"] || comp.InvocationID != issue["invocation_id"] {
					w.WriteHeader(403)
					return
				}
				if pendingID, ok := lifecycleIDs.Load(comp.InvocationID); !ok || pendingID != issue["request_id"] || comp.Source != "bot" || comp.IntentSHA256 == "" {
					w.WriteHeader(403)
					return
				}
				if keepTypedPending.CompareAndSwap(true, false) {
					ack["cleanup"] = "pending"
					_ = json.NewEncoder(w).Encode(ack)
					return
				}
				completedRevokes <- comp
				ack["cleanup"] = "confirmed"
			} else if scheduledCleanup.Load() {
				adverseScheduledRevokes.Add(1)
			}

			_ = json.NewEncoder(w).Encode(ack)
			return
		}
		issueCalls.Add(1)
		credential, token := "55555555-5555-4555-8555-555555555555", "synthetic-token"
		if _, present := issue["schedule_retention"]; present {
			credential, token = genericCredentialID, genericToken
			select {
			case issuedGeneric <- issue:
			default:
				w.WriteHeader(http.StatusConflict)
				return
			}
		}
		grant := servicecredentials.Grant{CredentialID: credential, AccessToken: token, ScopeKey: "fixed", ExpiresAt: time.Now().Add(280 * time.Second), RunExpiresAt: time.Now().Add(1000 * time.Second)}
		if issue["continuous_run"] == true {
			grant.ContinuousRun = true
			grant.RunExpiresAt = grant.ExpiresAt.Add(900 * time.Second)
		}
		_ = json.NewEncoder(w).Encode(grant)
	})
	t.Setenv("SCHEDULE_TEST_GOOGLE_ISSUER", strings.Repeat("q", 40))
	var independentIssues, independentRevokes atomic.Int32
	mux.HandleFunc("/google", func(w http.ResponseWriter, r *http.Request) {
		var issue map[string]any
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("q", 40) || json.NewDecoder(r.Body).Decode(&issue) != nil || issue["service"] != "google" {
			w.WriteHeader(403)
			return
		}
		if issue["operation"] == "revoke" {
			independentRevokes.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
			return
		}
		if issue["operation"] != "issue_assignment" {
			w.WriteHeader(403)
			return
		}
		if _, present := issue["retain_assignment"]; present {
			w.WriteHeader(403)
			return
		}
		if _, present := issue["schedule_retention"]; present {
			w.WriteHeader(403)
			return
		}
		independentIssues.Add(1)
		_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: uuid.NewString(), AccessToken: "independent-ordinary-provider-token", ScopeKey: "independent scope", ExpiresAt: time.Now().Add(4 * time.Minute), RunExpiresAt: time.Now().Add(15 * time.Minute)})
	})
	issuer := httptest.NewTLSServer(mux)
	defer issuer.Close()
	s.CredentialClient.HTTP = issuer.Client()
	cfg := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: issuer.URL + "/issue", SecretEnv: "SCHEDULE_TEST_ISSUER", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"telegram/bot": {Endpoint: issuer.URL + "/owner", SecretEnv: "SCHEDULE_TEST_OWNER"}}}
	s.Profiles.Services = map[string]config.Service{"kord": {Name: "Kord", Description: "Synthetic", Provider: &cfg}}
	modelOnly := s.Profiles.Profiles["default"]
	modelOnly.Model = new("alternate-model")
	s.Profiles.Profiles["default--alternate"] = modelOnly
	s.Profiles.Profiles["foreign-runtime"] = modelOnly
	s.Profiles.Profiles[genericProfile] = s.Profiles.Profiles["default"]
	anchorPath, gid := os.Getenv("ORPHEUS_TEST_SCHEDULE_ANCHOR_FILE"), os.Getenv("ORPHEUS_TEST_SCHEDULE_GID")
	ordinaryGID, privateGID := os.Getenv("ORPHEUS_TEST_SCHEDULE_KEY_GID"), os.Getenv("ORPHEUS_TEST_SCHEDULE_PRIVATE_KEY_GID")
	mmAnchor := os.Getenv("ORPHEUS_TEST_SCHEDULE_MM_ANCHOR_FILE")
	verifier := func(path, ordinary string) *servicecredentials.ScheduleVerifier {
		t.Helper()
		files := map[string]servicecredentials.ScheduleKeyLocation{"schedule-test-ordinary": {Path: ordinary, SignerGID: ordinaryGID}, "schedule-test-private": {Path: privateFile, SignerGID: privateGID}}
		key, ok := servicecredentials.ReadScheduleKeyFile(ordinary, ordinaryGID)
		if !ok {
			t.Fatal("protected key unreadable")
		}
		anchor, err := servicecredentials.ReadScheduleAnchorInventory(path, gid)
		if err != nil {
			t.Fatal(err)
		}
		profiles := map[string]string{"mark": "default"}
		approved := map[string][32]byte{ordinary: servicecredentials.ScheduleSecretFingerprint(key), privateFile: servicecredentials.ScheduleSecretFingerprint(privateSecret)}
		if path == os.Getenv("ORPHEUS_TEST_SCHEDULE_MIXED_ANCHOR_FILE") || path == mmAnchor {
			file, group := os.Getenv("ORPHEUS_TEST_SCHEDULE_UNICODE_KEY_FILE"), os.Getenv("ORPHEUS_TEST_SCHEDULE_UNICODE_KEY_GID")
			value, ok := servicecredentials.ReadScheduleKeyFile(file, group)
			if !ok || value != strings.Repeat("g", 40) {
				t.Fatal("generic protected key unavailable")
			}
			if path == mmAnchor {
				files = map[string]servicecredentials.ScheduleKeyLocation{}
				profiles["mark"] = genericProfile
			} else {
				profiles[genericAgent] = genericProfile
			}
			files["schedule-test-unicode"] = servicecredentials.ScheduleKeyLocation{Path: file, SignerGID: group, AllowFullText: true}
			approved[file] = servicecredentials.ScheduleSecretFingerprint(value)
		}
		v, err := servicecredentials.NewScheduleVerifier(anchor, files, profiles, approved)
		if err != nil || !v.Ready() {
			t.Fatalf("protected anchor not ready: %v", err)
		}
		return v
	}
	originalVerifier := verifier(anchorPath, purposeFile)
	s.Schedule = originalVerifier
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
	b := servicecredentials.ScheduleBinding{Schema: "schedule-agent-binding.v2", KeyID: "schedule-test-ordinary", WorkspaceID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", InstanceID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", GenerationID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", PolicyAgent: "mark", DeploymentID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", OperatorBindingID: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", InvocationID: a.InvocationID.String(), AssignmentDigest: a.Confirmation.Digest}
	body := map[string]any{"allow_multiple_runs": true, "configuration": map[string]any{"agent": map[string]string{"profile": "default"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "limits": map[string]int{"run_timeout_seconds": 1200}}, "messages": []map[string]string{{"text": "synthetic"}}, "access_context": session.AccessContext{Assignment: &rawAssignment, InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}, "schedule_agent_binding": b}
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
	if err := agentcontract.SignScheduleRequest(original, scheduleSecret); err != nil {
		t.Fatal(err)
	}
	send := func(r *http.Request, want int) []byte {
		resp, e := server.Client().Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = resp.Body.Close() }()
		out, e := io.ReadAll(resp.Body)
		if e != nil {
			t.Fatal(e)
		}
		if resp.StatusCode != want {
			t.Fatalf("status %d: %s", resp.StatusCode, out)
		}
		return out
	}
	// Both signatures cover the same bytes. An approved hook change is a
	// continuation, never an invitation to start a second sandbox.
	{
		oldBefore, oldAfter := "#!/bin/sh\n# prepare\n", "#!/bin/sh\n# collect\n"
		newBefore, newAfter := "#!/bin/sh\n# prepare v2\n", "#!/bin/sh\n# collect v2\n"
		hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
		change := session.FileScripts{ExpectedBeforeRunSHA256: hash(oldBefore), ExpectedAfterRunSHA256: hash(oldAfter), BeforeRun: newBefore, AfterRun: newAfter}
		reverse := session.FileScripts{ExpectedBeforeRunSHA256: hash(newBefore), ExpectedAfterRunSHA256: hash(newAfter), BeforeRun: oldBefore, AfterRun: oldAfter}
		approve := func(c session.FileScripts) config.FileScriptUpdate {
			return config.FileScriptUpdate{Connector: "telegram", PreviousBeforeRunSHA256: c.ExpectedBeforeRunSHA256, PreviousAfterRunSHA256: c.ExpectedAfterRunSHA256, BeforeRunSHA256: hash(c.BeforeRun), AfterRunSHA256: hash(c.AfterRun)}
		}
		s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{approve(change)}
		task := a
		task.Delivery.Thread = uuid.NewString()
		request := func(sid uuid.UUID, scripts *session.FileScripts) func() *http.Request {
			task.InvocationID = uuid.New()
			task.Delivery.Message = fmt.Sprint(issueCalls.Load() + 1000)
			if err := task.Seal(secret); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(task)
			if err != nil {
				t.Fatal(err)
			}
			access := body["access_context"].(session.AccessContext)
			access.InvocationID, access.Assignment = task.InvocationID, new(json.RawMessage(raw))
			binding := b
			binding.InvocationID, binding.AssignmentDigest = task.InvocationID.String(), task.Confirmation.Digest
			wire := map[string]any{"messages": body["messages"], "access_context": access, "schedule_agent_binding": binding}
			if sid == uuid.Nil {
				cfg := maps.Clone(body["configuration"].(map[string]any))
				cfg["hooks"] = session.HooksInput{BeforeRun: &oldBefore, AfterRun: &oldAfter}
				wire["allow_multiple_runs"], wire["configuration"] = true, cfg
				wire["namespace"], wire["external_key"] = "telegram/test", task.Delivery.Thread
			}
			if scripts != nil {
				wire["file_scripts"] = scripts
			}
			data, err := json.Marshal(wire)
			if err != nil {
				t.Fatal(err)
			}
			id := uuid.NewString()
			return func() *http.Request {
				r := mk(data, id)
				if sid != uuid.Nil {
					r.URL.Path += "/" + sid.String() + "/runs"
				}
				if err := agentcontract.SignAssignmentRequest(r, secret); err != nil {
					t.Fatal(err)
				}
				if err := agentcontract.SignScheduleRequest(r, scheduleSecret); err != nil {
					t.Fatal(err)
				}
				return r
			}
		}
		start := func(sid uuid.UUID, scripts *session.FileScripts) session.Acceptance {
			r := request(sid, scripts)
			before := issueCalls.Load()
			accepted := decodeHTTP[session.Acceptance](t, send(r(), 202))
			if replay := decodeHTTP[session.Acceptance](t, send(r(), 202)); replay != accepted || issueCalls.Load() != before+1 || sid != uuid.Nil && accepted.SessionID != sid {
				t.Fatal("lost response repeated admission")
			}
			return accepted
		}
		first := start(uuid.Nil, nil)
		sid := first.SessionID
		original, err := db.New(s.Pool).GetServiceCredentials(t.Context(), first.RunID)
		if err != nil {
			t.Fatal(err)
		}
		finishFileRun(t, s, first)
		bad := change
		bad.AfterRun += "# edited"
		send(request(sid, &bad)(), 403)
		unsignedChange := request(sid, &change)()
		unsignedChange.Header.Del(agentcontract.ScheduleRequestHeader)
		send(unsignedChange, 403)
		next := start(sid, &change)
		saved, err := s.ServiceCredentials(t.Context(), sid, next.RunID)
		if err != nil || !saved.RetainedAssignment || saved.ScheduleProof == nil || saved.Context.InvocationID != task.InvocationID || saved.ScheduleProof.Binding.AssignmentDigest != task.Confirmation.Digest {
			t.Fatal("lost signed assignment")
		}
		if err := s.Mutate(t.Context(), sid, false, func(tx pgx.Tx, rec *store.SessionRecord) error {
			run, err := store.GetRun(t.Context(), tx, sid, next.RunID)
			if err != nil {
				return err
			}
			run.Status = session.Running
			return store.PublishRun(t.Context(), tx, rec, &run)
		}); err != nil {
			t.Fatal(err)
		}
		probe := store.LocalScheduleSnapshotRequest{RequestID: uuid.New(), Challenge: [32]byte{1}, Purpose: store.LocalScheduleAssignmentSnapshotPurpose, InvocationID: task.InvocationID, CredentialID: saved.Entries["kord"].Grant.CredentialID, AssignmentDigest: task.Confirmation.Digest}
		probe.CredentialProof = fixtureCredentialProof(probe, saved.Entries["kord"].Grant.AccessToken)
		snapshot, err := s.SnapshotLocalScheduleAssignment(t.Context(), probe)
		if err != nil || !snapshot.LocalRetained || snapshot.OperatorBinding != saved.ScheduleProof.Binding || snapshot.Delivery.Actor != (store.ScheduleSubject{Namespace: actor.Namespace, ID: actor.ID, PrincipalID: actor.PrincipalID}) {
			t.Fatal("lost enrolled owner or assignment", err)
		}
		// The script transition must not mask changes to any other setting.
		setMulti := func(enabled bool) {
			if _, err := s.Pool.Exec(t.Context(), "UPDATE sessions SET allow_multiple_runs=$2 WHERE id=$1", sid, enabled); err != nil {
				t.Fatal(err)
			}
		}
		setMulti(false)
		if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), probe); err == nil {
			t.Fatal("changed session configuration accepted")
		}
		setMulti(true)
		finishFileRun(t, s, next)
		// A direct restoration of the *valid first pair* must still fail
		// against the latest receipt, before issuing another grant.
		write := func(before, after string) {
			if err := db.New(s.Pool).RefreshSessionFileScripts(t.Context(), db.RefreshSessionFileScriptsParams{ID: sid, BeforeRun: before, AfterRun: after}); err != nil {
				t.Fatal(err)
			}
		}
		before := issueCalls.Load()
		write(oldBefore, oldAfter)
		send(request(sid, nil)(), 409)
		if issueCalls.Load() != before {
			t.Fatal("unconfirmed rollback reached issuer")
		}
		write(newBefore, newAfter)
		finishFileRun(t, s, start(sid, nil))
		send(request(sid, &reverse)(), 403)
		s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{approve(reverse)}
		// Fail the last write. Neither the restored pair nor a run may commit.
		if _, err := s.Pool.Exec(t.Context(), "ALTER TABLE idempotency_keys ADD CONSTRAINT fixture_failure CHECK (operation <> 'run') NOT VALID"); err != nil {
			t.Fatal(err)
		}
		send(request(sid, &reverse)(), 503)
		if _, err := s.Pool.Exec(t.Context(), "ALTER TABLE idempotency_keys DROP CONSTRAINT fixture_failure"); err != nil {
			t.Fatal(err)
		}
		checkPair := func(before, after string, wantRuns int) {
			t.Helper()
			current, err := store.GetSession(t.Context(), s.Pool, sid, false)
			if err != nil {
				t.Fatal(err)
			}
			h := current.Configuration.Public.Hooks
			if h.BeforeRun == nil || h.AfterRun == nil || *h.BeforeRun != before || *h.AfterRun != after || current.NextRunNumber != wantRuns+1 {
				t.Fatal("unexpected programs or extra run")
			}
		}
		checkPair(newBefore, newAfter, 3)
		finishFileRun(t, s, start(sid, &reverse))
		s.Profiles.FileScriptUpdates = nil
		checkPair(oldBefore, oldAfter, 4)
		unchanged, err := db.New(s.Pool).GetServiceCredentials(t.Context(), first.RunID)
		if err != nil || unchanged.Ciphertext != original.Ciphertext {
			t.Fatal("first sealed assignment was rewritten")
		}
	}

	unsigned := mk(encoded, key)
	send(unsigned, 403)
	bearerSigned := mk(encoded, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(bearerSigned, secret); err != nil {
		t.Fatal(err)
	}
	send(bearerSigned, 403)
	// Other tenant/route purpose keys cannot prove this binding.
	foreignKey := mk(encoded, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(foreignKey, privateSecret); err != nil {
		t.Fatal(err)
	}
	send(foreignKey, 403)
	if raw, ok := servicecredentials.ReadScheduleKeyFile(bearerFile, ordinaryGID); !ok || raw != secret {
		t.Fatal("protected bearer-collision fixture unavailable")
	}
	duplicate := mk(encoded, key)
	duplicate.Header[agentcontract.ScheduleRequestHeader] = []string{"first", "second"}
	send(duplicate, 400)
	duplicate = mk(encoded, key)
	duplicate.Header.Add("Idempotency-Key", key)
	send(duplicate, 400)
	duplicateBody := mk(append(bytes.Clone(encoded[:len(encoded)-1]), []byte(`,"schedule_agent_binding":null}`)...), key)
	send(duplicateBody, 400)
	wrongId := mk(encoded, uuid.NewString())
	wrongId.Header.Set(agentcontract.ScheduleRequestHeader, original.Header.Get(agentcontract.ScheduleRequestHeader))
	send(wrongId, 403)
	changed := mk(bytes.Replace(encoded, []byte(b.GenerationID), []byte("11111111-1111-4111-8111-111111111111"), 1), key)
	changed.Header.Set(agentcontract.ScheduleRequestHeader, original.Header.Get(agentcontract.ScheduleRequestHeader))
	send(changed, 403)
	altered := mk(bytes.Replace(encoded, []byte(b.GenerationID), []byte("11111111-1111-4111-8111-111111111111"), 1), uuid.NewString())
	if err := agentcontract.SignScheduleRequest(altered, scheduleSecret); err != nil {
		t.Fatal(err)
	}
	send(altered, 403)
	foreign := mk(bytes.Replace(encoded, []byte(b.WorkspaceID), []byte("11111111-1111-4111-8111-111111111111"), 1), uuid.NewString())
	if err := agentcontract.SignScheduleRequest(foreign, scheduleSecret); err != nil {
		t.Fatal(err)
	}
	send(foreign, 403)
	out := send(original, 202)
	var accepted session.Acceptance
	if err := json.Unmarshal(out, &accepted); err != nil {
		t.Fatal(err)
	}
	replay := mk(encoded, key)
	if err := agentcontract.SignScheduleRequest(replay, scheduleSecret); err != nil {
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
	if state.RetainedAssignment || state.ScheduleProof.Version != 2 || state.ScheduleProof.Binding != b || state.ScheduleProof.SessionID != accepted.SessionID || state.ScheduleProof.RunID != accepted.RunID {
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
	req := store.LocalScheduleSnapshotRequest{RequestID: uuid.New(), Challenge: challenge, Purpose: store.LocalScheduleAssignmentSnapshotPurpose, InvocationID: a.InvocationID, CredentialID: "55555555-5555-4555-8555-555555555555", AssignmentDigest: a.Confirmation.Digest}
	req.CredentialProof = fixtureCredentialProof(req, "synthetic-token")
	snapshot, err := s.SnapshotLocalScheduleAssignment(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	s.Schedule = nil
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("missing verifier accepted")
	}
	s.Schedule = verifier(anchorPath, rotatedFile)
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("rotated key accepted old proof")
	}
	rotatedReplay := mk(encoded, key)
	if err := agentcontract.SignScheduleRequest(rotatedReplay, scheduleSecret); err != nil {
		t.Fatal(err)
	}
	send(rotatedReplay, 403)
	s.Schedule = originalVerifier
	_, foreignStore := testServer(t)
	foreignStore.Schedule = originalVerifier
	path := os.Getenv("ORPHEUS_TEST_VALIDATED_AUTHORITY_SOCKET")
	if !filepath.IsAbs(path) || os.Geteuid() == 0 {
		t.Fatal("mandatory signed fixture requires validated inherited descriptors and non-root Core")
	}
	fixtureAuthority(t, 3, path, "signed", s, testAuthorityRequestKey, testAuthorityResponseKey)
	fixtureAuthority(t, 4, filepath.Join(filepath.Dir(path), "foreign.sock"), "foreign", foreignStore, [32]byte{7}, [32]byte{8})
	file := os.NewFile(5, "signed-fixture-ipc")
	conn, err := net.FileConn(file)
	_ = file.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	local := &http.Client{Transport: fixtureProviderBridge{conn: conn, reader: bufio.NewReader(conn)}, Timeout: 5 * time.Second}
	exchange := func(tenant string, signing [32]byte, probe store.LocalScheduleSnapshotRequest, status int) schedulewire.SnapshotV2 {
		t.Helper()
		body, err := json.Marshal(map[string]string{
			"request_id": probe.RequestID.String(), "challenge": hex.EncodeToString(probe.Challenge[:]), "purpose": probe.Purpose,
			"invocation_id": probe.InvocationID.String(), "credential_id": probe.CredentialID, "credential_proof": hex.EncodeToString(probe.CredentialProof[:]), "assignment_digest": probe.AssignmentDigest,
		})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://"+testfixture.ServerFiles(filepath.Dir(path), tenant).ServerName+runAuthorityPath, bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		signAuthorityRequest(r, signing, body)
		resp, err := local.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != status {
			t.Fatalf("authority got %d want %d (read: %v)", resp.StatusCode, status, err)
		}
		mac := resp.Header.Get(runAuthorityResponseMAC)
		if status != http.StatusOK {
			if mac != "" || len(raw) != 0 {
				t.Fatal("error leaked proof/details")
			}
			return schedulewire.SnapshotV2{}
		}
		expected := runAuthorityMAC(testAuthorityResponseKey, "orpheus.run-authority.response.v1\n", raw)
		decodedMAC, err := hex.DecodeString(mac)
		if err != nil || !hmac.Equal(decodedMAC, expected) || bytes.Contains(raw, []byte(hex.EncodeToString(probe.CredentialProof[:]))) || bytes.Contains(raw, []byte("synthetic-token")) {
			t.Fatal("missing authentication or credential leak")
		}
		wire, err := schedulewire.DecodeV2(raw)
		if err != nil || wire.RequestID != probe.RequestID.String() || wire.Challenge != hex.EncodeToString(probe.Challenge[:]) || wire.InvocationID != probe.InvocationID.String() || wire.CredentialID != probe.CredentialID || wire.AssignmentDigest != probe.AssignmentDigest {
			t.Fatal("mismatched invocation assertion")
		}
		return wire
	}
	resolve := func(tenant string, signing [32]byte, probe store.LocalScheduleSnapshotRequest, status int, token ...string) schedulewire.SnapshotV2 {
		t.Helper()
		value := "synthetic-token"
		if len(token) != 0 {
			value = token[0]
		}
		probe.RequestID = uuid.New()
		_, _ = rand.Read(probe.Challenge[:])
		probe.CredentialProof = fixtureCredentialProof(probe, value)
		return exchange(tenant, signing, probe, status)
	}
	got := resolve("signed", testAuthorityRequestKey, req, http.StatusOK)
	staleProof := req
	staleProof.Challenge[0] ^= 0x80
	exchange("signed", testAuthorityRequestKey, staleProof, http.StatusForbidden)
	staleProof = req
	staleProof.RequestID = uuid.New()
	exchange("signed", testAuthorityRequestKey, staleProof, http.StatusForbidden)
	wantRoute := schedulewire.DeliveryRoute{Connector: a.Delivery.Connector, Source: a.Delivery.Source, Chat: a.Delivery.Chat, Thread: a.Delivery.Thread}
	if got.OperatorBinding.WorkspaceID != b.WorkspaceID || got.Delivery.Actor.ID != a.Author.ID || got.DeliveryRoute != wantRoute {
		t.Fatal("authenticated authority differs from signed receipt")
	}
	forgedState := state
	forgedProof := *state.ScheduleProof
	forgedProof.Binding.WorkspaceID = "11111111-1111-4111-8111-111111111111"
	forgedState.ScheduleProof = &forgedProof
	if err := s.SaveServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID, forgedState); err != nil {
		t.Fatal(err)
	}
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden)
	if err := s.SaveServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID, state); err != nil {
		t.Fatal(err)
	}
	resolve("signed", [32]byte{7}, req, http.StatusUnauthorized)
	resolve("foreign", [32]byte{7}, req, http.StatusForbidden)
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden, "borrowed-token")
	mismatch := req
	mismatch.AssignmentDigest = strings.Repeat("a", 64)
	resolve("signed", testAuthorityRequestKey, mismatch, http.StatusForbidden)
	public, header, publicBody := requestHTTP(t, server, http.MethodPost, runAuthorityPath, testAuthorityBody, "key", "")
	if public != http.StatusNotFound || header.Get(runAuthorityResponseMAC) != "" || bytes.Contains(publicBody, []byte(wantRoute.Thread)) || bytes.Contains(publicBody, []byte(`"delivery_route"`)) {
		t.Fatalf("public API exposed authority: %d", public)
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
	req.CredentialProof = fixtureCredentialProof(req, "wrong")
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("wrong bearer accepted")
	}
	req.CredentialProof = fixtureCredentialProof(req, "synthetic-token")
	if err := db.New(s.Pool).MarkCredentialsRevoked(t.Context(), accepted.RunID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
		t.Fatal("revoked grant accepted")
	}
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden)
	// An ordinary run admitted with no proof remains usable, but its unsigned
	// CreateSession configuration cannot acquire schedule authority later.
	a.InvocationID = uuid.New()
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	encodedAssignment, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	legacyAccess := session.AccessContext{Assignment: new(json.RawMessage(encodedAssignment)), InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
	legacyBody := map[string]any{"allow_multiple_runs": true, "configuration": map[string]any{"agent": map[string]string{"profile": "default", "instructions": "not signed by schedule authority"}, "sandbox": map[string]any{"template": "codex", "services": []string{"kord"}}, "limits": map[string]int{"run_timeout_seconds": 1200}}, "messages": body["messages"], "access_context": legacyAccess}
	legacyRaw, err := json.Marshal(legacyBody)
	if err != nil {
		t.Fatal(err)
	}
	s.Schedule = nil
	var legacy session.Acceptance
	if err := json.Unmarshal(send(mk(legacyRaw, uuid.NewString()), 202), &legacy); err != nil {
		t.Fatal(err)
	}
	legacyState, err := s.ServiceCredentials(t.Context(), legacy.SessionID, legacy.RunID)
	if err != nil || legacyState.ScheduleProof != nil || len(legacyState.Entries) != 1 {
		t.Fatal("ordinary grant regressed")
	}
	s.Schedule = originalVerifier
	if err := s.Mutate(t.Context(), legacy.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, legacy.SessionID, legacy.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Running
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	legacySnapshot := req
	legacySnapshot.InvocationID, legacySnapshot.AssignmentDigest = a.InvocationID, a.Confirmation.Digest
	resolve("signed", testAuthorityRequestKey, legacySnapshot, http.StatusForbidden)
	if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), legacySnapshot); err == nil {
		t.Fatal("unsigned active legacy run acquired schedule authority")
	}
	a.InvocationID = uuid.New()
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	encodedAssignment, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	runAccess := legacyAccess
	runAccess.Assignment = new(json.RawMessage(encodedAssignment))
	runAccess.InvocationID = a.InvocationID
	runBinding := b
	runBinding.InvocationID, runBinding.AssignmentDigest = a.InvocationID.String(), a.Confirmation.Digest
	runEncoded, err := json.Marshal(map[string]any{"messages": body["messages"], "access_context": runAccess, "schedule_agent_binding": runBinding, "model_profile": "default--alternate"})
	if err != nil {
		t.Fatal(err)
	}
	runReqWithBody := func(sid uuid.UUID, id string, raw []byte) *http.Request {
		r := mk(raw, id)
		r.URL.Path += "/" + sid.String() + "/runs"
		if err := agentcontract.SignScheduleRequest(r, scheduleSecret); err != nil {
			t.Fatal(err)
		}
		return r
	}
	runReq := func(sid uuid.UUID, id string) *http.Request { return runReqWithBody(sid, id, runEncoded) }
	if stale := send(runReq(legacy.SessionID, uuid.NewString()), 409); !bytes.Contains(stale, []byte(`"schedule_session_stale"`)) {
		t.Fatal("legacy schedule continuation did not return recoverable context error")
	}
	if err := s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, accepted.SessionID, accepted.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Completed
		run.FinishedAt = new(time.Now().UTC())
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	wrongModel := bytes.Replace(runEncoded, []byte("default--alternate"), []byte("foreign-runtime"), 1)
	send(runReqWithBody(accepted.SessionID, uuid.NewString(), wrongModel), 422)
	tamperKey := uuid.NewString()
	tampered := runReqWithBody(accepted.SessionID, tamperKey, wrongModel)
	tampered.Header.Set(agentcontract.ScheduleRequestHeader, runReq(accepted.SessionID, tamperKey).Header.Get(agentcontract.ScheduleRequestHeader))
	send(tampered, 403)
	runKey := uuid.NewString()
	continued := send(runReq(accepted.SessionID, runKey), 202)
	if !bytes.Equal(continued, send(runReq(accepted.SessionID, runKey), 202)) {
		t.Fatal("run replay was not exact")
	}
	var continuation session.Acceptance
	if err := json.Unmarshal(continued, &continuation); err != nil || continuation.SessionID != accepted.SessionID || continuation.RunID == accepted.RunID {
		t.Fatal("wrong continuation")
	}
	runState, err := s.ServiceCredentials(t.Context(), continuation.SessionID, continuation.RunID)
	if err != nil || runState.ScheduleProof == nil || runState.ScheduleProof.SessionConfigSHA256 != state.ScheduleProof.SessionConfigSHA256 || runState.ScheduleProof.RunModelSHA256 == "" {
		t.Fatal("continuation did not inherit exact config")
	}

	// The same legacy session can still accept an ordinary signed assignment
	// with no schedule envelope and without acquiring a receipt.
	if err := s.Mutate(t.Context(), legacy.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, legacy.SessionID, legacy.RunID)
		if err != nil {
			return err
		}
		run.Status, run.FinishedAt = session.Completed, new(time.Now().UTC())
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	a.InvocationID = uuid.New()
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	encodedAssignment, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	runAccess.Assignment, runAccess.InvocationID = new(json.RawMessage(encodedAssignment)), a.InvocationID
	ordinaryRunBody, err := json.Marshal(map[string]any{"messages": body["messages"], "access_context": runAccess})
	if err != nil {
		t.Fatal(err)
	}
	ordinaryRun := mk(ordinaryRunBody, uuid.NewString())
	ordinaryRun.URL.Path += "/" + legacy.SessionID.String() + "/runs"
	var ordinaryAccepted session.Acceptance
	if err := json.Unmarshal(send(ordinaryRun, 202), &ordinaryAccepted); err != nil || ordinaryAccepted.SessionID != legacy.SessionID {
		t.Fatal("ordinary legacy continuation regressed")
	}
	if ordinaryState, err := s.ServiceCredentials(t.Context(), ordinaryAccepted.SessionID, ordinaryAccepted.RunID); err != nil || ordinaryState.ScheduleProof != nil {
		t.Fatal("legacy continuation acquired schedule proof")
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
	b.KeyID = "schedule-test-private"
	b.WorkspaceID = "77777777-7777-4777-8777-777777777777"
	b.InstanceID = "88888888-8888-4888-8888-888888888888"
	b.GenerationID = "99999999-9999-4999-8999-999999999999"
	b.OperatorBindingID = "66666666-6666-4666-8666-666666666666"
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
	if err := agentcontract.SignScheduleRequest(privateRequest, privateSecret); err != nil {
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
	privateState, err := s.ServiceCredentials(t.Context(), privateAccepted.SessionID, privateAccepted.RunID)
	if err != nil {
		t.Fatal(err)
	}
	privateGrant := privateState.Entries["kord"]
	privateGrant.Grant.AccessToken, privateGrant.Grant.CredentialID = "different-synthetic-token", uuid.NewString()
	privateState.Entries["kord"] = privateGrant
	if err := s.SaveServiceCredentials(t.Context(), privateAccepted.SessionID, privateAccepted.RunID, privateState); err != nil {
		t.Fatal(err)
	}
	borrowed := req // The old bearer is real, but is not this invocation's current grant.
	borrowed.InvocationID, borrowed.AssignmentDigest, borrowed.CredentialID = a.InvocationID, a.Confirmation.Digest, privateGrant.Grant.CredentialID
	resolve("signed", testAuthorityRequestKey, borrowed, http.StatusForbidden)
	req.InvocationID, req.AssignmentDigest = a.InvocationID, a.Confirmation.Digest
	req.CredentialID = privateGrant.Grant.CredentialID
	req.CredentialProof = fixtureCredentialProof(req, privateGrant.Grant.AccessToken)
	privateSnapshot, err := s.SnapshotLocalScheduleAssignment(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	if privateSnapshot.Kind != "private_group" || privateSnapshot.Delivery.Audience.ChannelID != "10" || privateSnapshot.Policy.Audience.ChannelID != "-70" || privateSnapshot.Delivery.Actor.Namespace == privateSnapshot.Policy.Actor.Namespace {
		t.Fatal("policy and delivery conflated")
	}
	privateWire := resolve("signed", testAuthorityRequestKey, req, http.StatusOK, privateGrant.Grant.AccessToken)
	if privateWire.Delivery.Audience.ChannelID != "10" || privateWire.Policy.Audience.ChannelID != "-70" || privateWire.DeliveryRoute.Chat != "10" || privateWire.Delivery.Actor.Namespace == privateWire.Policy.Actor.Namespace {
		t.Fatal("wire conflated delivery and policy")
	}
	if _, err := s.Cancel(t.Context(), privateAccepted.SessionID, privateAccepted.RunID); err != nil {
		t.Fatal(err)
	}
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden, privateGrant.Grant.AccessToken)

	// Same Core/issuer, independently enrolled workspace and exact Unicode
	// agent. Ordinary legacy paths cannot elect generic retention themselves.
	mixed := os.Getenv("ORPHEUS_TEST_SCHEDULE_MIXED_ANCHOR_FILE")
	if mixed == "" {
		t.Fatal("missing mixed-agent fixture")
	}
	s.Schedule = verifier(mixed, purposeFile)
	a.Agent, a.InvocationID, a.Delivery.Thread = genericAgent, uuid.New(), uuid.NewString()
	a.Audience.Instance, a.PrivateGroup.Audience.Instance = genericAudienceInstance, genericAudienceInstance
	body["configuration"].(map[string]any)["agent"].(map[string]string)["profile"] = genericProfile
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	genericRaw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	b.KeyID, b.PolicyAgent = "schedule-test-unicode", genericAgent
	b.WorkspaceID, b.InstanceID, b.GenerationID, b.OperatorBindingID = "12121212-1212-4121-8121-121212121212", "13131313-1313-4131-8131-131313131313", "14141414-1414-4141-8141-141414141414", "15151515-1515-4151-8151-151515151515"
	b.InvocationID, b.AssignmentDigest = a.InvocationID.String(), a.Confirmation.Digest
	body["access_context"] = session.AccessContext{Assignment: new(json.RawMessage(genericRaw)), InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
	body["external_key"] = a.Delivery.Thread
	delete(body, "schedule_agent_binding")
	without, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	legacyGeneric := mk(without, uuid.NewString())
	if err := agentcontract.SignAssignmentRequest(legacyGeneric, secret); err != nil {
		t.Fatal(err)
	}
	send(legacyGeneric, 403)
	body["schedule_agent_binding"] = b
	with, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	purposeOnly := mk(with, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(purposeOnly, strings.Repeat("g", 40)); err != nil {
		t.Fatal(err)
	}
	send(purposeOnly, 403)
	signed := mk(with, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(signed, strings.Repeat("g", 40)); err != nil {
		t.Fatal(err)
	}
	if err := agentcontract.SignAssignmentRequest(signed, secret); err != nil {
		t.Fatal(err)
	}
	var generic session.Acceptance
	if err := json.Unmarshal(send(signed, 202), &generic); err != nil {
		t.Fatal(err)
	}
	select {
	case issue := <-issuedGeneric:
		metadata, ok := issue["schedule_retention"].(map[string]any)
		if !ok || len(metadata) != 12 || metadata["schema"] != "schedule-retention.v1" || metadata["session_profile"] != genericProfile || metadata["policy_agent"] != genericAgent || metadata["workspace_id"] != b.WorkspaceID || metadata["invocation_id"] != b.InvocationID || metadata["assignment_digest"] != b.AssignmentDigest || issue["retain_assignment"] != true {
			t.Fatal("issuer did not receive exact generic enrollment")
		}
	default:
		t.Fatal("no issuer-backed generic retained grant")
	}
	if err := s.Mutate(t.Context(), generic.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, generic.SessionID, generic.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Running
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	if err := s.ConfirmInvocation(t.Context(), a.InvocationID, &a.Confirmation.Digest, nil, nil); err != nil {
		t.Fatal("stored generic retained reconfirmation failed", err)
	}
	confirm := map[string]string{
		"invocation_id": a.InvocationID.String(), "assignment_digest": a.Confirmation.Digest,
		"session_id": generic.SessionID.String(), "run_id": generic.RunID.String(),
	}
	checkBinding := func(want int) {
		t.Helper()
		body, err := json.Marshal(confirm)
		if err != nil {
			t.Fatal(err)
		}
		raw := externalRequest(t, server, "POST", "/api/v1/agent-access/confirm", string(body), "", want)
		if want == 200 {
			got := decodeHTTP[map[string]string](t, raw)
			if len(got) != 4 || got["session_id"] != confirm["session_id"] || got["run_id"] != confirm["run_id"] ||
				got["invocation"] != confirm["invocation_id"] || got["assignment_digest"] != confirm["assignment_digest"] {
				t.Fatal("confirmation did not bind the exact run")
			}
		}
	}
	checkBinding(200)
	delete(confirm, "run_id")
	checkBinding(403)
	confirm["run_id"] = uuid.NewString()
	checkBinding(403)
	genericState, err := s.ServiceCredentials(t.Context(), generic.SessionID, generic.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.VerifyWorkerRetainedSchedule(t.Context(), generic.SessionID, generic.RunID, genericState); err != nil {
		t.Fatal("current enrolled worker lease denied", err)
	}
	approvedMixed := s.Schedule
	s.Schedule = originalVerifier
	if err := s.VerifyWorkerRetainedSchedule(t.Context(), generic.SessionID, generic.RunID, genericState); err == nil {
		t.Fatal("worker refresh accepted rotated/removed enrollment")
	}
	if err := s.ConfirmInvocation(t.Context(), a.InvocationID, &a.Confirmation.Digest, nil, nil); err == nil {
		t.Fatal("generic retained reconfirmation accepted obsolete enrollment")
	}
	s.Schedule = approvedMixed
	req.InvocationID, req.AssignmentDigest, req.CredentialID = a.InvocationID, a.Confirmation.Digest, genericCredentialID
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden, privateGrant.Grant.AccessToken)
	gotGeneric := resolve("signed", testAuthorityRequestKey, req, http.StatusOK, genericToken)
	if gotGeneric.Agent != genericAgent || gotGeneric.SessionProfile != genericProfile || gotGeneric.Policy.Audience.Instance != genericAudienceInstance || gotGeneric.Delivery.Audience.Instance != genericAudienceInstance || gotGeneric.OperatorBinding.PolicyAgent != genericAgent || gotGeneric.OperatorBinding.WorkspaceID != b.WorkspaceID || !gotGeneric.LocalRetained || gotGeneric.Kind != "private_group" || gotGeneric.Policy.Actor.Namespace != groupActor.Namespace || gotGeneric.Delivery.Actor.Namespace != actor.Namespace {
		t.Fatal("generic Unicode retained projection lost exact enrolled identity")
	}
	// A different legitimate private recipient has a different DM and thread,
	// but the same enrolled group. An authentic sender change must be distinct
	// from a forged DM route, and must not reach credential issuance.
	privateChange := a
	changeGroup := *a.PrivateGroup
	privateChange.PrivateGroup = &changeGroup
	privateChange.Author.ID, privateChange.Author.PrincipalID = "11", "22"
	privateChange.Readers = []agentcontract.Principal{privateChange.Author}
	privateChange.Audience.ChannelID, privateChange.Delivery.Chat, privateChange.Delivery.Thread = "11", "11", uuid.NewString()
	privateChange.PrivateGroup.Author.ID, privateChange.PrivateGroup.Author.PrincipalID = "11", "22"
	privateChange.PrivateGroup.Readers = []agentcontract.Principal{privateChange.PrivateGroup.Author}
	privateChange.InvocationID = uuid.New()
	if err := privateChange.Seal(secret); err != nil {
		t.Fatal(err)
	}
	changedAssignment, err := json.Marshal(privateChange)
	if err != nil {
		t.Fatal(err)
	}
	privateChangeBinding := b
	privateChangeBinding.InvocationID, privateChangeBinding.AssignmentDigest = privateChange.InvocationID.String(), privateChange.Confirmation.Digest
	privateContinue := func(raw []byte) *http.Request {
		t.Helper()
		access := session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: privateChange.InvocationID, Subject: session.AccessSubject{Namespace: privateChange.Author.Namespace, ID: privateChange.Author.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: privateChange.Confirmation.ObservedAt}
		encoded, err := json.Marshal(map[string]any{"messages": body["messages"], "access_context": access, "schedule_agent_binding": privateChangeBinding})
		if err != nil {
			t.Fatal(err)
		}
		r := mk(encoded, uuid.NewString())
		r.URL.Path += "/" + generic.SessionID.String() + "/runs"
		if err := agentcontract.SignScheduleRequest(r, strings.Repeat("g", 40)); err != nil {
			t.Fatal(err)
		}
		if err := agentcontract.SignAssignmentRequest(r, secret); err != nil {
			t.Fatal(err)
		}
		return r
	}
	beforePrivate := issueCalls.Load()
	if denial := send(privateContinue(changedAssignment), 409); !bytes.Contains(denial, []byte(`"schedule_actor_changed"`)) {
		t.Fatal("authenticated private recipient change did not request fresh sandbox")
	}
	forgedPrivate := bytes.Replace(changedAssignment, []byte(`"chat":"11"`), []byte(`"chat":"12"`), 1)
	if bytes.Equal(forgedPrivate, changedAssignment) {
		t.Fatal("fixture did not forge private route")
	}
	send(privateContinue(forgedPrivate), 403)
	if issueCalls.Load() != beforePrivate {
		t.Fatal("private actor/route change triggered issuance")
	}
	// Native PrivateGroup remains one-shot for the SAME human, as before.
	// The same human can start another independently signed dedicated session.
	privateChange = a
	privateChange.InvocationID = uuid.New()
	if err := privateChange.Seal(secret); err != nil {
		t.Fatal(err)
	}
	privateChangeBinding.InvocationID, privateChangeBinding.AssignmentDigest = privateChange.InvocationID.String(), privateChange.Confirmation.Digest
	samePrivateRaw, err := json.Marshal(privateChange)
	if err != nil {
		t.Fatal(err)
	}
	if denial := send(privateContinue(samePrivateRaw), 403); !bytes.Contains(denial, []byte(`"private_request_unconfirmed"`)) {
		t.Fatal("legacy private continuation no longer enforces one-shot")
	}
	if issueCalls.Load() != beforePrivate {
		t.Fatal("same-author private continuation attempted issue")
	}
	privateChange.Delivery.Thread = uuid.NewString()
	if err := privateChange.Seal(secret); err != nil {
		t.Fatal(err)
	}
	privateChangeBinding.AssignmentDigest = privateChange.Confirmation.Digest
	samePrivateRaw, err = json.Marshal(privateChange)
	if err != nil {
		t.Fatal(err)
	}
	body["access_context"] = session.AccessContext{Assignment: new(json.RawMessage(samePrivateRaw)), InvocationID: privateChange.InvocationID, Subject: session.AccessSubject{Namespace: privateChange.Author.Namespace, ID: privateChange.Author.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: privateChange.Confirmation.ObservedAt}
	body["schedule_agent_binding"], body["external_key"] = privateChangeBinding, privateChange.Delivery.Thread
	freshPrivateRaw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	freshPrivate := mk(freshPrivateRaw, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(freshPrivate, strings.Repeat("g", 40)); err != nil {
		t.Fatal(err)
	}
	if err := agentcontract.SignAssignmentRequest(freshPrivate, secret); err != nil {
		t.Fatal(err)
	}
	var independentPrivate session.Acceptance
	if json.Unmarshal(send(freshPrivate, 202), &independentPrivate) != nil || independentPrivate.SessionID == generic.SessionID {
		t.Fatal("independent same-author one-shot did not create its own session")
	}
	select {
	case <-issuedGeneric:
	default:
		t.Fatal("fresh private session not granted by issuer")
	}
	if err := db.New(s.Pool).MarkCredentialsRevoked(t.Context(), generic.RunID); err != nil {
		t.Fatal(err)
	}
	resolve("signed", testAuthorityRequestKey, req, http.StatusForbidden, genericToken)
	if err := s.VerifyWorkerRetainedSchedule(t.Context(), generic.SessionID, generic.RunID, genericState); err == nil {
		t.Fatal("worker refresh accepted revoked credential")
	}

	// A shared group route can have two real human principals with equal issue
	// scope. Only the first signed actor can resume the protected sandbox.
	group := a.PrivateGroup.Audience
	a.PrivateGroup = nil
	a.Audience, a.Delivery.Chat, a.Delivery.Thread = group, group.ChannelID, uuid.NewString()
	firstHuman := groupActor
	secondHuman := agentcontract.Principal{Namespace: groupActor.Namespace, ID: "11", PrincipalID: "22"}
	a.Readers = []agentcontract.Principal{firstHuman, secondHuman}
	buildGroup := func(actor agentcontract.Principal, target uuid.UUID, protected bool) *http.Request {
		t.Helper()
		a.Author, a.InvocationID = actor, uuid.New()
		if err := a.Seal(secret); err != nil {
			t.Fatal(err)
		}
		assignment, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		access := session.AccessContext{Assignment: new(json.RawMessage(assignment)), InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
		wire := map[string]any{"messages": body["messages"], "access_context": access}
		if target == uuid.Nil {
			wire["allow_multiple_runs"], wire["configuration"] = true, body["configuration"]
		}
		if protected {
			binding := b
			binding.InvocationID, binding.AssignmentDigest = a.InvocationID.String(), a.Confirmation.Digest
			wire["schedule_agent_binding"] = binding
		}
		encoded, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		r := mk(encoded, uuid.NewString())
		if target != uuid.Nil {
			r.URL.Path += "/" + target.String() + "/runs"
		}
		if protected {
			if err := agentcontract.SignScheduleRequest(r, strings.Repeat("g", 40)); err != nil {
				t.Fatal(err)
			}
		}
		return r
	}
	var owned session.Acceptance
	if err := json.Unmarshal(send(buildGroup(firstHuman, uuid.Nil, true), 202), &owned); err != nil {
		t.Fatal(err)
	}
	count := issueCalls.Load()
	if denial := send(buildGroup(secondHuman, owned.SessionID, true), 409); !bytes.Contains(denial, []byte(`"schedule_actor_changed"`)) {
		t.Fatal("same-scope actor change was not definite")
	}
	send(buildGroup(firstHuman, owned.SessionID, false), 403)
	originalReaders := a.Readers
	a.Readers = []agentcontract.Principal{firstHuman}
	if denial := send(buildGroup(firstHuman, owned.SessionID, true), 409); !bytes.Contains(denial, []byte(`"schedule_session_stale"`)) {
		t.Fatal("same human could expose old state to a different roster")
	}
	bot := agentcontract.Principal{Namespace: firstHuman.Namespace, ID: "12", PrincipalID: "29", BotID: "31"}
	a.Readers = append([]agentcontract.Principal{bot}, originalReaders...)
	if denial := send(buildGroup(firstHuman, owned.SessionID, true), 409); !bytes.Contains(denial, []byte(`"schedule_session_stale"`)) {
		t.Fatal("same human could expose old state to a new bot")
	}
	// Presentation order alone does not split a legitimate owner/session.
	a.Readers = []agentcontract.Principal{secondHuman, firstHuman}

	if _, err := s.Admit(t.Context(), store.Admission{Key: uuid.New(), SessionID: owned.SessionID, RunID: owned.RunID, Messages: []session.TextMessage{{Text: "unsigned steer"}}, InputSubjects: []session.AccessSubject{{Namespace: firstHuman.Namespace, ID: firstHuman.ID}}}); err == nil || err.Error() != "schedule_admission_unconfirmed" {
		t.Fatal("unsigned active append bypassed protected owner", err)
	}
	if issueCalls.Load() != count {
		t.Fatal("changed or unsigned owner attempted issuer side effects")
	}
	if err := s.Mutate(t.Context(), owned.SessionID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, owned.SessionID, owned.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Completed
		run.FinishedAt = new(time.Now().UTC())
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	var same, fresh session.Acceptance
	if err := json.Unmarshal(send(buildGroup(firstHuman, owned.SessionID, true), 202), &same); err != nil || same.SessionID != owned.SessionID || same.RunID == owned.RunID {
		t.Fatal("same authenticated actor lost automatic resume")
	}
	if err := json.Unmarshal(send(buildGroup(secondHuman, uuid.Nil, true), 202), &fresh); err != nil || fresh.SessionID == owned.SessionID {
		t.Fatal("fresh actor adopted previous protected sandbox")
	}

	// Generic retained Kord authority does not downgrade or forge another
	// issuer's policy. On ordinary group assignments the second service keeps
	// its fresh, independent audience-grant issue path.
	googleCfg := cfg
	googleCfg.Endpoint, googleCfg.SecretEnv, googleCfg.TokenFile = issuer.URL+"/google", "SCHEDULE_TEST_GOOGLE_ISSUER", "~/.google/run.token"
	s.Profiles.Services["google"] = config.Service{Name: "Google", Description: "Independent synthetic issuer", Provider: &googleCfg}
	base := buildGroup(firstHuman, uuid.Nil, true)
	defer func() { _ = base.Body.Close() }()
	var mixedBody map[string]any
	if err := json.NewDecoder(base.Body).Decode(&mixedBody); err != nil {
		t.Fatal(err)
	}
	mixedBody["configuration"].(map[string]any)["sandbox"].(map[string]any)["services"] = []string{"kord", "google"}
	mixedRaw, err := json.Marshal(mixedBody)
	if err != nil {
		t.Fatal(err)
	}
	multi := mk(mixedRaw, uuid.NewString())
	if err := agentcontract.SignScheduleRequest(multi, strings.Repeat("g", 40)); err != nil {
		t.Fatal(err)
	}
	if err := agentcontract.SignAssignmentRequest(multi, secret); err != nil {
		t.Fatal(err)
	}
	var both session.Acceptance
	if err := json.Unmarshal(send(multi, 202), &both); err != nil {
		t.Fatal(err)
	}
	select {
	case <-issuedGeneric:
	default:
		t.Fatal("missing retained grant for mixed services")
	}
	mixedState, err := s.ServiceCredentials(t.Context(), both.SessionID, both.RunID)
	if err != nil || len(mixedState.Entries) != 2 || !mixedState.RetainedForService("kord") || mixedState.RetainedForService("google") || independentIssues.Load() != 1 {
		t.Fatal("another service lost independent ordinary policy", err)
	}
	if _, err := s.Cancel(t.Context(), both.SessionID, both.RunID); err != nil {
		t.Fatal(err)
	}
	if err := s.RevokeTerminalCredentials(t.Context()); err != nil || independentRevokes.Load() != 1 {
		t.Fatal("terminal revocation did not reach independent issuer", err)
	}
	if _, err := db.New(s.Pool).InvocationRun(t.Context(), mixedState.Context.InvocationID); err == nil {
		t.Fatal("mixed cancelled invocation still has active stored authority")
	}

	// Full protected scheduled request uses real independent TLS witness,
	// #39 pre-I/O proof, exact final-byte association and PostgreSQL storage.
	fullCfg := cfg
	fullCfg.ScheduleCompletionIssuer = "fixture-core-issuer"
	fullCfg.AudienceConnectors = map[string]servicecredentials.AudienceConnector{"telegram/bot": {Endpoint: issuer.URL + "/internal/audience/confirm", SecretEnv: "SCHEDULE_TEST_OWNER"}}
	fullCfg.ScheduleWitnesses = map[string]servicecredentials.ScheduleWitnessPeer{fullScope.WorkspaceID: {KeyID: fullScope.KeyID, Source: fullScope.Source, KeyFile: os.Getenv("ORPHEUS_TEST_SCHEDULE_FULLTEXT_WITNESS_FILE"), KeyGID: os.Getenv("ORPHEUS_TEST_SCHEDULE_UNICODE_KEY_GID")}}
	s.Profiles.Services["kord"] = config.Service{Name: "Kord", Description: "Synthetic full text", Provider: &fullCfg}
	protectedAPI := httptest.NewTLSServer(server.Config.Handler)
	defer protectedAPI.Close()
	clientTLS := protectedAPI.Client().Transport.(*http.Transport).TLSClientConfig
	sendFull := func(r *http.Request, want int) session.Acceptance {
		t.Helper()
		resp, err := protectedAPI.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("full text status=%d want %d", resp.StatusCode, want)
		}
		var accepted session.Acceptance
		if err := json.NewDecoder(resp.Body).Decode(&accepted); err != nil {
			t.Fatal(err)
		}
		return accepted
	}
	rejectBeforeBody := func(r *http.Request, simulatedLength int64) {
		t.Helper()
		conn, err := tls.DialWithDialer(&net.Dialer{Timeout: time.Second}, "tcp", r.URL.Host, clientTLS)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close()
		if err := conn.SetDeadline(time.Now().Add(2 * time.Second)); err != nil {
			t.Fatal(err)
		}
		if _, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: %d\r\nConnection: close\r\n", r.URL.Path, r.URL.Host, simulatedLength); err != nil {
			t.Fatal(err)
		}
		if err := r.Header.Write(conn); err != nil {
			t.Fatal(err)
		}
		if _, err := io.WriteString(conn, "\r\n"); err != nil {
			t.Fatal(err)
		}
		// Intentionally transmit no body. A reader/drain would hit the deadline.
		res, err := http.ReadResponse(bufio.NewReader(conn), r)
		if err != nil {
			t.Fatal("protected request was not rejected before body", err)
		}
		_ = res.Body.Close()
		if res.StatusCode != 403 {
			t.Fatalf("protected pre-body status=%d", res.StatusCode)
		}
	}
	completedAPI := httptest.NewTLSServer(RunAuthorityHandler(s, testAuthorityRequestKey, testAuthorityResponseKey))
	defer completedAPI.Close()
	const finalText = "Полный результат <&>"
	resultDigest := fmt.Sprintf("%x", sha256.Sum256([]byte(finalText)))
	completedResolve := func(accepted session.Acceptance, a agentcontract.Assignment, digest string, want int) servicecredentials.ScheduleCompletion {
		t.Helper()
		requestID, challenge := uuid.NewString(), strings.Repeat("d", 64)
		raw, err := json.Marshal(map[string]string{"schema": "schedule_completion_request.v1", "request_id": requestID, "challenge": challenge, "workspace_id": a.ScheduledText.WorkspaceID, "schedule_id": a.ScheduledText.ScheduleID, "occurrence_id": a.ScheduledText.OccurrenceID, "session_id": accepted.SessionID.String(), "run_id": accepted.RunID.String(), "result_sha256": digest})
		if err != nil {
			t.Fatal(err)
		}
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, completedAPI.URL+runAuthorityCompletedPath, bytes.NewReader(raw))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set(runAuthorityRequestMAC, hex.EncodeToString(runAuthorityMAC(testAuthorityRequestKey, "orpheus.run-authority.completed.request.v1\n", raw)))
		resp, err := completedAPI.Client().Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != want {
			t.Fatalf("completion status %d want %d", resp.StatusCode, want)
		}
		data, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		var out struct {
			RequestID  string                                `json:"request_id"`
			Challenge  string                                `json:"challenge"`
			Completion servicecredentials.ScheduleCompletion `json:"completion"`
		}
		if want == 200 {
			gotMAC, err := hex.DecodeString(resp.Header.Get(runAuthorityResponseMAC))
			if err != nil || !hmac.Equal(gotMAC, runAuthorityMAC(testAuthorityResponseKey, "orpheus.run-authority.completed.response.v1\n", data)) || json.Unmarshal(data, &out) != nil || out.RequestID != requestID || out.Challenge != challenge || bytes.Contains(data, []byte("synthetic-token")) || bytes.Contains(data, []byte(finalText)) {
				t.Fatal("bad completion proof or secret disclosure")
			}
		} else if len(data) != 0 || resp.Header.Get(runAuthorityResponseMAC) != "" {
			t.Fatal("denial yielded terminal proof")
		}
		return out.Completion
	}
	const prefix = "---\nsource: orpheus_space\nзадание: Полный отчёт\ntimezone: Europe/Moscow\n---\n\n"
	checkCompletion := func(a agentcontract.Assignment, brief, scenario string) {
		t.Helper()
		t.Logf("completion %s/%s %s", a.Delivery.Connector, a.Audience.ChannelType, scenario)
		a.InvocationID, a.Text = uuid.New(), prefix+brief
		a.ScheduledText = &agentcontract.ScheduledText{Schema: agentcontract.ScheduledFullTextSchema, WorkspaceID: b.WorkspaceID, ScheduleID: uuid.NewString(), OccurrenceID: a.InvocationID.String(), PrefixBytes: len(prefix), BriefSHA256: fmt.Sprintf("%x", sha256.Sum256([]byte(brief)))}
		a.Delivery.Thread, a.Delivery.Message = "space-schedule:"+a.ScheduledText.ScheduleID, "space-occurrence:"+a.ScheduledText.OccurrenceID
		if err := a.Seal(secret); err != nil {
			t.Fatal(err)
		}
		assignment, err := json.Marshal(a)
		if err != nil {
			t.Fatal(err)
		}
		binding := b
		binding.PolicyAgent = a.Agent
		binding.InvocationID, binding.AssignmentDigest = a.InvocationID.String(), a.Confirmation.Digest
		access := session.AccessContext{Assignment: new(json.RawMessage(assignment)), InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: a.Author.Namespace, ID: a.Author.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}
		wire := map[string]any{"configuration": body["configuration"], "messages": []map[string]string{{"text": a.Text}}, "access_context": access, "schedule_agent_binding": binding}
		raw, err := json.Marshal(wire)
		if err != nil {
			t.Fatal(err)
		}
		if !a.ContinuousRun && (len(raw) <= int(s.Settings.MaxRequestBytes) || len(raw) > agentcontract.MaxScheduledEnvelopeBytes) {
			t.Fatal("fixture did not exceed legacy limit within new bound")
		}
		key := uuid.NewString()
		makeFull := func() *http.Request {
			t.Helper()
			r := mk(raw, key)
			r.URL.Scheme, r.URL.Host = "https", protectedAPI.Listener.Addr().String()
			if err := agentcontract.SignLargeScheduleRequest(r, binding.KeyID, strings.Repeat("g", 40)); err != nil {
				t.Fatal(err)
			}
			if a.ContinuousRun {
				if err := agentcontract.SignAssignmentRequest(r, secret); err != nil {
					t.Fatal(err)
				}
			}
			return r
		}
		r := makeFull()
		rejectBeforeBody(r, r.ContentLength+1)
		count := issueCalls.Load()
		accepted := sendFull(r, 202)
		rejectBeforeBody(r, r.ContentLength)
		if issueCalls.Load() != count+1 {
			t.Fatal("expected exactly one grant for the scheduled invocation")
		}
		if a.Delivery.Connector == "mattermost" {
			select {
			case issue := <-issuedGeneric:
				retention, _ := issue["schedule_retention"].(map[string]any)
				occurrence, _ := issue["schedule_occurrence"].(map[string]any)
				mode := "group"
				if a.Audience.ChannelType == "D" {
					mode = "direct"
				}
				if issue["retain_assignment"] != true || issue["continuous_run"] != true || retention["connector"] != "mattermost" || retention["assignment_digest"] != a.Confirmation.Digest || occurrence["mode"] != mode || occurrence["assignment_digest"] != a.Confirmation.Digest {
					t.Fatal("Mattermost admission lost its retained occurrence")
				}
			default:
				t.Fatal("missing retained Mattermost grant")
			}
		}
		retry := makeFull()
		if retry.Header.Get(agentcontract.ScheduleBodyNonceHeader) == r.Header.Get(agentcontract.ScheduleBodyNonceHeader) {
			t.Fatal("authorized retry reused transport nonce")
		}
		if resumed := sendFull(retry, 202); resumed != accepted || issueCalls.Load() != count+1 {
			t.Fatal("fresh transport auth changed the existing idempotent admission")
		}

		message, err := store.GetMessage(t.Context(), s.Pool, accepted.MessageID)
		if err != nil || message.Text != prefix+brief {
			t.Fatal("valid scheduled brief was truncated or normalized", err)
		}

		completedResolve(accepted, a, resultDigest, 403)
		if scenario == "cancel" {
			if _, err := s.Cancel(t.Context(), accepted.SessionID, accepted.RunID); err != nil {
				t.Fatal(err)
			}
			completedResolve(accepted, a, resultDigest, 403)
			return
		}
		tampered := scenario == "redirect" || scenario == "lost-retention"
		if tampered {
			state, err := s.ServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID)
			if err != nil {
				t.Fatal(err)
			}
			if scenario == "redirect" {
				// Even a freshly sealed assignment for a different chat cannot
				// replace the destination in the original admission receipt.
				changed := a
				changed.Delivery.Chat = strings.Repeat("x", 26)
				changed.Audience.ChannelID = changed.Delivery.Chat
				if err := changed.Seal(secret); err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(changed)
				if err != nil {
					t.Fatal(err)
				}
				state.Context.Assignment = new(json.RawMessage(raw))
			} else {
				state.RetainedAssignment = false
			}
			if err := s.SaveServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID, state); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, rec *store.SessionRecord) error {
			run, err := store.GetRun(t.Context(), tx, accepted.SessionID, accepted.RunID)
			if err != nil {
				return err
			}
			m := store.MessageRecord{Message: session.Message{ID: uuid.New(), SessionID: accepted.SessionID, RunID: accepted.RunID, Role: "assistant", Kind: new("answer"), Text: finalText}}
			if err := store.PublishMessage(t.Context(), tx, rec, &m); err != nil {
				return err
			}
			if err := store.AgentFinished(t.Context(), tx, rec, &run, session.Completed, nil, nil); err != nil {
				return err
			}
			// Simulate a worker clock one second ahead of the cleanup process.
			run.FinishedAt = new(time.Now().UTC().Add(time.Second))
			return store.SaveRun(t.Context(), tx, &run)
		}); err != nil {
			t.Fatal(err)
		}
		if tampered {
			completedResolve(accepted, a, resultDigest, 403)
			if err := s.RevokeTerminalRunCredentials(t.Context(), accepted.SessionID, accepted.RunID); err != nil {
				t.Fatal(err)
			}
			if len(pendingRevokes) != 0 || len(completedRevokes) != 0 || issueCalls.Load() != count+1 {
				t.Fatal("changed assignment acquired schedule cleanup or a new grant")
			}
			return
		}
		out := completedResolve(accepted, a, resultDigest, 200)
		if out.Issuer != "fixture-core-issuer" || out.InvocationID != a.InvocationID.String() || out.AssignmentDigest != a.Confirmation.Digest || out.ScopeDigest != fmt.Sprintf("%x", sha256.Sum256([]byte("fixed"))) {
			t.Fatal("wrong attached grant provenance")
		}
		completedResolve(accepted, a, strings.Repeat("e", 64), 403)
		scheduledCleanup.Store(true)
		if scenario == "lost-ack" {
			before := adverseScheduledRevokes.Load()
			dropTypedPending.Store(true)
			if err := s.RevokeTerminalRunCredentials(t.Context(), accepted.SessionID, accepted.RunID); err != nil {
				t.Fatal(err)
			}
			if dropTypedPending.Load() || adverseScheduledRevokes.Load() != before {
				t.Fatal("committed lost reply became an adverse bare revoke")
			}
			if _, err := db.New(s.Pool).InvocationRun(t.Context(), a.InvocationID); err == nil {
				t.Fatal("same lifecycle retry left execution authority active")
			}
			row, err := db.New(s.Pool).GetServiceCredentials(t.Context(), accepted.RunID)
			if err != nil || row.RevokedAt == nil || row.ScheduleCleanupRetryAt == nil {
				t.Fatal("replayed typed acknowledgement did not keep pending reconciliation", err)
			}
		}

		if scenario == "pending" {
			// Pause wins the race, but the terminal anchor is temporarily
			// unavailable. Execution credentials are revoked before any retry.
			originalAnchor := s.Schedule
			s.Schedule = nil
			if err := s.RevokeTerminalRunCredentials(t.Context(), accepted.SessionID, accepted.RunID); err != nil {
				t.Fatal(err)
			}
			if err := s.ReconcileScheduleCleanup(t.Context()); err == nil {
				t.Fatal("transient terminal proof failure was not observed")
			}
			if _, err := db.New(s.Pool).InvocationRun(t.Context(), a.InvocationID); err == nil {
				t.Fatal("transient proof failure left native authority active in Core")
			}
			if len(completedRevokes) != 0 {
				t.Fatal("pending cleanup classified delivery without proof")
			}
			s.Schedule = originalAnchor
			// Advance only the test retry clock, not the native grant deadline.
			if _, err := s.Pool.Exec(t.Context(), "UPDATE run_service_credentials SET schedule_cleanup_retry_at=now() WHERE run_id=$1", accepted.RunID); err != nil {
				t.Fatal(err)
			}
			keepTypedPending.Store(true)
			if err := s.ReconcileScheduleCleanup(t.Context()); err == nil {
				t.Fatal("pending typed response was treated as confirmed")
			}
			row, err := db.New(s.Pool).GetServiceCredentials(t.Context(), accepted.RunID)
			if err != nil || row.RevokedAt == nil || row.ScheduleCleanupRetryAt == nil || len(completedRevokes) != 0 {
				t.Fatal("pending response removed durable reconciliation", err)
			}
			if _, err := s.Pool.Exec(t.Context(), "UPDATE run_service_credentials SET schedule_cleanup_retry_at=now() WHERE run_id=$1", accepted.RunID); err != nil {
				t.Fatal(err)
			}
		}
		if err := s.RevokeTerminalCredentials(t.Context()); err != nil {
			t.Fatal(err)
		}
		// Background sweep wins on the other natural completion. The
		// later local pause must not issue an untyped adverse revoke.
		if err := s.RevokeTerminalRunCredentials(t.Context(), accepted.SessionID, accepted.RunID); err != nil {
			t.Fatal(err)
		}
		select {
		case pending := <-pendingRevokes:
			pending.Schema = "schedule-completion.v1"
			if pending != out.ScheduleCleanupPending {
				t.Fatal("pending attachment did not match natural completion")
			}
		default:
			t.Fatal("natural terminal run did not revoke immediately in pending phase")
		}
		select {
		case cleanup := <-completedRevokes:
			if cleanup != out {
				t.Fatal("reconciled cleanup and metadata attestations differ")
			}
		default:
			t.Fatal("natural terminal cleanup did not recover")
		}

		if after := completedResolve(accepted, a, resultDigest, 200); after != out {
			t.Fatal("ordinary token cleanup erased completed attachment")
		}
		if issueCalls.Load() != count+1 || len(pendingRevokes) != 0 || len(completedRevokes) != 0 {
			t.Fatal("reconciliation duplicated the grant or cleanup")
		}
	}
	a.Author = firstHuman
	for _, tc := range []struct{ unit, scenario string }{{"<", "pending"}, {"α", "cancel"}, {"\u2028", "normal"}, {"&", "lost-ack"}} {
		brief := strings.Repeat(tc.unit, agentcontract.MaxScheduledBriefBytes/len(tc.unit)) + strings.Repeat("A", agentcontract.MaxScheduledBriefBytes%len(tc.unit))
		checkCompletion(a, brief, tc.scenario)
	}

	// Participant enrollment uses its own connector-qualified witness.
	s.Schedule = verifier(mmAnchor, purposeFile)
	fullCfg.AudienceConnectors = map[string]servicecredentials.AudienceConnector{"mattermost/bot": fullCfg.AudienceConnectors["telegram/bot"]}
	fullCfg.ScheduleWitnesses = map[string]servicecredentials.ScheduleWitnessPeer{fullScope.WorkspaceID + "/mattermost/bot": fullCfg.ScheduleWitnesses[fullScope.WorkspaceID]}
	owner := agentcontract.Principal{Namespace: "mattermost", ID: strings.Repeat("a", 26), PrincipalID: "21"}
	mm := agentcontract.Assignment{Schema: agentcontract.Version, Agent: "mark", ContinuousRun: true, Author: owner, Readers: []agentcontract.Principal{owner},
		Delivery: agentcontract.Route{Connector: "mattermost", Source: "bot", Chat: strings.Repeat("c", 26)}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}}
	for _, tc := range []struct{ kind, scenario string }{
		{"D", "lost-ack"}, {"G", "pending"}, {"P", "normal"}, {"O", "normal"},
		{"D", "cancel"}, {"P", "redirect"}, {"D", "lost-retention"},
	} {
		mm.Audience = agentcontract.Audience{Kind: "exact", Instance: "https://mattermost.example", ChannelID: mm.Delivery.Chat, ChannelType: tc.kind, Complete: true}
		if tc.kind == "O" {
			mm.Audience.Kind = "team-current"
			mm.Audience.Groups = []agentcontract.AudienceGroup{{Instance: mm.Audience.Instance, TeamID: strings.Repeat("t", 26), Revision: "1"}}
		}
		checkCompletion(mm, "Отчёт", tc.scenario)
	}
	if err := s.RevokeTerminalCredentials(t.Context()); err != nil {
		t.Fatal(err)
	}
	if adverseScheduledRevokes.Load() == 0 || len(completedRevokes) != 0 {
		t.Fatal("cancelled run received routine completion classification")
	}
}

func fixtureCredentialProof(req store.LocalScheduleSnapshotRequest, token string) [32]byte {
	mac := hmac.New(sha256.New, []byte(token))
	_, _ = fmt.Fprintf(mac, "orpheus.run-authority.credential.v1\n%s\n%x\n%s\n%s\n%s", req.RequestID, req.Challenge, req.InvocationID, req.CredentialID, req.AssignmentDigest)
	return [32]byte(mac.Sum(nil))
}

// A private, inherited socketpair connects test assertions to a separate
// synthetic Provider UID, which alone can read its TLS client private key.
// This bridge is not a service, production transport, listener, or fallback.
type fixtureProviderBridge struct {
	conn   net.Conn
	reader *bufio.Reader
}

func (b fixtureProviderBridge) RoundTrip(req *http.Request) (*http.Response, error) {
	defer func() { _ = req.Body.Close() }()
	if err := b.conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
		return nil, err
	}
	if err := req.Write(b.conn); err != nil {
		return nil, err
	}
	return http.ReadResponse(b.reader, req)
}

func fixtureAuthority(t *testing.T, fd uintptr, path, tenant string, s *store.Store, request, response [32]byte) {
	t.Helper()
	f := os.NewFile(fd, "validated-activated-"+strconv.FormatUint(uint64(fd), 10))
	listener, err := net.FileListener(f)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	if listener.Addr().Network() != "unix" || listener.Addr().String() != path {
		_ = listener.Close()
		t.Fatal("fixture did not inherit the validated Unix descriptor")
	}
	config, _, _, err := runauthoritytls.ReadServerWithMaterial(testfixture.ServerFiles(filepath.Dir(path), tenant), os.Getegid())
	if err != nil {
		_ = listener.Close()
		t.Fatal(err)
	}
	server := &http.Server{Handler: RunAuthorityHandler(s, request, response), ReadHeaderTimeout: time.Second}
	done := make(chan error, 1)
	go func() { done <- server.Serve(tls.NewListener(listener, config)) }()
	t.Cleanup(func() {
		_ = server.Close()
		if err := <-done; err != http.ErrServerClosed {
			t.Errorf("authority listener: %v", err)
		}
	})
}
