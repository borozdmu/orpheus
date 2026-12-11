//go:build integration

package httpserver

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestScheduledOccurrenceRealStore(t *testing.T) {
	public, s := testServer(t)
	_, foreign := testServer(t)
	oid, sid := uuid.NewString(), uuid.NewString()
	enrollment := OccurrenceEnrollment{ScheduleID: sid, OwnerID: "corporate-owner", OwnerGeneration: new(int64(0)), WorkspaceID: uuid.NewString(), InstanceID: uuid.NewString(), RuntimeAgentID: "agent-instance", GenerationID: uuid.NewString(), PolicyAgent: "research", DeploymentID: uuid.NewString(), OperatorBindingID: uuid.NewString(), RegistrationID: uuid.NewString(), RegistrationDigest: strings.Repeat("1", 64), TargetDigest: strings.Repeat("2", 64), Profile: "default", Template: "codex"}
	tenant := OccurrenceTenant{TenantID: "alpha", SpaceDeploymentID: uuid.NewString(), DispatchEpoch: uuid.NewString(), KeyID: "intent-a", Enrollments: []OccurrenceEnrollment{enrollment}}
	intentKey, requestKey, responseKey := [32]byte{20}, [32]byte{21}, [32]byte{22}
	boxRequestKey, boxResponseKey := [32]byte{23}, [32]byte{24}
	h := ScheduledOccurrenceHandler(s, tenant, intentKey, requestKey, responseKey)
	box := ScheduledOccurrenceTerminalHandler(s, tenant, boxRequestKey, boxResponseKey)
	payload := []byte(`{"allow_multiple_runs":true,"namespace":"schedule","external_key":"` + sid + `","configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"}},"messages":[{"text":"synthetic report"}]}`)
	now := time.Now().UTC()
	intent := occurrenceIntent{Schema: "scheduled_occurrence_intent.v1", KeyID: tenant.KeyID, TenantID: tenant.TenantID, SpaceDeploymentID: tenant.SpaceDeploymentID, DispatchEpoch: tenant.DispatchEpoch, ScheduleID: sid, OccurrenceID: oid, OwnerID: enrollment.OwnerID, OwnerGeneration: *enrollment.OwnerGeneration, WorkspaceID: enrollment.WorkspaceID, InstanceID: enrollment.InstanceID, RuntimeAgentID: enrollment.RuntimeAgentID, GenerationID: enrollment.GenerationID, PolicyAgent: enrollment.PolicyAgent, DeploymentID: enrollment.DeploymentID, OperatorBindingID: enrollment.OperatorBindingID, RegistrationID: enrollment.RegistrationID, RegistrationDigest: enrollment.RegistrationDigest, TargetDigest: enrollment.TargetDigest, ScheduledAt: now.Add(-time.Second).Format(occurrenceTimeLayout), DispatchRevision: 5, Nonce: uuid.NewString(), DispatchNotAfter: now.Add(time.Minute).Format(occurrenceTimeLayout), RequestPath: "/api/v1/sessions", RequestKey: uuid.NewString(), RequestSHA256: hashOccurrence(payload)}
	call := func(handler http.Handler, path string, body map[string]string, req, resp [32]byte, status int) map[string]string {
		t.Helper()
		body["request_id"], body["challenge"] = uuid.NewString(), hashOccurrence([]byte(uuid.NewString()))
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatal(err)
		}
		r := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
		reqHeader, reqDomain := occurrenceRequestMAC, "orpheus.scheduled-occurrence.request.v1\n"+path+"\n"
		respHeader, respDomain := occurrenceResponseMAC, "orpheus.scheduled-occurrence.response.v1\n"
		if path == occurrenceTerminalPath {
			reqHeader, reqDomain = occurrenceTerminalRequestMAC, "orpheus.scheduled-occurrence.terminal.request.v1\n"
			respHeader, respDomain = occurrenceTerminalResponseMAC, "orpheus.scheduled-occurrence.terminal.response.v1\n"
		}
		r.Header.Set(reqHeader, hex.EncodeToString(runAuthorityMAC(req, reqDomain, raw)))
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s got %d want %d", path, w.Code, status)
		}
		if status != 200 {
			if w.Body.Len() != 0 || w.Header().Get(respHeader) != "" {
				t.Fatal("negative response provided a receipt")
			}
			return nil
		}
		mac, err := hex.DecodeString(w.Header().Get(respHeader))
		var out map[string]string
		if err != nil || !hmac.Equal(mac, runAuthorityMAC(resp, respDomain, w.Body.Bytes())) || json.Unmarshal(w.Body.Bytes(), &out) != nil || body["request_id"] != out["request_id"] || body["challenge"] != out["challenge"] {
			t.Fatal("untrusted response")
		}
		return out
	}
	encode := func(i occurrenceIntent, body []byte, key [32]byte) map[string]string {
		t.Helper()
		raw, err := json.Marshal(i)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]string{"schema": "scheduled_occurrence_request.v1", "intent": base64.RawURLEncoding.EncodeToString(raw), "intent_signature": hex.EncodeToString(runAuthorityMAC(key, "orpheus.scheduled-occurrence.intent.v1\n", raw))}
		if body != nil {
			out["request_body"] = base64.RawURLEncoding.EncodeToString(body)
		}
		return out
	}
	call(h, occurrenceReconcilePath, encode(intent, nil, intentKey), requestKey, responseKey, 404)
	call(h, occurrenceReconcilePath, encode(intent, payload, intentKey), requestKey, responseKey, 400)
	call(h, occurrenceDispatchPath, encode(intent, payload, [32]byte{99}), requestKey, responseKey, 403)
	call(h, occurrenceDispatchPath, encode(intent, payload, intentKey), [32]byte{99}, responseKey, 401)
	call(h, occurrenceDispatchPath, encode(intent, append(bytes.Clone(payload), ' '), intentKey), requestKey, responseKey, 403)
	wrongTenant := tenant
	wrongTenant.TenantID = "other"
	call(ScheduledOccurrenceHandler(foreign, wrongTenant, intentKey, requestKey, responseKey), occurrenceDispatchPath, encode(intent, payload, intentKey), requestKey, responseKey, 403)
	stale := intent
	stale.DispatchNotAfter = now.Add(-time.Millisecond).Format(occurrenceTimeLayout)
	call(h, occurrenceDispatchPath, encode(stale, payload, intentKey), requestKey, responseKey, 403)
	call(h, occurrenceReconcilePath, encode(intent, nil, intentKey), requestKey, responseKey, 404)
	accepted := call(h, occurrenceDispatchPath, encode(intent, payload, intentKey), requestKey, responseKey, 200)
	for _, path := range []string{occurrenceDispatchPath, occurrenceReconcilePath} {
		var body []byte
		if path == occurrenceDispatchPath {
			body = payload
		}
		recovered := call(h, path, encode(intent, body, intentKey), requestKey, responseKey, 200)
		for _, key := range []string{"session_id", "run_id", "occurrence_id", "intent_sha256", "accepted_at"} {
			if recovered[key] != accepted[key] {
				t.Fatalf("reconciliation changed %s", key)
			}
		}
	}
	forged := intent
	forged.Nonce = uuid.NewString()
	call(h, occurrenceReconcilePath, encode(forged, nil, intentKey), requestKey, responseKey, 409)
	forged = intent
	forged.OccurrenceID = uuid.NewString()
	call(h, occurrenceDispatchPath, encode(forged, payload, intentKey), requestKey, responseKey, 409)
	forged = intent
	forged.TargetDigest = strings.Repeat("3", 64)
	call(h, occurrenceDispatchPath, encode(forged, payload, intentKey), requestKey, responseKey, 403)
	if status, _, _ := requestHTTP(t, public, http.MethodPost, occurrenceDispatchPath, `{}`, "key", ""); status != 404 {
		t.Fatalf("public exposed private occurrence route: %d", status)
	}
	acceptedSID, acceptedRID := uuid.MustParse(accepted["session_id"]), uuid.MustParse(accepted["run_id"])
	terminal := map[string]string{"schema": "scheduled_occurrence_terminal_request.v1", "occurrence_id": oid, "intent_sha256": accepted["intent_sha256"], "session_id": acceptedSID.String(), "run_id": acceptedRID.String(), "result_sha256": hashOccurrence([]byte("synthetic final answer"))}
	call(box, occurrenceTerminalPath, terminal, boxRequestKey, boxResponseKey, 403)
	if _, err := s.Admit(t.Context(), store.Admission{SessionID: acceptedSID, RunID: acceptedRID, Key: uuid.New(), Messages: []session.TextMessage{{Text: "unauthenticated continuation"}}}); err == nil {
		t.Fatal("ordinary API steered a protected scheduled run")
	}
	if err := s.Mutate(t.Context(), acceptedSID, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, acceptedSID, acceptedRID)
		if err != nil {
			return err
		}
		m := store.MessageRecord{Message: session.Message{ID: uuid.New(), SessionID: acceptedSID, RunID: acceptedRID, Role: "assistant", Kind: new("answer"), Text: "synthetic final answer"}}
		if err := store.PublishMessage(t.Context(), tx, record, &m); err != nil {
			return err
		}
		return store.Finish(t.Context(), tx, record, &run, session.Completed, nil, nil)
	}); err != nil {
		t.Fatal(err)
	}
	result := call(box, occurrenceTerminalPath, terminal, boxRequestKey, boxResponseKey, 200)
	if result["target_digest"] != enrollment.TargetDigest || result["registration_digest"] != enrollment.RegistrationDigest || result["final_message_id"] == "" {
		t.Fatal("terminal receipt omitted its persisted binding")
	}
	terminal["result_sha256"] = strings.Repeat("f", 64)
	call(box, occurrenceTerminalPath, terminal, boxRequestKey, boxResponseKey, 403)
	terminal["result_sha256"] = result["result_sha256"]
	terminal["run_id"] = uuid.NewString()
	call(box, occurrenceTerminalPath, terminal, boxRequestKey, boxResponseKey, 403)
	cancelled := intent
	cancelled.OccurrenceID, cancelled.RequestKey, cancelled.Nonce = uuid.NewString(), uuid.NewString(), uuid.NewString()
	cancelledPair := call(h, occurrenceDispatchPath, encode(cancelled, payload, intentKey), requestKey, responseKey, 200)
	if _, err := s.Cancel(t.Context(), uuid.MustParse(cancelledPair["session_id"]), uuid.MustParse(cancelledPair["run_id"])); err != nil {
		t.Fatal(err)
	}
	if got := call(h, occurrenceReconcilePath, encode(cancelled, nil, intentKey), requestKey, responseKey, 200); got["run_id"] != cancelledPair["run_id"] {
		t.Fatal("cancellation rewrote acceptance")
	}
	terminal["session_id"], terminal["run_id"], terminal["occurrence_id"], terminal["intent_sha256"] = cancelledPair["session_id"], cancelledPair["run_id"], cancelledPair["occurrence_id"], cancelledPair["intent_sha256"]
	call(box, occurrenceTerminalPath, terminal, boxRequestKey, boxResponseKey, 403)

}
