package servicecredentials

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
)

func TestRoutineCleanupSharesOneIdentityDistinctFromBareRevocation(t *testing.T) {
	t.Setenv("SCHEDULE_CLEANUP_TEST_SECRET", strings.Repeat("q", 40))
	calls := make(chan map[string]any, 4)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input map[string]any
		if r.Header.Get("Authorization") != "Bearer "+strings.Repeat("q", 40) || json.NewDecoder(r.Body).Decode(&input) != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		calls <- input
		out := map[string]any{"revoked": true}
		if input["cleanup_pending"] != nil {
			out["cleanup"] = CleanupPending
		}
		if input["completion"] != nil {
			out["cleanup"] = CleanupConfirmed
		}
		_ = json.NewEncoder(w).Encode(out)
	}))
	defer server.Close()
	client := Client{HTTP: server.Client()}
	cfg := Config{Endpoint: server.URL, Protocol: agentcontract.Version, SecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET", TokenFile: "~/.kord/run.token", AudienceEndpoint: server.URL, AudienceSecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET"}
	invocation, credential := uuid.New(), uuid.NewString()
	grant := Grant{CredentialID: credential, AccessToken: "not-sent-secret"}
	pending := ScheduleCleanupPending{Schema: "schedule-cleanup-pending.v1", InvocationID: invocation.String(), CredentialID: credential, IntentSHA256: strings.Repeat("a", 64), Source: "owner"}
	if ack, err := client.RevokePendingSchedule(t.Context(), cfg, invocation, grant, pending); err != nil || ack != CleanupPending {
		t.Fatal(err)
	}
	if ack, err := client.RevokePendingSchedule(t.Context(), cfg, invocation, grant, pending); err != nil || ack != CleanupPending {
		t.Fatal(err)
	}
	completion := ScheduleCompletion{ScheduleCleanupPending: pending, Status: "completed"}
	completion.Schema = "schedule-completion.v1"
	if ack, err := client.RevokeCompletedSchedule(t.Context(), cfg, invocation, grant, completion); err != nil || ack != CleanupConfirmed {
		t.Fatal(err)
	}
	if err := client.Revoke(t.Context(), cfg, "kord", invocation, grant); err != nil {
		t.Fatal(err)
	}
	first, retry, final, bare := <-calls, <-calls, <-calls, <-calls
	if first["request_id"] != retry["request_id"] || retry["request_id"] != final["request_id"] || final["request_id"] == bare["request_id"] {
		t.Fatal("routine lifecycle IDs changed or overlapped adverse revoke")
	}
	if first["cleanup_pending"] == nil || first["completion"] != nil || final["completion"] == nil || final["cleanup_pending"] != nil || bare["cleanup_pending"] != nil || bare["completion"] != nil {
		t.Fatal("cleanup and ordinary revoke phases were not disjoint")
	}
	for _, call := range []map[string]any{first, retry, final, bare} {
		raw, err := json.Marshal(call)
		if err != nil || strings.Contains(string(raw), grant.AccessToken) || call["credential_id"] != credential || call["invocation_id"] != invocation.String() {
			t.Fatal("cleanup lost identity or leaked token")
		}
	}
}

func TestTypedRevokeRejectsInvalidOrLegacyAcknowledgement(t *testing.T) {
	t.Setenv("SCHEDULE_CLEANUP_TEST_SECRET", strings.Repeat("q", 40))
	for _, tc := range []struct {
		name, body string
		status     int
		want       CleanupDisposition
	}{
		{"legacy", `{"revoked":true}`, 200, ""},
		{"duplicate", `{"revoked":true,"cleanup":"adverse","cleanup":"confirmed"}`, 200, ""},
		{"unknown", `{"revoked":true,"cleanup":"rejected"}`, 200, ""},
		{"false", `{"revoked":false,"cleanup":"confirmed"}`, 200, ""},
		{"wrong lifecycle", `{"revoked":true,"cleanup":"confirmed"}`, 409, ""},
		{"adverse", `{"revoked":true,"cleanup":"adverse"}`, 200, CleanupAdverse},
		{"still pending", `{"revoked":true,"cleanup":"pending"}`, 200, CleanupPending},
	} {
		t.Run(tc.name, func(t *testing.T) {
			server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = w.Write([]byte(tc.body))
			}))
			defer server.Close()
			cfg := Config{Endpoint: server.URL, Protocol: agentcontract.Version, SecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET", TokenFile: "~/.kord/run.token", AudienceEndpoint: server.URL, AudienceSecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET"}
			got, err := (Client{HTTP: server.Client()}).RevokeCompletedSchedule(t.Context(), cfg, uuid.New(), Grant{CredentialID: uuid.NewString()}, ScheduleCompletion{})
			if got != tc.want || (err != nil) != (tc.want == "") {
				t.Fatalf("unexpected classification (%s, %v)", got, err)
			}
		})
	}
}
