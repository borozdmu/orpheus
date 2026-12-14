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
		_ = json.NewEncoder(w).Encode(map[string]bool{"revoked": true})
	}))
	defer server.Close()
	client := Client{HTTP: server.Client()}
	cfg := Config{Endpoint: server.URL, Protocol: agentcontract.Version, SecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET", TokenFile: "~/.kord/run.token", AudienceEndpoint: server.URL, AudienceSecretEnv: "SCHEDULE_CLEANUP_TEST_SECRET"}
	invocation, credential := uuid.New(), uuid.NewString()
	grant := Grant{CredentialID: credential, AccessToken: "not-sent-secret"}
	pending := ScheduleCleanupPending{Schema: "schedule-cleanup-pending.v1", InvocationID: invocation.String(), CredentialID: credential, IntentSHA256: strings.Repeat("a", 64), Source: "owner"}
	if err := client.RevokePendingSchedule(t.Context(), cfg, invocation, grant, pending); err != nil {
		t.Fatal(err)
	}
	if err := client.RevokePendingSchedule(t.Context(), cfg, invocation, grant, pending); err != nil {
		t.Fatal(err)
	}
	completion := ScheduleCompletion{ScheduleCleanupPending: pending, Status: "completed"}
	completion.Schema = "schedule-completion.v1"
	if err := client.RevokeCompletedSchedule(t.Context(), cfg, invocation, grant, completion); err != nil {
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
