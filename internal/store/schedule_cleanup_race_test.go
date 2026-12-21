//go:build integration

package store

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func TestCleanupPendingCASRechecksExactRacedDisposition(t *testing.T) {
	s := fixture(t)
	t.Setenv("TEST_CLEANUP_RACE_KEY", strings.Repeat("q", 40))
	for _, tc := range []struct {
		name      string
		state     string
		ack       string
		wantError bool
		wantCalls int32
	}{
		{"already pending", "pending", "", false, 0},
		{"already confirmed", "cleared", "confirmed", false, 1},
		{"already adverse", "cleared", "adverse", false, 1},
		{"cleared but unknown", "cleared", "pending", true, 1},
		{"missing", "missing", "", true, 0},
		{"wrong invocation", "other", "", true, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls atomic.Int32
			issuer := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls.Add(1)
				var req map[string]any
				if json.NewDecoder(r.Body).Decode(&req) != nil || req["cleanup_pending"] == nil || req["completion"] != nil || tc.ack == "" {
					t.Error("unexpected cleanup recheck")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"revoked": true, "cleanup": tc.ack})
			}))
			defer issuer.Close()
			s.CredentialClient = servicecredentials.Client{HTTP: issuer.Client()}
			a, err := s.Admit(t.Context(), request())
			if err != nil {
				t.Fatal(err)
			}
			invocation := uuid.New()
			q := db.New(s.Pool)
			if tc.state != "missing" {
				stored := invocation
				if tc.state == "other" {
					stored = uuid.New()
				}
				if err := q.InsertServiceCredentials(t.Context(), db.InsertServiceCredentialsParams{RunID: a.RunID, InvocationID: stored, AccessContext: json.RawMessage(`{}`), Scopes: json.RawMessage(`{}`), Ciphertext: "standalone-latch-test"}); err != nil {
					t.Fatal(err)
				}
				if tc.state == "pending" {
					n, err := q.MarkScheduleCleanupPending(t.Context(), db.MarkScheduleCleanupPendingParams{RunID: a.RunID, InvocationID: invocation})
					if err != nil || n != 1 {
						t.Fatal("could not establish committed pending race", n, err)
					}
				} else if err := q.MarkCredentialsRevoked(t.Context(), a.RunID); err != nil {
					t.Fatal(err)
				}
			}
			entry := servicecredentials.Entry{Config: servicecredentials.Config{Endpoint: issuer.URL, Protocol: agentcontract.Version, SecretEnv: "TEST_CLEANUP_RACE_KEY", TokenFile: "~/.kord/run.token", AudienceEndpoint: issuer.URL, AudienceSecretEnv: "TEST_CLEANUP_RACE_KEY"}, Grant: servicecredentials.Grant{CredentialID: uuid.NewString()}}
			pending := servicecredentials.ScheduleCleanupPending{InvocationID: invocation.String(), RunID: a.RunID.String(), CredentialID: entry.Grant.CredentialID}
			err = s.markScheduleCleanupPending(t.Context(), a.RunID, invocation, entry, pending)
			if (err != nil) != tc.wantError || calls.Load() != tc.wantCalls {
				t.Fatalf("cleanup race result err=%v checks=%d", err, calls.Load())
			}
			if tc.state == "cleared" {
				row, err := q.GetServiceCredentials(t.Context(), a.RunID)
				if err != nil || row.RevokedAt == nil || row.ScheduleCleanupRetryAt != nil {
					t.Fatal("raced terminal or unknown state reopened", err)
				}
			}
		})
	}
}
