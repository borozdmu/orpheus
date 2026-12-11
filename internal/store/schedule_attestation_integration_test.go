//go:build integration

package store

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func scheduleAttestationFixture(t *testing.T, private bool) (*Store, LocalScheduleSnapshotRequest) {
	t.Helper()
	s, accepted, a, grant := runAuthorityFixture(t, private)
	state, err := s.ServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID)
	if err != nil {
		t.Fatal(err)
	}
	// Use a retained-eligible agent for both kinds; eligible need not be retained.
	a.Agent = "mark"
	if err := a.Seal(strings.Repeat("w", 40)); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	state.Context.Assignment = new(json.RawMessage(raw))
	if err := s.SaveServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID, state); err != nil {
		t.Fatal(err)
	}
	s.RunAuthority.AgentProfiles = map[string]string{"mark": "default"}
	var challenge [32]byte
	challenge[0] = 1
	return s, LocalScheduleSnapshotRequest{RequestID: uuid.New(), Challenge: challenge, Purpose: LocalScheduleAssignmentSnapshotPurpose, InvocationID: a.InvocationID, CredentialID: grant.CredentialID, Credential: grant.AccessToken, AssignmentDigest: a.Confirmation.Digest}
}

func TestScheduleAttestationLegacyWithoutProofDenied(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "ordinary", true: "private"}[private], func(t *testing.T) {
			s, req := scheduleAttestationFixture(t, private)
			if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
				t.Fatal("legacy run without admission proof was accepted")
			}
		})
	}
}

func TestScheduleAttestationRejectsAssertionsAndRevocation(t *testing.T) {
	for _, tc := range []string{"no-config", "wrong-profile", "wrong-agent", "zero-challenge", "purpose", "invocation", "credential", "wrong-token", "empty-token", "oversized-token", "digest", "cancel", "revoke", "lost-grant", "expired-grant", "actor-swap", "forged-signature", "stale-signature"} {
		t.Run(tc, func(t *testing.T) {
			s, req := scheduleAttestationFixture(t, false)
			row, err := db.New(s.Pool).InvocationRun(t.Context(), req.InvocationID)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "no-config":
				s.RunAuthority = nil
			case "wrong-profile":
				s.RunAuthority.AgentProfiles["mark"] = "other"
			case "wrong-agent":
				s.RunAuthority.AgentProfiles = map[string]string{"other": "default"}
			case "zero-challenge":
				req.Challenge = [32]byte{}
			case "purpose":
				req.Purpose = "create"
			case "invocation":
				req.InvocationID = uuid.New()
			case "credential":
				req.CredentialID = "other"
			case "wrong-token":
				req.Credential = "other-valid-looking-token"
			case "empty-token":
				req.Credential = ""
			case "oversized-token":
				req.Credential = strings.Repeat("x", 8193)
			case "digest":
				req.AssignmentDigest = strings.Repeat("0", 64)
			case "cancel":
				if _, err := s.Cancel(t.Context(), row.SessionID, row.ID); err != nil {
					t.Fatal(err)
				}
			case "revoke":
				if err := db.New(s.Pool).MarkCredentialsRevoked(t.Context(), row.ID); err != nil {
					t.Fatal(err)
				}
			case "lost-grant", "expired-grant", "actor-swap", "forged-signature", "stale-signature":
				state, err := s.ServiceCredentials(t.Context(), row.SessionID, row.ID)
				if err != nil {
					t.Fatal(err)
				}
				if tc == "lost-grant" {
					entry := state.Entries["kord"]
					delete(state.Entries, "kord")
					state.Entries["other"] = entry
				} else if tc == "expired-grant" {
					entry := state.Entries["kord"]
					entry.Grant.ExpiresAt = time.Now().Add(-time.Second)
					state.Entries["kord"] = entry
				} else {
					var a agentcontract.Assignment
					if err := json.Unmarshal(*state.Context.Assignment, &a); err != nil {
						t.Fatal(err)
					}
					switch tc {
					case "actor-swap":
						state.Context.Subject.ID = "11"
					case "forged-signature":
						a.Text = "forged"
					case "stale-signature":
						a.Confirmation.ObservedAt = time.Now().Add(-21 * time.Minute)
						if err := a.Seal(strings.Repeat("w", 40)); err != nil {
							t.Fatal(err)
						}
						req.AssignmentDigest = a.Confirmation.Digest
					}
					raw, err := json.Marshal(a)
					if err != nil {
						t.Fatal(err)
					}
					state.Context.Assignment = new(json.RawMessage(raw))
				}
				if err := s.SaveServiceCredentials(t.Context(), row.SessionID, row.ID, state); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.SnapshotLocalScheduleAssignment(t.Context(), req); err == nil {
				t.Fatalf("accepted %s", tc)
			}
		})
	}
}
