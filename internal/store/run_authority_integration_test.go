//go:build integration

package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

type testRunRouteVerifier func(context.Context, RunRouteVerificationRequest) (RunRouteVerification, error)

func (f testRunRouteVerifier) VerifyRunRoute(ctx context.Context, req RunRouteVerificationRequest) (RunRouteVerification, error) {
	return f(ctx, req)
}

func matchingRouteVerifier() testRunRouteVerifier {
	return func(_ context.Context, req RunRouteVerificationRequest) (RunRouteVerification, error) {
		return RunRouteVerification{RequestID: req.RequestID, InvocationID: req.InvocationID, AssignmentDigest: req.AssignmentDigest,
			Delivery: ConfirmedRoute{Connector: req.Connector, Source: req.Source, Chat: req.Chat, Thread: new("")}, VerifiedAt: time.Now().UTC()}, nil
	}
}

type testRunGrantVerifier func(context.Context, RunGrantVerificationRequest) (RunGrantVerification, error)

func (f testRunGrantVerifier) VerifyRunGrant(ctx context.Context, req RunGrantVerificationRequest) (RunGrantVerification, error) {
	return f(ctx, req)
}

func runAuthorityFixture(t *testing.T, private bool) (*Store, session.Acceptance, agentcontract.Assignment, servicecredentials.Grant) {
	t.Helper()
	return runAuthorityForAgent(t, private, "second-agent")
}

func runAuthorityForAgent(t *testing.T, private bool, agent string) (*Store, session.Acceptance, agentcontract.Assignment, servicecredentials.Grant) {
	t.Helper()
	s := fixture(t)
	key := strings.Repeat("w", 40)
	t.Setenv("RUN_AUTHORITY_TEST_OWNER", key)
	t.Setenv("RUN_AUTHORITY_TEST_ISSUER", strings.Repeat("i", 40))
	witness := func(context.Context, agentcontract.Assignment) error { return nil }
	server := httptest.NewTLSServer(agentcontract.ConnectorHandler(func() string { return key }, witness, nil, witness))
	t.Cleanup(server.Close)
	s.CredentialClient.HTTP = server.Client()
	author := agentcontract.Principal{Namespace: "telegram:dm", ID: "10", PrincipalID: "21"}
	a := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: uuid.New(), Agent: agent, Author: author,
		Readers: []agentcontract.Principal{author}, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true},
		Delivery: agentcontract.Route{Connector: "telegram", Source: "bot", Chat: "10", Thread: uuid.NewString(), Message: "100"}, Text: "must not leak", Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC()}}
	if private {
		member := author
		member.Namespace = "telegram:team"
		a.PrivateGroup = &agentcontract.PrivateGroup{Author: member, Audience: agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-managed", ChannelID: "-70", Complete: true}, Readers: []agentcontract.Principal{member}, UpdateID: 88}
	}
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	grant := servicecredentials.Grant{CredentialID: "synthetic-grant", AccessToken: "synthetic-token", ScopeKey: "scope", ExpiresAt: time.Now().UTC().Add(4 * time.Minute), RunExpiresAt: time.Now().UTC().Add(10 * time.Minute)}
	cfg := servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: server.URL + "/issuer", SecretEnv: "RUN_AUTHORITY_TEST_ISSUER", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"telegram/bot": {Endpoint: server.URL, SecretEnv: "RUN_AUTHORITY_TEST_OWNER"}}}
	req := request()
	accepted, err := s.Accept(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	state := servicecredentials.State{RetainedAssignment: private, Context: session.AccessContext{Assignment: new(json.RawMessage(raw)), InvocationID: a.InvocationID, Subject: session.AccessSubject{Namespace: author.Namespace, ID: author.ID}, ScopeContext: session.AccessScopeContext{}, ContextObservedAt: a.Confirmation.ObservedAt}, Entries: map[string]servicecredentials.Entry{"kord": {Config: cfg, Grant: grant}}}
	if err := s.Mutate(t.Context(), accepted.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
		if err := s.insertCredentials(t.Context(), tx, *record, accepted.RunID, state); err != nil {
			return err
		}
		run, err := GetRun(t.Context(), tx, accepted.SessionID, accepted.RunID)
		if err != nil {
			return err
		}
		run.Status = session.Running
		return PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	s.RunAuthority = &RunAuthorityConfig{AgentProfiles: map[string]string{a.Agent: "default"}, GrantVerifier: matchingVerifier(grant), RouteVerifier: matchingRouteVerifier()}
	return s, accepted, a, grant
}

func matchingVerifier(grant servicecredentials.Grant) testRunGrantVerifier {
	return func(_ context.Context, req RunGrantVerificationRequest) (RunGrantVerification, error) {
		return RunGrantVerification{RequestID: req.RequestID, InvocationID: req.InvocationID, Service: req.Service, AssignmentDigest: req.AssignmentDigest, CredentialID: grant.CredentialID, Agent: req.Agent, SessionProfile: req.SessionProfile, ExpiresAt: grant.ExpiresAt, RunExpiresAt: grant.RunExpiresAt, VerifiedAt: time.Now().UTC()}, nil
	}
}

func TestRunAuthorityStoredAssignmentAndPrivateRoute(t *testing.T) {
	for _, private := range []bool{false, true} {
		t.Run(map[bool]string{false: "direct", true: "private-group"}[private], func(t *testing.T) {
			s, accepted, assignment, grant := runAuthorityFixture(t, private)
			got, err := s.ResolveRunAuthority(t.Context(), accepted.RunID, assignment.InvocationID, grant.AccessToken)
			if private {
				if err == nil {
					t.Fatal("retained private-group accepted before Provider support")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if got.Agent != assignment.Agent || got.Actor.ID != assignment.Author.ID || got.Actor.PrincipalID != assignment.Author.PrincipalID || got.Delivery.Chat != assignment.Delivery.Chat || got.Delivery.Thread != "" {
				t.Fatal("incorrect authority projection")
			}
			raw, err := json.Marshal(got)
			if err != nil || strings.Contains(string(raw), grant.AccessToken) || strings.Contains(string(raw), assignment.Text) || strings.Contains(string(raw), `"Message"`) {
				t.Fatal("projection leaked sensitive data")
			}
		})
	}
}

func TestRunAuthorityRenewRaceAcceptsOnlyImmutableGrant(t *testing.T) {
	s, accepted, assignment, grant := runAuthorityFixture(t, false)
	s.RunAuthority.GrantVerifier = testRunGrantVerifier(func(ctx context.Context, req RunGrantVerificationRequest) (RunGrantVerification, error) {
		state, err := s.ServiceCredentials(ctx, accepted.SessionID, accepted.RunID)
		if err != nil {
			t.Fatal(err)
		}
		entry := state.Entries["kord"]
		entry.Grant.ExpiresAt = entry.Grant.ExpiresAt.Add(time.Minute)
		state.Entries["kord"] = entry
		if err := s.SaveServiceCredentials(ctx, accepted.SessionID, accepted.RunID, state); err != nil {
			t.Fatal(err)
		}
		return matchingVerifier(grant)(ctx, req)
	})
	got, err := s.ResolveRunAuthority(t.Context(), accepted.RunID, assignment.InvocationID, grant.AccessToken)
	if err != nil || got.ExpiresAt.After(grant.ExpiresAt) {
		t.Fatalf("renewal changed authority: %v", err)
	}
}

func TestRunAuthorityRejectsInvalidEvidenceAndRaces(t *testing.T) {
	for _, tc := range []string{"nil-verifier", "nil-route-verifier", "missing-thread", "unbound-agent", "wrong-route", "wrong-route-digest", "stale-route", "wrong-token", "wrong-run", "wrong-invocation", "wrong-credential-id", "wrong-digest", "wrong-request", "wrong-service", "wrong-provider-invocation", "wrong-agent", "wrong-profile", "expired-provider", "stale-decision", "future-decision", "provider-unavailable", "expired-stored", "tampered-assignment", "connector-rejected", "cancel-race", "revoke-race", "grant-race"} {
		t.Run(tc, func(t *testing.T) {
			s, accepted, assignment, grant := runAuthorityFixture(t, false)
			run, invocation, token := accepted.RunID, assignment.InvocationID, grant.AccessToken
			var routes RunRouteVerifier = testRunRouteVerifier(func(ctx context.Context, req RunRouteVerificationRequest) (RunRouteVerification, error) {
				decision, _ := matchingRouteVerifier()(ctx, req)
				switch tc {
				case "missing-thread":
					decision.Delivery.Thread = nil
				case "wrong-route":
					decision.Delivery.Chat = "11"
				case "wrong-route-digest":
					decision.AssignmentDigest = strings.Repeat("0", 64)
				case "stale-route":
					decision.VerifiedAt = time.Now().Add(-2 * time.Minute)
				}
				return decision, nil
			})
			if tc == "expired-stored" || tc == "tampered-assignment" || tc == "connector-rejected" {
				state, err := s.ServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID)
				if err != nil {
					t.Fatal(err)
				}
				entry := state.Entries["kord"]
				switch tc {
				case "expired-stored":
					entry.Grant.ExpiresAt = time.Now().Add(-time.Second)
				case "tampered-assignment":
					var changed agentcontract.Assignment
					if err := json.Unmarshal(*state.Context.Assignment, &changed); err != nil {
						t.Fatal(err)
					}
					changed.Text = "modified after signing"
					raw, err := json.Marshal(changed)
					if err != nil {
						t.Fatal(err)
					}
					state.Context.Assignment = new(json.RawMessage(raw))
				case "connector-rejected":
					entry.Config.AudienceConnectors = map[string]servicecredentials.AudienceConnector{"telegram/other": entry.Config.AudienceConnectors["telegram/bot"]}
				}
				state.Entries["kord"] = entry
				if err := s.SaveServiceCredentials(t.Context(), accepted.SessionID, accepted.RunID, state); err != nil {
					t.Fatal(err)
				}
			}
			var verifier RunGrantVerifier = testRunGrantVerifier(func(ctx context.Context, req RunGrantVerificationRequest) (RunGrantVerification, error) {
				decision, _ := matchingVerifier(grant)(ctx, req)
				switch tc {
				case "wrong-credential-id":
					decision.CredentialID = "other"
				case "wrong-digest":
					decision.AssignmentDigest = strings.Repeat("0", 64)
				case "wrong-request":
					decision.RequestID = uuid.New()
				case "wrong-service":
					decision.Service = "other"
				case "wrong-provider-invocation":
					decision.InvocationID = uuid.New()
				case "wrong-agent":
					decision.Agent = "another-agent"
				case "wrong-profile":
					decision.SessionProfile = "another-profile"
				case "expired-provider":
					decision.ExpiresAt = time.Now().Add(-time.Second)
				case "stale-decision":
					decision.VerifiedAt = time.Now().Add(-2 * time.Minute)
				case "future-decision":
					decision.VerifiedAt = time.Now().Add(time.Minute)
				case "provider-unavailable":
					return RunGrantVerification{}, errors.New("synthetic provider failure")
				case "cancel-race":
					if _, err := s.Cancel(ctx, accepted.SessionID, accepted.RunID); err != nil {
						t.Fatal(err)
					}
				case "revoke-race":
					if err := db.New(s.Pool).MarkCredentialsRevoked(ctx, accepted.RunID); err != nil {
						t.Fatal(err)
					}
				case "grant-race":
					state, err := s.ServiceCredentials(ctx, accepted.SessionID, accepted.RunID)
					if err != nil {
						t.Fatal(err)
					}
					entry := state.Entries["kord"]
					entry.Grant.ScopeKey = "changed"
					state.Entries["kord"] = entry
					if err := s.SaveServiceCredentials(ctx, accepted.SessionID, accepted.RunID, state); err != nil {
						t.Fatal(err)
					}
				}
				return decision, nil
			})
			switch tc {
			case "nil-verifier":
				verifier = nil
			case "nil-route-verifier":
				routes = nil
			case "unbound-agent":
				s.RunAuthority.AgentProfiles[assignment.Agent] = "other"
			case "wrong-token":
				token = "other"
			case "wrong-run":
				run = uuid.New()
			case "wrong-invocation":
				invocation = uuid.New()
			}
			s.RunAuthority.GrantVerifier = verifier
			s.RunAuthority.RouteVerifier = routes
			if got, err := s.ResolveRunAuthority(t.Context(), run, invocation, token); err == nil || got.Agent != "" {
				t.Fatalf("accepted %s", tc)
			}
		})
	}
}

type afterAudienceCheck struct {
	http.RoundTripper
	after func()
}

func (c afterAudienceCheck) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := c.RoundTripper.RoundTrip(req)
	if err == nil && resp.StatusCode == http.StatusOK {
		c.after()
	}
	return resp, err
}

func TestServiceActivityBindsInvocation(t *testing.T) {
	s, a, assignment, _ := runAuthorityFixture(t, false)
	ctx := t.Context()
	other, err := s.Accept(ctx, request())
	if err != nil {
		t.Fatal(err)
	}
	for _, pair := range [][2]*uuid.UUID{
		{&a.SessionID, nil}, {nil, &a.RunID}, {&a.SessionID, &other.RunID},
		{&other.SessionID, &a.RunID}, {&other.SessionID, &other.RunID},
	} {
		requireCode(t, s.ConfirmInvocation(ctx, assignment.InvocationID, nil, pair[0], pair[1]), "audience_unconfirmed")
	}
	if _, err := s.Pool.Exec(ctx, "UPDATE runs SET created_at=now()-interval '3 hours' WHERE id=$1", a.RunID); err != nil {
		t.Fatal(err)
	}
	confirm := func() error {
		return s.ConfirmInvocation(ctx, assignment.InvocationID, nil, &a.SessionID, &a.RunID)
	}
	if err := confirm(); err != nil {
		t.Fatal(err)
	}
	// Register cancellation after a successful connector response but before
	// Core returns its decision. No sleeps or timing assumptions.
	cancelled := false
	client := s.CredentialClient.HTTP
	client.Transport = afterAudienceCheck{client.Transport, func() {
		if _, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil {
			t.Error(err)
		}
		cancelled = true
	}}
	requireCode(t, confirm(), "audience_unconfirmed")
	if !cancelled {
		t.Fatal("test did not reach the connector")
	}
	requireCode(t, confirm(), "audience_unconfirmed")
}

func TestConfirmInvocationDuringRenewal(t *testing.T) {
	for _, change := range []string{"renew", "continuous", "credential", "scope", "token", "deadline", "assignment", "revoked"} {
		t.Run(change, func(t *testing.T) {
			s, a, assignment, _ := runAuthorityFixture(t, false)
			ctx := t.Context()
			state, err := s.ServiceCredentials(ctx, a.SessionID, a.RunID)
			if err != nil {
				t.Fatal(err)
			}
			entry := state.Entries["kord"]
			save := func() {
				state.Entries["kord"] = entry
				if err := s.SaveServiceCredentials(ctx, a.SessionID, a.RunID, state); err != nil {
					t.Fatal(err)
				}
			}
			if change == "renew" {
				entry.Grant.ExpiresAt = time.Now().UTC().Add(2 * time.Second)
				save()
			}
			if change == "continuous" {
				assignment.Agent, assignment.ContinuousRun = "mark", true
				if err := assignment.Seal(os.Getenv("RUN_AUTHORITY_TEST_OWNER")); err != nil {
					t.Fatal(err)
				}
				raw, err := json.Marshal(assignment)
				if err != nil {
					t.Fatal(err)
				}
				state.Context.Assignment = new(json.RawMessage(raw))
				state.RetainedAssignment = true
				entry.Grant.ContinuousRun = true
				entry.Grant.RunExpiresAt = entry.Grant.ExpiresAt.Add(15 * time.Minute)
				save()
			}
			checked := false
			client := s.CredentialClient.HTTP
			client.Transport = afterAudienceCheck{client.Transport, func() {
				checked = true
				oldExpiry := entry.Grant.ExpiresAt
				entry.Grant.ExpiresAt = oldExpiry.Add(time.Minute)
				switch change {
				case "credential":
					entry.Grant.CredentialID = "another"
				case "scope":
					entry.Grant.ScopeKey = "another"
				case "token":
					entry.Grant.AccessToken = "another"
				case "deadline", "continuous":
					entry.Grant.RunExpiresAt = entry.Grant.RunExpiresAt.Add(time.Minute)
				case "assignment":
					state.Context.Assignment = nil
				case "revoked":
					if err := db.New(s.Pool).MarkCredentialsRevoked(ctx, a.RunID); err != nil {
						t.Fatal(err)
					}
					return
				}
				save()
				if change == "renew" {
					// The worker saved the renewal while the connector was replying.
					time.Sleep(time.Until(oldExpiry))
				}
			}}
			err = s.ConfirmInvocation(ctx, assignment.InvocationID, nil, &a.SessionID, &a.RunID)
			if !checked {
				t.Fatal("did not reach audience confirmation")
			}
			if change != "renew" && change != "continuous" {
				requireCode(t, err, "audience_unconfirmed")
			} else if err != nil {
				t.Fatal("the same renewed grant should remain active", err)
			}
		})
	}
}

func TestConfirmBoundKordWithoutAssignment(t *testing.T) {
	ctx := t.Context()
	s, req, calls, _, _ := protectedFixture(t)
	s.Profiles.Services["kord"].Provider.ContextFields = []string{"scope_context", "context_observed_at"}
	access := req.Create.AccessContext
	access.ScopeContext = session.AccessScopeContext{
		"actor_user_id": json.RawMessage("1"), "reader_user_ids": json.RawMessage("[1]"),
		"agent_id": json.RawMessage(`"devkord"`), "policy_space_id": json.RawMessage(`"dm"`),
	}
	a, err := s.Accept(ctx, req)
	if err != nil || calls.Load() != 1 {
		t.Fatal("expected a grant from the test issuer", err)
	}
	confirm := func() error {
		return s.ConfirmInvocation(ctx, access.InvocationID, nil, &a.SessionID, &a.RunID)
	}
	if err := confirm(); err != nil {
		t.Fatal("bound Kord grant rejected", err)
	}
	requireCode(t, s.ConfirmInvocation(ctx, access.InvocationID, nil, nil, nil), "audience_unconfirmed")
	requireCode(t, s.ConfirmInvocation(ctx, access.InvocationID, new(strings.Repeat("a", 64)), &a.SessionID, &a.RunID), "audience_unconfirmed")
	otherAccess := *access
	otherAccess.InvocationID = uuid.New()
	req.Key, req.Create.AccessContext = uuid.New(), &otherAccess
	other, err := s.Accept(ctx, req)
	if err != nil || calls.Load() != 2 {
		t.Fatal("expected a second independent grant", err)
	}
	requireCode(t, s.ConfirmInvocation(ctx, access.InvocationID, nil, &a.SessionID, &other.RunID), "audience_unconfirmed")
	requireCode(t, s.ConfirmInvocation(ctx, otherAccess.InvocationID, nil, &a.SessionID, &a.RunID), "audience_unconfirmed")
	requireCode(t, s.ConfirmInvocation(ctx, access.InvocationID, nil, &other.SessionID, &other.RunID), "audience_unconfirmed")
	state, err := s.ServiceCredentials(ctx, a.SessionID, a.RunID)
	if err != nil {
		t.Fatal(err)
	}
	original := state.Entries["kord"]
	for _, change := range []string{"other-service", "missing-id", "missing-scope", "missing-token", "expired", "no-context", "retained", "assignment"} {
		t.Run(change, func(t *testing.T) {
			changed, entry := state, original
			service := "kord"
			switch change {
			case "other-service":
				service = "other"
			case "missing-id":
				entry.Grant.CredentialID = ""
			case "missing-scope":
				entry.Grant.ScopeKey = ""
			case "missing-token":
				entry.Grant.AccessToken = ""
			case "expired":
				entry.Grant.ExpiresAt = time.Now().Add(-time.Minute)
			case "no-context":
				entry.Config.ContextFields = nil
			case "retained":
				changed.RetainedAssignment = true
			case "assignment":
				changed.Context.Assignment = new(json.RawMessage(`{}`))
			}
			changed.Entries = map[string]servicecredentials.Entry{service: entry}
			if err := s.SaveServiceCredentials(ctx, a.SessionID, a.RunID, changed); err != nil {
				t.Fatal(err)
			}
			requireCode(t, confirm(), "audience_unconfirmed")
		})
	}
	if err := s.SaveServiceCredentials(ctx, a.SessionID, a.RunID, state); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Cancel(ctx, a.SessionID, a.RunID); err != nil {
		t.Fatal(err)
	}
	requireCode(t, confirm(), "audience_unconfirmed")
	if err := s.ConfirmInvocation(ctx, otherAccess.InvocationID, nil, &other.SessionID, &other.RunID); err != nil {
		t.Fatal("cancelling the first run affected the other grant", err)
	}
}
