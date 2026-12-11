package store

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestRunAuthorityMultiServiceRenewal(t *testing.T) {
	now := time.Now().UTC()
	state := servicecredentials.State{Entries: map[string]servicecredentials.Entry{
		"kord":  {Grant: servicecredentials.Grant{CredentialID: "one", ScopeKey: "scope", AccessToken: "fixture-one", ExpiresAt: now.Add(time.Minute), RunExpiresAt: now.Add(time.Hour)}},
		"other": {Grant: servicecredentials.Grant{CredentialID: "two", ScopeKey: "scope", AccessToken: "fixture-two", ExpiresAt: now.Add(time.Minute), RunExpiresAt: now.Add(time.Hour)}},
	}}
	fresh := servicecredentials.State{Entries: map[string]servicecredentials.Entry{}}
	for name, entry := range state.Entries {
		entry.Grant.ExpiresAt = entry.Grant.ExpiresAt.Add(time.Minute)
		fresh.Entries[name] = entry
	}
	if !sameAuthorityState(state, fresh) {
		t.Fatal("independent lease extensions denied")
	}
	changed := fresh.Entries["other"]
	changed.Grant.ScopeKey = "different"
	fresh.Entries["other"] = changed
	if sameAuthorityState(state, fresh) {
		t.Fatal("changed scope accepted")
	}
	changed.Grant.ScopeKey = "scope"
	changed.Grant.ExpiresAt = now.Add(-time.Second)
	fresh.Entries["other"] = changed
	if sameAuthorityState(state, fresh) {
		t.Fatal("lease shortened")
	}
	delete(fresh.Entries, "other")
	if sameAuthorityState(state, fresh) {
		t.Fatal("missing grant accepted")
	}
}

func TestRunAuthorityRouteProofRequiresExplicitTopic(t *testing.T) {
	now := time.Now().UTC()
	req := RunRouteVerificationRequest{RequestID: uuid.New(), InvocationID: uuid.New(), AssignmentDigest: "digest", Connector: "telegram", Source: "bot", Chat: "room"}
	proof := RunRouteVerification{RequestID: req.RequestID, InvocationID: req.InvocationID, AssignmentDigest: req.AssignmentDigest,
		Delivery: ConfirmedRoute{Connector: req.Connector, Source: req.Source, Chat: req.Chat}, VerifiedAt: now}
	if sameRunRouteDecision(req, proof, now) {
		t.Fatal("missing topic accepted")
	}
	proof.Delivery.Thread = new("")
	if !sameRunRouteDecision(req, proof, now) {
		t.Fatal("explicit no-topic rejected")
	}
	proof.Delivery.Thread = new("42")
	if !sameRunRouteDecision(req, proof, now) {
		t.Fatal("confirmed topic rejected")
	}
	proof.Delivery.Chat = "other"
	if sameRunRouteDecision(req, proof, now) {
		t.Fatal("cross-chat proof accepted")
	}
}

func TestRunAuthorityRequiresConfiguredVerifier(t *testing.T) {
	var s Store
	_, err := s.ResolveRunAuthority(context.Background(), uuid.New(), uuid.New(), "fixture")
	if err == nil || err.Error() != "run_authority_unavailable" {
		t.Fatalf("missing configuration: %v", err)
	}
	problem, ok := errors.AsType[*session.APIError](err)
	if !ok || problem.Status != 503 {
		t.Fatalf("missing configuration status: %v", err)
	}
}
