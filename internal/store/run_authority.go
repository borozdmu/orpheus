package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"reflect"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// RunAuthorityConfig is operator-owned tenant configuration, never a request.
// This revision does not load it from production settings or mount the API.
type RunAuthorityConfig struct {
	AgentProfiles map[string]string
	GrantVerifier RunGrantVerifier
	RouteVerifier RunRouteVerifier
}

// RunGrantVerifier is a trusted, tenant-scoped Provider boundary. There is no
// production implementation yet. The caller must not choose the verifier.
// Echoing an agent or session profile does not prove execution binding.
type RunGrantVerifier interface {
	VerifyRunGrant(context.Context, RunGrantVerificationRequest) (RunGrantVerification, error)
}

type RunGrantVerificationRequest struct {
	RequestID        uuid.UUID
	InvocationID     uuid.UUID
	Service          string
	AssignmentDigest string
	Credential       string
	Purpose          string
	Agent            string
	SessionProfile   string
}

type RunGrantVerification struct {
	RequestID        uuid.UUID
	InvocationID     uuid.UUID
	Service          string
	AssignmentDigest string
	CredentialID     string
	Agent            string
	SessionProfile   string
	ExpiresAt        time.Time
	RunExpiresAt     time.Time
	VerifiedAt       time.Time
}

// RunRouteVerifier resolves the transport-native route through the owning connector.
// A conversation identifier in an assignment is not necessarily a transport thread.
type RunRouteVerifier interface {
	VerifyRunRoute(context.Context, RunRouteVerificationRequest) (RunRouteVerification, error)
}

type RunRouteVerificationRequest struct {
	RequestID               uuid.UUID
	InvocationID            uuid.UUID
	AssignmentDigest        string
	Connector, Source, Chat string
}

type RunRouteVerification struct {
	RequestID        uuid.UUID
	InvocationID     uuid.UUID
	AssignmentDigest string
	Delivery         ConfirmedRoute
	VerifiedAt       time.Time
}

type RunAuthorityActor struct{ Namespace, ID, PrincipalID string }
type RunAuthorityRoute struct{ Connector, Source, Chat, Thread string }

type ConfirmedRoute struct {
	Connector, Source, Chat string
	// nil means missing; a non-nil empty string explicitly means no topic.
	Thread *string
}
type RunAuthority struct {
	RunID, InvocationID     uuid.UUID
	AssignmentDigest, Agent string
	Actor                   RunAuthorityActor
	PolicyAudience          agentcontract.Audience
	Delivery                RunAuthorityRoute
	ExpiresAt               time.Time
}

// ResolveRunAuthority checks local authority around a Provider decision and a
// fresh connector witness. It is not a schedule permission decision. The
// Provider decision is only a point-in-time check, not a distributed lock.
func (s *Store) ResolveRunAuthority(ctx context.Context, runID, invocation uuid.UUID, credential string) (RunAuthority, error) {
	var out RunAuthority
	unavailable := session.Problem(503, "run_authority_unavailable", "Run authority verification is unavailable.")
	denied := session.Problem(403, "run_authority_unconfirmed", "Run authority could not be confirmed.")
	if s.RunAuthority == nil || s.RunAuthority.GrantVerifier == nil || s.RunAuthority.RouteVerifier == nil || len(s.RunAuthority.AgentProfiles) == 0 {
		return out, unavailable
	}
	if runID == uuid.Nil || invocation == uuid.Nil || len(credential) == 0 || len(credential) > 8192 || strings.ContainsAny(credential, "\x00\r\n") {
		return out, denied
	}
	row, err := db.New(s.Pool).InvocationRun(ctx, invocation)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, denied
		}
		return out, unavailable
	}
	if row.ID != runID || row.CancelRequestedAt != nil || row.Status != session.Running {
		return out, denied
	}
	state, err := s.ServiceCredentials(ctx, row.SessionID, row.ID)
	if err != nil {
		return out, unavailable
	}
	if state.Context.InvocationID != invocation || state.Context.Assignment == nil || state.Expired(time.Now()) {
		return out, denied
	}
	entry, ok := state.Entries["kord"]
	if !ok || entry.Config.Protocol != agentcontract.Version || entry.Config.Validate() != nil || subtle.ConstantTimeCompare([]byte(credential), []byte(entry.Grant.AccessToken)) != 1 {
		return out, denied
	}
	a, err := agentcontract.DecodeForAction(*state.Context.Assignment)
	if err != nil || a.InvocationID != invocation || a.Author.Namespace != state.Context.Subject.Namespace || a.Author.ID != state.Context.Subject.ID || a.ReportJob != nil || state.RetainedAssignment || a.PrivateGroup != nil {
		return out, denied
	}
	if err := s.CredentialClient.VerifyAssignment(entry.Config, a); err != nil {
		return out, denied
	}
	record, err := GetSession(ctx, s.Pool, row.SessionID, false)
	if err != nil {
		return out, unavailable
	}
	if record.Configuration.Public.Agent.Profile == "" || s.RunAuthority.AgentProfiles[a.Agent] != record.Configuration.Public.Agent.Profile {
		return out, denied
	}
	request := RunGrantVerificationRequest{RequestID: uuid.New(), InvocationID: invocation, Service: "kord", AssignmentDigest: a.Confirmation.Digest, Credential: credential, Purpose: "run_authority", Agent: a.Agent, SessionProfile: record.Configuration.Public.Agent.Profile}
	verifyCtx, cancelVerify := context.WithTimeout(ctx, 10*time.Second)
	decision, err := s.RunAuthority.GrantVerifier.VerifyRunGrant(verifyCtx, request)
	verifyErr := verifyCtx.Err()
	cancelVerify()
	if err != nil || verifyErr != nil {
		return out, unavailable
	}
	if !sameRunGrantDecision(request, entry.Grant, decision, time.Now()) {
		return out, denied
	}
	witness, err := s.CredentialClient.ConfirmRunAuthority(ctx, entry.Config, "kord", state.Context)
	if err != nil {
		return out, denied
	}
	routeRequest := RunRouteVerificationRequest{RequestID: uuid.New(), InvocationID: invocation, AssignmentDigest: a.Confirmation.Digest, Connector: a.Delivery.Connector, Source: a.Delivery.Source, Chat: a.Delivery.Chat}
	routeCtx, cancelRoute := context.WithTimeout(ctx, 10*time.Second)
	route, err := s.RunAuthority.RouteVerifier.VerifyRunRoute(routeCtx, routeRequest)
	routeErr := routeCtx.Err()
	cancelRoute()
	if err != nil || routeErr != nil {
		return out, unavailable
	}
	if !sameRunRouteDecision(routeRequest, route, time.Now()) {
		return out, denied
	}
	// Never hold the session lock while calling another service.
	err = s.Mutate(ctx, row.SessionID, false, func(tx pgx.Tx, currentSession *SessionRecord) error {
		if !reflect.DeepEqual(currentSession.Configuration, record.Configuration) {
			return denied
		}
		current, err := db.New(tx).InvocationRun(ctx, invocation)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return denied
			}
			return unavailable
		}
		if current.ID != row.ID || current.SessionID != row.SessionID || current.CancelRequestedAt != nil || current.Status != session.Running {
			return denied
		}
		fresh, err := s.credentials(ctx, tx, current.SessionID, current.ID)
		if err != nil {
			return unavailable
		}
		if !sameAuthorityState(state, fresh) || fresh.Expired(time.Now()) || !sameRunGrantDecision(request, fresh.Entries["kord"].Grant, decision, time.Now()) || !sameRunRouteDecision(routeRequest, route, time.Now()) {
			return denied
		}
		if time.Since(witness.ObservedAt) < -5*time.Second || time.Since(witness.ObservedAt) > time.Minute || s.CredentialClient.VerifyAssignment(entry.Config, a) != nil {
			return denied
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, denied) {
			return out, denied
		}
		return out, unavailable
	}
	expires := entry.Grant.ExpiresAt
	for _, deadline := range []time.Time{entry.Grant.RunExpiresAt, decision.ExpiresAt, decision.RunExpiresAt, decision.VerifiedAt.Add(time.Minute), route.VerifiedAt.Add(time.Minute), witness.ObservedAt.Add(time.Minute), a.Confirmation.ObservedAt.Add(20 * time.Minute)} {
		if deadline.Before(expires) {
			expires = deadline
		}
	}
	if !time.Now().Before(expires) {
		return out, denied
	}
	return RunAuthority{RunID: row.ID, InvocationID: invocation, AssignmentDigest: a.Confirmation.Digest, Agent: a.Agent,
		Actor:          RunAuthorityActor{Namespace: a.Author.Namespace, ID: a.Author.ID, PrincipalID: a.Author.PrincipalID},
		PolicyAudience: a.Audience, Delivery: RunAuthorityRoute{Connector: route.Delivery.Connector, Source: route.Delivery.Source, Chat: route.Delivery.Chat, Thread: *route.Delivery.Thread}, ExpiresAt: expires}, nil
}

// Only a confirmed continuous run moves its planning horizon along with the
// lease. All other authority, including every service's token, stays fixed.
func sameAuthorityState(original, fresh servicecredentials.State) bool {
	if len(original.Entries) == 0 || len(original.Entries) != len(fresh.Entries) {
		return false
	}
	continuous := original.ContinuousRun()
	copyEntries := make(map[string]servicecredentials.Entry, len(original.Entries))
	for code, before := range original.Entries {
		after, ok := fresh.Entries[code]
		if !ok || after.Grant.ExpiresAt.Before(before.Grant.ExpiresAt) {
			return false
		}
		if continuous {
			extension := after.Grant.ExpiresAt.Sub(before.Grant.ExpiresAt)
			before.Grant.RunExpiresAt = before.Grant.RunExpiresAt.Add(extension)
		}
		before.Grant.ExpiresAt = after.Grant.ExpiresAt
		copyEntries[code] = before
	}
	original.Entries = copyEntries
	return reflect.DeepEqual(original, fresh)
}

func sameRunRouteDecision(request RunRouteVerificationRequest, decision RunRouteVerification, now time.Time) bool {
	route := decision.Delivery
	return request.RequestID == decision.RequestID && request.InvocationID == decision.InvocationID && request.AssignmentDigest == decision.AssignmentDigest &&
		route.Connector == request.Connector && route.Source == request.Source && route.Chat == request.Chat &&
		route.Thread != nil && len(*route.Thread) <= 256 && !strings.ContainsAny(*route.Thread, "\x00\r\n") && !decision.VerifiedAt.IsZero() &&
		!decision.VerifiedAt.After(now.Add(5*time.Second)) && now.Before(decision.VerifiedAt.Add(time.Minute))
}

func sameRunGrantDecision(request RunGrantVerificationRequest, grant servicecredentials.Grant, decision RunGrantVerification, now time.Time) bool {
	return request.RequestID == decision.RequestID && request.InvocationID == decision.InvocationID && request.Service == decision.Service &&
		request.AssignmentDigest == decision.AssignmentDigest && request.Agent != "" && request.Agent == decision.Agent &&
		request.SessionProfile != "" && request.SessionProfile == decision.SessionProfile && grant.CredentialID != "" && grant.CredentialID == decision.CredentialID &&
		!decision.ExpiresAt.IsZero() && !decision.RunExpiresAt.IsZero() && !decision.ExpiresAt.After(decision.RunExpiresAt) &&
		now.Before(decision.ExpiresAt) && now.Before(decision.RunExpiresAt) && !decision.VerifiedAt.IsZero() &&
		!decision.VerifiedAt.After(now.Add(5*time.Second)) && now.Before(decision.VerifiedAt.Add(time.Minute)) &&
		decision.RunExpiresAt.Equal(grant.RunExpiresAt)
}
