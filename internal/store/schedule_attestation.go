package store

import (
	"context"
	"crypto/subtle"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

const LocalScheduleAssignmentSnapshotPurpose = "schedule_assignment"

// MarshalJSON is a best-effort top-level guard, not a security boundary.
// Nested values, alternate types and formatting can still disclose personal data.
// A future Provider-only transport needs its own bounded, authenticated projection.
func (LocalScheduleAssignmentSnapshot) MarshalJSON() ([]byte, error) {
	return nil, errors.New("local schedule snapshot must not be serialized")
}

// LocalScheduleSnapshotRequest contains assertions only, never actor authority.
type LocalScheduleSnapshotRequest struct {
	RequestID        uuid.UUID
	Challenge        [32]byte
	Purpose          string
	InvocationID     uuid.UUID
	CredentialID     string
	AssignmentDigest string
}

type ScheduleSubject struct {
	Namespace   string
	ID          string
	PrincipalID string
	BotID       *string
}
type ScheduleSide struct {
	Actor    ScheduleSubject
	Audience agentcontract.Audience
	Readers  []ScheduleSubject
}
type LocalScheduleAssignmentSnapshot struct {
	Schema           string
	RequestID        uuid.UUID
	Challenge        [32]byte
	Purpose          string
	InvocationID     uuid.UUID
	CredentialID     string
	AssignmentDigest string
	Agent            string
	SessionProfile   string
	LocalRetained    bool
	Kind             string
	Delivery         ScheduleSide
	Policy           ScheduleSide
	ObservedAt       time.Time
	ExpiresAt        time.Time
}

var scheduleDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)
var scheduleAgent = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,63}$`)

// SnapshotLocalScheduleAssignment classifies only the persisted Core snapshot.
// Trusted Go callers only: no transport, caller authentication, replay or bearer
// verification is implemented. LocalRetained is Core state, not Provider evidence.
// The result contains personal identifiers: do not log, expose or serialize it.
// It does not prove a route, current identities, Provider status or permission.
func (s *Store) SnapshotLocalScheduleAssignment(ctx context.Context, req LocalScheduleSnapshotRequest) (LocalScheduleAssignmentSnapshot, error) {
	var out LocalScheduleAssignmentSnapshot
	unavailable := session.Problem(503, "schedule_attestation_unavailable", "Schedule attestation is unavailable.")
	denied := session.Problem(403, "schedule_attestation_unconfirmed", "Schedule assignment could not be confirmed.")
	if s.RunAuthority == nil || len(s.RunAuthority.AgentProfiles) == 0 || s.Pool == nil {
		return out, unavailable
	}
	if req.RequestID == uuid.Nil || req.InvocationID == uuid.Nil || req.Challenge == [32]byte{} || req.Purpose != LocalScheduleAssignmentSnapshotPurpose || !scheduleString(req.CredentialID, 256) || !scheduleDigest.MatchString(req.AssignmentDigest) {
		return out, denied
	}
	row, err := db.New(s.Pool).InvocationRun(ctx, req.InvocationID)
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			return out, denied
		}
		return out, unavailable
	}
	if row.CancelRequestedAt != nil || row.Status != session.Running {
		return out, denied
	}
	err = s.Mutate(ctx, row.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
		current, err := db.New(tx).InvocationRun(ctx, req.InvocationID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return denied
			}
			return unavailable
		}
		if current.ID != row.ID || current.SessionID != row.SessionID || current.CancelRequestedAt != nil || current.Status != session.Running {
			return denied
		}
		state, err := s.credentials(ctx, tx, current.SessionID, current.ID)
		if err != nil {
			return unavailable
		}
		now := time.Now().UTC()
		if state.Context.InvocationID != req.InvocationID || state.Context.Assignment == nil || state.Expired(now) {
			return denied
		}
		entry, ok := state.Entries["kord"]
		if !ok || entry.Config.Protocol != agentcontract.Version || entry.Config.Validate() != nil || entry.Grant.CredentialID == "" || subtle.ConstantTimeCompare([]byte(req.CredentialID), []byte(entry.Grant.CredentialID)) != 1 || entry.Grant.AccessToken == "" || entry.Grant.ScopeKey == "" {
			return denied
		}
		a, err := agentcontract.Decode(*state.Context.Assignment)
		if err != nil || a.InvocationID != req.InvocationID || a.Author.Namespace != state.Context.Subject.Namespace || a.Author.ID != state.Context.Subject.ID || a.ReportJob != nil || (state.RetainedAssignment && !a.RetainsPermissions()) || (a.PrivateGroup != nil && !state.RetainedAssignment) {
			return denied
		}
		if _, parent := a.ProviderContext["mcp_parent"]; parent {
			return denied
		}
		if subtle.ConstantTimeCompare([]byte(req.AssignmentDigest), []byte(a.Confirmation.Digest)) != 1 || s.CredentialClient.VerifyAssignment(entry.Config, a) != nil {
			return denied
		}
		profile := record.Configuration.Public.Agent.Profile
		if !scheduleAgent.MatchString(a.Agent) || !scheduleString(profile, 128) || s.RunAuthority.AgentProfiles[a.Agent] != profile {
			return denied
		}
		delivery, ok := scheduleProjection(a.Author, a.Readers, a.Audience)
		if !ok {
			return denied
		}
		policy, kind := delivery, "ordinary"
		if a.PrivateGroup != nil {
			kind = "private_group"
			policy, ok = scheduleProjection(a.PrivateGroup.Author, a.PrivateGroup.Readers, a.PrivateGroup.Audience)
			if !ok {
				return denied
			}
		}
		expires := now.Add(time.Minute)
		for _, deadline := range []time.Time{entry.Grant.ExpiresAt, entry.Grant.RunExpiresAt, a.Confirmation.ObservedAt.Add(20 * time.Minute)} {
			if deadline.Before(expires) {
				expires = deadline.UTC()
			}
		}
		if !now.Before(expires) {
			return denied
		}
		out = LocalScheduleAssignmentSnapshot{Schema: "local_schedule_snapshot.v1", RequestID: req.RequestID, Challenge: req.Challenge, Purpose: req.Purpose, InvocationID: req.InvocationID, CredentialID: entry.Grant.CredentialID, AssignmentDigest: a.Confirmation.Digest, Agent: a.Agent, SessionProfile: profile, LocalRetained: state.RetainedAssignment, Kind: kind, Delivery: delivery, Policy: policy, ObservedAt: now, ExpiresAt: expires}
		return nil
	})
	if err != nil {
		if errors.Is(err, denied) {
			return LocalScheduleAssignmentSnapshot{}, denied
		}
		return LocalScheduleAssignmentSnapshot{}, unavailable
	}
	if !time.Now().Before(out.ExpiresAt) {
		return LocalScheduleAssignmentSnapshot{}, denied
	}
	return out, nil
}

func scheduleString(s string, max int) bool {
	return s != "" && len(s) <= max && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

func scheduleProjection(actor agentcontract.Principal, readers []agentcontract.Principal, audience agentcontract.Audience) (ScheduleSide, bool) {
	var out ScheduleSide
	if len(readers) == 0 || len(readers) > 1000 || audience.Validate() != nil || len(audience.Groups) > 1000 || actor.BotID != "" {
		return out, false
	}
	project := func(p agentcontract.Principal) (ScheduleSubject, bool) {
		id, err := strconv.ParseInt(p.PrincipalID, 10, 64)
		if !scheduleString(p.Namespace, 128) || !scheduleString(p.ID, 128) || err != nil || id <= 0 || strconv.FormatInt(id, 10) != p.PrincipalID || (p.BotID != "" && !scheduleString(p.BotID, 128)) {
			return ScheduleSubject{}, false
		}
		subject := ScheduleSubject{Namespace: p.Namespace, ID: p.ID, PrincipalID: p.PrincipalID}
		if p.BotID != "" {
			subject.BotID = new(p.BotID)
		}
		return subject, true
	}
	var ok bool
	out.Actor, ok = project(actor)
	if !ok {
		return ScheduleSide{}, false
	}
	out.Audience = audience
	out.Readers = make([]ScheduleSubject, 0, len(readers))
	seenIdentity, seenPrincipal := map[string]bool{}, map[string]bool{}
	for _, reader := range readers {
		subject, ok := project(reader)
		key := reader.Namespace + "\x00" + reader.ID
		if !ok || seenIdentity[key] || seenPrincipal[reader.PrincipalID] {
			return ScheduleSide{}, false
		}
		seenIdentity[key], seenPrincipal[reader.PrincipalID] = true, true
		out.Readers = append(out.Readers, subject)
	}
	return out, true
}
