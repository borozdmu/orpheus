package store

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

const LocalScheduleAssignmentSnapshotPurpose = "schedule_assignment"

// VerifyScheduleEnvelope uses only the authenticated Store's protected verifier.
func (s *Store) VerifyScheduleEnvelope(cfg servicecredentials.Config, a agentcontract.Assignment, binding servicecredentials.ScheduleBinding, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	_, parent := a.ProviderContext["mcp_parent"]
	return cfg.Protocol == agentcontract.Version && cfg.Validate() == nil && a.ReportJob == nil && !parent &&
		s.Schedule.Verify(a, binding, path, key, digest, signature)
}

func scheduleSessionConfigDigest(record SessionRecord) (string, error) {
	// The resolved configuration and its separately encrypted environment are
	// immutable for a session; neither may be replaced for a continuation.
	raw, err := json.Marshal(struct {
		Configuration     any
		EnvCiphertext     *string
		AllowMultipleRuns bool
	}{record.Configuration, record.EnvCiphertext, record.AllowMultipleRuns})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// A compatible model-only override is independent of the trusted agent profile.
// Bind its resolved selection without allowing it to change session authority.
func scheduleRunModelDigest(ctx context.Context, q db.DBTX, rid uuid.UUID) (string, error) {
	model, err := db.New(q).GetRunModel(ctx, rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	raw, err := json.Marshal(model)
	if err != nil {
		return "", err
	}
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:]), nil
}

func (s *Store) validScheduleProof(state servicecredentials.State, record SessionRecord, sid, rid uuid.UUID) bool {
	p := state.ScheduleProof
	if p == nil || p.Version != 2 || p.SessionID != sid || p.RunID != rid || p.Key == uuid.Nil || state.Context.Assignment == nil || p.Binding.InvocationID != state.Context.InvocationID.String() {
		return false
	}
	a, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil || a.InvocationID != state.Context.InvocationID || a.Author.Namespace != state.Context.Subject.Namespace || a.Author.ID != state.Context.Subject.ID || a.Confirmation.Digest != p.Binding.AssignmentDigest || a.Delivery.Connector != p.Connector || a.Delivery.Source != p.Source || a.Agent != p.Agent || s.Schedule.Profile(a.Agent) != record.Configuration.Public.Agent.Profile || (a.PrivateGroup != nil && !state.RetainedAssignment) {
		return false
	}
	entry, ok := state.Entries["kord"]
	if !ok {
		return false
	}
	current := s.Profiles.Services["kord"].ProviderFor(&state.Context)
	if current == nil {
		return false
	}
	sessionHash, configErr := scheduleSessionConfigDigest(record)
	if configErr != nil || sessionHash != p.SessionConfigSHA256 {
		return false
	}
	oldHash, e1 := servicecredentials.ScheduleConfigDigest(entry.Config)
	currentHash, e2 := servicecredentials.ScheduleConfigDigest(*current)
	raw, err := hex.DecodeString(p.RequestSHA256)
	if e1 != nil || e2 != nil || err != nil || len(raw) != sha256.Size || p.RequestSHA256 != hex.EncodeToString(raw) || oldHash != p.ConfigSHA256 || currentHash != p.ConfigSHA256 {
		return false
	}
	var digest [sha256.Size]byte
	copy(digest[:], raw)
	if p.Path != "/api/v1/sessions" && p.Path != "/api/v1/sessions/"+sid.String()+"/runs" {
		return false
	}
	return s.VerifyScheduleEnvelope(entry.Config, a, p.Binding, p.Path, p.Key, digest, p.Signature)
}

func scheduleAdmissionDenied() error {
	return session.Problem(403, "schedule_admission_unconfirmed", "The schedule binding could not be confirmed.")
}

func scheduleSessionStale() error {
	return session.Problem(409, "schedule_session_stale", "Start a new signed session with the current assignment to use schedules. The existing session remains available without schedule authority.")
}

// A continuation may only inherit the original signed CreateSession
// configuration. The first run's expired/revoked grant is not authority for
// the new run; only its independently verified, encrypted config receipt is.
func (s *Store) checkScheduleSessionOrigin(ctx context.Context, q db.DBTX, record SessionRecord, proof *servicecredentials.ScheduleAdmissionProof) error {
	if proof.Path == "/api/v1/sessions" {
		return nil
	}
	if proof.Path != "/api/v1/sessions/"+record.ID.String()+"/runs" {
		return scheduleAdmissionDenied()
	}
	first, err := db.New(q).FirstSessionRun(ctx, record.ID)
	if errors.Is(err, pgx.ErrNoRows) {
		return scheduleSessionStale()
	}
	if err != nil {
		return err
	}
	origin, err := s.credentials(ctx, q, record.ID, first.ID)
	if err != nil {
		return err
	}
	p := origin.ScheduleProof
	if p == nil || p.Path != "/api/v1/sessions" || !s.validScheduleProof(origin, record, record.ID, first.ID) ||
		p.Connector != proof.Connector || p.Source != proof.Source || p.Agent != proof.Agent || p.Binding.KeyID != proof.Binding.KeyID ||
		p.Binding.WorkspaceID != proof.Binding.WorkspaceID || p.Binding.InstanceID != proof.Binding.InstanceID || p.Binding.GenerationID != proof.Binding.GenerationID ||
		p.Binding.PolicyAgent != proof.Binding.PolicyAgent || p.Binding.DeploymentID != proof.Binding.DeploymentID || p.Binding.OperatorBindingID != proof.Binding.OperatorBindingID {
		return scheduleSessionStale()
	}
	return nil
}

// These guards reduce accidental disclosure, not deliberate access. Only the
// bounded Provider wire projection should carry a snapshot across processes.
func (LocalScheduleAssignmentSnapshot) MarshalJSON() ([]byte, error) {
	return nil, errors.New("local schedule snapshot must not be serialized")
}

func (LocalScheduleAssignmentSnapshot) String() string         { return "[redacted local schedule snapshot]" }
func (s LocalScheduleAssignmentSnapshot) GoString() string     { return s.String() }
func (s LocalScheduleAssignmentSnapshot) LogValue() slog.Value { return slog.StringValue(s.String()) }

func (ScheduleDeliveryRoute) MarshalJSON() ([]byte, error) {
	return nil, errors.New("local schedule delivery route must not be serialized")
}

func (ScheduleDeliveryRoute) String() string         { return "[redacted local schedule delivery route]" }
func (r ScheduleDeliveryRoute) GoString() string     { return r.String() }
func (r ScheduleDeliveryRoute) LogValue() slog.Value { return slog.StringValue(r.String()) }

// LocalScheduleSnapshotRequest contains assertions only, never actor authority.
// A request carries sensitive proof and must not be logged or serialized.
func (LocalScheduleSnapshotRequest) MarshalJSON() ([]byte, error) {
	return nil, errors.New("local schedule snapshot request must not be serialized")
}

// String and GoString reduce accidental proof disclosure in formatted logs.
func (LocalScheduleSnapshotRequest) String() string   { return "[redacted schedule snapshot request]" }
func (LocalScheduleSnapshotRequest) GoString() string { return "[redacted schedule snapshot request]" }

type LocalScheduleSnapshotRequest struct {
	RequestID    uuid.UUID
	Challenge    [32]byte
	Purpose      string
	InvocationID uuid.UUID
	CredentialID string
	// CredentialProof proves possession of this request’s current run token.
	CredentialProof  [32]byte
	AssignmentDigest string
}

func scheduleCredentialProof(req LocalScheduleSnapshotRequest, token string) [32]byte {
	m := hmac.New(sha256.New, []byte(token))
	_, _ = m.Write([]byte("orpheus.run-authority.credential.v1\n" + req.RequestID.String() + "\n" +
		hex.EncodeToString(req.Challenge[:]) + "\n" + req.InvocationID.String() + "\n" + req.CredentialID + "\n" + req.AssignmentDigest))
	return [32]byte(m.Sum(nil))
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
type ScheduleDeliveryRoute struct{ Connector, Source, Chat, Thread string }

type LocalScheduleAssignmentSnapshot struct {
	Schema           string
	RequestID        uuid.UUID
	Challenge        [32]byte
	Purpose          string
	InvocationID     uuid.UUID
	CredentialID     string
	AssignmentDigest string
	Agent            string
	OperatorBinding  servicecredentials.ScheduleBinding
	SessionProfile   string
	LocalRetained    bool
	Kind             string
	Delivery         ScheduleSide
	DeliveryRoute    ScheduleDeliveryRoute
	Policy           ScheduleSide
	ObservedAt       time.Time
	ExpiresAt        time.Time
}

var scheduleDigest = regexp.MustCompile(`^[a-f0-9]{64}$`)

// SnapshotLocalScheduleAssignment classifies only the persisted Core snapshot.
// Caller authentication and challenge correlation are the transport’s duty.
// This function checks proof of possession of the saved credential, but not Provider's active state. LocalRetained is Core state, not
// Provider evidence.
// The result contains personal identifiers: do not log, expose or serialize it.
// It does not prove a transport-native destination, current identities, Provider status or permission.
func (s *Store) SnapshotLocalScheduleAssignment(ctx context.Context, req LocalScheduleSnapshotRequest) (LocalScheduleAssignmentSnapshot, error) {
	var out LocalScheduleAssignmentSnapshot
	unavailable := session.Problem(503, "schedule_attestation_unavailable", "Schedule attestation is unavailable.")
	denied := session.Problem(403, "schedule_attestation_unconfirmed", "Schedule assignment could not be confirmed.")
	if s.Pool == nil || !s.Schedule.Ready() {
		return out, unavailable
	}
	if req.RequestID == uuid.Nil || req.InvocationID == uuid.Nil || req.Challenge == [32]byte{} || req.Purpose != LocalScheduleAssignmentSnapshotPurpose || !scheduleString(req.CredentialID, 256) || req.CredentialProof == [32]byte{} || !scheduleDigest.MatchString(req.AssignmentDigest) {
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
		current, err := db.New(tx).LockScheduleInvocationRun(ctx, req.InvocationID)
		if err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return denied
			}
			return unavailable
		}
		if current.ID != row.ID || current.SessionID != row.SessionID || current.CancelRequestedAt != nil || current.Status != session.Running {
			return denied
		}
		active, err := ActiveRun(ctx, tx, current.SessionID)
		if err != nil {
			return unavailable
		}
		if active == nil || active.ID != current.ID {
			return denied
		}
		state, err := s.credentials(ctx, tx, current.SessionID, current.ID)
		if err != nil {
			return unavailable
		}
		now := time.Now().UTC()
		if state.Context.InvocationID != req.InvocationID || state.Context.Assignment == nil || state.Expired(now) || !s.validScheduleProof(state, *record, current.SessionID, current.ID) {
			return denied
		}
		modelHash, err := scheduleRunModelDigest(ctx, tx, current.ID)
		if err != nil || modelHash != state.ScheduleProof.RunModelSHA256 {
			return denied
		}
		if err := s.checkScheduleSessionOrigin(ctx, tx, *record, state.ScheduleProof); err != nil {
			return denied
		}
		entry, ok := state.Entries["kord"]
		if !ok || entry.Config.Protocol != agentcontract.Version || entry.Config.Validate() != nil || entry.Grant.CredentialID == "" || subtle.ConstantTimeCompare([]byte(req.CredentialID), []byte(entry.Grant.CredentialID)) != 1 || entry.Grant.AccessToken == "" || entry.Grant.ScopeKey == "" {
			return denied
		}
		proof := scheduleCredentialProof(req, entry.Grant.AccessToken)
		if !hmac.Equal(req.CredentialProof[:], proof[:]) {
			return denied
		}
		a, err := agentcontract.Decode(*state.Context.Assignment)
		if err != nil || a.InvocationID != req.InvocationID || a.Author.Namespace != state.Context.Subject.Namespace || a.Author.ID != state.Context.Subject.ID || a.ReportJob != nil || (state.RetainedAssignment && !a.RetainsPermissions() && !state.ScheduleProof.AllowsGenericRetention(entry.Config, a)) || (a.PrivateGroup != nil && !state.RetainedAssignment) {
			return denied
		}
		if _, parent := a.ProviderContext["mcp_parent"]; parent {
			return denied
		}
		if subtle.ConstantTimeCompare([]byte(req.AssignmentDigest), []byte(a.Confirmation.Digest)) != 1 || s.CredentialClient.VerifyAssignment(entry.Config, a) != nil {
			return denied
		}
		profile := record.Configuration.Public.Agent.Profile
		if !agentcontract.ValidPolicyAgent(a.Agent) || !scheduleString(profile, 128) || s.Schedule.Profile(a.Agent) != profile {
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
		out = LocalScheduleAssignmentSnapshot{Schema: "local_schedule_snapshot.v1", RequestID: req.RequestID, Challenge: req.Challenge, Purpose: req.Purpose, InvocationID: req.InvocationID, CredentialID: entry.Grant.CredentialID, AssignmentDigest: a.Confirmation.Digest, Agent: a.Agent, OperatorBinding: state.ScheduleProof.Binding, SessionProfile: profile, LocalRetained: state.RetainedAssignment, Kind: kind, Delivery: delivery, DeliveryRoute: ScheduleDeliveryRoute{a.Delivery.Connector, a.Delivery.Source, a.Delivery.Chat, a.Delivery.Thread}, Policy: policy, ObservedAt: now, ExpiresAt: expires}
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
