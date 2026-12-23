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
	// Include the complete effective hooks, even across approved replacements.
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
	if p.FullText != (a.ScheduledText != nil) || (p.FullText && (a.ScheduledText.WorkspaceID != p.Binding.WorkspaceID || !s.Schedule.VerifyFullTextRequest(p.Binding.KeyID, p.Path, p.Key, digest, p.Signature))) {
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

func scheduleActorChanged() error {
	return session.Problem(409, "schedule_actor_changed", "Start a fresh signed session for this actor. Do not copy the existing sandbox or its history.")
}

// An unsigned session cannot acquire schedule authority or vice versa.
// Return the original programs only from verified, sealed run state.
func (s *Store) scheduleAdmissionOrigin(ctx context.Context, q db.DBTX, record SessionRecord, a Admission) (*servicecredentials.ScheduleOriginScripts, error) {
	first, err := db.New(q).FirstSessionRun(ctx, record.ID)
	if errors.Is(err, pgx.ErrNoRows) && a.ScheduleProof != nil {
		return nil, scheduleSessionStale()
	}
	if err != nil {
		return nil, err
	}
	original, err := s.credentials(ctx, q, record.ID, first.ID)
	if err != nil {
		return nil, err
	}
	if original.ScheduleProof == nil {
		if a.ScheduleProof != nil {
			return nil, scheduleSessionStale()
		}
		return nil, nil
	}
	if a.ScheduleProof == nil || a.RunID != uuid.Nil || a.AccessContext == nil {
		return nil, scheduleAdmissionDenied()
	}
	// Validate the live pair against the last sealed run before using any
	// historical bytes to verify the first one. This also rejects a direct
	// restoration of a previously valid pair without an approved transition.
	last, err := db.New(q).LastSessionRun(ctx, record.ID)
	if err != nil {
		return nil, err
	}
	var initial *servicecredentials.ScheduleOriginScripts
	if last.ID != first.ID {
		previous, err := s.credentials(ctx, q, record.ID, last.ID)
		if err != nil {
			return nil, err
		}
		if !s.validScheduleProof(previous, record, record.ID, last.ID) {
			return nil, scheduleSessionStale()
		}
		initial = previous.OriginScripts
	}
	if err := s.compareScheduleOwner(original, first.ID, initialScheduleRecord(record, initial), *a.AccessContext, a.RetainAssignment, a.ScheduleProof, false); err != nil {
		return nil, err
	}
	return initial, nil
}

// Only the verification copy sees the original pair. All other fields,
// including the encrypted environment, must still match the first receipt.
func initialScheduleRecord(record SessionRecord, pair *servicecredentials.ScheduleOriginScripts) SessionRecord {
	if pair != nil {
		record.Configuration.Public.Hooks.BeforeRun = &pair.BeforeRun
		record.Configuration.Public.Hooks.AfterRun = &pair.AfterRun
	}
	return record
}

func sameScheduleRoster[T comparable](a, b []T) bool {
	if len(a) != len(b) {
		return false
	}
	seen := make(map[T]bool, len(a))
	for _, v := range a {
		if seen[v] {
			return false
		}
		seen[v] = true
	}
	for _, v := range b {
		if !seen[v] {
			return false
		}
		delete(seen, v)
	}
	return len(seen) == 0
}

func (s *Store) compareScheduleOwner(origin servicecredentials.State, first uuid.UUID, record SessionRecord, access session.AccessContext, retained bool, proof *servicecredentials.ScheduleAdmissionProof, historical bool) error {
	p := origin.ScheduleProof
	if p == nil || p.Path != "/api/v1/sessions" || proof.Path != "/api/v1/sessions/"+record.ID.String()+"/runs" || !s.validScheduleProof(origin, record, record.ID, first) ||
		p.Connector != proof.Connector || p.Source != proof.Source || p.Agent != proof.Agent || p.Binding.KeyID != proof.Binding.KeyID ||
		p.Binding.WorkspaceID != proof.Binding.WorkspaceID || p.Binding.InstanceID != proof.Binding.InstanceID || p.Binding.GenerationID != proof.Binding.GenerationID ||
		p.Binding.PolicyAgent != proof.Binding.PolicyAgent || p.Binding.DeploymentID != proof.Binding.DeploymentID || p.Binding.OperatorBindingID != proof.Binding.OperatorBindingID ||
		origin.RetainedAssignment != retained || access.Assignment == nil {
		return scheduleSessionStale()
	}
	original, err := agentcontract.Decode(*origin.Context.Assignment)
	current, currentErr := agentcontract.DecodeScheduleAssignment(*access.Assignment)
	if err != nil || currentErr != nil || current.InvocationID != access.InvocationID || current.Author.Namespace != access.Subject.Namespace || current.Author.ID != access.Subject.ID || current.Confirmation.Digest != proof.Binding.AssignmentDigest {
		return scheduleAdmissionDenied()
	}
	// Verify the actual new receipt again before an actor-change response,
	// including independent provider configuration and exact final-body MAC.
	cfg := s.Profiles.Services["kord"].ProviderFor(&access)
	raw, hexErr := hex.DecodeString(proof.RequestSHA256)
	if cfg == nil || hexErr != nil || len(raw) != sha256.Size {
		return scheduleAdmissionDenied()
	}
	var digest [sha256.Size]byte
	copy(digest[:], raw)
	configHash, configErr := servicecredentials.ScheduleConfigDigest(*cfg)
	verify := s.CredentialClient.VerifyAssignment
	if historical {
		verify = s.CredentialClient.VerifyHistoricalAssignment
	}
	if configErr != nil || configHash != proof.ConfigSHA256 || verify(*cfg, current) != nil || !s.VerifyScheduleEnvelope(*cfg, current, proof.Binding, proof.Path, proof.Key, digest, proof.Signature) {
		return scheduleAdmissionDenied()
	}
	sameAudience := func(a, b agentcontract.Audience) bool {
		return a.Kind == b.Kind && a.Instance == b.Instance && a.ChannelID == b.ChannelID && a.ChannelType == b.ChannelType && a.Complete == b.Complete && sameScheduleRoster(a.Groups, b.Groups)
	}
	if original.Delivery.Connector != current.Delivery.Connector || original.Delivery.Source != current.Delivery.Source ||
		!sameAudience(servicecredentials.SchedulePolicyAudience(original), servicecredentials.SchedulePolicyAudience(current)) ||
		(original.PrivateGroup == nil) != (current.PrivateGroup == nil) {
		return scheduleSessionStale()
	}
	actorChanged := original.Author != current.Author || (original.PrivateGroup != nil && original.PrivateGroup.Author != current.PrivateGroup.Author)
	if original.PrivateGroup != nil && actorChanged {
		// Both assignments were independently verified above. Their structural
		// private-group rule binds DM chat to the respective authenticated
		// human, and binds both to the same enrolled group. An authentic new
		// human necessarily has a different delivery chat/thread.
		return scheduleActorChanged()
	}
	if original.Delivery.Chat != current.Delivery.Chat || original.Delivery.Thread != current.Delivery.Thread || !sameAudience(original.Audience, current.Audience) {
		return scheduleSessionStale()
	}
	if actorChanged {
		return scheduleActorChanged()
	}
	// Grant scope equality cannot authorize exposure of a reused sandbox or
	// its history to a different human or bot audience. Ignore ordering only.
	if !sameScheduleRoster(original.Readers, current.Readers) || (original.PrivateGroup != nil && !sameScheduleRoster(original.PrivateGroup.Readers, current.PrivateGroup.Readers)) {
		return scheduleSessionStale()
	}
	return nil
}

// The first immutable receipt binds all subsequent protected runs in the
// sandbox. Saved credential refresh may change the lease, not the owner.
func (s *Store) checkScheduleSessionOrigin(ctx context.Context, q db.DBTX, record SessionRecord, state servicecredentials.State) error {
	return s.verifyScheduleSessionOrigin(ctx, q, record, state, false)
}

func (s *Store) verifyScheduleSessionOrigin(ctx context.Context, q db.DBTX, record SessionRecord, state servicecredentials.State, historical bool) error {
	p := state.ScheduleProof
	first, err := db.New(q).FirstSessionRun(ctx, record.ID)
	if errors.Is(err, pgx.ErrNoRows) || p == nil {
		return scheduleSessionStale()
	}
	if err != nil {
		return err
	}
	if p.Path == "/api/v1/sessions" {
		if first.ID != p.RunID {
			return scheduleSessionStale()
		}
		return nil
	}
	origin, err := s.credentials(ctx, q, record.ID, first.ID)
	if err != nil {
		return err
	}
	return s.compareScheduleOwner(origin, first.ID, initialScheduleRecord(record, state.OriginScripts), state.Context, state.RetainedAssignment, p, historical)
}

// VerifyWorkerRetainedSchedule checks the active stored grant and current
// protected Core enrollment before an opted-in retained lease is confirmed or
// renewed. Only local files and durable state are read in this transaction;
// the caller performs any issuer call after it returns.
func (s *Store) VerifyWorkerRetainedSchedule(ctx context.Context, sid, rid uuid.UUID, expected servicecredentials.State) error {
	if !expected.GenericScheduleRetention() {
		return nil
	}
	denied := scheduleAdmissionDenied()
	return s.Snapshot(ctx, func(tx pgx.Tx) error {
		row, err := db.New(tx).InvocationRun(ctx, expected.Context.InvocationID)
		if err != nil || row.ID != rid || row.SessionID != sid || row.CancelRequestedAt != nil || row.Status.Terminal() {
			return denied
		}
		current, err := s.credentials(ctx, tx, sid, rid)
		if err != nil || !current.RetainedAssignment || current.ScheduleProof == nil || *current.ScheduleProof != *expected.ScheduleProof || current.Expired(time.Now()) {
			return denied
		}
		before, ok := expected.Entries["kord"]
		after, found := current.Entries["kord"]
		if !ok || !found || before.Grant.CredentialID != after.Grant.CredentialID || subtle.ConstantTimeCompare([]byte(before.Grant.AccessToken), []byte(after.Grant.AccessToken)) != 1 {
			return denied
		}
		record, err := GetSession(ctx, tx, sid, false)
		if err != nil || !s.validScheduleProof(current, record, sid, rid) || s.checkScheduleSessionOrigin(ctx, tx, record, current) != nil {
			return denied
		}
		model, err := scheduleRunModelDigest(ctx, tx, rid)
		if err != nil || model != current.ScheduleProof.RunModelSHA256 {
			return denied
		}
		return nil
	})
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
		if err := s.checkScheduleSessionOrigin(ctx, tx, *record, state); err != nil {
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
		if !agentcontract.ValidPolicyAgent(a.Agent) || !scheduleString(profile, 256) || s.Schedule.Profile(a.Agent) != profile {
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
