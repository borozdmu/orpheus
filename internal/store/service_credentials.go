package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// The provider call deliberately runs outside admission's transaction and locks.
func (s *Store) issueCredentials(ctx context.Context, a Admission) (servicecredentials.State, error) {
	state := servicecredentials.State{Entries: map[string]servicecredentials.Entry{}, RetainedAssignment: a.RetainAssignment, ScheduleProof: a.ScheduleProof}
	if a.RunID != uuid.Nil {
		return state, nil
	}
	if task := a.reply; task != nil {
		cfg := s.Profiles.Services["kord"].ProviderFor(a.AccessContext)
		if !s.Profiles.MattermostReply.Valid() || cfg == nil || s.CredentialClient.VerifyAssignment(*cfg, *task) != nil {
			return state, replyDenied()
		}
		resolved, err := config.Resolve(a.Create.Configuration, s.Profiles, s.Settings.HarnessEnvAllowlist, s.Settings.DefaultMaxSessionTokens)
		if err != nil || !s.replyProfile(*task, resolved) || len(s.Profiles.MattermostReply.Targets(resolved.Credentials.BaseURL, task.MattermostReply.Mode)) == 0 {
			return state, replyDenied()
		}
		if task.MattermostReply.Mode == "public_text" {
			state.Context = *a.AccessContext
			return state, s.CredentialClient.Confirm(ctx, *cfg, "kord", state.Context)
		}
	}
	var codes []string
	if a.Create != nil {
		codes = a.Create.Configuration.Sandbox.Services
	} else {
		record := a.policySession
		if record == nil {
			loaded, err := GetSession(ctx, s.Pool, a.SessionID, false)
			if err != nil {
				return state, err
			}
			record = &loaded
		}
		for _, service := range record.Configuration.Public.Sandbox.Services {
			codes = append(codes, service.Code)
		}
	}
	for _, code := range a.Services {
		if service := s.Profiles.Services[code]; service.Provider != nil || service.BeforeRun != nil {
			return state, session.Problem(422, "invalid_service_scope", "Services with credentials or before_run hooks must be selected in configuration.sandbox.services.")
		}
	}
	if err := s.prepareReportStage(ctx, a, codes); err != nil {
		return state, err
	}
	paths := map[string]bool{}
	for _, code := range slices.Sorted(slices.Values(codes)) {
		cfg := s.Profiles.Services[code].ProviderFor(a.AccessContext)
		if cfg == nil {
			continue
		}
		if paths[cfg.TokenFile] {
			return state, session.Problem(422, "invalid_service_scope", "Protected services cannot share a token file.")
		}
		paths[cfg.TokenFile] = true
		if err := a.AccessContext.Validate(); err != nil {
			return state, err
		}
		state.Context = *a.AccessContext
		retained := state.RetainedForService(code)
		var grant servicecredentials.Grant
		var err error
		if code == "kord" && a.ScheduleProof != nil && (retained || a.ScheduleProof.FullText) {
			grant, err = s.CredentialClient.IssueForScheduleRequest(ctx, *cfg, code, *a.AccessContext, retained, a.ScheduleProof, s.Schedule.Profile(a.ScheduleProof.Agent), slices.Concat(codes, a.Services)...)
		} else {
			grant, err = s.CredentialClient.IssueForRequest(ctx, *cfg, code, *a.AccessContext, retained, slices.Concat(codes, a.Services)...)
		}
		if err != nil {
			return state, err
		}
		state.Entries[code] = servicecredentials.Entry{Config: *cfg, Grant: grant}
	}
	if a.AccessContext != nil && a.AccessContext.Assignment != nil {
		task, err := agentcontract.Decode(*a.AccessContext.Assignment)
		if err != nil || task.ContinuousRun && !state.ContinuousRun() || task.MattermostReply != nil && a.reply == nil ||
			a.counselInvocation && len(state.Entries) == 0 {
			return state, session.Problem(403, "assignment_request_unconfirmed", "The assignment was not confirmed by every selected provider.")
		}
	}
	return state, nil
}
func (s *Store) checkCredentials(ctx context.Context, tx pgx.Tx, record SessionRecord, a Admission, state servicecredentials.State) error {
	if len(a.InputSubjects) > 0 && len(a.InputSubjects) != len(a.Messages) {
		return session.Problem(422, "invalid_access_context", "Each message needs its confirmed author.")
	}
	if a.RunID != uuid.Nil {
		saved, err := s.credentials(ctx, tx, record.ID, a.RunID)
		if err != nil {
			return err
		}
		if publicReply(saved) {
			return replyDenied()
		}
		if len(saved.Entries) == 0 {
			return nil
		}
		if saved.Context.Assignment != nil && len(a.Messages) != 0 {
			task, err := agentcontract.Decode(*saved.Context.Assignment)
			if err != nil || task.MattermostReply != nil || task.ReportJob != nil || saved.RetainedAssignment {
				return session.Problem(403, "report_job_input_denied", "A new message requires its own assignment.")
			}
		}
		if len(a.InputSubjects) != len(a.Messages) {
			return session.Problem(422, "access_context_required", "Confirmed input authors are required.")
		}
		if saved.Expired(time.Now()) {
			return session.Problem(403, "service_credentials_expired", "Service credentials expired.")
		}
		for _, subject := range a.InputSubjects {
			if saved.Context.Assignment != nil && subject != saved.Context.Subject {
				return session.Problem(403, "input_subject_denied", "A different corporate author requires a new run and grant.")
			}
			if !saved.Context.Allows(subject) {
				return session.Problem(403, "input_subject_denied", "Input author is not allowed for this run.")
			}
		}
		return nil
	}
	if state.Expired(time.Now()) {
		return session.Problem(403, "service_credentials_expired", "Service credentials expired before admission.")
	}
	if len(state.Entries) > 0 || a.reply != nil {
		if err := Advisory(ctx, tx, LockKey("invocation:"+state.Context.InvocationID.String())); err != nil {
			return err
		}
		if err := unusedInvocation(ctx, tx, state.Context.InvocationID); err != nil {
			return err
		}
		if a.reply != nil {
			return s.checkReply(a.reply, state, record)
		}
	}
	if a.Create != nil {
		return nil
	}
	last, err := db.New(tx).LastSessionRun(ctx, record.ID)
	if err != nil {
		return err
	}
	old, err := s.credentials(ctx, tx, record.ID, last.ID)
	if err != nil {
		return err
	}
	compatibleProvider := true
	for code, previous := range old.Entries {
		next, ok := state.Entries[code]
		if !ok || !slices.Equal(previous.Config.ProjectServices, next.Config.ProjectServices) || !maps.Equal(previous.Config.AudienceConnectors, next.Config.AudienceConnectors) || !maps.Equal(previous.Config.ScheduleWitnesses, next.Config.ScheduleWitnesses) || previous.Config.Protocol != next.Config.Protocol || previous.Config.AudienceEndpoint != next.Config.AudienceEndpoint || previous.Config.AudienceSecretEnv != next.Config.AudienceSecretEnv || previous.Config.Endpoint != next.Config.Endpoint || previous.Config.SecretEnv != next.Config.SecretEnv || previous.Config.TokenFile != next.Config.TokenFile || !slices.Equal(slices.Sorted(slices.Values(previous.Config.ContextFields)), slices.Sorted(slices.Values(next.Config.ContextFields))) {
			compatibleProvider = false
		}
	}
	if !compatibleProvider || !maps.Equal(old.Scopes(), state.Scopes()) {
		return session.Problem(409, "service_scope_changed", "Service scope changed. Create a clean session using the same invocation.")
	}
	if a.FileScripts != nil && (old.Context.Assignment != nil || a.AccessContext != nil && a.AccessContext.Assignment != nil) && !sameFileScriptSource(record, old, state) {
		return session.Problem(403, "file_scripts_denied", "The connector does not own this conversation.")
	}
	return nil
}
func (s *Store) sandboxOwner(profile string, state servicecredentials.State) (*session.SandboxOwner, error) {
	scope := s.Profiles.SkillumPrivate
	if scope == nil {
		return nil, nil
	}
	fail := session.Problem(403, "sandbox_owner_unconfirmed", "A confirmed private Skillum assignment is required.")
	grant, ok := state.Entries[scope.Provider]
	if !ok || grant.Config.Protocol != agentcontract.Version || state.Context.Assignment == nil {
		return nil, fail
	}
	task, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil || task.Delivery.Connector != "skillum" || task.Delivery.Source != scope.Workspace || profile != scope.Profile || task.Agent != scope.Agent {
		return nil, fail
	}
	reader, _ := json.Marshal(task.Author)
	digest := sha256.Sum256(reader)
	return &session.SandboxOwner{Workspace: scope.Workspace, Role: task.Agent, Dialog: task.Delivery.Chat, Reader: hex.EncodeToString(digest[:])}, nil
}
func (s *Store) insertCredentials(ctx context.Context, tx pgx.Tx, record SessionRecord, rid uuid.UUID, state servicecredentials.State) error {
	sid := record.ID
	if state.ScheduleProof != nil {
		proof := *state.ScheduleProof
		proof.SessionID, proof.RunID = sid, rid
		var err error
		proof.SessionConfigSHA256, err = scheduleSessionConfigDigest(record)
		if err != nil {
			return err
		}
		proof.RunModelSHA256, err = scheduleRunModelDigest(ctx, tx, rid)
		if err != nil {
			return err
		}
		state.ScheduleProof = &proof
		if !s.validScheduleProof(state, record, sid, rid) {
			return scheduleAdmissionDenied()
		}
		if err := s.checkScheduleSessionOrigin(ctx, tx, record, state); err != nil {
			return err
		}
	}

	if len(state.Entries) == 0 && !publicReply(state) {
		return nil
	}
	token, err := s.sealCredentials(sid, rid, state)
	if err != nil {
		return err
	}
	access, err := json.Marshal(state.Context)
	if err != nil {
		return err
	}
	scopes, err := json.Marshal(state.Scopes())
	if err != nil {
		return err
	}
	return db.New(tx).InsertServiceCredentials(ctx, db.InsertServiceCredentialsParams{RunID: rid, InvocationID: state.Context.InvocationID, AccessContext: access, Scopes: scopes, Ciphertext: *token})
}
func (s *Store) sealCredentials(sid, rid uuid.UUID, state servicecredentials.State) (*string, error) {
	raw, err := json.Marshal(state)
	if err != nil {
		return nil, err
	}
	return s.Cipher.EncryptCredentials(sid, rid, string(raw))
}
func (s *Store) credentials(ctx context.Context, q db.DBTX, sid, rid uuid.UUID) (servicecredentials.State, error) {
	var state servicecredentials.State
	row, err := db.New(q).GetServiceCredentials(ctx, rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return state, nil
	}
	if err != nil {
		return state, err
	}
	raw, err := s.Cipher.DecryptCredentials(sid, rid, &row.Ciphertext)
	if err != nil {
		return state, session.Problem(503, "storage_unavailable", "Stored service credentials cannot be decrypted.")
	}
	if err = json.Unmarshal([]byte(raw), &state); err != nil || len(state.Entries) == 0 && !publicReply(state) {
		return state, session.Problem(503, "storage_unavailable", "Stored service credentials are invalid.")
	}
	return state, nil
}
func (s *Store) ServiceCredentials(ctx context.Context, sid, rid uuid.UUID) (servicecredentials.State, error) {
	return s.credentials(ctx, s.Pool, sid, rid)
}
func (s *Store) SaveServiceCredentials(ctx context.Context, sid, rid uuid.UUID, state servicecredentials.State) error {
	token, err := s.sealCredentials(sid, rid, state)
	if err != nil {
		return err
	}
	return s.Mutate(ctx, sid, false, func(tx pgx.Tx, _ *SessionRecord) error {
		run, err := GetRun(ctx, tx, sid, rid)
		if err != nil {
			return err
		}
		if run.Status.Terminal() || run.CancelRequestedAt != nil {
			return session.Problem(409, "run_not_accepting_messages", "Run is no longer active.")
		}
		return db.New(tx).UpdateServiceCredentials(ctx, db.UpdateServiceCredentialsParams{RunID: rid, Ciphertext: *token})
	})
}

// RevokeTerminalCredentials revokes execution credentials and then attempts
// delivery classification separately. A failed classification cannot keep a
// token active or change an unknown cause into an explicit/adverse one.
func (s *Store) RevokeTerminalCredentials(ctx context.Context) error {
	// Always give ordinary and canceled runs their own work budget. A backlog
	// of slow or unreachable scheduled issuers cannot consume it.
	ordinaryErr := s.revokeCredentialLane(ctx, false)
	scheduleErr := s.revokeCredentialLane(ctx, true)
	return errors.Join(ordinaryErr, scheduleErr, s.ReconcileScheduleCleanup(ctx))
}

const revokeLaneBudget = 12 * time.Second

func (s *Store) revokeCredentialLane(ctx context.Context, schedule bool) error {
	lane, cancel := context.WithTimeout(ctx, revokeLaneBudget)
	defer cancel()
	q := db.New(s.Pool)
	rows, err := q.PendingCredentialRevocations(lane, schedule)
	if err != nil {
		return err
	}
	var failures error
	for _, row := range rows {
		if lane.Err() != nil {
			break
		}
		if err := s.revokeStoppedRun(lane, row.SessionID, row.RunID, row.NaturalCompletion != nil && *row.NaturalCompletion); err != nil {
			// Use the parent context to persist a failed attempt even if its
			// lane expired. Unattempted rows retain their prior priority.
			write, done := context.WithTimeout(ctx, time.Second)
			failures = errors.Join(failures, err, q.DeferCredentialRevocation(write, row.RunID))
			done()
		}
	}
	return failures
}

// RevokeTerminalRunCredentials is also used by sandbox pause. Sharing this
// path prevents the worker's local cleanup from writing a different remote
// disposition to a grant before or after background cleanup.
func (s *Store) RevokeTerminalRunCredentials(ctx context.Context, sid, rid uuid.UUID) error {
	run, err := GetRun(ctx, s.Pool, sid, rid)
	if err != nil {
		return err
	}
	if !run.Status.Terminal() {
		return session.Problem(409, "run_not_terminal", "Run cleanup is not due.")
	}
	natural := run.Status == session.Completed && run.StopReason == nil && run.StopMethod == nil && run.CancelRequestedAt == nil
	return s.revokeStoppedRun(ctx, sid, rid, natural)
}

func (s *Store) revokeStoppedRun(ctx context.Context, sid, rid uuid.UUID, natural bool) error {
	q := db.New(s.Pool)
	row, err := q.GetServiceCredentials(ctx, rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if row.RevokedAt != nil {
		return nil
	}
	state, err := s.ServiceCredentials(ctx, sid, rid)
	if err != nil {
		return err
	}
	var metadata servicecredentials.ScheduleCleanupPending
	var pending bool
	if natural {
		metadata, pending = scheduleCleanupMetadata(state, sid, rid)
	}
	var revokeErr error
	var needsReconciliation bool
	for code, entry := range state.Entries {
		if code == "kord" && pending {
			ack, err := s.revokePendingSchedule(ctx, entry, state.Context.InvocationID, metadata)
			if err != nil && ctx.Err() == nil {
				// Provider may already have committed native revocation. A bare
				// retry would irreversibly erase a legitimate pending disposition.
				ack, err = s.revokePendingSchedule(ctx, entry, state.Context.InvocationID, metadata)
			}
			if err != nil {
				revokeErr = errors.Join(revokeErr, err)
				continue
			}
			needsReconciliation = ack == servicecredentials.CleanupPending
			continue
		}
		call, cancel := context.WithTimeout(ctx, 5*time.Second)
		err := s.CredentialClient.Revoke(call, entry.Config, code, state.Context.InvocationID, entry.Grant)
		cancel()
		revokeErr = errors.Join(revokeErr, err)
	}
	if revokeErr != nil {
		return revokeErr
	}
	if needsReconciliation {
		return s.markScheduleCleanupPending(ctx, rid, state.Context.InvocationID, state.Entries["kord"], metadata)
	}
	return q.MarkCredentialsRevoked(ctx, rid)
}

func (s *Store) revokePendingSchedule(ctx context.Context, entry servicecredentials.Entry, invocation uuid.UUID, metadata servicecredentials.ScheduleCleanupPending) (servicecredentials.CleanupDisposition, error) {
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	return s.CredentialClient.RevokePendingSchedule(call, entry.Config, invocation, entry.Grant, metadata)
}

func (s *Store) markScheduleCleanupPending(ctx context.Context, rid, invocation uuid.UUID, entry servicecredentials.Entry, metadata servicecredentials.ScheduleCleanupPending) error {
	q := db.New(s.Pool)
	n, err := q.MarkScheduleCleanupPending(ctx, db.MarkScheduleCleanupPendingParams{RunID: rid, InvocationID: invocation})
	if err != nil || n == 1 {
		return err
	}
	unknown := session.Problem(503, "schedule_cleanup_unconfirmed", "The durable cleanup disposition could not be confirmed.")
	current, err := q.GetServiceCredentials(ctx, rid)
	if errors.Is(err, pgx.ErrNoRows) {
		return unknown
	}
	if err != nil {
		return err
	}
	if current.InvocationID != invocation || current.RevokedAt == nil {
		return unknown
	}
	if current.ScheduleCleanupRetryAt != nil {
		return nil
	}
	// Never reopen cleared state. The same typed Provider identity can tell
	// a confirmed/adverse race from an inconsistent local cleanup disposition.
	ack, err := s.revokePendingSchedule(ctx, entry, invocation, metadata)
	if err != nil {
		return err
	}
	if ack == servicecredentials.CleanupConfirmed || ack == servicecredentials.CleanupAdverse {
		return nil
	}
	return unknown
}

// ReconcileScheduleCleanup only reads rows whose native token was already
// revoked. Unavailable proof never triggers a synthetically adverse revoke;
// it leaves the occurrence non-deliverable pending a later exact proof.
func (s *Store) ReconcileScheduleCleanup(ctx context.Context) error {
	lane, cancel := context.WithTimeout(ctx, revokeLaneBudget)
	defer cancel()
	q := db.New(s.Pool)
	rows, err := q.PendingScheduleCleanup(lane)
	if err != nil {
		return err
	}
	var failures error
	for _, row := range rows {
		if lane.Err() != nil {
			break
		}
		err := s.reconcileScheduleCleanup(lane, row.SessionID, row.RunID)
		write, done := context.WithTimeout(ctx, time.Second)
		if err != nil {
			failures = errors.Join(failures, err, q.DeferScheduleCleanup(write, row.RunID))
		} else {
			failures = errors.Join(failures, q.ClearScheduleCleanup(write, row.RunID))
		}
		done()
	}
	return failures
}

func (s *Store) reconcileScheduleCleanup(ctx context.Context, sid, rid uuid.UUID) error {
	var completion servicecredentials.ScheduleCompletion
	var state servicecredentials.State
	if err := s.Snapshot(ctx, func(tx pgx.Tx) error {
		var err error
		completion, err = s.completedSchedule(ctx, tx, sid, rid)
		if err != nil {
			return err
		}
		state, err = s.credentials(ctx, tx, sid, rid)
		return err
	}); err != nil {
		return err
	}
	kord, ok := state.Entries["kord"]
	if !ok || completion.CredentialID != kord.Grant.CredentialID || completion.InvocationID != state.Context.InvocationID.String() {
		return scheduleAdmissionDenied()
	}
	call, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	ack, err := s.CredentialClient.RevokeCompletedSchedule(call, kord.Config, state.Context.InvocationID, kord.Grant, completion)
	if err != nil {
		return err
	}
	switch ack {
	case servicecredentials.CleanupConfirmed:
		return nil
	case servicecredentials.CleanupAdverse:
		// The Provider durably denied classification. Retire this work
		// without treating the result as confirmed or deliverable.
		return nil
	default:
		return session.Problem(503, "schedule_cleanup_pending", "Schedule cleanup classification is still pending.")
	}
}

// A cancelling run occupies the session but cannot start new service work.
// Keep the existing clock-skew allowance without limiting long-running tasks.
func serviceActive(status session.Status, created time.Time, cancelled *time.Time) bool {
	return status.Valid() && !status.Terminal() && status != session.Cancelling && cancelled == nil &&
		created.After(time.Time{}) && !created.After(time.Now().Add(time.Minute))
}

// For a fixed audience Kord verifies the token, readers and memory permissions.
// Core can attest the binding of its sealed grant, never a corporate assignment.
func fixedAudienceKordGrant(state servicecredentials.State) bool {
	kord, ok := state.Entries["kord"]
	if !ok || state.Context.Assignment != nil || state.RetainedAssignment || state.ScheduleProof != nil ||
		state.Context.Validate() != nil || len(state.Context.ScopeContext) == 0 ||
		kord.Config.Protocol != "" || kord.Config.Validate() != nil {
		return false
	}
	fields, grant := kord.Config.ContextFields, kord.Grant
	return len(fields) == 2 && slices.Contains(fields, "scope_context") && slices.Contains(fields, "context_observed_at") &&
		grant.CredentialID != "" && grant.AccessToken != "" && grant.ScopeKey != "" &&
		!grant.ContinuousRun && !grant.RunExpiresAt.Before(grant.ExpiresAt)
}

// ConfirmInvocation is server-to-server only. It uses persisted authority and
// trusted connector endpoints; the caller cannot choose readers or delivery.
func (s *Store) ConfirmInvocation(ctx context.Context, invocation uuid.UUID, digest *string, sid, rid *uuid.UUID) error {
	denied := session.Problem(403, "audience_unconfirmed", "Current run audience could not be confirmed.")
	row, err := db.New(s.Pool).InvocationRun(ctx, invocation)
	if digest != nil && err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return session.Problem(503, "service_credentials_unavailable", "Active assignment storage is unavailable.")
	}
	if err != nil || !serviceActive(row.Status, row.CreatedAt, row.CancelRequestedAt) ||
		(sid == nil) != (rid == nil) || (sid != nil && (*sid != row.SessionID || *rid != row.ID || *sid == uuid.Nil || *rid == uuid.Nil)) {
		return denied
	}
	state, err := s.ServiceCredentials(ctx, row.SessionID, row.ID)
	if digest != nil && err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return session.Problem(503, "service_credentials_unavailable", "Active assignment storage is unavailable.")
	}
	if err != nil || state.Expired(time.Now()) || state.Context.InvocationID != invocation {
		return denied
	}
	if digest != nil && state.Context.Assignment != nil {
		a, err := agentcontract.Decode(*state.Context.Assignment)
		if err != nil {
			return denied
		}
		if !a.RetainsPermissions() {
			record, err := GetSession(ctx, s.Pool, row.SessionID, false)
			if err != nil || !s.validScheduleProof(state, record, row.SessionID, row.ID) || s.checkScheduleSessionOrigin(ctx, s.Pool, record, state) != nil {
				return denied
			}
		}
	}
	confirmed := false
	for code, entry := range state.Entries {
		if entry.Config.Protocol == "" {
			continue
		}
		if digest != nil {
			if !state.RetainedAssignment {
				return denied
			}
			if state.RetainedForService(code) {
				err = s.CredentialClient.ConfirmStoredAssignment(entry.Config, state.Context, *digest, state.ScheduleProof)
			} else {
				err = s.CredentialClient.Confirm(ctx, entry.Config, code, state.Context)
			}
			if err != nil {
				return err
			}
		} else if err = s.CredentialClient.Confirm(ctx, entry.Config, code, state.Context); err != nil {
			_, _ = s.Cancel(ctx, row.SessionID, row.ID)
			return denied
		}
		confirmed = true
	}
	if !confirmed && (sid == nil || digest != nil || !fixedAudienceKordGrant(state)) {
		return denied
	}
	// Serialize only the final local reads with cancellation and renewal.
	// A connector can reply after the original lease has already expired.
	err = s.Mutate(ctx, row.SessionID, false, func(tx pgx.Tx, _ *SessionRecord) error {
		fresh, err := s.credentials(ctx, tx, row.SessionID, row.ID)
		if err != nil {
			return err
		}
		current, err := db.New(tx).InvocationRun(ctx, invocation)
		if err != nil {
			return err
		}
		if current.ID != row.ID || current.SessionID != row.SessionID ||
			!serviceActive(current.Status, current.CreatedAt, current.CancelRequestedAt) ||
			!sameAuthorityState(state, fresh) || fresh.Expired(time.Now()) {
			return denied
		}
		return nil
	})
	if err != nil {
		if digest != nil && !errors.Is(err, denied) && !errors.Is(err, pgx.ErrNoRows) {
			return session.Problem(503, "service_credentials_unavailable", "Active assignment storage is unavailable.")
		}
		return denied
	}
	return nil
}
