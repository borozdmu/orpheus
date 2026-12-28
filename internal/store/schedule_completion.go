package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

const ScheduleCompletionTimeLayout = "2006-01-02T15:04:05.000000Z"

type CompletedScheduleRequest struct {
	SessionID, RunID                                    uuid.UUID
	WorkspaceID, ScheduleID, OccurrenceID, ResultSHA256 string
}

type CompletedScheduleSnapshot struct {
	Completion servicecredentials.ScheduleCompletion
	GroupRun   *CompletedGroupRun
}

// SnapshotCompletedSchedule reads current operator enrollment, an immutable
// accepted admission, completed result, and the actual stored Kord grant in
// one read-only database snapshot. It deliberately does not require the now
// expired/revoked bearer; Provider independently classifies its revocation.
func (s *Store) SnapshotCompletedSchedule(ctx context.Context, req CompletedScheduleRequest) (CompletedScheduleSnapshot, error) {
	var snapshot CompletedScheduleSnapshot
	err := s.Snapshot(ctx, func(tx pgx.Tx) error {
		out, err := s.readCompletedSchedule(ctx, tx, req.SessionID, req.RunID, &snapshot)
		if err != nil {
			return err
		}
		if out.WorkspaceID != req.WorkspaceID || out.ScheduleID != req.ScheduleID || out.OccurrenceID != req.OccurrenceID || out.ResultSHA256 != req.ResultSHA256 {
			return scheduleAdmissionDenied()
		}
		snapshot.Completion = out
		return nil
	})
	if err != nil {
		return CompletedScheduleSnapshot{}, err
	}
	return snapshot, nil
}

// scheduleCleanupMetadata derives only from the encrypted accepted assignment,
// exact full-body receipt and attached grant. It intentionally does not read
// the current anchor or output: pending revokes access and grants no delivery.
func scheduleCleanupMetadata(state servicecredentials.State, sid, rid uuid.UUID) (servicecredentials.ScheduleCleanupPending, bool) {
	var out servicecredentials.ScheduleCleanupPending
	p := state.ScheduleProof
	entry, ok := state.Entries["kord"]
	if p == nil || p.Version != 2 || !p.FullText || p.SessionID != sid || p.RunID != rid || !p.Binding.Valid() || !scheduleDigest.MatchString(p.RequestSHA256) || !ok || entry.Config.ScheduleCompletionIssuer == "" || entry.Grant.ScopeKey == "" || state.Context.Assignment == nil {
		return out, false
	}
	cid, err := uuid.Parse(entry.Grant.CredentialID)
	if err != nil || cid == uuid.Nil || cid.String() != entry.Grant.CredentialID {
		return out, false
	}
	a, err := agentcontract.DecodeScheduleAssignment(*state.Context.Assignment)
	if err != nil || a.ScheduledText == nil || a.ScheduledText.WorkspaceID != p.Binding.WorkspaceID || a.ScheduledText.OccurrenceID != a.InvocationID.String() || a.InvocationID != state.Context.InvocationID || a.InvocationID.String() != p.Binding.InvocationID || a.Confirmation.Digest != p.Binding.AssignmentDigest || a.Delivery.Connector != p.Connector || a.Delivery.Source != p.Source || a.Agent != p.Binding.PolicyAgent {
		return out, false
	}
	// Telegram also supports ordinary, non-retained scheduled requests.
	if p.Connector != "telegram" && p.Connector != "mattermost" {
		return out, false
	}
	if p.Connector == "mattermost" && (!state.ContinuousRun() || !p.AllowsGenericRetention(entry.Config, a)) {
		return out, false
	}
	scope := sha256.Sum256([]byte(entry.Grant.ScopeKey))
	m, b := a.ScheduledText, p.Binding
	return servicecredentials.ScheduleCleanupPending{Schema: "schedule-cleanup-pending.v1", Issuer: entry.Config.ScheduleCompletionIssuer, WorkspaceID: b.WorkspaceID, InstanceID: b.InstanceID, GenerationID: b.GenerationID, DeploymentID: b.DeploymentID, OperatorBindingID: b.OperatorBindingID, PolicyAgent: b.PolicyAgent, Source: p.Source, IntentSHA256: p.RequestSHA256, ScheduleID: m.ScheduleID, OccurrenceID: m.OccurrenceID, SessionID: sid.String(), RunID: rid.String(), InvocationID: a.InvocationID.String(), CredentialID: cid.String(), AssignmentDigest: a.Confirmation.Digest, ScopeDigest: hex.EncodeToString(scope[:])}, true
}

func (s *Store) completedSchedule(ctx context.Context, tx pgx.Tx, sid, rid uuid.UUID) (servicecredentials.ScheduleCompletion, error) {
	// Cleanup keeps its existing proof and does not consult the execution journal.
	return s.readCompletedSchedule(ctx, tx, sid, rid, nil)
}

func (s *Store) readCompletedSchedule(ctx context.Context, tx pgx.Tx, sid, rid uuid.UUID, snapshot *CompletedScheduleSnapshot) (servicecredentials.ScheduleCompletion, error) {
	var out servicecredentials.ScheduleCompletion
	denied := scheduleAdmissionDenied()
	run, err := GetRun(ctx, tx, sid, rid)
	if err != nil {
		return out, denied
	}
	if run.Status != session.Completed || run.CancelRequestedAt != nil || run.StopReason != nil || run.StopMethod != nil || run.Error != nil || run.AgentError != nil || run.FinishedAt == nil || run.FinishedAt.Before(run.CreatedAt) || run.FinishedAt.After(time.Now().Add(5*time.Second)) || run.FinalMessageID == nil || (run.AgentStatus != nil && *run.AgentStatus != session.Completed) {
		return out, denied
	}
	record, err := GetSession(ctx, tx, sid, false)
	if err != nil {
		return out, err
	}
	state, err := s.credentials(ctx, tx, sid, rid)
	if err != nil {
		return out, err
	}
	p := state.ScheduleProof
	attached, ok := scheduleCleanupMetadata(state, sid, rid)
	entry := state.Entries["kord"]
	if !ok || entry.Config.Validate() != nil || !s.validScheduleProof(state, record, sid, rid) || s.verifyScheduleSessionOrigin(ctx, tx, record, state, true) != nil {
		return out, denied
	}
	assignment, err := agentcontract.DecodeScheduleAssignment(*state.Context.Assignment)
	if err != nil || s.CredentialClient.VerifyHistoricalAssignment(entry.Config, assignment) != nil {
		return out, denied
	}
	model, err := scheduleRunModelDigest(ctx, tx, rid)
	if err != nil {
		return out, err
	}
	if model != p.RunModelSHA256 {
		return out, denied
	}
	message, err := GetMessage(ctx, tx, *run.FinalMessageID)
	if err != nil {
		return out, err
	}
	if message.SessionID != sid || message.RunID != rid || message.Role != "assistant" || message.Kind == nil || *message.Kind != "answer" || message.Text == "" {
		return out, denied
	}
	if snapshot != nil && freshKordGroupRun(record, run, state, assignment) {
		snapshot.GroupRun, err = s.completedGroupRun(ctx, tx, record, run, p, assignment)
		if err != nil {
			return out, err
		}
	}
	result := sha256.Sum256([]byte(message.Text))
	attached.Schema = "schedule-completion.v1"
	return servicecredentials.ScheduleCompletion{ScheduleCleanupPending: attached, ResultSHA256: hex.EncodeToString(result[:]), Status: "completed", FinishedAt: run.FinishedAt.UTC().Format(ScheduleCompletionTimeLayout)}, nil
}
