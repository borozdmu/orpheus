package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// OccurrenceAdmission is produced only by the authenticated Space listener after
// signature and current enrollment verification; caller JSON is not authority.
type OccurrenceAdmission struct {
	OccurrenceID, ScheduleID, SpaceDeploymentID, DispatchEpoch, RequestKey     uuid.UUID
	RegistrationDigest, TargetDigest, IntentSHA256, Profile, Template, OwnerID string
	Services                                                                   []string
	OwnerGeneration                                                            int64
	ScheduledAt, DispatchNotAfter                                              time.Time
}

type OccurrenceReceipt struct {
	OccurrenceID, ScheduleID, SessionID, RunID     uuid.UUID
	IntentSHA256, RegistrationDigest, TargetDigest string
	AcceptedAt                                     time.Time
	OwnerID                                        string
	OwnerGeneration                                int64
}

type OccurrenceTerminal struct {
	OccurrenceReceipt
	MessageID              uuid.UUID
	ResultSHA256           string
	FinishedAt, ObservedAt time.Time
}

// OccurrenceRunStatus is deliberately narrower than session.Run; it carries no result or error data.
type OccurrenceRunStatus struct {
	OccurrenceReceipt
	Status                         session.Status
	ExecutionStartedAt, FinishedAt *time.Time
}

func occurrenceDenied() error {
	return session.Problem(403, "occurrence_unconfirmed", "The scheduled occurrence could not be confirmed.")
}

func occurrenceConflict() error {
	return session.Problem(409, "occurrence_conflict", "The occurrence or request key was already used.")
}

func (o OccurrenceAdmission) dispatchable(now time.Time) bool {
	return !now.Before(o.ScheduledAt) && !now.After(o.DispatchNotAfter)
}

func (s *Store) AdmitOccurrence(ctx context.Context, a Admission, o OccurrenceAdmission) (OccurrenceReceipt, error) {
	if p, err := s.ReconcileOccurrence(ctx, o); err == nil {
		return p, nil
	} else if !errors.Is(err, pgx.ErrNoRows) {
		return OccurrenceReceipt{}, err
	}
	if !o.dispatchable(time.Now().UTC()) || a.Key != o.RequestKey || a.RunID != uuid.Nil || a.AccessContext != nil || a.ScheduleProof != nil || a.RetainAssignment || len(a.InputSubjects) != 0 {
		return OccurrenceReceipt{}, occurrenceDenied()
	}
	if a.Create != nil && (a.Create.AccessContext != nil || a.Create.Configuration.Agent.Profile != o.Profile) {
		return OccurrenceReceipt{}, occurrenceDenied()
	}
	a.occurrence = &o
	if _, err := s.Admit(ctx, a); err != nil {
		return OccurrenceReceipt{}, err
	}
	return s.ReconcileOccurrence(ctx, o)
}

func asOccurrenceReceipt(row db.ScheduledOccurrenceAdmission) OccurrenceReceipt {
	return OccurrenceReceipt{OccurrenceID: row.OccurrenceID, ScheduleID: row.ScheduleID, SessionID: row.SessionID, RunID: row.RunID, IntentSHA256: row.IntentSha256, RegistrationDigest: row.RegistrationDigest, TargetDigest: row.TargetDigest, AcceptedAt: row.AcceptedAt, OwnerID: row.OwnerID, OwnerGeneration: row.OwnerGeneration}
}

// Absence is an unknown outcome, not proof that dispatch did not or cannot commit.
func (s *Store) ReconcileOccurrence(ctx context.Context, o OccurrenceAdmission) (OccurrenceReceipt, error) {
	return reconcileOccurrence(ctx, s.Pool, o)
}

func reconcileOccurrence(ctx context.Context, q db.DBTX, o OccurrenceAdmission) (OccurrenceReceipt, error) {
	row, err := db.New(q).GetOccurrenceAdmission(ctx, o.OccurrenceID)
	if err != nil {
		return OccurrenceReceipt{}, err
	}
	if row.ScheduleID != o.ScheduleID || row.SpaceDeploymentID != o.SpaceDeploymentID || row.DispatchEpoch != o.DispatchEpoch || row.OwnerID != o.OwnerID || row.OwnerGeneration != o.OwnerGeneration || row.RequestKey != o.RequestKey || row.IntentSha256 != o.IntentSHA256 || row.RegistrationDigest != o.RegistrationDigest || row.TargetDigest != o.TargetDigest {
		return OccurrenceReceipt{}, occurrenceConflict()
	}
	return asOccurrenceReceipt(row), nil
}

// ReadOccurrenceStatus reads the accepted pair and run in one read-only snapshot.
func (s *Store) ReadOccurrenceStatus(ctx context.Context, o OccurrenceAdmission) (OccurrenceRunStatus, error) {
	var out OccurrenceRunStatus
	err := s.Snapshot(ctx, func(tx pgx.Tx) error {
		p, err := reconcileOccurrence(ctx, tx, o)
		if err != nil {
			return err
		}
		run, err := GetRun(ctx, tx, p.SessionID, p.RunID)
		if err != nil {
			return err
		}
		if !run.Status.Valid() || p.AcceptedAt.Before(o.ScheduledAt) || p.AcceptedAt.After(o.DispatchNotAfter) {
			return occurrenceDenied()
		}
		out = OccurrenceRunStatus{OccurrenceReceipt: p, Status: run.Status, ExecutionStartedAt: run.ExecutionStartedAt, FinishedAt: run.FinishedAt}
		return nil
	})
	return out, err
}

// CancelOccurrence is called exclusively by the authenticated Space listener.
// A missing receipt is unknown and does not create or cancel any run.
func (s *Store) CancelOccurrence(ctx context.Context, o OccurrenceAdmission) (OccurrenceRunStatus, error) {
	p, err := s.ReconcileOccurrence(ctx, o)
	if err != nil {
		return OccurrenceRunStatus{}, err
	}
	if _, err := s.cancel(ctx, p.SessionID, p.RunID, &o); err != nil {
		return OccurrenceRunStatus{}, err
	}
	return s.ReadOccurrenceStatus(ctx, o)
}

func validateOccurrenceContinuation(ctx context.Context, tx pgx.Tx, record SessionRecord, o *OccurrenceAdmission) error {
	q := db.New(tx)
	if o == nil {
		protected, err := q.ScheduledOccurrenceSession(ctx, record.ID)
		if err != nil {
			return err
		}
		if protected {
			return occurrenceDenied()
		}
		return nil
	}
	if record.Configuration.Public.Agent.Profile != o.Profile || record.Configuration.Public.Sandbox.Template != o.Template || slices.ContainsFunc(record.Configuration.Public.Sandbox.Services, func(service session.Service) bool { return !slices.Contains(o.Services, service.Code) }) {
		return occurrenceDenied()
	}
	same, err := q.MatchesOccurrenceSession(ctx, db.MatchesOccurrenceSessionParams{SessionID: record.ID, ScheduleID: o.ScheduleID, SpaceDeploymentID: o.SpaceDeploymentID, DispatchEpoch: o.DispatchEpoch, RegistrationDigest: o.RegistrationDigest, TargetDigest: o.TargetDigest, OwnerID: o.OwnerID, OwnerGeneration: o.OwnerGeneration})
	if err != nil {
		return err
	}
	if !same {
		return occurrenceDenied()
	}
	return nil
}

func persistOccurrence(ctx context.Context, tx pgx.Tx, o OccurrenceAdmission, sid, rid uuid.UUID) error {
	now := time.Now().UTC().Truncate(time.Microsecond)
	if !o.dispatchable(now) {
		return occurrenceDenied()
	}
	err := db.New(tx).InsertOccurrenceAdmission(ctx, db.InsertOccurrenceAdmissionParams{OccurrenceID: o.OccurrenceID, ScheduleID: o.ScheduleID, SpaceDeploymentID: o.SpaceDeploymentID, DispatchEpoch: o.DispatchEpoch, RegistrationDigest: o.RegistrationDigest, TargetDigest: o.TargetDigest, IntentSha256: o.IntentSHA256, RequestKey: o.RequestKey, SessionID: sid, RunID: rid, AcceptedAt: now, OwnerID: o.OwnerID, OwnerGeneration: o.OwnerGeneration})
	var pg *pgconn.PgError
	if errors.As(err, &pg) && pg.Code == "23505" {
		return occurrenceConflict()
	}
	return err
}

// VerifyOccurrenceTerminal binds the exact persisted accepted pair and final
// answer bytes. It is independent of the interactive grant's lifecycle. Box
// must independently verify current Space acceptance and the owning route.
func (s *Store) VerifyOccurrenceTerminal(ctx context.Context, occurrenceID, sid, rid, space, epoch uuid.UUID, intent, result string) (OccurrenceTerminal, error) {
	var out OccurrenceTerminal
	err := pgx.BeginTxFunc(ctx, s.Pool, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly}, func(tx pgx.Tx) error {
		row, err := db.New(tx).GetOccurrenceAdmission(ctx, occurrenceID)
		if errors.Is(err, pgx.ErrNoRows) {
			return occurrenceDenied()
		}
		if err != nil {
			return err
		}
		if row.SessionID != sid || row.RunID != rid || row.IntentSha256 != intent || row.SpaceDeploymentID != space || row.DispatchEpoch != epoch {
			return occurrenceDenied()
		}
		run, err := GetRun(ctx, tx, sid, rid)
		if err != nil {
			return err
		}
		if run.Status != session.Completed || run.CancelRequestedAt != nil || run.StopReason != nil || run.FinishedAt == nil || run.FinalMessageID == nil || (run.AgentStatus != nil && *run.AgentStatus != session.Completed) {
			return occurrenceDenied()
		}
		message, err := GetMessage(ctx, tx, *run.FinalMessageID)
		if err != nil {
			return err
		}
		hash := sha256.Sum256([]byte(message.Text))
		if message.SessionID != sid || message.RunID != rid || message.Role != "assistant" || message.Kind == nil || *message.Kind != "answer" || message.Text == "" || hex.EncodeToString(hash[:]) != result {
			return occurrenceDenied()
		}
		now := time.Now().UTC()
		if run.FinishedAt.Before(row.AcceptedAt) || run.FinishedAt.After(now) {
			return occurrenceDenied()
		}
		out = OccurrenceTerminal{OccurrenceReceipt: asOccurrenceReceipt(row), MessageID: message.ID, ResultSHA256: result, FinishedAt: *run.FinishedAt, ObservedAt: now}
		return nil
	})
	return out, err
}
