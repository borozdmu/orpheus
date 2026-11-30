package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func reportStageFinished(run db.ReportInvocationRunRow) bool {
	if run.Status == session.Cancelled {
		return run.FinishedAt != nil && run.CancelRequestedAt != nil && machineRunLimit(run.StopReason)
	}
	if run.CancelRequestedAt == nil && run.StopReason == nil {
		return run.Status.Terminal()
	}
	// The worker can record the agent's completion after requesting a machine stop.
	return run.Status == session.Completed && run.AgentStatus != nil && *run.AgentStatus == session.Completed &&
		run.StopMethod == nil && machineRunLimit(run.StopReason) &&
		run.CancelRequestedAt != nil && run.FinishedAt != nil && !run.FinishedAt.Before(*run.CancelRequestedAt)
}

func machineRunLimit(reason *string) bool {
	return reason != nil && (*reason == "run_timeout" || *reason == "token_limit")
}

func (s *Store) prepareReportStage(ctx context.Context, admission Admission, codes []string) error {
	access := admission.AccessContext
	if access == nil || access.Assignment == nil {
		return nil
	}
	a, err := agentcontract.Decode(*access.Assignment)
	if err != nil {
		return session.Problem(422, "invalid_assignment", "Invalid corporate assignment.")
	}
	if a.ReportJob == nil {
		return nil
	}
	denied := session.Problem(403, "report_job_unconfirmed", "Report stage or its predecessor could not be confirmed.")
	if admission.Create == nil || admission.Create.AllowMultipleRuns || admission.reportInputDigest != a.ReportJob.InputSHA256 {
		return denied
	}
	cfg := s.Profiles.Services["kord"].Provider
	if !slices.Contains(codes, "kord") || cfg == nil || !s.CredentialClient.VerifyReportAssignment(*cfg, a) {
		return denied
	}
	if a.ReportJob.PreviousInvocationID != nil {
		row, err := db.New(s.Pool).ReportInvocationRun(ctx, *a.ReportJob.PreviousInvocationID)
		if err != nil || !reportStageFinished(row) {
			return denied
		}
		state, err := s.ServiceCredentials(ctx, row.SessionID, row.ID)
		if err != nil || state.Context.Assignment == nil || state.Context.InvocationID != *a.ReportJob.PreviousInvocationID {
			return denied
		}
		old, err := agentcontract.Decode(*state.Context.Assignment)
		if err != nil || !sameReportRoot(old, a) {
			return denied
		}
	}
	// The provider may issue successfully before a lost response or failed Core
	// transaction. This entry lets the owner cancel that exact attempt after restart.
	config, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	count, err := db.New(s.Pool).RememberReportStageIntent(ctx, db.RememberReportStageIntentParams{InvocationID: a.InvocationID, JobID: a.ReportJob.JobID, PreviousInvocationID: a.ReportJob.PreviousInvocationID, BindingSha256: a.ReportJob.BindingSHA256, AssignmentDigest: a.Confirmation.Digest, Connector: a.Delivery.Connector, Source: a.Delivery.Source, ProviderConfig: config})
	if unique, ok := errors.AsType[*pgconn.PgError](err); ok && unique.Code == "23505" {
		return denied
	}
	if err != nil {
		return err
	}
	if count != 1 {
		return denied
	}
	return nil
}

func sameReportRoot(old, next agentcontract.Assignment) bool {
	if old.ReportJob == nil || next.ReportJob == nil || next.ReportJob.PreviousInvocationID == nil || old.InvocationID != *next.ReportJob.PreviousInvocationID {
		return false
	}
	return old.ReportJob.JobID == next.ReportJob.JobID && old.ReportJob.BindingSHA256 == next.ReportJob.BindingSHA256 &&
		old.Agent == next.Agent && old.Author == next.Author && old.Delivery.Connector == next.Delivery.Connector &&
		old.Delivery.Source == next.Delivery.Source && old.Delivery.Chat == next.Delivery.Chat && old.Delivery.Thread == next.Delivery.Thread
}

func sameReportOwner(intent db.ReportStageIntent, receipt agentcontract.ReportJobClose) bool {
	return intent.JobID == receipt.JobID && intent.BindingSha256 == receipt.BindingSHA256 &&
		intent.Connector == receipt.Connector && intent.Source == receipt.Source
}

func samePrevious(left, right *uuid.UUID) bool {
	return left == nil && right == nil || left != nil && right != nil && *left == *right
}

// An authenticated cancellation may be delivered before the original POST.
// Persist the receiving connector's exact identity before closing the issuer grant.
func (s *Store) rememberEarlyCancellation(ctx context.Context, receipt agentcontract.ReportJobClose) error {
	denied := session.Problem(403, "report_job_unconfirmed", "Report cancellation could not be confirmed.")
	q := db.New(s.Pool)
	var cfg servicecredentials.Config
	if receipt.PreviousInvocationID == nil {
		trusted := s.Profiles.Services["kord"].Provider
		if trusted == nil {
			return denied
		}
		// Before a root exists, only a specifically registered connector can reserve it.
		if _, ok := trusted.AudienceConnectors[receipt.Connector+"/"+receipt.Source]; !ok {
			return denied
		}
		cfg = *trusted
	} else {
		prior, err := q.GetReportStageIntent(ctx, *receipt.PreviousInvocationID)
		if errors.Is(err, pgx.ErrNoRows) {
			return denied
		}
		if err != nil {
			return err
		}
		if prior.AssignmentDigest == "" || !sameReportOwner(prior, receipt) || json.Unmarshal(prior.ProviderConfig, &cfg) != nil {
			return denied
		}
	}
	if cfg.Validate() != nil || !s.CredentialClient.VerifyReportClosure(cfg, receipt) {
		return denied
	}
	encoded, err := json.Marshal(cfg)
	if err != nil {
		return err
	}
	return q.RememberReportCancellation(ctx, db.RememberReportCancellationParams{
		InvocationID: receipt.InvocationID, JobID: receipt.JobID, PreviousInvocationID: receipt.PreviousInvocationID,
		BindingSha256: receipt.BindingSHA256, Connector: receipt.Connector, Source: receipt.Source, ProviderConfig: encoded,
	})
}

func (s *Store) CloseReportJob(ctx context.Context, receipt agentcontract.ReportJobClose) error {
	denied := session.Problem(403, "report_job_unconfirmed", "Report closure could not be confirmed.")
	q := db.New(s.Pool)
	intent, err := q.GetReportStageIntent(ctx, receipt.InvocationID)
	if errors.Is(err, pgx.ErrNoRows) && receipt.Outcome == "cancelled" {
		if err := s.rememberEarlyCancellation(ctx, receipt); err != nil {
			return err
		}
		intent, err = q.GetReportStageIntent(ctx, receipt.InvocationID)
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return denied
	}
	if err != nil {
		return err
	}
	if !sameReportOwner(intent, receipt) || !samePrevious(intent.PreviousInvocationID, receipt.PreviousInvocationID) {
		return denied
	}
	if receipt.Outcome == "delivered" {
		if _, err := q.ReportInvocationRun(ctx, receipt.InvocationID); err != nil {
			return denied
		}
	}
	var cfg servicecredentials.Config
	if json.Unmarshal(intent.ProviderConfig, &cfg) != nil || cfg.Validate() != nil {
		return denied
	}
	return s.CredentialClient.CloseReportJob(ctx, cfg, receipt)
}
