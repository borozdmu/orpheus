package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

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
		if err != nil || !row.Status.Terminal() || row.Status == session.Cancelled || row.CancelRequestedAt != nil {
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

func (s *Store) CloseReportJob(ctx context.Context, receipt agentcontract.ReportJobClose) error {
	denied := session.Problem(403, "report_job_unconfirmed", "Report closure could not be confirmed.")
	intent, err := db.New(s.Pool).GetReportStageIntent(ctx, receipt.InvocationID)
	if errors.Is(err, pgx.ErrNoRows) {
		return denied
	}
	if err != nil {
		return err
	}
	if intent.JobID != receipt.JobID || intent.BindingSha256 != receipt.BindingSHA256 {
		return denied
	}
	if receipt.Outcome == "delivered" {
		// Only an accepted run could have produced an artifact for this connector.
		if _, err := db.New(s.Pool).ReportInvocationRun(ctx, receipt.InvocationID); err != nil {
			return denied
		}
	}
	var cfg servicecredentials.Config
	if json.Unmarshal(intent.ProviderConfig, &cfg) != nil || cfg.Validate() != nil {
		return denied
	}
	return s.CredentialClient.CloseReportJob(ctx, cfg, agentcontract.Route{Connector: intent.Connector, Source: intent.Source}, intent.PreviousInvocationID, receipt)
}
