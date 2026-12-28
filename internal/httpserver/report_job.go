package httpserver

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func (s *Server) CloseReportJob(ctx context.Context, request api.CloseReportJobRequestObject) (api.CloseReportJobResponseObject, error) {
	b := request.Body
	if b == nil {
		return nil, session.Problem(422, "invalid_request", "A report closure receipt is required.")
	}
	r := agentcontract.ReportJobClose{RequestID: b.RequestID, InvocationID: b.InvocationID, JobID: b.JobID,
		BindingSHA256: b.BindingSha256, Outcome: string(b.Outcome), Signature: b.Signature, Connector: string(b.Connector), Source: b.Source, PreviousInvocationID: b.PreviousInvocationID}
	if err := s.Store.CloseReportJob(ctx, r); err != nil {
		return nil, err
	}
	return api.CloseReportJob200JSONResponse{Closed: true, RequestID: r.RequestID, InvocationID: r.InvocationID,
		JobID: r.JobID, BindingSha256: r.BindingSHA256}, nil
}

// reportBodyDigestKey carries a digest from the size-limited HTTP boundary.
type reportBodyDigestKey struct{}
type scheduleBindingKey struct{}
type scheduleSignatureKey struct{}

func (s *Server) scheduleAdmissionProof(ctx context.Context, access *session.AccessContext, key uuid.UUID, path string) (*servicecredentials.ScheduleAdmissionProof, error) {
	raw, present := ctx.Value(scheduleBindingKey{}).(json.RawMessage)
	signature, signed := ctx.Value(scheduleSignatureKey{}).(string)
	if !present && !signed {
		return nil, nil
	}
	denied := session.Problem(403, "schedule_admission_unconfirmed", "The schedule binding could not be confirmed.")
	if !present || !signed || access == nil || access.Assignment == nil {
		return nil, denied
	}
	b, ok := servicecredentials.ParseScheduleBinding(raw)
	a, err := agentcontract.DecodeScheduleAssignment(*access.Assignment)
	digest, haveDigest := ctx.Value(reportBodyDigestKey{}).([sha256.Size]byte)
	cfg := s.Store.Profiles.Services["kord"].ProviderFor(access)
	if !ok || err != nil || !haveDigest || cfg == nil || access.Subject.Namespace != a.Author.Namespace || access.Subject.ID != a.Author.ID ||
		access.InvocationID != a.InvocationID || s.Store.CredentialClient.VerifyAssignment(*cfg, a) != nil || !s.Store.VerifyScheduleEnvelope(*cfg, a, b, path, key, digest, signature) {
		return nil, denied
	}
	read, ext := ctx.Value(scheduleReadKey{}).(*scheduleReadProof)
	if ext != (a.ScheduledText != nil) || (ext && (read.keyID != b.KeyID || read.digest != digest || a.ScheduledText.WorkspaceID != b.WorkspaceID)) {
		return nil, denied
	}
	configHash, err := servicecredentials.ScheduleConfigDigest(*cfg)
	if err != nil {
		return nil, denied
	}
	return &servicecredentials.ScheduleAdmissionProof{Version: 2, FullText: ext, Binding: b, Connector: a.Delivery.Connector, Source: a.Delivery.Source, Agent: a.Agent, Path: path, Key: key, RequestSHA256: hex.EncodeToString(digest[:]), Signature: signature, ConfigSHA256: configHash}, nil
}

func (s *Server) verifyReportEnvelope(ctx context.Context, access *session.AccessContext, key uuid.UUID, signature string) error {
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
	digest, ok := ctx.Value(reportBodyDigestKey{}).([sha256.Size]byte)
	cfg := s.Store.Profiles.Services["kord"].Provider
	if !ok || cfg == nil || !s.Store.CredentialClient.VerifyReportEnvelope(*cfg, a, key, digest, signature) {
		return session.Problem(403, "report_job_unconfirmed", "The connector did not sign this report session.")
	}
	return nil
}

func (s *Server) verifyAssignmentEnvelope(ctx context.Context, access *session.AccessContext, key uuid.UUID, path string, signature *string, proof *servicecredentials.ScheduleAdmissionProof) (bool, error) {
	if signature == nil && (access == nil || access.Assignment == nil) {
		return false, nil
	}
	denied := session.Problem(403, "assignment_request_unconfirmed", "The assignment request could not be confirmed.")
	if access == nil || access.Assignment == nil {
		return false, denied
	}
	a, err := agentcontract.Decode(*access.Assignment)
	if signature == nil {
		if err != nil || a.MattermostReply != nil {
			return false, denied
		}
		return false, nil
	}
	cfg := s.Store.Profiles.Services["kord"].ProviderFor(access)
	digest, ok := ctx.Value(reportBodyDigestKey{}).([sha256.Size]byte)
	if err == nil && a.MattermostReply != nil {
		if !ok || cfg == nil || proof != nil || path != "/api/v1/sessions" ||
			!s.Store.CredentialClient.VerifyAssignmentEnvelope(*cfg, a, path, key, digest, *signature) ||
			s.Store.CredentialClient.VerifyHistoricalAssignment(*cfg, a) != nil {
			return false, denied
		}
		return false, nil // Signed body, never permission retention.
	}
	if err != nil || !ok || cfg == nil || (!a.RetainsPermissions() && !proof.AllowsGenericRetention(*cfg, a)) ||
		!s.Store.CredentialClient.VerifyAssignmentEnvelope(*cfg, a, path, key, digest, *signature) {
		return false, denied
	}
	return true, nil
}
