package servicecredentials

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"os"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func (c Client) VerifyReportEnvelope(cfg Config, a agentcontract.Assignment, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	return cfg.Protocol == agentcontract.Version && agentcontract.VerifyReportRequest(c.connectorKey(cfg, a.Delivery), key, digest, signature)
}

func (c Client) VerifyReportAssignment(cfg Config, a agentcontract.Assignment) bool {
	return cfg.Protocol == agentcontract.Version && a.ReportJob != nil && a.Verify(c.connectorKey(cfg, a.Delivery), time.Now()) == nil
}

func (c Client) connectorKey(cfg Config, route agentcontract.Route) string {
	env := cfg.AudienceSecretEnv
	if len(cfg.AudienceConnectors) > 0 {
		connector, ok := cfg.AudienceConnectors[route.Connector+"/"+route.Source]
		if !ok {
			return ""
		}
		env = connector.SecretEnv
	}
	lookup := c.LookupSecret
	if lookup == nil {
		lookup = os.Getenv
	}
	return lookup(env)
}

func (c Client) VerifyReportClosure(cfg Config, receipt agentcontract.ReportJobClose) bool {
	route := agentcontract.Route{Connector: receipt.Connector, Source: receipt.Source}
	return cfg.Protocol == agentcontract.Version && receipt.Verify(c.connectorKey(cfg, route))
}

func (c Client) CloseReportJob(ctx context.Context, cfg Config, receipt agentcontract.ReportJobClose) error {
	if !c.VerifyReportClosure(cfg, receipt) {
		return session.Problem(403, "report_job_unconfirmed", "Report closure could not be confirmed.")
	}
	// A terminal receipt closes authority even after the stage token has expired.
	// Neither an expired token nor the callback creates any new source authority.
	body := map[string]any{"operation": "close_report_job", "service": "kord", "request_id": receipt.RequestID,
		"invocation_id": receipt.InvocationID, "job_id": receipt.JobID, "binding_sha256": receipt.BindingSHA256}
	if receipt.PreviousInvocationID != nil && receipt.Outcome == "cancelled" {
		body["previous_invocation_id"] = *receipt.PreviousInvocationID
	}
	raw, err := c.request(ctx, cfg, body)
	if err != nil {
		return err
	}
	var response struct {
		Request    uuid.UUID `json:"request_id"`
		Invocation uuid.UUID `json:"invocation_id"`
		Job        uuid.UUID `json:"job_id"`
		Binding    string    `json:"binding_sha256"`
		Closed     bool      `json:"closed"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&response) != nil || !errors.Is(d.Decode(new(any)), io.EOF) || !response.Closed ||
		response.Request != receipt.RequestID || response.Invocation != receipt.InvocationID || response.Job != receipt.JobID || response.Binding != receipt.BindingSHA256 {
		return session.Problem(503, "report_job_close_unconfirmed", "Issuer did not confirm report closure.")
	}
	return nil
}

func (c Client) VerifyAssignmentEnvelope(cfg Config, a agentcontract.Assignment, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	return cfg.Protocol == agentcontract.Version && agentcontract.VerifyAssignmentRequest(c.connectorKey(cfg, a.Delivery), path, key, digest, signature)
}
