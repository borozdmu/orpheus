package agentcontract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"

	"github.com/google/uuid"
)

var reportHash = regexp.MustCompile(`^[a-f0-9]{64}$`)

// ReportJob identifies one connector-verified assignment across short-lived stage tokens.
// The binding covers the original task and destination. A retry names the last admitted invocation.
type ReportJob struct {
	JobID                uuid.UUID  `json:"job_id"`
	BindingSHA256        string     `json:"binding_sha256"`
	InputSHA256          string     `json:"input_sha256"`
	PreviousInvocationID *uuid.UUID `json:"previous_invocation_id"`
}

func (j ReportJob) valid(invocation uuid.UUID) bool {
	return j.JobID != uuid.Nil && reportHash.MatchString(j.BindingSHA256) && reportHash.MatchString(j.InputSHA256) &&
		(j.PreviousInvocationID == nil || (*j.PreviousInvocationID != uuid.Nil && *j.PreviousInvocationID != invocation))
}

// ReportInputSHA256 binds the stage to the exact UTF-8 text submitted to the worker.
func ReportInputSHA256(text string) string {
	digest := sha256.Sum256([]byte(text))
	return hex.EncodeToString(digest[:])
}

// ReportJobClose attests the original connector's terminal receipt or explicit cancellation.
// It can close the named job but carries no authority to read, publish, or start another stage.
type ReportJobClose struct {
	Connector            string     `json:"connector"`
	Source               string     `json:"source"`
	PreviousInvocationID *uuid.UUID `json:"previous_invocation_id"`
	RequestID            uuid.UUID  `json:"request_id"`
	InvocationID         uuid.UUID  `json:"invocation_id"`
	JobID                uuid.UUID  `json:"job_id"`
	BindingSHA256        string     `json:"binding_sha256"`
	Outcome              string     `json:"outcome"`
	Signature            string     `json:"signature"`
}

// NewReportJobClose binds the receipt to the same native issuer and predecessor as the stage.
func NewReportJobClose(requestID uuid.UUID, a Assignment, outcome string) ReportJobClose {
	r := ReportJobClose{RequestID: requestID, InvocationID: a.InvocationID, Connector: a.Delivery.Connector, Source: a.Delivery.Source, Outcome: outcome}
	if a.ReportJob != nil {
		r.JobID, r.BindingSHA256, r.PreviousInvocationID = a.ReportJob.JobID, a.ReportJob.BindingSHA256, a.ReportJob.PreviousInvocationID
	}
	return r
}

func (r ReportJobClose) signature(secret string) ([]byte, error) {
	if len(secret) < 32 || r.RequestID == uuid.Nil || r.InvocationID == uuid.Nil || r.JobID == uuid.Nil ||
		(r.Connector != "telegram" && r.Connector != "mattermost") || !plain(r.Source) ||
		(r.PreviousInvocationID != nil && (*r.PreviousInvocationID == uuid.Nil || *r.PreviousInvocationID == r.InvocationID)) ||
		!reportHash.MatchString(r.BindingSHA256) || (r.Outcome != "delivered" && r.Outcome != "cancelled") {
		return nil, errors.New("invalid report closure")
	}
	previous := ""
	if r.PreviousInvocationID != nil {
		previous = r.PreviousInvocationID.String()
	}
	message, err := json.Marshal([]string{"orpheus.report-job.close.v2", r.RequestID.String(), r.InvocationID.String(),
		r.JobID.String(), r.BindingSHA256, r.Outcome, r.Connector, r.Source, previous})
	if err != nil {
		return nil, err
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(message)
	return mac.Sum(nil), nil
}

func (r *ReportJobClose) Seal(secret string) error {
	signature, err := r.signature(secret)
	if err != nil {
		return err
	}
	r.Signature = hex.EncodeToString(signature)
	return nil
}

func (r ReportJobClose) Verify(secret string) bool {
	expected, err := r.signature(secret)
	actual, decodeErr := hex.DecodeString(r.Signature)
	return err == nil && decodeErr == nil && hmac.Equal(expected, actual)
}
