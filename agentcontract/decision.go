package agentcontract

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"

	"github.com/google/uuid"
)

// DecisionRequest is signed by the connector from the original assignment.
// Actor identifies the actual platform user for a reply. A list request
// carries the original author and has no authority to make a decision.
type DecisionRequest struct {
	RequestID        uuid.UUID `json:"request_id"`
	InvocationID     uuid.UUID `json:"invocation_id"`
	AssignmentDigest string    `json:"assignment_digest"`
	Actor            Principal `json:"actor"`
	Route            Route     `json:"route"`
	QuestionID       uuid.UUID `json:"question_id"`
	Decision         string    `json:"decision"`
	Signature        string    `json:"signature"`
}

type PendingDecision struct {
	ID     uuid.UUID `json:"id"`
	Action string    `json:"action"`
}

type DecisionResponse struct {
	RequestID    uuid.UUID         `json:"request_id"`
	InvocationID uuid.UUID         `json:"invocation_id"`
	Requests     []PendingDecision `json:"requests"`
}

const (
	DecisionListPath  = "/api/v1/agent-access/requests"
	DecisionReplyPath = DecisionListPath + "/reply"
)

func (r DecisionRequest) material() (string, [32]byte, error) {
	path := DecisionListPath
	if r.QuestionID != uuid.Nil {
		path = DecisionReplyPath
	}
	digest, err := hex.DecodeString(r.AssignmentDigest)
	if err != nil || len(digest) != sha256.Size || r.RequestID == uuid.Nil || r.InvocationID == uuid.Nil ||
		r.Actor.BotID != "" || !plain(r.Actor.ID) || !plain(r.Actor.Namespace) || !plain(r.Route.Connector) ||
		!plain(r.Route.Source) || !plain(r.Route.Chat) ||
		(path == DecisionListPath && r.Decision != "") ||
		(path == DecisionReplyPath && r.Decision != "accept" && r.Decision != "decline") {
		return "", [32]byte{}, errors.New("invalid assignment decision")
	}
	r.Signature = ""
	b, err := json.Marshal(r)
	return path, sha256.Sum256(b), err
}

func (r *DecisionRequest) Sign(key string) error {
	r.Signature = ""
	path, digest, err := r.material()
	if err != nil || len(key) < 32 {
		return errors.New("cannot sign assignment decision")
	}
	r.Signature = hex.EncodeToString(assignmentRequestMAC(key, path, r.RequestID, digest))
	return nil
}

func (r DecisionRequest) Verify(key string) bool {
	path, digest, err := r.material()
	return err == nil && VerifyAssignmentRequest(key, path, r.RequestID, digest, r.Signature)
}
