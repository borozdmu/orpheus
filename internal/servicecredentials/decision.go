package servicecredentials

import (
	"context"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func (c Client) decisionOwner(entry Entry, access session.AccessContext) (agentcontract.Assignment, string, bool) {
	if access.Assignment == nil || entry.Config.Protocol != agentcontract.Version || entry.Grant.CredentialID == "" {
		return agentcontract.Assignment{}, "", false
	}
	a, err := agentcontract.DecodeForAction(*access.Assignment)
	if err != nil || a.InvocationID != access.InvocationID || a.Author.BotID != "" ||
		a.Author.Namespace != access.Subject.Namespace || a.Author.ID != access.Subject.ID {
		return agentcontract.Assignment{}, "", false
	}
	key := c.connectorKey(entry.Config, a.Delivery)
	return a, key, a.VerifyActive(key, time.Now()) == nil
}

// VerifyDecision requires a connector witness for the original destination,
// the actual actor and the one request. A general API token is insufficient.
func (c Client) VerifyDecision(entry Entry, access session.AccessContext, r agentcontract.DecisionRequest) bool {
	a, key, ok := c.decisionOwner(entry, access)
	return ok && r.InvocationID == a.InvocationID && r.AssignmentDigest == a.Confirmation.Digest &&
		r.Actor == a.Author && r.Route == a.Delivery && r.Verify(key)
}

// CheckCodexOperation never falls back to assignment_current. A human response
// cannot substitute for authority over the exact operation.
func (c Client) CheckCodexOperation(ctx context.Context, state State, method, operation, action string) string {
	entry, ok := state.Entries["kord"]
	if !ok || state.Expired(time.Now()) || !hashPattern.MatchString(operation) ||
		(method != "command" && method != "file") || action == "" {
		return ""
	}
	a, _, valid := c.decisionOwner(entry, state.Context)
	if !valid {
		return ""
	}
	check := map[string]string{
		"kind": "codex_operation", "method": method, "operation_sha256": operation, "action": action,
		"author_namespace": a.Author.Namespace, "author_id": a.Author.ID,
	}
	var description string
	allowed, err := c.checkAssignment(ctx, entry, uuid.New(), a.InvocationID, a.Confirmation.Digest, check,
		session.Problem(403, "operation_unconfirmed", "The operation could not be confirmed."), &description)
	if err != nil || !allowed {
		return ""
	}
	return description
}
