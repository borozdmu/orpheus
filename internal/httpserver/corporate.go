package httpserver

import (
	"context"
	"errors"

	"github.com/orpheus-agents/orpheus/internal/store"

	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func (s *Server) ConfirmAgentAccess(ctx context.Context, request api.ConfirmAgentAccessRequestObject) (api.ConfirmAgentAccessResponseObject, error) {
	if request.Body == nil {
		return nil, session.Problem(422, "invalid_access_context", "Invocation is required.")
	}
	if d := request.Body.McpDecision; d != nil {
		if request.Body.AssignmentDigest == nil || request.Body.SessionID != nil || request.Body.RunID != nil || !d.Phase.Valid() {
			return nil, session.Problem(422, "invalid_access_context", "A bound assignment is required.")
		}
		if err := s.Store.ConfirmMCPDecision(ctx, request.Body.InvocationID, *request.Body.AssignmentDigest, d.CredentialID, d.Operation, d.Source, d.Tool, string(d.Phase), d.Expires, d.Target); err != nil {
			if errors.Is(err, store.ErrDecisionPending) {
				return api.ConfirmAgentAccess202JSONResponse{Pending: d.Operation}, nil
			}
			return nil, err
		}
	} else if err := s.Store.ConfirmInvocation(ctx, request.Body.InvocationID, request.Body.AssignmentDigest, request.Body.SessionID, request.Body.RunID); err != nil {
		return nil, err
	}
	return api.ConfirmAgentAccess200JSONResponse{McpDecision: request.Body.McpDecision, Invocation: request.Body.InvocationID, AssignmentDigest: request.Body.AssignmentDigest, SessionID: request.Body.SessionID, RunID: request.Body.RunID}, nil
}
