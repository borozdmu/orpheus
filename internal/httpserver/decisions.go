package httpserver

import (
	"context"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func (s *Server) ListAssignmentRequests(ctx context.Context, r api.ListAssignmentRequestsRequestObject) (api.ListAssignmentRequestsResponseObject, error) {
	out, err := s.assignmentDecisions(ctx, r.Body, false)
	if err != nil {
		return nil, err
	}
	return api.ListAssignmentRequests200JSONResponse(out), nil
}

func (s *Server) ReplyAssignmentRequest(ctx context.Context, r api.ReplyAssignmentRequestRequestObject) (api.ReplyAssignmentRequestResponseObject, error) {
	out, err := s.assignmentDecisions(ctx, r.Body, true)
	if err != nil {
		return nil, err
	}
	return api.ReplyAssignmentRequest200JSONResponse(out), nil
}

func (s *Server) assignmentDecisions(ctx context.Context, body *api.DecisionRequest, reply bool) (api.DecisionResponse, error) {
	if body == nil || reply != (body.QuestionID != uuid.Nil) || reply != (body.Decision != "") {
		return api.DecisionResponse{}, session.Problem(422, "invalid_request", "Invalid request for this route.")
	}
	request, err := mapResponse[agentcontract.DecisionRequest](body)
	if err != nil {
		return api.DecisionResponse{}, err
	}
	out, err := s.Store.ConnectorDecisions(ctx, request)
	if err != nil {
		return api.DecisionResponse{}, err
	}
	return mapResponse[api.DecisionResponse](out)
}
