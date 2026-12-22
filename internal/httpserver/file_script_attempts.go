package httpserver

import (
	"context"
	"crypto/sha256"

	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func bodySHA256(ctx context.Context) [sha256.Size]byte {
	digest, _ := ctx.Value(reportBodyDigestKey{}).([sha256.Size]byte)
	return digest
}

func (s *Server) ClaimFileScriptAttempt(ctx context.Context, req api.ClaimFileScriptAttemptRequestObject) (api.ClaimFileScriptAttemptResponseObject, error) {
	b := req.Body
	if b == nil {
		return nil, session.Problem(422, "invalid_file_script_attempt", "A file script claim is required.")
	}
	submit, err := s.Store.ClaimFileScriptAttempt(ctx, req.Sid, req.Params.IdempotencyKey, store.FileScriptClaim{
		Anchor: b.Anchor, TriggerPostIDs: b.TriggerPostIds, RequestSHA256: b.RequestSha256,
	}, bodySHA256(ctx), value(req.Params.XOrpheusAssignmentRequest, ""))
	if err != nil {
		return nil, err
	}
	return api.ClaimFileScriptAttempt200JSONResponse{Submit: submit}, nil
}
