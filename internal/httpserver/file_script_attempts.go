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
	claim := store.FileScriptClaim{
		Anchor: b.Anchor, TriggerPostIDs: b.TriggerPostIds, RequestSHA256: b.RequestSha256,
	}
	if r := b.RefusalInput; r != nil {
		if r.Reason != nil {
			return nil, session.Problem(422, "invalid_file_script_attempt", "Only Orpheus can determine the refusal reason.")
		}
		claim.RefusalInput = &session.ModelRefusal{RequestKey: r.RequestKey, InputHash: r.InputHash, Revision: r.Revision, Anchor: r.Anchor}
		for _, v := range r.Versions {
			claim.RefusalInput.Versions = append(claim.RefusalInput.Versions, session.RefusedVersion{ID: v.ID, EditAt: v.EditAt, SHA256: v.Sha256})
		}
	}
	submit, err := s.Store.ClaimFileScriptAttempt(ctx, req.Sid, req.Params.IdempotencyKey, claim, bodySHA256(ctx), value(req.Params.XOrpheusAssignmentRequest, ""))
	if err != nil {
		return nil, err
	}
	return api.ClaimFileScriptAttempt200JSONResponse{Submit: submit}, nil
}
