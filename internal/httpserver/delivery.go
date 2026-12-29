package httpserver

import (
	"context"
	"crypto/sha256"

	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func (s *Server) RecordDelivery(ctx context.Context, req api.RecordDeliveryRequestObject) (api.RecordDeliveryResponseObject, error) {
	b := req.Body
	digest, signed := ctx.Value(reportBodyDigestKey{}).([sha256.Size]byte)
	if b == nil || !signed || !b.Action.Valid() {
		return nil, session.Problem(422, "invalid_delivery", "A signed delivery is required.")
	}
	u := store.DeliveryUpdate{PartID: b.PartID, Part: b.Part, Parts: b.Parts, Action: string(b.Action), ReplyID: b.ReplyID, TextSHA256: b.TextSHA256,
		AttemptID: req.Params.IdempotencyKey, Digest: digest, Signature: req.Params.XOrpheusAssignmentRequest}
	result, err := s.Store.RecordDelivery(ctx, req.Sid, req.Rid, u)
	if err != nil {
		return nil, err
	}
	return mapResponse[api.RecordDelivery200JSONResponse](result)
}
