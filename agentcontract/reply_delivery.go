package agentcontract

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
)

const replyDeliveryPurpose = "mattermost-reply-delivery.v1"
const replyDeliveryHeader = "X-Orpheus-Reply-Delivery"

type ReplyDelivery struct {
	SessionID      uuid.UUID `json:"session_id"`
	RunID          uuid.UUID `json:"run_id"`
	FinalMessageID uuid.UUID `json:"final_message_id"`
	AttemptID      uuid.UUID `json:"attempt_id"`
	TextSHA256     string    `json:"text_sha256"`
}

func (b ReplyDelivery) valid() bool {
	hash, err := hex.DecodeString(b.TextSHA256)
	return b.SessionID != uuid.Nil && b.RunID != uuid.Nil && b.FinalMessageID != uuid.Nil && b.AttemptID != uuid.Nil && err == nil && len(hash) == sha256.Size && hex.EncodeToString(hash) == b.TextSHA256
}

// Distinct wire and return types. An ordinary witness has neither the
// challenge nor the delivery binding and cannot be consumed as this type.
type ReplyDeliveryWitness struct {
	Witness
	Purpose   string        `json:"purpose"`
	Binding   ReplyDelivery `json:"binding"`
	Challenge uuid.UUID     `json:"challenge"`
	MAC       []byte        `json:"mac"`
}

func (w ReplyDeliveryWitness) mac(key, direction string) []byte {
	w.MAC = nil
	raw, err := json.Marshal(w)
	if err != nil {
		return nil
	}
	m := hmac.New(sha256.New, []byte(key))
	m.Write([]byte(replyDeliveryPurpose + "/" + direction + "\n"))
	m.Write(raw)
	return m.Sum(nil)
}
func (w ReplyDeliveryWitness) valid(a Assignment, key, direction string) bool {
	now := time.Now()
	return len(key) >= 32 && w.Purpose == replyDeliveryPurpose && w.Challenge != uuid.Nil && w.Binding.valid() &&
		w.InvocationID == a.InvocationID.String() && w.Digest == a.Confirmation.Digest && a.MattermostReply != nil &&
		!a.Confirmation.ObservedAt.After(now) && a.Verify(key, a.Confirmation.ObservedAt) == nil &&
		now.Sub(w.ObservedAt) >= -5*time.Second && now.Sub(w.ObservedAt) < time.Minute &&
		len(w.MAC) == sha256.Size && hmac.Equal(w.MAC, w.mac(key, direction))
}

// The assignment is historical evidence only. The receiver must independently
// establish one accepted, completed operation and recheck live authority.
func MattermostReplyDeliveryHandler(secret func() string, confirm func(context.Context, Assignment, ReplyDelivery) error, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		kinds := r.Header.Values("X-Orpheus-Witness")
		bindings := r.Header.Values(replyDeliveryHeader)
		if len(kinds) <= 1 && r.Header.Get("X-Orpheus-Witness") != replyDeliveryPurpose && len(bindings) == 0 && next != nil {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		deny := func() { http.Error(w, "delivery unconfirmed", http.StatusForbidden) }
		if len(kinds) != 1 || kinds[0] != replyDeliveryPurpose || len(bindings) != 1 || len(bindings[0]) > 2048 || r.Method != http.MethodPost || occurrenceHeadersPresent(r) || confirm == nil || secret == nil {
			deny()
			return
		}
		key := secret()
		if len(key) < 32 || len(r.Header.Values("Authorization")) != 1 || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) {
			deny()
			return
		}
		var a Assignment
		var request ReplyDeliveryWitness
		hdr, err := base64.RawURLEncoding.Strict().DecodeString(bindings[0])
		if err != nil || jsonv2.Unmarshal(hdr, &request, jsonv2.RejectUnknownMembers(true)) != nil {
			deny()
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 2<<20))
		if err != nil || jsonv2.Unmarshal(raw, &a, jsonv2.RejectUnknownMembers(true)) != nil || !request.valid(a, key, "request") ||
			confirm(r.Context(), a, request.Binding) != nil || r.Context().Err() != nil || secret() != key || !request.valid(a, key, "request") {
			deny()
			return
		}
		request.ObservedAt = time.Now().UTC()
		request.MAC = request.mac(key, "response")
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(request)
	})
}

func ConfirmReplyDelivery(ctx context.Context, client *http.Client, endpoint, key string, a Assignment, b ReplyDelivery) (ReplyDeliveryWitness, error) {
	denied := errors.New("delivery unconfirmed")
	var out ReplyDeliveryWitness
	challenge := ReplyDeliveryWitness{Witness: Witness{a.InvocationID.String(), a.Confirmation.Digest, time.Now().UTC()}, Purpose: replyDeliveryPurpose, Binding: b, Challenge: uuid.New()}
	challenge.MAC = challenge.mac(key, "request")
	if client == nil || !challenge.valid(a, key, "request") {
		return out, denied
	}
	raw, err := json.Marshal(a)
	if err != nil {
		return out, denied
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return out, denied
	}
	hdr, err := json.Marshal(challenge)
	if err != nil {
		return out, denied
	}
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Orpheus-Witness", replyDeliveryPurpose)
	req.Header.Set(replyDeliveryHeader, base64.RawURLEncoding.EncodeToString(hdr))
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return out, denied
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err != nil || len(data) > 4096 || resp.StatusCode != http.StatusOK || jsonv2.Unmarshal(data, &out, jsonv2.RejectUnknownMembers(true)) != nil ||
		out.Binding != b || out.Challenge != challenge.Challenge || !out.valid(a, key, "response") {
		return ReplyDeliveryWitness{}, denied
	}
	return out, nil
}
