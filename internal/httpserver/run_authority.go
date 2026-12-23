package httpserver

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/schedulewire"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

const (
	runAuthorityPath          = "/internal/v1/run-authority/resolve"
	runAuthorityCompletedPath = "/internal/v1/run-authority/completed"
	runAuthorityRequestMAC    = "X-Orpheus-Run-Authority-Request-MAC"
	runAuthorityResponseMAC   = "X-Orpheus-Run-Authority-Response-MAC"
)

func runAuthorityMAC(key [32]byte, domain string, raw []byte) []byte {
	m := hmac.New(sha256.New, key[:])
	_, _ = io.WriteString(m, domain)
	_, _ = m.Write(raw)
	return m.Sum(nil)
}

func runAuthorityHex(s string) ([32]byte, bool) {
	var out [32]byte
	if len(s) != hex.EncodedLen(len(out)) || strings.ToLower(s) != s {
		return out, false
	}
	_, err := hex.Decode(out[:], []byte(s))
	return out, err == nil
}

func authoritySnapshotRequest(raw []byte) (store.LocalScheduleSnapshotRequest, bool) {
	var out store.LocalScheduleSnapshotRequest
	var fields map[string]string
	if !utf8.Valid(raw) || validateJSON(raw) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != 7 {
		return out, false
	}
	parseID := func(key string) uuid.UUID {
		s := fields[key]
		id, err := uuid.Parse(s)
		if err != nil || id.String() != s {
			return uuid.Nil
		}
		return id
	}
	out.RequestID, out.InvocationID, out.CredentialID = parseID("request_id"), parseID("invocation_id"), parseID("credential_id").String()
	out.Purpose, out.AssignmentDigest = fields["purpose"], fields["assignment_digest"]
	var proofOK bool
	out.CredentialProof, proofOK = runAuthorityHex(fields["credential_proof"])
	var challengeOK bool
	out.Challenge, challengeOK = runAuthorityHex(fields["challenge"])
	_, digestOK := runAuthorityHex(out.AssignmentDigest)
	return out, challengeOK && out.Challenge != [32]byte{} && digestOK &&
		out.RequestID.Version() == 4 && out.RequestID.Variant() == uuid.RFC4122 && out.InvocationID != uuid.Nil && out.CredentialID != uuid.Nil.String() &&
		out.Purpose == store.LocalScheduleAssignmentSnapshotPurpose && proofOK && out.CredentialProof != [32]byte{}
}

// RunAuthorityHandler must only serve a dedicated tenant's private listener.
// This adapter uses the strict wire codec instead of the generated response
// encoder so the MAC covers precisely the bytes sent to the client.
func RunAuthorityHandler(s *store.Store, requestKey, responseKey [32]byte) http.Handler {
	configured := s != nil && requestKey != [32]byte{} && responseKey != [32]byte{} && requestKey != responseKey
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if !configured {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		path := r.URL.Path
		if r.Method != http.MethodPost || r.RequestURI != path || (path != runAuthorityPath && path != runAuthorityCompletedPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		proof := r.Header.Values(runAuthorityRequestMAC)
		if len(proof) != 1 || len(r.Header.Values("Authorization")) != 0 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mac, ok := runAuthorityHex(proof[0])
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" || len(params) != 0 || len(r.Header.Values("Content-Type")) != 1 || len(r.Header.Values("Content-Encoding")) != 0 {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		domain := "orpheus.run-authority.request.v1\n"
		if path == runAuthorityCompletedPath {
			domain = "orpheus.run-authority.completed.request.v1\n"
		}
		if !hmac.Equal(mac[:], runAuthorityMAC(requestKey, domain, raw)) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if path == runAuthorityCompletedPath {
			serveCompletedAuthority(w, r, s, responseKey, raw)
			return
		}
		req, ok := authoritySnapshotRequest(raw)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 3*time.Second)
		defer cancel()
		snapshot, err := s.SnapshotLocalScheduleAssignment(ctx, req)
		if err != nil {
			var problem *session.APIError
			if errors.As(err, &problem) && problem.Status == http.StatusForbidden {
				w.WriteHeader(http.StatusForbidden)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
			return
		}
		wire, err := schedulewire.FromLocalSnapshotV2(snapshot)
		if err == nil {
			var body []byte
			body, err = schedulewire.EncodeV2(wire)
			if err == nil && ctx.Err() == nil && time.Now().Before(snapshot.ExpiresAt) {
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				w.Header().Set(runAuthorityResponseMAC, hex.EncodeToString(runAuthorityMAC(responseKey, "orpheus.run-authority.response.v1\n", body)))
				_, _ = w.Write(body)
				return
			}
		}
		w.WriteHeader(http.StatusForbidden)
	})
}
