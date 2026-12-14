package agentcontract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/google/uuid"
)

const ScheduleRequestHeader = "X-Orpheus-Schedule-Request"

const ScheduleBodyKeyHeader = "X-Orpheus-Schedule-Body-Key-ID"
const ScheduleBodyDigestHeader = "X-Orpheus-Schedule-Body-SHA256"

// SignLargeScheduleRequest pins the raw-body digest for a protected pre-read
// gate. It does not derive a signer or tenant from request contents.
func SignLargeScheduleRequest(req *http.Request, keyID, secret string) error {
	if !occurrenceWitnessKeyID.MatchString(keyID) || req.ContentLength <= 0 || req.ContentLength > MaxScheduledEnvelopeBytes {
		return errors.New("invalid protected schedule body")
	}
	if err := SignScheduleRequest(req, secret); err != nil {
		return err
	}
	body, err := req.GetBody()
	if err != nil {
		return err
	}
	defer body.Close()
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(body, MaxScheduledEnvelopeBytes+1))
	if err != nil || n != req.ContentLength {
		return errors.New("protected schedule body length mismatch")
	}
	req.Header.Set(ScheduleBodyKeyHeader, keyID)
	req.Header.Set(ScheduleBodyDigestHeader, hex.EncodeToString(hash.Sum(nil)))
	return nil
}

func scheduleRequestMAC(secret, path string, key uuid.UUID, digest [sha256.Size]byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("orpheus.schedule.post.v1\x00" + path + "\x00"))
	mac.Write(key[:])
	mac.Write(digest[:])
	return mac.Sum(nil)
}
func VerifyScheduleRequest(secret, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	actual, err := hex.DecodeString(signature)
	return err == nil && signature == hex.EncodeToString(actual) && key != uuid.Nil && len(secret) >= 32 && hmac.Equal(actual, scheduleRequestMAC(secret, path, key, digest))
}

// SignScheduleRequest signs a connector's final request body independently of
// retained-assignment admission. The bound section is still an assertion that
// the server must compare to its operator-owned anchor.
func SignScheduleRequest(req *http.Request, secret string) error {
	const base = "/api/v1/sessions"
	path := req.URL.Path
	if path != base {
		sid, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, base+"/"), "/runs"))
		if err != nil || sid == uuid.Nil || path != base+"/"+sid.String()+"/runs" {
			return errors.New("invalid schedule request route")
		}
	}
	ids := req.Header.Values("Idempotency-Key")
	if len(ids) != 1 {
		return errors.New("invalid schedule idempotency key")
	}
	key, err := uuid.Parse(ids[0])
	if err != nil || ids[0] != key.String() || key == uuid.Nil || len(secret) < 32 || req.Method != http.MethodPost || req.URL.RawPath != "" || req.URL.RawQuery != "" || req.URL.ForceQuery || req.GetBody == nil {
		return errors.New("invalid schedule request")
	}
	body, err := req.GetBody()
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	hash := sha256.New()
	if _, err = io.Copy(hash, body); err != nil {
		return err
	}
	req.Header.Set(ScheduleRequestHeader, hex.EncodeToString(scheduleRequestMAC(secret, path, key, [sha256.Size]byte(hash.Sum(nil)))))
	return nil
}
