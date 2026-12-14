package agentcontract

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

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
	digest, err := signScheduleRequest(req, secret, MaxScheduledEnvelopeBytes)
	if err != nil {
		return err
	}
	var nonce [32]byte
	_, _ = rand.Read(nonce[:])
	p := ScheduleBodyProof{KeyID: keyID, Digest: hex.EncodeToString(digest[:]), IssuedAt: strconv.FormatInt(time.Now().Unix(), 10), Nonce: hex.EncodeToString(nonce[:]), Length: req.ContentLength}
	req.Header.Set(ScheduleBodyKeyHeader, p.KeyID)
	req.Header.Set(ScheduleBodyDigestHeader, p.Digest)
	req.Header.Set(ScheduleBodyIssuedHeader, p.IssuedAt)
	req.Header.Set(ScheduleBodyNonceHeader, p.Nonce)
	req.Header.Set(ScheduleBodyMACHeader, scheduleBodyMAC(req, p, secret))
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
	_, err := signScheduleRequest(req, secret, 0)
	return err
}

func signScheduleRequest(req *http.Request, secret string, max int64) ([32]byte, error) {
	const base = "/api/v1/sessions"
	path := req.URL.Path
	if path != base {
		sid, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, base+"/"), "/runs"))
		if err != nil || sid == uuid.Nil || path != base+"/"+sid.String()+"/runs" {
			return [32]byte{}, errors.New("invalid schedule request route")
		}
	}
	ids := req.Header.Values("Idempotency-Key")
	if len(ids) != 1 {
		return [32]byte{}, errors.New("invalid schedule idempotency key")
	}
	key, err := uuid.Parse(ids[0])
	if err != nil || ids[0] != key.String() || key == uuid.Nil || len(secret) < 32 || req.Method != http.MethodPost || req.URL.RawPath != "" || req.URL.RawQuery != "" || req.URL.ForceQuery || req.GetBody == nil {
		return [32]byte{}, errors.New("invalid schedule request")
	}
	body, err := req.GetBody()
	if err != nil {
		return [32]byte{}, err
	}
	defer func() { _ = body.Close() }()
	hash := sha256.New()
	var input io.Reader = body
	if max > 0 {
		input = io.LimitReader(body, max+1)
	}
	n, err := io.Copy(hash, input)
	if err != nil {
		return [32]byte{}, err
	}
	if max > 0 && (n > max || n != req.ContentLength) {
		return [32]byte{}, errors.New("protected schedule body length mismatch")
	}
	digest := [sha256.Size]byte(hash.Sum(nil))
	req.Header.Set(ScheduleRequestHeader, hex.EncodeToString(scheduleRequestMAC(secret, path, key, digest)))
	return digest, nil
}
