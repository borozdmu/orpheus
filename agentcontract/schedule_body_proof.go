package agentcontract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const ScheduleBodyIssuedHeader = "X-Orpheus-Schedule-Body-Issued-At"
const ScheduleBodyNonceHeader = "X-Orpheus-Schedule-Body-Nonce"
const ScheduleBodyMACHeader = "X-Orpheus-Schedule-Body-MAC"
const scheduleBodyWindowSeconds = 10

var errScheduleBodyProof = errors.New("invalid protected schedule pre-body proof")

type ScheduleBodyProof struct {
	KeyID, Digest, IssuedAt, Nonce, MAC string
	Length                              int64
}

func ScheduleBodyHeadersPresent(r *http.Request) bool {
	for key := range r.Header {
		if strings.HasPrefix(strings.ToLower(key), "x-orpheus-schedule-body-") {
			return true
		}
	}
	return false
}

func ParseScheduleBodyProof(r *http.Request, now time.Time) (ScheduleBodyProof, error) {
	var p ScheduleBodyProof
	if r.Method != http.MethodPost || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(r.TransferEncoding) != 0 || len(r.Header.Values("Content-Encoding")) != 0 || r.ContentLength <= 0 || r.ContentLength > MaxScheduledEnvelopeBytes {
		return p, errScheduleBodyProof
	}
	fields := []struct {
		name string
		dest *string
	}{
		{ScheduleBodyKeyHeader, &p.KeyID}, {ScheduleBodyDigestHeader, &p.Digest}, {ScheduleBodyIssuedHeader, &p.IssuedAt}, {ScheduleBodyNonceHeader, &p.Nonce}, {ScheduleBodyMACHeader, &p.MAC},
	}
	for _, f := range fields {
		values := r.Header.Values(f.name)
		if len(values) != 1 {
			return p, errScheduleBodyProof
		}
		*f.dest = values[0]
	}
	for key := range r.Header {
		if !strings.HasPrefix(strings.ToLower(key), "x-orpheus-schedule-body-") {
			continue
		}
		known := false
		for _, f := range fields {
			if strings.EqualFold(key, f.name) {
				known = true
				break
			}
		}
		if !known {
			return p, errScheduleBodyProof
		}
	}
	ids := r.Header.Values("Idempotency-Key")
	if len(ids) != 1 {
		return p, errScheduleBodyProof
	}
	id, idErr := uuid.Parse(ids[0])
	issued, err := strconv.ParseInt(p.IssuedAt, 10, 64)
	if idErr != nil || id == uuid.Nil || id.String() != ids[0] || err != nil || issued <= 0 || strconv.FormatInt(issued, 10) != p.IssuedAt || issued > now.Unix() || issued < now.Unix()-scheduleBodyWindowSeconds ||
		!occurrenceWitnessKeyID.MatchString(p.KeyID) || !occurrenceWitnessHex.MatchString(p.Digest) || !occurrenceWitnessHex.MatchString(p.Nonce) || p.Nonce == strings.Repeat("0", 64) || !occurrenceWitnessHex.MatchString(p.MAC) {
		return p, errScheduleBodyProof
	}
	p.Length = r.ContentLength
	return p, nil
}

func scheduleBodyMAC(r *http.Request, p ScheduleBodyProof, secret string) string {
	raw, _ := json.Marshal([]string{r.Method, r.URL.Path, p.KeyID, r.Header.Get("Idempotency-Key"), p.Digest, strconv.FormatInt(p.Length, 10), p.IssuedAt, p.Nonce})
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte("orpheus.schedule.full-text.prebody.v1\x00"))
	_, _ = mac.Write(raw)
	return hex.EncodeToString(mac.Sum(nil))
}

// VerifyScheduleBodyProof assumes ParseScheduleBodyProof has checked time and
// shape. The caller must enforce replay and compare the bytes after reading.
func VerifyScheduleBodyProof(r *http.Request, p ScheduleBodyProof, secret string) bool {
	return len(secret) >= 32 && p.Length == r.ContentLength && hmac.Equal([]byte(p.MAC), []byte(scheduleBodyMAC(r, p, secret)))
}

func (p ScheduleBodyProof) NonceExpiresAt() int64 {
	issued, _ := strconv.ParseInt(p.IssuedAt, 10, 64)
	return issued + scheduleBodyWindowSeconds + 1
}
