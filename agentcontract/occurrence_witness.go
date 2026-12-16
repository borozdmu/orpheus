package agentcontract

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

const occurrenceVerifyHeader = "X-Orpheus-Occurrence-Verify-"
const occurrenceWitnessPath = "/internal/audience/confirm"

var occurrenceWitnessKeyID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var occurrenceWitnessHex = regexp.MustCompile(`^[a-f0-9]{64}$`)
var errOccurrenceWitnessDenied = errors.New("occurrence witness authentication failed")

// A lookup hint and proof, not an assignment or tenant authorization.
type OccurrenceWitnessProof struct {
	KeyID, ScheduleID, OccurrenceID, BodySHA256, Challenge, IssuedAt, MAC string
	ContentLength                                                         int64
}

// Selected only from trusted operator/connector enrollment.
type OccurrenceWitnessConfig struct {
	Source, WorkspaceID, KeyID string
	Key                        [32]byte
}

func occurrenceHeadersPresent(r *http.Request) bool {
	for name := range r.Header {
		if strings.HasPrefix(strings.ToLower(name), strings.ToLower(occurrenceVerifyHeader)) {
			return true
		}
	}
	return false
}

func occurrenceWitnessRequestShape(r *http.Request) bool {
	return r.Method == http.MethodPost && r.URL.Path == occurrenceWitnessPath && r.URL.RawPath == "" && r.URL.RawQuery == "" && !r.URL.ForceQuery && len(r.TransferEncoding) == 0 && len(r.Header.Values("Content-Encoding")) == 0 && r.ContentLength > 0 && r.ContentLength <= MaxScheduledEnvelopeBytes
}

func ParseOccurrenceWitnessProof(r *http.Request, now time.Time) (OccurrenceWitnessProof, error) {
	var p OccurrenceWitnessProof
	if !occurrenceWitnessRequestShape(r) {
		return p, errOccurrenceWitnessDenied
	}
	fields := []struct {
		name  string
		value *string
	}{{"Key-ID", &p.KeyID}, {"Schedule", &p.ScheduleID}, {"Occurrence", &p.OccurrenceID}, {"Body-SHA256", &p.BodySHA256}, {"Challenge", &p.Challenge}, {"Issued-At", &p.IssuedAt}, {"MAC", &p.MAC}}
	for _, field := range fields {
		values := r.Header.Values(occurrenceVerifyHeader + field.name)
		if len(values) != 1 {
			return p, errOccurrenceWitnessDenied
		}
		*field.value = values[0]
	}
	for name := range r.Header {
		if !strings.HasPrefix(strings.ToLower(name), strings.ToLower(occurrenceVerifyHeader)) {
			continue
		}
		known := false
		for _, field := range fields {
			if strings.EqualFold(name, occurrenceVerifyHeader+field.name) {
				known = true
				break
			}
		}
		if !known {
			return p, errOccurrenceWitnessDenied
		}
	}
	if !p.fresh(now) || !occurrenceWitnessKeyID.MatchString(p.KeyID) || !scheduledUUID(p.ScheduleID) || !scheduledUUID(p.OccurrenceID) || !occurrenceWitnessHex.MatchString(p.BodySHA256) || !occurrenceWitnessHex.MatchString(p.Challenge) || p.Challenge == strings.Repeat("0", 64) || !occurrenceWitnessHex.MatchString(p.MAC) {
		return p, errOccurrenceWitnessDenied
	}
	p.ContentLength = r.ContentLength
	return p, nil
}

func (p OccurrenceWitnessProof) fresh(now time.Time) bool {
	issued, err := strconv.ParseInt(p.IssuedAt, 10, 64)
	return err == nil && issued > 0 && strconv.FormatInt(issued, 10) == p.IssuedAt && issued <= now.Unix() && issued >= now.Unix()-10
}

func occurrenceWitnessMAC(r *http.Request, p OccurrenceWitnessProof, c OccurrenceWitnessConfig) string {
	payload, _ := json.Marshal([]string{r.Method, r.URL.Path, c.Source, c.WorkspaceID, p.KeyID, p.ScheduleID, p.OccurrenceID, p.BodySHA256, p.Challenge, p.IssuedAt, strconv.FormatInt(p.ContentLength, 10)})
	mac := hmac.New(sha256.New, c.Key[:])
	mac.Write([]byte("orpheus.telegram.occurrence-confirm.body.v1\x00"))
	mac.Write(payload)
	return hex.EncodeToString(mac.Sum(nil))
}

func VerifyOccurrenceWitnessProof(r *http.Request, p OccurrenceWitnessProof, c OccurrenceWitnessConfig) bool {
	return occurrenceWitnessRequestShape(r) && p.ContentLength == r.ContentLength && p.KeyID == c.KeyID && c.Key != [32]byte{} && plain(c.Source) && scheduledUUID(c.WorkspaceID) && hmac.Equal([]byte(p.MAC), []byte(occurrenceWitnessMAC(r, p, c)))
}

func SignOccurrenceWitnessRequest(r *http.Request, a Assignment, c OccurrenceWitnessConfig, now time.Time) error {
	m := a.ScheduledText
	if m == nil || !a.validAssignmentText() || !occurrenceWitnessRequestShape(r) || m.WorkspaceID != c.WorkspaceID || a.Delivery.Source != c.Source || !occurrenceWitnessKeyID.MatchString(c.KeyID) || c.Key == [32]byte{} || r.GetBody == nil {
		return errOccurrenceWitnessDenied
	}
	body, err := r.GetBody()
	if err != nil {
		return errOccurrenceWitnessDenied
	}
	hash := sha256.New()
	n, copyErr := io.Copy(hash, io.LimitReader(body, MaxScheduledEnvelopeBytes+1))
	closeErr := body.Close()
	if copyErr != nil || closeErr != nil || n != r.ContentLength {
		return errOccurrenceWitnessDenied
	}
	var challenge [32]byte
	_, _ = rand.Read(challenge[:])
	p := OccurrenceWitnessProof{KeyID: c.KeyID, ScheduleID: m.ScheduleID, OccurrenceID: m.OccurrenceID, BodySHA256: hex.EncodeToString(hash.Sum(nil)), Challenge: hex.EncodeToString(challenge[:]), IssuedAt: strconv.FormatInt(now.Unix(), 10), ContentLength: n}
	p.MAC = occurrenceWitnessMAC(r, p, c)
	for h, v := range map[string]string{"Key-ID": p.KeyID, "Schedule": p.ScheduleID, "Occurrence": p.OccurrenceID, "Body-SHA256": p.BodySHA256, "Challenge": p.Challenge, "Issued-At": p.IssuedAt, "MAC": p.MAC} {
		r.Header.Set(occurrenceVerifyHeader+h, v)
	}
	return nil
}

// Reserve only after both connector bearer and scoped HMAC checks. This
// process-local cache does not provide durable or cross-replica fencing.
type occurrenceReplay struct {
	mu     sync.Mutex
	within map[string]int64
}

func (r *occurrenceReplay) reserve(proof OccurrenceWitnessProof, c OccurrenceWitnessConfig, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !proof.fresh(now) {
		return false
	}
	if r.within == nil {
		r.within = make(map[string]int64)
	}
	for k, until := range r.within {
		if until <= now.Unix() {
			delete(r.within, k)
		}
	}
	key := c.WorkspaceID + ":" + proof.KeyID + ":" + proof.Challenge
	if len(r.within) >= 4096 || r.within[key] != 0 {
		return false
	}
	issued, _ := strconv.ParseInt(proof.IssuedAt, 10, 64)
	r.within[key] = issued + 11
	return true
}
