package agentcontract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"

	"github.com/google/uuid"
)

const ReportRequestHeader = "X-Orpheus-Report-Request"

// A report has a dedicated session. This signature covers the complete SDK request,
// including the sealed assignment, worker configuration, environment and file inputs.
func reportRequestMAC(secret string, key uuid.UUID, digest [sha256.Size]byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("orpheus.report-job.create-session.v1\x00"))
	mac.Write(key[:])
	mac.Write(digest[:])
	return mac.Sum(nil)
}

func VerifyReportRequest(secret string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	supplied, err := hex.DecodeString(signature)
	return len(secret) >= 32 && key != uuid.Nil && err == nil && hmac.Equal(supplied, reportRequestMAC(secret, key, digest))
}

// SignReportRequest is a client request editor for the final, serialized session creation.
func SignReportRequest(req *http.Request, secret string) error {
	key, err := uuid.Parse(req.Header.Get("Idempotency-Key"))
	if err != nil || key == uuid.Nil || len(secret) < 32 || req.Method != http.MethodPost || req.URL.Path != "/api/v1/sessions" || req.GetBody == nil {
		return errors.New("invalid report session request")
	}
	body, err := req.GetBody()
	if err != nil {
		return err
	}
	defer func() { _ = body.Close() }()
	h := sha256.New()
	if _, err = io.Copy(h, body); err != nil {
		return err
	}
	digest := [sha256.Size]byte(h.Sum(nil))
	req.Header.Set(ReportRequestHeader, hex.EncodeToString(reportRequestMAC(secret, key, digest)))
	return nil
}
