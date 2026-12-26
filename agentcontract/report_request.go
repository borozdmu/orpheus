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

const AssignmentRequestHeader = "X-Orpheus-Assignment-Request"

// RetainsPermissions identifies corporate assignments eligible to use a signed
// request envelope. A parent witness or report carries its own authorization lifecycle.
func (a Assignment) RetainsPermissions() bool {
	return a.ScheduledText == nil && (a.ContinuousRun || a.Agent == "mark") && a.RetainedScheduleShape()
}

// CorporateMessenger identifies the existing corporate receivers. It never grants access.
func (a Assignment) CorporateMessenger() bool {
	switch a.Delivery.Connector {
	case "telegram":
		return (a.Agent == "mark" || a.Agent == "devkord" || a.Agent == "counsel")
	case "mattermost":
		return (a.Agent == "mark" || a.Agent == "devkord" || a.Agent == "counsel" || a.Agent == "finance" || a.Agent == "cxassist")
	}
	return false
}

// RetainedScheduleShape is structural only. Non-legacy callers must prove
// explicit schedule enrollment and both final-body signatures separately.
func (a Assignment) RetainedScheduleShape() bool {
	_, parent := a.ProviderContext["mcp_parent"]
	if a.ContinuousRun {
		if parent || a.ReportJob != nil || a.PrivateGroup != nil || a.RunWindowSeconds != 0 || a.Author.BotID != "" {
			return false
		}
		switch a.Delivery.Connector {
		case "telegram":
			return a.CorporateMessenger() &&
				a.Audience.Kind == "exact" && (a.Audience.ChannelType == "telegram-managed" || a.Audience.ChannelType == "telegram-private")
		case "mattermost":
			return a.CorporateMessenger() &&
				(a.Audience.Kind == "exact" && (a.Audience.ChannelType == "P" || a.Audience.ChannelType == "D" || a.Audience.ChannelType == "G") ||
					a.Audience.Kind == "team-current" && a.Audience.ChannelType == "O")
		}
		return false
	}
	return !parent && a.ReportJob == nil &&
		a.Delivery.Connector == "telegram" && a.Audience.Kind == "exact" &&
		(a.Audience.ChannelType == "telegram-managed" || a.Audience.ChannelType == "telegram-private")
}

func assignmentRequestMAC(secret, path string, key uuid.UUID, digest [sha256.Size]byte) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("orpheus.assignment.post.v1\x00" + path + "\x00"))
	mac.Write(key[:])
	mac.Write(digest[:])
	return mac.Sum(nil)
}

func VerifyAssignmentRequest(secret, path string, key uuid.UUID, digest [sha256.Size]byte, signature string) bool {
	actual, err := hex.DecodeString(signature)
	return err == nil && key != uuid.Nil && len(secret) >= 32 && hmac.Equal(actual, assignmentRequestMAC(secret, path, key, digest))
}

// SignAssignmentRequest binds a new session or run to its exact HTTP body, route and request key.
func SignAssignmentRequest(req *http.Request, secret string) error {
	path := req.URL.Path
	const base = "/api/v1/sessions"
	if path != base {
		sid, err := uuid.Parse(strings.TrimSuffix(strings.TrimPrefix(path, base+"/"), "/runs"))
		if err != nil || sid == uuid.Nil || path != base+"/"+sid.String()+"/runs" {
			return errors.New("invalid assignment request route")
		}
	}
	return signAssignmentBody(req, secret, path)
}

func FileScriptAttemptPath(sid uuid.UUID) string {
	return "/api/v1/sessions/" + sid.String() + "/file-script-attempts"
}

// SignFileScriptAttemptRequest authenticates the reservation, never the run.
func SignFileScriptAttemptRequest(req *http.Request, secret string, sid uuid.UUID) error {
	path := FileScriptAttemptPath(sid)
	if sid == uuid.Nil || req.URL.Path != path {
		return errors.New("invalid file script attempt route")
	}
	return signAssignmentBody(req, secret, path)
}

func DeliveryPath(sid, rid uuid.UUID) string {
	return "/api/v1/sessions/" + sid.String() + "/runs/" + rid.String() + "/deliveries"
}

// SignDeliveryRequest authenticates a connector's attempt for this run only.
func SignDeliveryRequest(req *http.Request, secret string, sid, rid uuid.UUID) error {
	path := DeliveryPath(sid, rid)
	if sid == uuid.Nil || rid == uuid.Nil || req.URL.Path != path {
		return errors.New("invalid delivery route")
	}
	return signAssignmentBody(req, secret, path)
}

func signAssignmentBody(req *http.Request, secret, path string) error {
	key, err := uuid.Parse(req.Header.Get("Idempotency-Key"))
	if err != nil || key == uuid.Nil || len(secret) < 32 || req.Method != http.MethodPost ||
		req.URL.RawPath != "" || req.URL.RawQuery != "" || req.GetBody == nil {
		return errors.New("invalid assignment request")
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
	req.Header.Set(AssignmentRequestHeader, hex.EncodeToString(assignmentRequestMAC(secret, path, key, [sha256.Size]byte(hash.Sum(nil)))))
	return nil
}
