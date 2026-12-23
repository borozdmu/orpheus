package agentcontract

import (
	"bytes"
	"context"
	"crypto/hmac"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"
)

type Witness struct {
	InvocationID string    `json:"invocation_id"`
	Digest       string    `json:"digest"`
	ObservedAt   time.Time `json:"observed_at"`
}

// Handler rechecks the signed, frozen assignment through the owning connector.
// No client may substitute a route, author or roster and obtain a fresh witness.
func Handler(secret func() string, confirm func(context.Context, Assignment) error) http.Handler {
	return ReportStageHandler(secret, confirm, nil)
}

// ReportStageHandler allows a registered report stage to confirm its signed journal entry.
// The default witness requirement still applies to every other service and assignment.
func ReportStageHandler(secret func() string, confirm, confirmStage func(context.Context, Assignment) error) http.Handler {
	return ConnectorHandler(secret, confirm, confirmStage, nil)
}

// ConnectorHandler keeps private group requests on a separate verifier. An
// ordinary private-dialog witness alone cannot authorize group connections.
func ConnectorHandler(secret func() string, confirm, confirmStage, confirmPrivateGroup func(context.Context, Assignment) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		key := secret()
		if len(key) < 32 || !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		var a Assignment
		d := json.NewDecoder(io.LimitReader(r.Body, 2<<20))
		d.DisallowUnknownFields()
		kind := r.Header.Get("X-Orpheus-Witness")
		if r.Method != "POST" || d.Decode(&a) != nil || d.Decode(new(any)) != io.EOF {
			http.Error(w, "audience unconfirmed", http.StatusForbidden)
			return
		}
		verifySignature := a.Verify
		if kind == activeRunWitness {
			verifySignature = a.VerifyActive
		}
		if verifySignature(key, time.Now()) != nil {
			http.Error(w, "audience unconfirmed", http.StatusForbidden)
			return
		}
		verify := confirm
		switch kind {
		case activeRunWitness:
			if a.RunWindowSeconds == 0 {
				http.Error(w, "active run unavailable", http.StatusForbidden)
				return
			}
		case "":
			if a.PrivateGroup != nil {
				http.Error(w, "private request witness required", http.StatusForbidden)
				return
			}
		case "private-group.v1":
			if a.PrivateGroup == nil || confirmPrivateGroup == nil {
				http.Error(w, "private request unavailable", http.StatusForbidden)
				return
			}
			verify = confirmPrivateGroup
		case "report-job.v1":
			if a.ReportJob == nil || confirmStage == nil {
				http.Error(w, "report stage unavailable", http.StatusForbidden)
				return
			}
			verify = confirmStage
		default:
			http.Error(w, "unknown witness", http.StatusForbidden)
			return
		}
		if verify(r.Context(), a) != nil {
			http.Error(w, "assignment unconfirmed", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(Witness{a.InvocationID.String(), a.Confirmation.Digest, time.Now().UTC()})
	})
}
func Confirm(ctx context.Context, client *http.Client, endpoint, secret string, a Assignment) (Witness, error) {
	if a.PrivateGroup != nil {
		return confirm(ctx, client, endpoint, secret, a, "private-group.v1")
	}
	return confirm(ctx, client, endpoint, secret, a, "")
}

const activeRunWitness = "active-run.v1"

// ConfirmActive rechecks an admitted long run with the normal, full roster check.
func ConfirmActive(ctx context.Context, client *http.Client, endpoint, secret string, a Assignment) (Witness, error) {
	return confirm(ctx, client, endpoint, secret, a, activeRunWitness)
}

// ConfirmReportStage asks the owner to verify the registered job and current stage.
func ConfirmReportStage(ctx context.Context, client *http.Client, endpoint, secret string, a Assignment) (Witness, error) {
	return confirm(ctx, client, endpoint, secret, a, "report-job.v1")
}
func confirm(ctx context.Context, client *http.Client, endpoint, secret string, a Assignment, witnessKind string) (Witness, error) {
	denied := errors.New("audience confirmation unavailable")
	var out Witness
	if len(secret) < 32 {
		return out, denied
	}
	var request any = a
	if a.Delivery.Connector == "secretary" || a.Audience.ChannelType == "secretary-private" {
		if witnessKind != "" || a.Delivery.Connector != "secretary" || a.Verify(secret, time.Now()) != nil {
			return out, denied
		}
		witnessKind = "secretary-private.v1"
		request = map[string]string{
			"invocation_id": a.InvocationID.String(), "digest": a.Confirmation.Digest,
			"source": a.Delivery.Source, "subject": a.Author.ID, "principal_id": a.Author.PrincipalID,
			"chat": a.Delivery.Chat, "question": a.Delivery.Message, "agent": a.Agent,
		}
	}
	b, err := json.Marshal(request)
	if err != nil {
		return out, denied
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(b))
	if err != nil {
		return out, denied
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("Content-Type", "application/json")
	if witnessKind != "" {
		req.Header.Set("X-Orpheus-Witness", witnessKind)
	}
	c := *client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := c.Do(req)
	if err != nil {
		return out, denied
	}
	defer func() { _ = resp.Body.Close() }()
	d := json.NewDecoder(io.LimitReader(resp.Body, 4097))
	d.DisallowUnknownFields()
	if resp.StatusCode != 200 || d.Decode(&out) != nil || d.Decode(new(any)) != io.EOF || out.InvocationID != a.InvocationID.String() || out.Digest != a.Digest() || time.Since(out.ObservedAt) < -5*time.Second || time.Since(out.ObservedAt) > time.Minute {
		return Witness{}, denied
	}
	return out, nil
}
