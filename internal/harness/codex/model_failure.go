package codex

import (
	"encoding/json"
	"strings"

	"github.com/orpheus-agents/orpheus/internal/harness"
)

// A native turn must have failed definitively. Free-form provider messages,
// authentication failures and a lost RPC acknowledgement are not retry signals.
func modelFailure(raw json.RawMessage) harness.ModelFailure {
	var cause struct {
		Code string          `json:"code"`
		Info json.RawMessage `json:"codexErrorInfo"`
	}
	if json.Unmarshal(raw, &cause) != nil {
		return harness.NoModelFailure
	}
	detail := strings.ToLower(string(raw))
	for _, denied := range []string{"unauthorized", "authentication", "forbidden", "permission_denied", "token_expired", "refresh_token"} {
		if strings.Contains(detail, denied) {
			return harness.NoModelFailure
		}
	}
	if cause.Code != "" && len(cause.Info) > 0 && string(cause.Info) != "null" {
		return harness.NoModelFailure
	}
	switch cause.Code {
	case "model_not_found", "model_unavailable", "unsupported_model":
		return harness.ModelUnavailable
	case "server_error", "service_unavailable":
		return harness.ModelTransient
	case "":
	default:
		return harness.NoModelFailure
	}
	var info map[string]struct {
		Status int `json:"httpStatusCode"`
	}
	if json.Unmarshal(cause.Info, &info) != nil || len(info) != 1 {
		return harness.NoModelFailure
	}
	for kind, detail := range info {
		switch kind {
		case "responseStreamDisconnected", "responseStreamConnectionFailed", "httpConnectionFailed", "responseTooManyFailedAttempts":
			switch detail.Status {
			case 0, 408, 500, 502, 503, 504:
				return harness.ModelTransient
			}
		}
	}
	return harness.NoModelFailure
}
