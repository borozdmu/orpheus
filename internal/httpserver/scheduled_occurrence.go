package httpserver

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

const (
	occurrenceDispatchPath        = "/internal/v1/schedule-occurrences/dispatch"
	occurrenceReconcilePath       = "/internal/v1/schedule-occurrences/reconcile"
	occurrenceStatusPath          = "/internal/v1/schedule-occurrences/status"
	occurrenceCancelPath          = "/internal/v1/schedule-occurrences/cancel"
	occurrenceTerminalPath        = "/internal/v1/schedule-occurrences/terminal"
	occurrenceRequestMAC          = "X-Orpheus-Scheduled-Occurrence-Request-MAC"
	occurrenceResponseMAC         = "X-Orpheus-Scheduled-Occurrence-Response-MAC"
	occurrenceTerminalRequestMAC  = "X-Orpheus-Occurrence-Terminal-Request-MAC"
	occurrenceTerminalResponseMAC = "X-Orpheus-Occurrence-Terminal-Response-MAC"
	occurrenceTimeLayout          = "2006-01-02T15:04:05.000000Z"
	maxOccurrenceIntent           = 4 << 10
	maxOccurrencePayload          = 2 << 20
	maxOccurrenceWrapper          = 3 << 20
)

var occurrenceSelector = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:@-]{0,127}$`)

type OccurrenceEnrollment struct {
	ScheduleID         string   `json:"schedule_id"`
	OwnerID            string   `json:"owner_id"`
	OwnerGeneration    *int64   `json:"owner_generation"`
	WorkspaceID        string   `json:"workspace_id"`
	InstanceID         string   `json:"instance_id"`
	RuntimeAgentID     string   `json:"runtime_agent_id"`
	GenerationID       string   `json:"generation_id"`
	PolicyAgent        string   `json:"policy_agent"`
	DeploymentID       string   `json:"deployment_id"`
	OperatorBindingID  string   `json:"operator_binding_id"`
	RegistrationID     string   `json:"registration_id"`
	RegistrationDigest string   `json:"registration_digest"`
	TargetDigest       string   `json:"target_digest"`
	Profile            string   `json:"profile"`
	Template           string   `json:"template"`
	Services           []string `json:"services"`
}

type OccurrenceTenant struct {
	TenantID          string                 `json:"tenant_id"`
	SpaceDeploymentID string                 `json:"space_deployment_id"`
	DispatchEpoch     string                 `json:"dispatch_epoch"`
	KeyID             string                 `json:"key_id"`
	Enrollments       []OccurrenceEnrollment `json:"enrollments"`
}

func occurrenceUUID(raw string, v4 bool) bool {
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && id.String() == raw && id.Variant() == uuid.RFC4122 && (!v4 || id.Version() == 4)
}
func occurrenceDigest(raw string) bool { _, ok := runAuthorityHex(raw); return ok }

func (c OccurrenceTenant) Valid(s *store.Store) bool {
	if !occurrenceSelector.MatchString(c.TenantID) || !occurrenceUUID(c.SpaceDeploymentID, true) || !occurrenceUUID(c.DispatchEpoch, false) || !occurrenceSelector.MatchString(c.KeyID) || len(c.Enrollments) == 0 {
		return false
	}
	seen := map[string]bool{}
	for _, v := range c.Enrollments {
		b := servicecredentials.ScheduleBinding{WorkspaceID: v.WorkspaceID, InstanceID: v.InstanceID, GenerationID: v.GenerationID, PolicyAgent: v.PolicyAgent, DeploymentID: v.DeploymentID, OperatorBindingID: v.OperatorBindingID}
		_, profile := s.Profiles.Profiles[v.Profile]
		_, template := s.Profiles.Templates[v.Template]
		if !profile || !template || !b.ValidOperatorTuple() || !occurrenceUUID(v.ScheduleID, false) || seen[v.ScheduleID] || !occurrenceUUID(v.RegistrationID, false) || !occurrenceSelector.MatchString(v.OwnerID) || v.OwnerGeneration == nil || *v.OwnerGeneration < 0 || !occurrenceSelector.MatchString(v.RuntimeAgentID) || !occurrenceDigest(v.RegistrationDigest) || !occurrenceDigest(v.TargetDigest) {
			return false
		}
		for _, code := range v.Services {
			svc, ok := s.Profiles.Services[code]
			if !ok || svc.Provider != nil || svc.AssignmentProvider != nil {
				return false
			}
		}
		seen[v.ScheduleID] = true
	}
	return true
}

type occurrenceIntent struct {
	Schema             string `json:"schema"`
	KeyID              string `json:"key_id"`
	TenantID           string `json:"tenant_id"`
	SpaceDeploymentID  string `json:"space_deployment_id"`
	DispatchEpoch      string `json:"dispatch_epoch"`
	ScheduleID         string `json:"schedule_id"`
	OccurrenceID       string `json:"occurrence_id"`
	OwnerID            string `json:"owner_id"`
	OwnerGeneration    int64  `json:"owner_generation"`
	WorkspaceID        string `json:"workspace_id"`
	InstanceID         string `json:"instance_id"`
	RuntimeAgentID     string `json:"runtime_agent_id"`
	GenerationID       string `json:"generation_id"`
	PolicyAgent        string `json:"policy_agent"`
	DeploymentID       string `json:"deployment_id"`
	OperatorBindingID  string `json:"operator_binding_id"`
	RegistrationID     string `json:"registration_id"`
	RegistrationDigest string `json:"registration_digest"`
	TargetDigest       string `json:"target_digest"`
	ScheduledAt        string `json:"scheduled_at"`
	DispatchRevision   int64  `json:"dispatch_revision"`
	Nonce              string `json:"nonce"`
	DispatchNotAfter   string `json:"dispatch_not_after"`
	RequestPath        string `json:"request_path"`
	RequestKey         string `json:"request_key"`
	RequestSHA256      string `json:"request_sha256"`
}

func hashOccurrence(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }

func occurrenceFields(raw []byte, keys ...string) bool {
	var fields map[string]json.RawMessage
	if validateJSON(raw) != nil || json.Unmarshal(raw, &fields) != nil || len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if value, ok := fields[key]; !ok || bytes.Equal(value, []byte("null")) {
			return false
		}
	}
	return true
}

func parseOccurrenceIntent(raw []byte) (occurrenceIntent, bool) {
	var i occurrenceIntent
	if !occurrenceFields(raw, "schema", "key_id", "tenant_id", "space_deployment_id", "dispatch_epoch", "schedule_id", "occurrence_id", "owner_id", "owner_generation", "workspace_id", "instance_id", "runtime_agent_id", "generation_id", "policy_agent", "deployment_id", "operator_binding_id", "registration_id", "registration_digest", "target_digest", "scheduled_at", "dispatch_revision", "nonce", "dispatch_not_after", "request_path", "request_key", "request_sha256") || json.Unmarshal(raw, &i) != nil || i.Schema != "scheduled_occurrence_intent.v1" || !occurrenceUUID(i.OccurrenceID, false) || !occurrenceUUID(i.Nonce, true) || !occurrenceUUID(i.RequestKey, false) || i.OwnerGeneration < 0 || i.DispatchRevision < 0 || !occurrenceDigest(i.RequestSHA256) {
		return occurrenceIntent{}, false
	}
	_, ok := occurrenceTargetSession(i.RequestPath)
	return i, ok
}

func occurrenceTargetSession(path string) (uuid.UUID, bool) {
	if path == "/api/v1/sessions" {
		return uuid.Nil, true
	}
	middle := strings.TrimSuffix(strings.TrimPrefix(path, "/api/v1/sessions/"), "/runs")
	if !occurrenceUUID(middle, false) || path != "/api/v1/sessions/"+middle+"/runs" {
		return uuid.Nil, false
	}
	return uuid.MustParse(middle), true
}

func (c OccurrenceTenant) approve(i occurrenceIntent, raw []byte) (store.OccurrenceAdmission, OccurrenceEnrollment, bool) {
	var out store.OccurrenceAdmission
	if i.KeyID != c.KeyID || i.TenantID != c.TenantID || i.SpaceDeploymentID != c.SpaceDeploymentID || i.DispatchEpoch != c.DispatchEpoch {
		return out, OccurrenceEnrollment{}, false
	}
	scheduled, sErr := time.Parse(occurrenceTimeLayout, i.ScheduledAt)
	deadline, dErr := time.Parse(occurrenceTimeLayout, i.DispatchNotAfter)
	if sErr != nil || dErr != nil || scheduled.UTC().Format(occurrenceTimeLayout) != i.ScheduledAt || deadline.UTC().Format(occurrenceTimeLayout) != i.DispatchNotAfter || !scheduled.Before(deadline) {
		return out, OccurrenceEnrollment{}, false
	}
	for _, b := range c.Enrollments {
		if i.ScheduleID != b.ScheduleID || i.OwnerID != b.OwnerID || i.OwnerGeneration != *b.OwnerGeneration || i.WorkspaceID != b.WorkspaceID || i.InstanceID != b.InstanceID || i.RuntimeAgentID != b.RuntimeAgentID || i.GenerationID != b.GenerationID || i.PolicyAgent != b.PolicyAgent || i.DeploymentID != b.DeploymentID || i.OperatorBindingID != b.OperatorBindingID || i.RegistrationID != b.RegistrationID || i.RegistrationDigest != b.RegistrationDigest || i.TargetDigest != b.TargetDigest {
			continue
		}
		out = store.OccurrenceAdmission{OccurrenceID: uuid.MustParse(i.OccurrenceID), ScheduleID: uuid.MustParse(i.ScheduleID), SpaceDeploymentID: uuid.MustParse(i.SpaceDeploymentID), DispatchEpoch: uuid.MustParse(i.DispatchEpoch), RequestKey: uuid.MustParse(i.RequestKey), OwnerID: i.OwnerID, OwnerGeneration: i.OwnerGeneration, RegistrationDigest: i.RegistrationDigest, TargetDigest: i.TargetDigest, IntentSHA256: hashOccurrence(raw), Profile: b.Profile, Template: b.Template, Services: b.Services, ScheduledAt: scheduled, DispatchNotAfter: deadline}
		return out, b, true
	}
	return out, OccurrenceEnrollment{}, false
}

// Space may supply only its frozen session/run shape, not env or hook overrides
// or an interactive assignment. Runtime identity always comes from enrollment.
func occurrenceAdmissionInput(raw []byte, path string, key uuid.UUID, b OccurrenceEnrollment) (store.Admission, bool) {
	a := store.Admission{Key: key}
	var ok bool
	a.SessionID, ok = occurrenceTargetSession(path)
	if !ok || validateJSON(raw) != nil {
		return a, false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if a.SessionID != uuid.Nil {
		var input struct {
			Messages []session.TextMessage `json:"messages"`
		}
		if !occurrenceFields(raw, "messages") || decoder.Decode(&input) != nil || len(input.Messages) != 1 {
			return a, false
		}
		a.Messages = input.Messages
		return a, true
	}
	in := defaultCreateSessionInput()
	if decoder.Decode(&in) != nil || len(in.Messages) != 1 || in.AccessContext != nil || in.Namespace == nil || *in.Namespace != "schedule" || in.ExternalKey == nil || *in.ExternalKey != b.ScheduleID || len(in.Env) != 0 || len(in.EnvFrom) != 0 || len(in.Services) != 0 || in.Configuration.Agent.Profile != b.Profile || in.Configuration.Agent.Instructions != nil || in.Configuration.Agent.Model != nil || in.Configuration.Sandbox.Template != b.Template || in.Configuration.Hooks != nil || len(in.Configuration.Sandbox.Env) != 0 || len(in.Configuration.Sandbox.EnvFrom) != 0 {
		return a, false
	}
	if slices.ContainsFunc(in.Configuration.Sandbox.Services, func(code string) bool { return !slices.Contains(b.Services, code) }) {
		return a, false
	}
	a.Create = &in
	return a, true
}

func validOccurrenceCorrelation(id, challenge string) bool {
	bytes, ok := runAuthorityHex(challenge)
	return occurrenceUUID(id, true) && ok && bytes != [32]byte{}
}

func decodeOccurrenceBase64(v string, limit int) ([]byte, bool) {
	if len(v) == 0 || len(v) > base64.RawURLEncoding.EncodedLen(limit) || strings.ContainsAny(v, "\r\n") {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(v)
	return raw, err == nil && len(raw) > 0 && len(raw) <= limit
}

func receiveOccurrence(w http.ResponseWriter, r *http.Request, header string, key [32]byte, domain string, limit int64) ([]byte, bool) {
	proof := r.Header.Values(header)
	if len(proof) != 1 || len(r.Header.Values("Authorization")) != 0 {
		w.WriteHeader(http.StatusUnauthorized)
		return nil, false
	}
	mac, ok := runAuthorityHex(proof[0])
	if !ok {
		w.WriteHeader(http.StatusUnauthorized)
		return nil, false
	}
	if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0 {
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return nil, false
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil {
		w.WriteHeader(http.StatusBadRequest)
		return nil, false
	}
	if !hmac.Equal(mac[:], runAuthorityMAC(key, domain, raw)) {
		w.WriteHeader(http.StatusUnauthorized)
		return nil, false
	}
	return raw, true
}

func occurrenceResponse(w http.ResponseWriter, key [32]byte, header, domain string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil || len(raw) > 4096 {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.Header().Set(header, hex.EncodeToString(runAuthorityMAC(key, domain, raw)))
	_, _ = w.Write(raw)
}

func occurrenceStatus(w http.ResponseWriter, err error) {
	if errors.Is(err, pgx.ErrNoRows) {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	if p, ok := errors.AsType[*session.APIError](err); ok {
		switch p.Status {
		case http.StatusForbidden, http.StatusConflict, http.StatusNotFound:
			w.WriteHeader(p.Status)
			return
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	w.WriteHeader(http.StatusServiceUnavailable)
}

func occurrenceKeys(keys ...[32]byte) bool {
	for i, k := range keys {
		if k == [32]byte{} || slices.Contains(keys[:i], k) {
			return false
		}
	}
	return true
}

func ScheduledOccurrenceHandler(s *store.Store, tenant OccurrenceTenant, intentKey, requestKey, responseKey [32]byte) http.Handler {
	ready := s != nil && s.Pool != nil && occurrenceKeys(intentKey, requestKey, responseKey) && tenant.Valid(s)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		path := r.URL.Path
		if r.Method != http.MethodPost || r.RequestURI != path || (path != occurrenceDispatchPath && path != occurrenceReconcilePath && path != occurrenceStatusPath && path != occurrenceCancelPath) {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, ok := receiveOccurrence(w, r, occurrenceRequestMAC, requestKey, "orpheus.scheduled-occurrence.request.v1\n"+path+"\n", maxOccurrenceWrapper)
		if !ok {
			return
		}
		keys := []string{"schema", "request_id", "challenge", "intent", "intent_signature"}
		if path == occurrenceDispatchPath {
			keys = append(keys, "request_body")
		}
		var body map[string]string
		if !occurrenceFields(raw, keys...) || json.Unmarshal(raw, &body) != nil || body["schema"] != "scheduled_occurrence_request.v1" || !validOccurrenceCorrelation(body["request_id"], body["challenge"]) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		intentRaw, ok := decodeOccurrenceBase64(body["intent"], maxOccurrenceIntent)
		mac, sig := runAuthorityHex(body["intent_signature"])
		if !ok || !sig || !hmac.Equal(mac[:], runAuthorityMAC(intentKey, "orpheus.scheduled-occurrence.intent.v1\n", intentRaw)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		intent, ok := parseOccurrenceIntent(intentRaw)
		if !ok {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		o, b, ok := tenant.approve(intent, intentRaw)
		if !ok {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		if path == occurrenceStatusPath || path == occurrenceCancelPath {
			var state store.OccurrenceRunStatus
			var err error
			if path == occurrenceCancelPath {
				state, err = s.CancelOccurrence(ctx, o)
			} else {
				state, err = s.ReadOccurrenceStatus(ctx, o)
			}
			if err != nil {
				occurrenceStatus(w, err)
				return
			}
			if ctx.Err() != nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			timestamp := func(t *time.Time) *string {
				if t == nil {
					return nil
				}
				return new(t.UTC().Format(occurrenceTimeLayout))
			}
			occurrenceResponse(w, responseKey, occurrenceResponseMAC, "orpheus.scheduled-occurrence.response.v1\n", map[string]any{
				"schema": "scheduled_occurrence_status.v1", "request_id": body["request_id"], "challenge": body["challenge"], "intent_sha256": state.IntentSHA256, "session_id": state.SessionID.String(), "run_id": state.RunID.String(), "run_status": state.Status, "execution_started_at": timestamp(state.ExecutionStartedAt), "finished_at": timestamp(state.FinishedAt),
			})
			return
		}
		var p store.OccurrenceReceipt
		var err error
		if path == occurrenceReconcilePath {
			p, err = s.ReconcileOccurrence(ctx, o)
		} else {
			limit := int(min(s.Settings.MaxRequestBytes, maxOccurrencePayload))
			payload, valid := decodeOccurrenceBase64(body["request_body"], limit)
			if !valid || hashOccurrence(payload) != intent.RequestSHA256 || o.DispatchNotAfter.After(time.Now().UTC().Add(65*time.Second)) {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			a, valid := occurrenceAdmissionInput(payload, intent.RequestPath, o.RequestKey, b)
			if !valid {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			p, err = s.AdmitOccurrence(ctx, a, o)
		}
		if err != nil {
			occurrenceStatus(w, err)
			return
		}
		if p.AcceptedAt.Before(o.ScheduledAt) || p.AcceptedAt.After(o.DispatchNotAfter) || ctx.Err() != nil {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		occurrenceResponse(w, responseKey, occurrenceResponseMAC, "orpheus.scheduled-occurrence.response.v1\n", map[string]string{
			"schema": "scheduled_occurrence_accepted.v1", "request_id": body["request_id"], "challenge": body["challenge"], "occurrence_id": p.OccurrenceID.String(), "intent_sha256": p.IntentSHA256, "session_id": p.SessionID.String(), "run_id": p.RunID.String(), "accepted_at": p.AcceptedAt.UTC().Format(occurrenceTimeLayout),
		})
	})
}

func ScheduledOccurrenceTerminalHandler(s *store.Store, tenant OccurrenceTenant, requestKey, responseKey [32]byte) http.Handler {
	ready := s != nil && s.Pool != nil && occurrenceKeys(requestKey, responseKey) && tenant.Valid(s)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodPost || r.RequestURI != occurrenceTerminalPath || r.URL.Path != occurrenceTerminalPath {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		raw, ok := receiveOccurrence(w, r, occurrenceTerminalRequestMAC, requestKey, "orpheus.scheduled-occurrence.terminal.request.v1\n", 4096)
		if !ok {
			return
		}
		var body map[string]string
		if !occurrenceFields(raw, "schema", "request_id", "challenge", "occurrence_id", "intent_sha256", "session_id", "run_id", "result_sha256") || json.Unmarshal(raw, &body) != nil || body["schema"] != "scheduled_occurrence_terminal_request.v1" || !validOccurrenceCorrelation(body["request_id"], body["challenge"]) || !occurrenceUUID(body["occurrence_id"], false) || !occurrenceUUID(body["session_id"], false) || !occurrenceUUID(body["run_id"], false) || !occurrenceDigest(body["intent_sha256"]) || !occurrenceDigest(body["result_sha256"]) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		defer cancel()
		x, err := s.VerifyOccurrenceTerminal(ctx, uuid.MustParse(body["occurrence_id"]), uuid.MustParse(body["session_id"]), uuid.MustParse(body["run_id"]), uuid.MustParse(tenant.SpaceDeploymentID), uuid.MustParse(tenant.DispatchEpoch), body["intent_sha256"], body["result_sha256"])
		if err != nil {
			occurrenceStatus(w, err)
			return
		}
		if ctx.Err() != nil || !slices.ContainsFunc(tenant.Enrollments, func(b OccurrenceEnrollment) bool {
			return b.ScheduleID == x.ScheduleID.String() && b.OwnerID == x.OwnerID && *b.OwnerGeneration == x.OwnerGeneration && b.RegistrationDigest == x.RegistrationDigest && b.TargetDigest == x.TargetDigest
		}) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		occurrenceResponse(w, responseKey, occurrenceTerminalResponseMAC, "orpheus.scheduled-occurrence.terminal.response.v1\n", map[string]string{
			"schema": "scheduled_occurrence_terminal.v1", "request_id": body["request_id"], "challenge": body["challenge"], "occurrence_id": x.OccurrenceID.String(), "intent_sha256": x.IntentSHA256, "session_id": x.SessionID.String(), "run_id": x.RunID.String(), "registration_digest": x.RegistrationDigest, "target_digest": x.TargetDigest, "result_sha256": x.ResultSHA256, "final_message_id": x.MessageID.String(), "finished_at": x.FinishedAt.UTC().Format(occurrenceTimeLayout), "observed_at": x.ObservedAt.UTC().Format(occurrenceTimeLayout), "expires_at": x.ObservedAt.UTC().Add(30 * time.Second).Format(occurrenceTimeLayout),
		})
	})
}
