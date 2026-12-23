package httpserver

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/legacy"
	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/api"
	"github.com/orpheus-agents/orpheus/internal/browserauth"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type responseWriter struct {
	http.ResponseWriter
	written bool
}

func (w *responseWriter) WriteHeader(code int) { w.written = true; w.ResponseWriter.WriteHeader(code) }
func (w *responseWriter) Write(b []byte) (int, error) {
	w.written = true
	return w.ResponseWriter.Write(b)
}
func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func writeError(w http.ResponseWriter, err error) {
	if tracked, ok := w.(*responseWriter); ok && tracked.written {
		return
	}
	problem, ok := errors.AsType[*session.APIError](err)
	if !ok {
		problem = session.Problem(503, "storage_unavailable", "Storage is temporarily unavailable.")
	}
	if problem.Problem.Details == nil {
		problem.Problem.Details = []session.Detail{}
	}
	w.Header().Set("Content-Type", "application/json")
	if problem.Status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(problem.Status)
	_ = json.NewEncoder(w).Encode(struct {
		Error session.Error `json:"error"`
	}{problem.Problem})
}

// admissionMux records the generated registrations on the mux that actually
// serves the tenant. It does not install a second handler or send requests.
type admissionMux struct {
	*http.ServeMux
	createSession, createRun bool
}

func (m *admissionMux) HandleFunc(pattern string, fn func(http.ResponseWriter, *http.Request)) {
	m.ServeMux.HandleFunc(pattern, fn)
	switch pattern {
	case "POST /api/v1/sessions":
		m.createSession = true
	case "POST /api/v1/sessions/{sid}/runs":
		m.createRun = true
	}
}

type tenantHTTPHandler struct {
	http.Handler
	store             *store.Store
	verifier          *servicecredentials.ScheduleVerifier
	scheduleAdmission bool
}

// ScheduleAdmissionRegistered reports whether this active handler registered
// both admission routes against the same tenant store and verifier.
func ScheduleAdmissionRegistered(h http.Handler, s *store.Store) bool {
	tenant, ok := h.(*tenantHTTPHandler)
	return ok && s != nil && tenant.store == s && tenant.verifier != nil && tenant.verifier == s.Schedule && tenant.scheduleAdmission
}

func Handler(s *store.Store, streams context.Context) (http.Handler, error) {
	auth, err := browserauth.New(s.Settings.BrowserAuth, s.Pool)
	if err != nil {
		return nil, err
	}
	spec, err := api.GetSpec()
	if err != nil {
		return nil, err
	}
	spec.Servers = nil
	router, err := legacy.NewRouter(spec)
	if err != nil {
		return nil, err
	}
	validationError := func(w http.ResponseWriter, _ *http.Request, err error) {
		writeError(w, validationProblem(err))
	}
	strict := api.NewStrictHandlerWithOptions(&Server{Store: s, streams: streams, auth: auth}, []api.StrictMiddlewareFunc{browserRequestMiddleware}, api.StrictHTTPServerOptions{RequestErrorHandlerFunc: validationError, ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, err error) { writeError(w, err) }})
	mux := &admissionMux{ServeMux: http.NewServeMux()}
	generated := api.HandlerWithOptions(strict, api.StdHTTPServerOptions{BaseRouter: mux, ErrorHandlerFunc: validationError})
	sessionSpec := spec.Paths.Find("/api/v1/sessions")
	runSpec := spec.Paths.Find("/api/v1/sessions/{sid}/runs")
	registered := mux.createSession && mux.createRun && sessionSpec != nil && sessionSpec.Post != nil && sessionSpec.Post.OperationID == "CreateSession" &&
		runSpec != nil && runSpec.Post != nil && runSpec.Post.OperationID == "CreateRun"
	largeReads := make(chan struct{}, 2)
	var replay scheduleReadReplay
	handler := http.HandlerFunc(func(base http.ResponseWriter, r *http.Request) {
		started := time.Now()
		w := &responseWriter{ResponseWriter: base}
		if strings.HasPrefix(r.URL.Path, "/api/v1") || strings.HasPrefix(r.URL.Path, "/auth/") || r.URL.Path == "/saml/metadata" {
			w.Header().Set("Cache-Control", "no-store")
		}
		if r.URL.Path == "/openapi.json" && r.Method == http.MethodGet {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(spec)
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/v1") {
			operation := ""
			if r.URL.Path != "/api/v1/auth/session" {
				if route, _, routeErr := router.FindRoute(r); routeErr == nil {
					operation = route.Operation.OperationID
				}
				identity, err := authorize(r, auth, s.Settings.PublicAPIKeys, s.Settings.ReadOnlyAPIKeys, operation)
				if err != nil {
					writeError(w, err)
					return
				}
				if identity != nil {
					r = r.WithContext(context.WithValue(r.Context(), browserIdentityKey{}, identity))
				}
			}

			if r.Method == http.MethodPost {
				limit := s.Settings.MaxRequestBytes
				if agentcontract.ScheduleBodyHeadersPresent(r) {
					// An early rejection must not drain unread protected bytes or
					// keep the connection waiting for a body it will never accept.
					w.Header().Set("Connection", "close")
				}
				fullText, err := verifyScheduleRead(s, r)
				if err != nil {
					writeError(w, err)
					return
				}
				if fullText != nil {
					select {
					case largeReads <- struct{}{}:
						defer func() { <-largeReads }()
					default:
						writeError(w, session.Problem(503, "schedule_admission_unavailable", "Protected full-text admission is busy."))
						return
					}
					if !replay.reserve(fullText, time.Now()) {
						writeError(w, session.Problem(403, "schedule_admission_unconfirmed", "Protected full-text preauthentication was not fresh."))
						return
					}
					// Bound the authorized enlarged read to the existing public
					// read window; do not extend it based on alleged body size.
					if err := http.NewResponseController(w).SetReadDeadline(started.Add(30 * time.Second)); err != nil {
						writeError(w, session.Problem(503, "schedule_admission_unavailable", "Protected full-text deadline could not be established."))
						return
					}
					limit = agentcontract.MaxScheduledEnvelopeBytes
				}
				raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
				if err != nil {
					if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
						writeError(w, session.Problem(413, "request_too_large", "Request body is too large."))
					} else {
						writeError(w, session.Problem(400, "invalid_json", "Invalid request body."))
					}
					return
				}
				if fullText != nil {
					if int64(len(raw)) != r.ContentLength || sha256.Sum256(raw) != fullText.digest {
						writeError(w, session.Problem(403, "schedule_admission_unconfirmed", "Protected full-text body did not match its signed digest."))
						return
					}
					r = r.WithContext(context.WithValue(r.Context(), scheduleReadKey{}, fullText))
				}
				if len(raw) > 0 {
					media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
					if err != nil || media != "application/json" {
						writeError(w, session.Problem(415, "unsupported_media_type", "Invalid request body."))
						return
					}
					if strings.HasSuffix(r.URL.Path, "/cancel") || validateJSON(raw) != nil {
						writeError(w, session.Problem(400, "invalid_json", "Invalid request body."))
						return
					}
				}
				var scheduleHeaders []string
				var binding json.RawMessage
				var present bool
				if operation == "create_session" || operation == "create_run" || isScheduleAdmissionPath(r.URL.Path) {
					scheduleHeaders = r.Header.Values(agentcontract.ScheduleRequestHeader)
					var object map[string]json.RawMessage
					if json.Unmarshal(raw, &object) == nil {
						binding, present = object["schedule_agent_binding"]
					}
				}
				if present || len(scheduleHeaders) > 0 {
					ids := r.Header.Values("Idempotency-Key")
					if !isScheduleAdmissionPath(r.URL.Path) || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery || len(scheduleHeaders) > 1 || len(ids) != 1 {
						writeError(w, session.Problem(400, "invalid_request", "Invalid schedule envelope headers or path."))
						return
					}
					id, err := uuid.Parse(ids[0])
					if err != nil || id == uuid.Nil || ids[0] != id.String() {
						writeError(w, session.Problem(400, "invalid_request", "A canonical schedule idempotency key is required."))
						return
					}
					if present {
						r = r.WithContext(context.WithValue(r.Context(), scheduleBindingKey{}, binding))
					}
					if len(scheduleHeaders) == 1 {
						r = r.WithContext(context.WithValue(r.Context(), scheduleSignatureKey{}, scheduleHeaders[0]))
					}
				}
				if strings.HasSuffix(r.URL.Path, "/runs") || (r.URL.Path == "/api/v1/sessions" && r.Header.Get(agentcontract.ReportRequestHeader) != "") || r.Header.Get(agentcontract.AssignmentRequestHeader) != "" || len(scheduleHeaders) == 1 {
					r = r.WithContext(context.WithValue(r.Context(), reportBodyDigestKey{}, sha256.Sum256(raw)))
				}
				r.Body = io.NopCloser(bytes.NewReader(raw))
			}
			route, params, err := router.FindRoute(r)
			if err == nil {
				query := r.URL.Query()
				for _, parameter := range route.Operation.Parameters {
					p := parameter.Value
					if p != nil && p.In == "query" && len(query[p.Name]) > 1 {
						problem := session.Problem(422, "validation_error", "Query parameters must occur once.")
						problem.Problem.Details = []session.Detail{{Path: []any{"query", p.Name}, Code: "invalid_value"}}
						writeError(w, problem)
						return
					}
				}
				input := &openapi3filter.RequestValidationInput{Request: r, PathParams: params, Route: route, Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc, SkipSettingDefaults: true}}
				if err := openapi3filter.ValidateRequest(r.Context(), input); err != nil {
					validationError(w, r, err)
					return
				}
			}
		}
		generated.ServeHTTP(w, r)
	})
	return &tenantHTTPHandler{Handler: handler, store: s, verifier: s.Schedule, scheduleAdmission: registered}, nil
}

type scheduleReadKey struct{}
type scheduleReadProof struct {
	keyID  string
	digest [sha256.Size]byte
	nonce  string
	until  int64
}

// Bounded process-local replay protection for one serving tenant. Replicas
// must not share a purpose key without a single serving ownership boundary.
type scheduleReadReplay struct {
	mu   sync.Mutex
	used map[string]int64
}

func (r *scheduleReadReplay) reserve(p *scheduleReadProof, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.used == nil {
		r.used = make(map[string]int64)
	}
	for key, until := range r.used {
		if until <= now.Unix() {
			delete(r.used, key)
		}
	}
	key := p.keyID + ":" + p.nonce
	if p.until <= now.Unix() || len(r.used) >= 4096 || r.used[key] != 0 {
		return false
	}
	r.used[key] = p.until
	return true
}

func verifyScheduleRead(s *store.Store, r *http.Request) (*scheduleReadProof, error) {
	if !agentcontract.ScheduleBodyHeadersPresent(r) {
		return nil, nil
	}
	denied := session.Problem(403, "schedule_admission_unconfirmed", "Protected full-text body could not be authenticated.")
	meta, err := agentcontract.ParseScheduleBodyProof(r, time.Now())
	sigs := r.Header.Values(agentcontract.ScheduleRequestHeader)
	if err != nil || len(sigs) != 1 || !isScheduleAdmissionPath(r.URL.Path) {
		return nil, denied
	}
	id, idErr := uuid.Parse(r.Header.Get("Idempotency-Key"))
	raw, hexErr := hex.DecodeString(meta.Digest)
	if idErr != nil || hexErr != nil || len(raw) != sha256.Size {
		return nil, denied
	}
	p := &scheduleReadProof{keyID: meta.KeyID, nonce: meta.Nonce, until: meta.NonceExpiresAt()}
	copy(p.digest[:], raw)
	if !s.Schedule.VerifyFullTextRead(r, meta, id, p.digest, sigs[0]) {
		return nil, denied
	}
	return p, nil
}

func isScheduleAdmissionPath(path string) bool {
	const base = "/api/v1/sessions"
	if path == base {
		return true
	}
	if !strings.HasPrefix(path, base+"/") || !strings.HasSuffix(path, "/runs") {
		return false
	}
	raw := strings.TrimSuffix(strings.TrimPrefix(path, base+"/"), "/runs")
	id, err := uuid.Parse(raw)
	return err == nil && id != uuid.Nil && raw == id.String()
}

func validationProblem(err error) *session.APIError {
	p := session.Problem(422, "validation_error", "Request validation failed.")
	detail := session.Detail{Path: []any{"body"}, Code: "invalid_value"}
	// Generated decoding can reject integers that schema validation accepted
	// after float64 rounding. Keep the field path without exposing its value.
	if decoded, ok := errors.AsType[*json.UnmarshalTypeError](err); ok && decoded.Field != "" {
		for segment := range strings.SplitSeq(decoded.Field, ".") {
			detail.Path = append(detail.Path, segment)
		}
	}
	if request, ok := errors.AsType[*openapi3filter.RequestError](err); ok && request.Parameter != nil {
		detail.Path = []any{request.Parameter.In, request.Parameter.Name}
		if errors.Is(err, openapi3filter.ErrInvalidRequired) {
			detail.Code = "required"
		}
	}
	if schema, ok := errors.AsType[*openapi3.SchemaError](err); ok {
		for _, segment := range schema.JSONPointer() {
			if index, err := strconv.Atoi(segment); err == nil {
				detail.Path = append(detail.Path, index)
			} else {
				detail.Path = append(detail.Path, segment)
			}
		}
		switch schema.SchemaField {
		case "type":
			detail.Code = "invalid_type"
		case "required":
			detail.Code = "required"
		case "additionalProperties":
			detail.Code = "unknown_field"
		}
	}
	if len(detail.Path) == 4 && detail.Path[0] == "body" && detail.Path[1] == "messages" && detail.Path[3] == "metadata" && detail.Code == "invalid_value" {
		detail.Code = "invalid_type"
	}
	p.Problem.Details = []session.Detail{detail}
	return p
}

// encoding/json replaces malformed UTF-8 and accepts duplicate object keys.
// Reject both before schema validation or generated decoding loses information.
func validateJSON(raw []byte) error {
	if !utf8.Valid(raw) {
		return errors.New("invalid UTF-8")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var walk func(int) error
	walk = func(depth int) error {
		if depth > 256 {
			return errors.New("JSON nesting limit")
		}
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			keys := map[string]bool{}
			for decoder.More() {
				key, err := decoder.Token()
				if err != nil {
					return err
				}
				name, ok := key.(string)
				if !ok || keys[name] {
					return errors.New("duplicate JSON key")
				}
				keys[name] = true
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		case '[':
			for decoder.More() {
				if err := walk(depth + 1); err != nil {
					return err
				}
			}
		default:
			return errors.New("unexpected delimiter")
		}
		_, err = decoder.Token()
		return err
	}
	if err := walk(0); err != nil {
		return err
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing JSON data")
	}
	return nil
}
