package httpserver

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"strings"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/runauthorityapi"
)

// RunAuthorityHandler is an isolated, unmounted service boundary. It has no
// successful implementation until Provider supplies the required verifier RPC.
// Key sets are operator-provided for collision detection, never request data.
// This does not provide production tenant routing; the handler remains disabled.
func RunAuthorityHandler(serviceKey string, publicKeys, otherTenantKeys []string) http.Handler {
	configured := len(serviceKey) >= 32 && !strings.ContainsAny(serviceKey, " \t\r\n")
	for _, key := range append(append([]string{}, publicKeys...), otherTenantKeys...) {
		if subtle.ConstantTimeCompare([]byte(serviceKey), []byte(key)) == 1 {
			configured = false
		}
	}
	strict := runauthorityapi.NewStrictHandlerWithOptions(runAuthorityUnavailable{}, nil, runauthorityapi.StrictHTTPServerOptions{
		RequestErrorHandlerFunc:  func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusBadRequest) },
		ResponseErrorHandlerFunc: func(w http.ResponseWriter, _ *http.Request, _ error) { w.WriteHeader(http.StatusServiceUnavailable) },
	})
	generated := runauthorityapi.Handler(strict)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if !configured {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		auth := r.Header.Values("Authorization")
		if len(auth) != 1 || subtle.ConstantTimeCompare([]byte(auth[0]), []byte("Bearer "+serviceKey)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/internal/v1/run-authority/resolve" || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil || media != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 16384))
		if err != nil || validateJSON(raw) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		var body runauthorityapi.ResolveRunAuthorityJSONBody
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.DisallowUnknownFields()
		if decoder.Decode(&body) != nil || !errors.Is(decoder.Decode(new(any)), io.EOF) ||
			body.RunID == uuid.Nil || body.InvocationID == uuid.Nil || len(body.Credential) == 0 ||
			len(body.Credential) > 8192 || strings.ContainsAny(body.Credential, "\x00\r\n") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		generated.ServeHTTP(w, r)
	})
}

type runAuthorityUnavailable struct{}

func (runAuthorityUnavailable) ResolveRunAuthority(context.Context, runauthorityapi.ResolveRunAuthorityRequestObject) (runauthorityapi.ResolveRunAuthorityResponseObject, error) {
	return runauthorityapi.ResolveRunAuthority503Response{}, nil
}
