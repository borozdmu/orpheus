package httpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/runauthorityapi"
)

func TestRunAuthorityBoundaryFailsClosed(t *testing.T) {
	const key = "synthetic-service-key-32-characters-long"
	const token = "synthetic-private-grant"
	const path = "/internal/v1/run-authority/resolve"
	valid := `{"run_id":"7cc8e44e-f4b8-4a17-863d-3d75fe743b11","invocation_id":"2bd97b82-9ec8-4865-b1fc-42a121129756","credential":"` + token + `"}`
	tests := []struct {
		name, config, auth, method, path, content, body string
		status                                          int
	}{
		{"disabled", "", "Bearer " + key, "POST", path, "application/json", valid, 503},
		{"short key", "short", "Bearer short", "POST", path, "application/json", valid, 503},
		{"missing auth", key, "", "POST", path, "application/json", valid, 401},
		{"public auth", key, "Bearer public-api-key", "POST", path, "application/json", valid, 401},
		{"wrong scheme", key, "Basic " + key, "POST", path, "application/json", valid, 401},
		{"bad method", key, "Bearer " + key, "GET", path, "application/json", valid, 404},
		{"query denied", key, "Bearer " + key, "POST", path + "?secret=x", "application/json", valid, 404},
		{"invalid type", key, "Bearer " + key, "POST", path, "text/plain", valid, 415},
		{"invalid json", key, "Bearer " + key, "POST", path, "application/json", `{`, 400},
		{"duplicate", key, "Bearer " + key, "POST", path, "application/json", strings.Replace(valid, `"credential":`, `"credential":"x","credential":`, 1), 400},
		{"unknown field", key, "Bearer " + key, "POST", path, "application/json", strings.Replace(valid, `"credential":`, `"route":"fake","credential":`, 1), 400},
		{"missing credential", key, "Bearer " + key, "POST", path, "application/json", `{"run_id":"7cc8e44e-f4b8-4a17-863d-3d75fe743b11","invocation_id":"2bd97b82-9ec8-4865-b1fc-42a121129756"}`, 400},
		{"empty credential", key, "Bearer " + key, "POST", path, "application/json", strings.Replace(valid, token, "", 1), 400},
		{"bad run", key, "Bearer " + key, "POST", path, "application/json", strings.Replace(valid, "7cc8e44e-f4b8-4a17-863d-3d75fe743b11", "00000000-0000-0000-0000-000000000000", 1), 400},
		{"too large", key, "Bearer " + key, "POST", path, "application/json", strings.Replace(valid, token, strings.Repeat("a", 17000), 1), 400},
		{"no verifier", key, "Bearer " + key, "POST", path, "application/json", valid, 503},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
			r.Header.Set("Authorization", tc.auth)
			r.Header.Set("Content-Type", tc.content)
			w := httptest.NewRecorder()
			RunAuthorityHandler(tc.config, nil, nil).ServeHTTP(w, r)
			if w.Code != tc.status {
				t.Fatalf("got %d, want %d", w.Code, tc.status)
			}
			if w.Header().Get("Cache-Control") != "no-store" || strings.Contains(w.Body.String(), key) || strings.Contains(w.Body.String(), token) {
				t.Fatal("unsafe response")
			}
		})
	}
}

func TestRunAuthorityRejectsCollidingServiceKeys(t *testing.T) {
	const key = "synthetic-service-key-32-characters-long"
	for _, tc := range []struct{ public, tenants []string }{
		{[]string{key}, nil}, {nil, []string{key}},
	} {
		r := httptest.NewRequest(http.MethodPost, "/internal/v1/run-authority/resolve", strings.NewReader(`{}`))
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		RunAuthorityHandler(key, tc.public, tc.tenants).ServeHTTP(w, r)
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("colliding service key accepted: %d", w.Code)
		}
	}
}

func TestRunAuthorityRejectsAmbiguousAuthorization(t *testing.T) {
	const key = "synthetic-service-key-32-characters-long"
	r := httptest.NewRequest(http.MethodPost, "/internal/v1/run-authority/resolve", strings.NewReader(`{}`))
	r.Header.Add("Authorization", "Bearer "+key)
	r.Header.Add("Authorization", "Bearer "+key)
	w := httptest.NewRecorder()
	RunAuthorityHandler(key, nil, nil).ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("multiple authorization headers accepted: %d", w.Code)
	}
}

func TestRunAuthorityTransportIsIsolated(t *testing.T) {
	const key = "synthetic-service-key-32-characters-long"
	srv := httptest.NewServer(RunAuthorityHandler(key, nil, nil))
	defer srv.Close()
	request := `{"run_id":"7cc8e44e-f4b8-4a17-863d-3d75fe743b11","invocation_id":"2bd97b82-9ec8-4865-b1fc-42a121129756","credential":"synthetic-private-grant"}`
	r, err := http.NewRequest(http.MethodPost, srv.URL+"/internal/v1/run-authority/resolve", bytes.NewBufferString(request))
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json")
	resp, err := srv.Client().Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 503 || len(body) != 0 {
		t.Fatalf("unexpected response %d", resp.StatusCode)
	}
}

func TestRunAuthorityContractHasNoSensitiveProjectionFields(t *testing.T) {
	var response runauthorityapi.ResolveRunAuthority200JSONResponse
	response.Schema = runauthorityapi.RunAuthorityV1
	raw, err := json.Marshal(response)
	if err != nil {
		t.Fatal(err)
	}
	for _, forbidden := range []string{`"credential"`, `"message"`, `"text"`, `"attachments"`, `"readers"`, `"scope"`} {
		if bytes.Contains(raw, []byte(forbidden)) {
			t.Fatalf("forbidden response field %s", forbidden)
		}
	}
}
