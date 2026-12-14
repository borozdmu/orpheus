package httpserver

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/runauthorityapi"
	"github.com/orpheus-agents/orpheus/internal/store"
)

var testAuthorityRequestKey = [32]byte{1, 2, 3}
var testAuthorityResponseKey = [32]byte{4, 5, 6}

const testAuthorityBody = `{"request_id":"7cc8e44e-f4b8-4a17-863d-3d75fe743b11","challenge":"0100000000000000000000000000000000000000000000000000000000000000","purpose":"schedule_assignment","invocation_id":"2bd97b82-9ec8-4865-b1fc-42a121129756","credential_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","credential_proof":"5555555555555555555555555555555555555555555555555555555555555555","assignment_digest":"1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef"}`

func signAuthorityRequest(r *http.Request, key [32]byte, raw []byte) {
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(runAuthorityRequestMAC, hex.EncodeToString(runAuthorityMAC(key, "orpheus.run-authority.request.v1\n", raw)))
}

func TestRunAuthorityBoundaryFailsClosed(t *testing.T) {
	h := RunAuthorityHandler(&store.Store{}, testAuthorityRequestKey, testAuthorityResponseKey)
	for _, tc := range []struct {
		name   string
		status int
		change func(*http.Request)
		body   string
	}{
		{"unavailable", 503, nil, testAuthorityBody},
		{"wrong key", 401, func(r *http.Request) { signAuthorityRequest(r, testAuthorityResponseKey, []byte(testAuthorityBody)) }, testAuthorityBody},
		{"duplicate auth", 401, func(r *http.Request) { r.Header.Add(runAuthorityRequestMAC, r.Header.Get(runAuthorityRequestMAC)) }, testAuthorityBody},
		{"public auth", 401, func(r *http.Request) { r.Header.Set("Authorization", "Bearer key") }, testAuthorityBody},
		{"bad method", 404, func(r *http.Request) { r.Method = http.MethodGet }, testAuthorityBody},
		{"query", 404, func(r *http.Request) { r.RequestURI += "?" }, testAuthorityBody},
		{"encoded path", 404, func(r *http.Request) { r.RequestURI = strings.Replace(r.RequestURI, "resolve", "%72esolve", 1) }, testAuthorityBody},
		{"content type", 415, func(r *http.Request) { r.Header.Set("Content-Type", "text/plain") }, testAuthorityBody},
		{"duplicate field", 400, nil, strings.Replace(testAuthorityBody, `"credential_proof":`, `"credential_proof":"other","credential_proof":`, 1)},
		{"ambiguous casing", 400, nil, strings.Replace(testAuthorityBody, `"credential_proof"`, `"Credential_Proof"`, 1)},
		{"old bearer field", 400, nil, strings.Replace(testAuthorityBody, `"credential_proof"`, `"credential"`, 1)},
		{"caller workspace", 400, nil, strings.Replace(testAuthorityBody, `"credential_proof":`, `"workspace_id":"fake","credential_proof":`, 1)},
		{"control proof", 400, nil, strings.Replace(testAuthorityBody, `5555555555555555555555555555555555555555555555555555555555555555`, `bad\u0000token`, 1)},
		{"surrogate", 400, nil, strings.Replace(testAuthorityBody, `5555555555555555555555555555555555555555555555555555555555555555`, `bad\ud800token`, 1)},
		{"large body", 400, nil, strings.Repeat("x", 16385)},
		{"changed body", 401, func(r *http.Request) { signAuthorityRequest(r, testAuthorityRequestKey, []byte(testAuthorityBody)) }, testAuthorityBody + "\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, runAuthorityPath, strings.NewReader(tc.body))
			signAuthorityRequest(r, testAuthorityRequestKey, []byte(tc.body))
			if tc.change != nil {
				tc.change(r)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.status || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get(runAuthorityResponseMAC) != "" || w.Body.Len() != 0 {
				t.Fatalf("unsafe or unexpected response: status=%d want=%d", w.Code, tc.status)
			}
		})
	}
	for _, handler := range []http.Handler{RunAuthorityHandler(nil, testAuthorityRequestKey, testAuthorityResponseKey), RunAuthorityHandler(&store.Store{}, testAuthorityRequestKey, testAuthorityRequestKey)} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(http.MethodPost, runAuthorityPath, nil))
		if w.Code != http.StatusServiceUnavailable {
			t.Fatalf("unconfigured handler returned %d", w.Code)
		}
	}
}

func TestRunAuthorityMACGolden(t *testing.T) {
	request := runAuthorityMAC(testAuthorityRequestKey, "orpheus.run-authority.request.v1\n", []byte(testAuthorityBody))
	if hex.EncodeToString(request) != "17cb6280f0417031395359fae403118958131d4db8fe32f1366d2fdd1fa4bf95" {
		t.Fatal("request MAC framing changed")
	}
	response := runAuthorityMAC(testAuthorityResponseKey, "orpheus.run-authority.response.v1\n", []byte(`{"schema":"schedule_assignment.v2"}`))
	if hex.EncodeToString(response) != "02807cc306479a23647554f454bb07e616452f9a907df4147320ca7c22a3f8c6" {
		t.Fatal("response MAC framing changed")
	}
}

func TestRunAuthorityRequestContract(t *testing.T) {
	var input runauthorityapi.ResolveRunAuthorityJSONRequestBody
	if err := json.Unmarshal([]byte(testAuthorityBody), &input); err != nil {
		t.Fatal(err)
	}
	if _, ok := authoritySnapshotRequest([]byte(testAuthorityBody)); !ok {
		t.Fatal("transport and generated request codec disagreed")
	}
}
