package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestJSONBoundary(t *testing.T) {
	for _, raw := range []string{`{"a":1,"a":2}`, `{"a":{"b":1,"b":2}}`, `[] []`, `NaN`, `{"a":Infinity}`, "\xff"} {
		if validateJSON([]byte(raw)) == nil {
			t.Fatalf("accepted %q", raw)
		}
	}
	for _, raw := range []string{`{"a":[{"b":1}],"b":2}`, `"hello"`, `null`} {
		if err := validateJSON([]byte(raw)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestScheduleHeadersOnlyApplyToAdmissionRoutes(t *testing.T) {
	for _, tc := range []struct {
		path string
		yes  bool
	}{
		{"/api/v1/sessions", true}, {"/api/v1/sessions/11111111-1111-4111-8111-111111111111/runs", true},
		{"/api/v1/sessions/11111111-1111-4111-8111-111111111111/cancel", false}, {"/api/v1/other/runs", false},
		{"/api/v1/sessions/not-a-uuid/runs", false}, {"/api/v1/sessions/00000000-0000-0000-0000-000000000000/runs", false},
	} {
		if isScheduleAdmissionPath(tc.path) != tc.yes {
			t.Fatalf("wrong schedule path classification: %s", tc.path)
		}
	}
	settings := config.DefaultSettings()
	settings.PublicAPIKeys = []string{"test-key"}
	handler, err := Handler(&store.Store{Settings: settings}, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	run := func(path string, duplicate bool) *httptest.ResponseRecorder {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader("{}"))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer test-key")
		if duplicate {
			req.Header.Add(agentcontract.ScheduleRequestHeader, "a")
			req.Header.Add(agentcontract.ScheduleRequestHeader, "b")
		}
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, req)
		return w
	}
	normal := run("/api/v1/not-a-route", false)
	duplicate := run("/api/v1/not-a-route", true)
	if normal.Code != duplicate.Code || normal.Body.String() != duplicate.Body.String() {
		t.Fatal("unrelated POST behavior changed")
	}
	if w := run("/api/v1/sessions", true); w.Code != http.StatusBadRequest {
		t.Fatalf("duplicate admission signature status: %d", w.Code)
	}
}
