package servicecredentials

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/session"
)

type issueStatus int

func (s issueStatus) RoundTrip(*http.Request) (*http.Response, error) {
	r := httptest.NewRecorder()
	r.WriteHeader(int(s))
	return r.Result(), nil
}

func TestIssueDistinguishesServiceFromAccess(t *testing.T) {
	t.Setenv("TEST_PROVIDER_KEY", strings.Repeat("x", 32))
	for _, tc := range []struct {
		httpStatus, status int
		code               string
	}{
		{401, 503, "service_credentials_unavailable"},
		{403, 403, "service_access_denied"},
		{503, 503, "service_credentials_unavailable"},
	} {
		c := Client{HTTP: &http.Client{Transport: issueStatus(tc.httpStatus)}}
		_, err := c.Issue(t.Context(), testConfig("https://provider.invalid/credentials"), "kord", session.AccessContext{})
		if problem, ok := errors.AsType[*session.APIError](err); !ok || problem.Status != tc.status || problem.Problem.Code != tc.code {
			t.Errorf("Provider %d returned %v, want %d %s", tc.httpStatus, err, tc.status, tc.code)
		}
	}
}
