package httpserver

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type unreadRequestBody struct{ t *testing.T }

func (b unreadRequestBody) Read(_ []byte) (int, error) {
	b.t.Fatal("unauthenticated enlarged request body was read")
	return 0, nil
}
func (unreadRequestBody) Close() error { return nil }

func TestUnenrolledFullTextPreauthenticationDoesNotRead(t *testing.T) {
	s := &store.Store{Settings: config.DefaultSettings()}
	s.Settings.PublicAPIKeys = []string{"synthetic"}
	h, err := Handler(s, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{"/api/v1/sessions", "/api/v1/sessions?unexpected=true"} {
		r := httptest.NewRequest(http.MethodPost, path, nil)
		r.Body = unreadRequestBody{t}
		r.ContentLength = agentcontract.MaxScheduledEnvelopeBytes
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer synthetic")
		r.Header.Set("Idempotency-Key", uuid.NewString())
		r.Header.Set(agentcontract.ScheduleRequestHeader, strings.Repeat("a", 64))
		r.Header.Set(agentcontract.ScheduleBodyDigestHeader, strings.Repeat("b", 64))
		r.Header.Set(agentcontract.ScheduleBodyKeyHeader, "unconfigured")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusForbidden {
			t.Fatalf("unexpected enlarged gate result %d", w.Code)
		}
	}
}
