package main

import (
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/api"
)

func writeHold(t *testing.T, g *admissionGate) string {
	t.Helper()
	id := uuid.NewString()
	if err := os.WriteFile(g.marker, []byte(id), 0644); err != nil {
		t.Fatal(err)
	}
	return id
}

func readAdmission(t *testing.T, g *admissionGate) admissionStatus {
	t.Helper()
	w := httptest.NewRecorder()
	g.probe(w, httptest.NewRequest(http.MethodGet, "/admission", nil))
	var status admissionStatus
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatal(err)
	}
	if w.Header().Get("Cache-Control") != "no-store" || w.Code != 200 {
		t.Fatalf("probe: %d %+v", w.Code, status)
	}
	return status
}

func TestSharedAdmissionWaitsForEveryTenant(t *testing.T) {
	g := newAdmissionGate(t.TempDir())
	initial := readAdmission(t, g)
	if initial.State != "open" || initial.Instance == "" {
		t.Fatal(initial)
	}
	routes := tenantRoutes{}
	var writes atomic.Int32
	started, finish := make(chan struct{}), make(chan struct{})
	handler := g.guard(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && writes.Add(1) == 1 {
			close(started)
			<-finish // Simulate a provider call before the run exists.
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	for _, key := range []string{"work", "space", "mm", "telegram"} {
		routes[sha256.Sum256([]byte(key))] = handler
	}
	call := func(key, method, path string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		routes.ServeHTTP(w, r)
		return w
	}
	done := make(chan int, 1)
	go func() { done <- call("work", "POST", "/api/v1/sessions").Code }()
	defer func() {
		select {
		case <-finish:
		default:
			close(finish)
		}
	}()
	select {
	case <-started:
	case code := <-done:
		t.Fatalf("first request refused: %d", code)
	}
	id := writeHold(t, g)
	if s := readAdmission(t, g); s.State != "draining" || s.Active != 1 || s.HoldID != id || s.Instance != initial.Instance {
		t.Fatal(s)
	}
	if call("bad", "POST", "/api/v1/sessions").Code != 401 {
		t.Fatal("authentication bypass")
	}
	for _, method := range []string{"GET", "HEAD"} {
		if call("mm", method, "/api/v1/templates").Code != 204 {
			t.Fatal("catalog blocked")
		}
	}
	var wg sync.WaitGroup
	for _, key := range []string{"work", "space", "mm", "telegram"} {
		for _, method := range []string{"POST", "PUT", "PATCH", "DELETE"} {
			wg.Go(func() {
				w := call(key, method, "/api/v1/sessions/s/runs")
				var problem api.ErrorResponse
				if w.Code != 503 || w.Header().Get("Retry-After") == "" || json.Unmarshal(w.Body.Bytes(), &problem) != nil || problem.Error.Code != "admission_paused" || problem.Error.Details == nil {
					t.Errorf("%s %s: %d %s", key, method, w.Code, w.Body.String())
				}
			})
		}
	}
	wg.Wait()
	if writes.Load() != 1 || readAdmission(t, g).State != "draining" {
		t.Fatal("admitted another write or drained early")
	}
	close(finish)
	if <-done != 204 {
		t.Fatal("interrupted original request")
	}
	if s := readAdmission(t, g); s.State != "drained" || s.Active != 0 || s.HoldID != id {
		t.Fatal(s)
	}
	if err := os.Remove(g.marker); err != nil {
		t.Fatal(err)
	}
	if call("space", "POST", "/api/v1/sessions").Code != 204 || writes.Load() != 2 {
		t.Fatal("retry failed")
	}
}

func TestAdmissionSurvivesProcessReplacement(t *testing.T) {
	root := t.TempDir()
	first := newAdmissionGate(root)
	id := writeHold(t, first)
	next := newAdmissionGate(root)
	if s := readAdmission(t, next); s.Instance == first.instance || s.State != "drained" || s.HoldID != id || next.enter() {
		t.Fatal(s)
	}
}

func TestInvalidAdmissionCannotAuthorizeRestart(t *testing.T) {
	for _, test := range []string{"empty", "malformed", "symlink", "writable", "missing-root"} {
		t.Run(test, func(t *testing.T) {
			g := newAdmissionGate(t.TempDir())
			var err error
			switch test {
			case "empty":
				err = os.WriteFile(g.marker, nil, 0644)
			case "malformed":
				err = os.WriteFile(g.marker, make([]byte, 36), 0644)
			case "symlink":
				err = os.Symlink("missing", g.marker)
			case "writable":
				writeHold(t, g)
				err = os.Chmod(g.marker, 0666)
			case "missing-root":
				g.marker = filepath.Join(filepath.Dir(g.marker), "missing", ".admission-hold")
			}
			if err != nil {
				t.Fatal(err)
			}
			w := httptest.NewRecorder()
			g.probe(w, httptest.NewRequest("GET", "/admission", nil))
			if g.enter() || g.snapshot().State != "invalid" || w.Code != 503 {
				t.Fatalf("invalid hold accepted: %s", w.Body.String())
			}
		})
	}
}

func TestAdmissionReleasesCounterOnPanic(t *testing.T) {
	g := newAdmissionGate(t.TempDir())
	func() {
		defer func() {
			if recover() == nil {
				t.Error("expected panic")
			}
		}()
		g.guard(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic("test") })).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("POST", "/", nil))
	}()
	writeHold(t, g)
	if s := g.snapshot(); s.State != "drained" || s.Active != 0 {
		t.Fatal(s)
	}
}
