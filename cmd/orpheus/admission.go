package main

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"sync"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/api"
)

// One gate spans all authenticated routes in serve-shared. Only the operator
// can change the marker through the host side of the read-only tenant mount.
type admissionGate struct {
	marker   string
	instance string
	mu       sync.Mutex
	active   int
}

func newAdmissionGate(root string) *admissionGate {
	return &admissionGate{marker: filepath.Join(root, ".admission-hold"), instance: uuid.NewString()}
}

func (g *admissionGate) open() bool {
	if _, err := os.Lstat(g.marker); !errors.Is(err, os.ErrNotExist) {
		return false
	}
	// A missing mount directory is not an explicit release.
	info, err := os.Stat(filepath.Dir(g.marker))
	return err == nil && info.IsDir()
}

func (g *admissionGate) enter() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.open() {
		return false
	}
	g.active++
	return true
}

func (g *admissionGate) leave() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.active--
}

func (g *admissionGate) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			if !g.enter() {
				w.Header().Set("Cache-Control", "no-store")
				w.Header().Set("Retry-After", "5")
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusServiceUnavailable)
				_ = json.NewEncoder(w).Encode(api.ErrorResponse{Error: api.Error{
					Code: "admission_paused", Message: "Shared API maintenance in progress.", Details: []api.ErrorDetail{},
				}})
				return
			}
			defer g.leave()
		}
		next.ServeHTTP(w, r)
	})
}

type admissionStatus struct {
	Instance string `json:"instance"`
	State    string `json:"state"`
	HoldID   string `json:"hold_id,omitempty"`
	Active   int    `json:"active_writes"`
}

// The same lock covers checking the marker, counting writers and observing
// zero. A request past the marker check cannot hide between these steps.
func (g *admissionGate) snapshot() admissionStatus {
	g.mu.Lock()
	defer g.mu.Unlock()
	status := admissionStatus{Instance: g.instance, Active: g.active, State: "invalid"}
	if g.open() {
		status.State = "open"
		return status
	}
	info, err := os.Lstat(g.marker)
	if err != nil || !info.Mode().IsRegular() || info.Size() != 36 || info.Mode().Perm()&0022 != 0 {
		return status
	}
	data, err := os.ReadFile(g.marker)
	if err != nil {
		return status
	}
	id, err := uuid.ParseBytes(data)
	if err != nil || id == uuid.Nil || id.String() != string(data) {
		return status
	}
	status.HoldID = id.String()
	status.State = "draining"
	if g.active == 0 {
		status.State = "drained"
	}
	return status
}

func (g *admissionGate) probe(w http.ResponseWriter, _ *http.Request) {
	status := g.snapshot()
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	if status.State == "invalid" {
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(status)
}
