//go:build integration && occurrencemixed

package httpserver

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// Exercise the real pre-occurrence API binary against this test's schema after
// current migrations. That binary never calls the new authorization queries.
func checkLegacyOccurrenceBeforeFinish(t *testing.T, s *store.Store, sid, rid uuid.UUID) func() {
	t.Helper()
	binary := os.Getenv("ORPHEUS_TEST_PRE_OCCURRENCE_CORE")
	if !filepath.IsAbs(binary) {
		t.Fatal("absolute pre-occurrence Core binary is required")
	}
	dsn, err := url.Parse(os.Getenv("TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal("invalid synthetic PostgreSQL URL")
	}
	searchPath := s.Pool.Config().ConnConfig.RuntimeParams["search_path"]
	if searchPath == "" {
		t.Fatal("legacy fixture needs an isolated schema")
	}
	query := dsn.Query()
	query.Set("search_path", searchPath)
	dsn.RawQuery = query.Encode()
	toml := filepath.Join(t.TempDir(), "legacy.toml")
	if err := os.WriteFile(toml, []byte(`[templates.codex]
[profiles.default]
harness = "codex"
model = "fixture"
[profiles.default.auth]
mode = "api_key"
api_key_env = "OPENAI_API_KEY"
`), 0600); err != nil {
		t.Fatal(err)
	}
	listen := func() net.Listener {
		t.Helper()
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		return l
	}
	api, system := listen(), listen()
	apiPort, systemPort := api.Addr().(*net.TCPAddr).Port, system.Addr().(*net.TCPAddr).Port
	_ = api.Close()
	_ = system.Close()
	ctx, cancel := context.WithCancel(t.Context())
	t.Cleanup(cancel)
	cmd := exec.CommandContext(ctx, binary, "serve", "--host=127.0.0.1", "--system-host=127.0.0.1")
	key := strings.Repeat("legacy-key-", 4)
	cmd.Env = []string{"DATABASE_URL=" + dsn.String(), "ORPHEUS_CONFIG_FILE=" + toml, "ORPHEUS_PORT=" + strconv.Itoa(apiPort), "ORPHEUS_SYSTEM_PORT=" + strconv.Itoa(systemPort), "PUBLIC_API_KEYS=[\"" + key + "\"]", "ENV_ENCRYPTION_KEY=" + base64.URLEncoding.EncodeToString(make([]byte, 32))}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	t.Cleanup(func() { cancel(); <-done })
	client := &http.Client{Timeout: time.Second}
	t.Cleanup(client.CloseIdleConnections)
	ready := "http://127.0.0.1:" + strconv.Itoa(systemPort) + "/ready"
	deadline := time.NewTimer(5 * time.Second)
	defer deadline.Stop()
	probe := time.NewTicker(20 * time.Millisecond)
	defer probe.Stop()
wait:
	for {
		select {
		case <-deadline.C:
			t.Fatal("legacy Core did not start against migrated PG")
		case <-probe.C:
			if r, e := client.Get(ready); e == nil {
				_ = r.Body.Close()
				if r.StatusCode == http.StatusOK {
					break wait
				}
			}
		}
	}
	send := func(path, body string) (int, session.Acceptance) {
		t.Helper()
		r, e := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://127.0.0.1:"+strconv.Itoa(apiPort)+path, strings.NewReader(body))
		if e != nil {
			t.Fatal(e)
		}
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+key)
		r.Header.Set("Idempotency-Key", uuid.NewString())
		response, e := client.Do(r)
		if e != nil {
			t.Fatal(e)
		}
		defer func() { _ = response.Body.Close() }()
		var p session.Acceptance
		if response.StatusCode == 202 && !strings.HasSuffix(path, "/cancel") {
			if e := json.NewDecoder(response.Body).Decode(&p); e != nil {
				t.Fatal(e)
			}
		}
		return response.StatusCode, p
	}
	status, normal := send("/api/v1/sessions", validBody)
	if status != 202 {
		t.Fatalf("ordinary old API admission regressed: %d", status)
	}
	if status, _ := send("/api/v1/sessions/"+normal.SessionID.String()+"/runs/"+normal.RunID.String()+"/cancel", ""); status != 200 {
		t.Fatalf("ordinary old API cancellation regressed: %d", status)
	}
	if err := s.Mutate(t.Context(), sid, false, func(tx pgx.Tx, record *store.SessionRecord) error {
		run, err := store.GetRun(t.Context(), tx, sid, rid)
		if err != nil {
			return err
		}
		run.Status = session.Running
		return store.PublishRun(t.Context(), tx, record, &run)
	}); err != nil {
		t.Fatal(err)
	}
	base := "/api/v1/sessions/" + sid.String() + "/runs"
	for _, tc := range []struct{ path, body string }{
		{base + "/" + rid.String() + "/messages", `{"messages":[{"text":"must not enter protected history"}]}`},
		{base + "/" + rid.String() + "/cancel", ""},
	} {
		if got, _ := send(tc.path, tc.body); got < 400 {
			t.Fatalf("old API bypassed protected writer fence: %d", got)
		}
	}
	run, err := store.GetRun(t.Context(), s.Pool, sid, rid)
	if err != nil || run.Status != session.Running || run.CancelRequestedAt != nil {
		t.Fatal("legacy cancellation changed the scheduled run")
	}
	return func() {
		if got, _ := send(base, `{"messages":[{"text":"must not continue the protected session"}]}`); got < 400 {
			t.Fatalf("old API continued a protected scheduled session: %d", got)
		}
	}
}
