//go:build integration

package store

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/google/uuid"
)

func TestTelegramEmptyInventory(t *testing.T) {
	s := fixture(t)
	const key = "ORPHEUS_TELEGRAM_FILES"
	job := uuid.NewString()
	r := RunRecord{ID: uuid.New(), SessionID: uuid.New(), EnvNames: []string{key}}
	env := map[string]string{key: fmt.Sprintf(`{"schema":1,"job_id":%q}`, job)}
	var err error
	r.EnvCiphertext, err = s.Cipher.EncryptRun(r.SessionID, r.ID, env)
	if err != nil {
		t.Fatal(err)
	}
	h := HookExecution{SessionID: r.SessionID, RunID: r.ID, Name: "after_run", Status: "completed", ExitCode: new(0), OutputCompleteness: "complete"}
	prefix := fmt.Sprintf(`{"schema":1,"job_id":%q,"run_id":%q,`, job, r.ID.String())
	empty := prefix + `"artifacts":[],"errors":[]}`
	sum := fmt.Sprintf("%x", sha256.Sum256([]byte("report")))
	id := sha256.Sum256(fmt.Appendf(nil, `[%q,%q,"report.pdf",%q]`, job, r.ID.String(), sum))
	file := fmt.Sprintf(`%s"artifacts":[{"id":"%x","name":"report.pdf","size":6,"sha256":%q}],"errors":[]}`, prefix, id, sum)
	for _, tc := range []struct {
		name string
		text string
	}{
		{"empty", empty},
		{"file", file},
		{"wrong_hook_session", empty},
		{"wrong_hook_session_file", file},
		{"wrong_env_session", empty},
		{"wrong_env_session_file", file},
		{"wrong_hook_run", empty},
		{"wrong_run", strings.Replace(empty, r.ID.String(), uuid.NewString(), 1)},
		{"wrong_job", strings.Replace(empty, job, uuid.NewString(), 1)},
		{"missing_job", `{"schema":1,"run_id":"` + r.ID.String() + `","artifacts":[],"errors":[]}`},
		{"missing_artifacts", prefix + `"errors":[]}`},
		{"null_artifacts", prefix + `"artifacts":null,"errors":[]}`},
		{"missing_errors", prefix + `"artifacts":[]}`},
		{"null_errors", prefix + `"artifacts":[],"errors":null}`},
		{"export_error", prefix + `"artifacts":[],"errors":["invalid_output_file"]}`},
		{"extra_session", prefix + `"session_id":"` + uuid.NewString() + `","artifacts":[],"errors":[]}`},
		{"duplicate", prefix + `"artifacts":[{}],"artifacts":[],"errors":[]}`},
		{"compact", strings.Replace(prefix, `"schema":1`, `"schema":2`, 1) + `"manifest_sha256":"` + strings.Repeat("a", 64) + `","artifacts_sha256":"` + strings.Repeat("b", 64) + `"}`},
		{"truncated", empty},
		{"no_exit", empty},
		{"bad_exit", empty},
		{"malformed", empty[:len(empty)-1]},
	} {
		t.Run(tc.name, func(t *testing.T) {
			run, hook := r, h
			switch tc.name {
			case "wrong_hook_session", "wrong_hook_session_file":
				hook.SessionID = uuid.New()
			case "wrong_env_session", "wrong_env_session_file":
				run.SessionID = uuid.New()
				hook.SessionID = run.SessionID
			case "wrong_hook_run":
				hook.RunID = uuid.New()
			case "truncated":
				hook.OutputCompleteness = "truncated"
			case "no_exit":
				hook.ExitCode = nil
			case "bad_exit":
				hook.ExitCode = new(1)
			}
			hook.Output, _ = json.Marshal(map[string]string{"type": "text", "text": tc.text + "\n"})
			if got := s.emptyInventory(&run, hook); got != (tc.name == "empty") {
				t.Fatalf("empty inventory = %v", got)
			}
		})
	}
}
