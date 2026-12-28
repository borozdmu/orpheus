//go:build integration

package worker

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
	"github.com/orpheus-agents/orpheus/internal/testutil"
)

type hookStream struct{}

func (hookStream) Stdout() <-chan []byte                      { return nil }
func (hookStream) Stderr() <-chan []byte                      { return nil }
func (hookStream) Write(context.Context, []byte) (int, error) { return 0, nil }
func (hookStream) Close() error                               { return nil }

type hookRemote struct {
	*remote
	files           map[string][]byte
	invoked         []string
	hookEnv         []map[string]string
	signals         []string
	autoResult      bool
	failAfter       bool
	failCreate      bool
	lostHookStart   bool
	alwaysLostStart bool
	startAttempts   int
	cleanups        int
	onProcesses     func()
}

func (h *hookRemote) Create(ctx context.Context, template string, timeout time.Duration, metadata map[string]string) (harness.Sandbox, error) {
	_, err := h.remote.Create(ctx, template, timeout, metadata)
	return h, err
}
func (h *hookRemote) Connect(ctx context.Context, id string, timeout time.Duration) (harness.Sandbox, error) {
	_, err := h.remote.Connect(ctx, id, timeout)
	return h, err
}
func (h *hookRemote) Run(ctx context.Context, command string) ([]byte, error) {
	if command == "uname -m" {
		return []byte("x86_64\n"), nil
	}
	if strings.HasPrefix(command, "mkdir ") || strings.HasPrefix(command, "chmod ") || strings.HasPrefix(command, "kill ") {
		if strings.HasPrefix(command, "kill ") {
			h.signals = append(h.signals, command)
		}
		return nil, nil
	}
	if strings.HasPrefix(command, "rm -rf -- ") {
		h.cleanups++
		return nil, nil
	}
	return h.remote.Run(ctx, command)
}
func (h *hookRemote) Write(_ context.Context, name string, data []byte) error {
	h.files[name] = append([]byte(nil), data...)
	return nil
}
func (h *hookRemote) Read(_ context.Context, name string) (io.ReadCloser, error) {
	data, ok := h.files[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return io.NopCloser(strings.NewReader(string(data))), nil
}
func (h *hookRemote) Processes(ctx context.Context) ([]harness.Process, error) {
	processes, err := h.remote.Processes(ctx)
	if h.onProcesses != nil {
		callback := h.onProcesses
		h.onProcesses = nil
		callback()
	}
	return processes, err
}
func (h *hookRemote) Start(_ context.Context, _ string, env map[string]string, _ string) (harness.Stream, int, error) {
	h.startAttempts++
	if h.alwaysLostStart {
		return nil, 0, harness.ErrUncertain
	}
	if h.lostHookStart {
		h.lostHookStart = false
		return nil, 0, harness.ErrUncertain
	}
	id := env["ORPHEUS_HOOK_OPERATION_ID"]
	dir := path.Join("/home/template/.orpheus/hooks", id)
	name := strings.TrimSpace(string(h.files[path.Join(dir, "script")]))
	h.invoked = append(h.invoked, name)
	h.hookEnv = append(h.hookEnv, maps.Clone(env))
	if h.autoResult {
		h.completeHook(id, name)
	}
	return hookStream{}, 200 + len(h.invoked), nil
}
func (h *hookRemote) completeHook(id, name string) {
	dir := path.Join("/home/template/.orpheus/hooks", id)
	code := 0
	if h.failAfter && strings.Contains(name, "after_run") {
		code = 7
	}
	if h.failCreate && strings.Contains(name, "after_create") {
		code = 7
	}
	h.files[path.Join(dir, "head.txt")] = []byte(name)
	data, _ := json.Marshal(hookResultFile{OperationID: id, FinishedAt: time.Now().UTC(), ExitCode: &code, OutputCompleteness: "complete", OriginalBytes: int64(len(name)), HeadFile: "head.txt"})
	h.files[path.Join(dir, "result.json")] = data
}

func setupHooks(t *testing.T, autoResult, failAfter bool, initialRunEnv ...map[string]string) (*store.Store, *hookRemote, session.Acceptance, *Executor) {
	return setupHooksSession(t, true, autoResult, failAfter, initialRunEnv...)
}
func setupHooksSession(t *testing.T, multiple, autoResult, failAfter bool, initialRunEnv ...map[string]string) (*store.Store, *hookRemote, session.Acceptance, *Executor) {
	t.Helper()
	pool := testutil.Database(t)
	cipher, _ := secret.New(base64.URLEncoding.EncodeToString(make([]byte, 32)))
	settings := config.DefaultSettings()
	settings.DatabaseURL = pool.Config().ConnString()
	s := &store.Store{Pool: pool, Settings: settings, Cipher: cipher, Profiles: config.Profiles{Templates: map[string]config.Template{"codex": {}}, Profiles: map[string]config.Profile{"p": {Harness: "codex", Model: new("model"), Auth: config.Auth{Mode: "api_key", APIKeyEnv: "KEY"}}}}}
	hooks := &session.HooksInput{BeforeRemove: new("#!/bin/sh\n# before_remove\n"), AfterCreate: new("#!/bin/sh\n# after_create\n"), BeforeRun: new("#!/bin/sh\n# before_run\n"), AfterRun: new("#!/bin/sh\n# after_run\n")}
	sandbox := session.SandboxInput{Template: "codex"}
	var runEnv map[string]string
	if len(initialRunEnv) > 0 {
		runEnv = initialRunEnv[0]
		sandbox.Env = map[string]string{"TOKEN": "session-value"}
	}
	a, err := s.Accept(t.Context(), store.Admission{Key: uuid.New(), Create: &session.CreateSession{Namespace: new("mattermost/example"), ExternalKey: new("source:channel:room:thread:root"), AllowMultipleRuns: multiple, Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "p"}, Sandbox: sandbox, Limits: session.Limits{RunTimeoutSeconds: 3600}, Hooks: hooks}, Messages: []session.TextMessage{{Text: "task"}}, Env: runEnv}})
	if err != nil {
		t.Fatal(err)
	}
	box := &hookRemote{remote: &remote{}, files: map[string][]byte{}, autoResult: autoResult, failAfter: failAfter}
	e := executor(a.SessionID, s, box.remote)
	e.Platform = box
	e.RunnerBinary = func(string) ([]byte, error) { return []byte("runner"), nil }
	t.Cleanup(e.Disconnect)
	return s, box, a, e
}

func tickUntil(t *testing.T, e *Executor, ready func() bool) {
	t.Helper()
	for range 15 {
		if ready() {
			return
		}
		tick(t, e)
	}
	t.Fatal("worker did not reach expected state")
}

func TestHooksFullCycleAndFinalMessage(t *testing.T) {
	s, box, a, e := setupHooks(t, true, false)
	tickUntil(t, e, func() bool { return box.starts == 1 })
	if len(box.invoked) != 2 || !strings.Contains(box.invoked[0], "after_create") || !strings.Contains(box.invoked[1], "before_run") {
		t.Fatalf("wrong preparation sequence: %q", box.invoked)
	}
	if box.cleanups != 2 {
		t.Fatalf("completed preparation hooks were not cleaned once: %d", box.cleanups)
	}
	for range 3 {
		tick(t, e)
	}
	if box.cleanups != 2 {
		t.Fatalf("completed hooks were cleaned again: %d", box.cleanups)
	}
	complete(box.remote)
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status == session.Finalizing
	})
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.FinalMessage == nil || run.FinalMessage.Text != "DONE" || run.FinishedAt != nil || run.AgentStatus == nil || *run.AgentStatus != session.Completed {
		t.Fatal(run, err)
	}
	view, err := s.Session(t.Context(), a.SessionID)
	if err != nil || view.Status != session.Finalizing || view.Phase == nil || *view.Phase != "after_run" || view.FinalMessage == nil {
		t.Fatal(view, err)
	}
	if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err == nil || err.Error() != "run_not_cancellable" {
		t.Fatalf("finalizing run accepted cancellation: %v", err)
	}
	if _, err := s.Accept(t.Context(), store.Admission{SessionID: a.SessionID, Key: uuid.New(), Messages: []session.TextMessage{{Text: "too early"}}}); err == nil {
		t.Fatal("accepted another run before after_run completed")
	}
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status == session.Completed
	})
	run, err = s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || len(run.Hooks) != 3 || len(box.invoked) != 3 || run.Hooks[2].Status != "completed" {
		t.Fatal(run, box.invoked, err)
	}
	for _, list := range []func() (session.Page[session.Run], error){
		func() (session.Page[session.Run], error) {
			return s.ListRuns(t.Context(), a.SessionID, 50, "", store.ListFilter{})
		},
		func() (session.Page[session.Run], error) {
			return s.ListAllRuns(t.Context(), 50, "", store.ListFilter{})
		},
	} {
		page, err := list()
		if err != nil || len(page.Items) != 1 || len(page.Items[0].Hooks) != 3 || page.Items[0].FinalMessage == nil || page.Items[0].FinalMessage.Text != "DONE" {
			t.Fatal(page, err)
		}
	}
	if _, err := s.Accept(t.Context(), store.Admission{SessionID: a.SessionID, Key: uuid.New(), Messages: []session.TextMessage{{Text: "again"}}}); err != nil {
		t.Fatal(err)
	}
	tickUntil(t, e, func() bool { return box.starts == 2 })
	if len(box.invoked) != 4 || !strings.Contains(box.invoked[3], "before_run") {
		t.Fatalf("after_create repeated or before_run missing: %q", box.invoked)
	}
}

func TestCompletedStepsAdvanceWithinOneTick(t *testing.T) {
	s, box, a, e := setupHooks(t, true, false)
	tickUntil(t, e, func() bool { return box.starts == 1 })
	complete(box.remote)
	tick(t, e)
	if len(box.invoked) != 3 || !strings.Contains(box.invoked[2], "after_run") {
		t.Fatalf("after_run did not start when the agent completed: %q", box.invoked)
	}
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Finalizing {
		t.Fatalf("run did not enter finalization: %v %v", run.Status, err)
	}
	tick(t, e)
	run, err = s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Completed || len(box.invoked) != 3 || box.cleanups != 3 {
		t.Fatalf("completed hook did not finish the run in the same tick: %v %d %d %v", run.Status, len(box.invoked), box.cleanups, err)
	}
}

func TestRunEnvironmentReachesOnlyRunHooks(t *testing.T) {
	_, box, _, e := setupHooks(t, true, false, map[string]string{"TOKEN": "run-value", "TASK_ID": "42"})
	tickUntil(t, e, func() bool { return box.starts == 1 })
	if len(box.hookEnv) != 2 || box.hookEnv[0]["TOKEN"] != "session-value" || box.hookEnv[1]["TOKEN"] != "run-value" || box.hookEnv[1]["TASK_ID"] != "42" || box.env["TOKEN"] != "session-value" {
		t.Fatal(box.hookEnv, box.env)
	}
	if _, present := box.hookEnv[0]["TASK_ID"]; present {
		t.Fatal("run environment reached after_create")
	}
	if _, present := box.env["TASK_ID"]; present {
		t.Fatal("run environment reached harness")
	}
	complete(box.remote)
	tickUntil(t, e, func() bool { return len(box.hookEnv) == 3 })
	if box.hookEnv[2]["TOKEN"] != "run-value" || box.hookEnv[2]["TASK_ID"] != "42" || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != "completed" {
		t.Fatal(box.hookEnv[2])
	}
}

func TestAfterRunFailurePreservesAgentResult(t *testing.T) {
	s, box, a, e := setupHooks(t, true, true)
	tickUntil(t, e, func() bool { return box.starts == 1 })
	complete(box.remote)
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status.Terminal()
	})
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Failed || run.AgentStatus == nil || *run.AgentStatus != session.Completed || run.FinalMessage == nil || run.FinalMessage.Text != "DONE" || run.Error == nil || run.Error.Code != "hook_failed" || run.Hooks[2].Error == nil {
		t.Fatal(run, err)
	}
}

func TestFailedAfterCreateRunsAgainForNextAssignment(t *testing.T) {
	s, box, a, e := setupHooks(t, true, false)
	box.failCreate = true
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status.Terminal()
	})
	first, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || first.Status != session.Failed || first.AgentStatus != nil || first.Hooks[0].Status != "failed" || first.Hooks[2].Status != "skipped" || box.starts != 0 {
		t.Fatal(first, err)
	}
	box.failCreate = false
	next, err := s.Accept(t.Context(), store.Admission{SessionID: a.SessionID, Key: uuid.New(), Messages: []session.TextMessage{{Text: "retry"}}})
	if err != nil {
		t.Fatal(err)
	}
	tickUntil(t, e, func() bool { return box.starts == 1 })
	second, err := s.Run(t.Context(), a.SessionID, next.RunID)
	if err != nil || len(second.Hooks) != 3 || second.Hooks[0].Status != "completed" || len(box.invoked) != 3 {
		t.Fatal(second, box.invoked, err)
	}
}

func TestAfterRunReceivesFailedAndCancelledAgentStatus(t *testing.T) {
	for _, outcome := range []session.Status{session.Failed, session.Cancelled} {
		t.Run(string(outcome), func(t *testing.T) {
			s, box, a, e := setupHooks(t, true, false)
			tickUntil(t, e, func() bool { return box.starts == 1 })
			if outcome == session.Cancelled {
				if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
					t.Fatal(err)
				}
			} else {
				box.turns[0].ErrorCode = "harness_failed"
			}
			box.turns[0].Status = outcome
			tickUntil(t, e, func() bool {
				run, err := s.Run(t.Context(), a.SessionID, a.RunID)
				return err == nil && run.Status.Terminal()
			})
			run, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Status != outcome || run.AgentStatus == nil || *run.AgentStatus != outcome || len(box.hookEnv) != 3 || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != string(outcome) {
				t.Fatal(run, box.hookEnv, err)
			}
		})
	}
}

func TestExecutionErrorStillRunsAfterRun(t *testing.T) {
	for _, code := range []string{"harness_failed", "context_lost"} {
		t.Run(code, func(t *testing.T) {
			s, box, a, e := setupHooks(t, true, false)
			tickUntil(t, e, func() bool { return box.starts == 1 })
			if err := e.failure(t.Context(), &harness.ExecutionError{Code: code, Message: "Agent execution failed."}); err != nil {
				t.Fatal(err)
			}
			run, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Status != session.Finalizing || run.AgentStatus == nil || *run.AgentStatus != session.Failed || run.Hooks[2].Status != "pending" {
				t.Fatal(run, err)
			}
			tickUntil(t, e, func() bool {
				run, err := s.Run(t.Context(), a.SessionID, a.RunID)
				return err == nil && run.Status.Terminal()
			})
			run, err = s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Status != session.Failed || run.Hooks[2].Status != "completed" || box.hookEnv[2]["ORPHEUS_AGENT_STATUS"] != "failed" {
				t.Fatal(run, box.hookEnv, err)
			}
		})
	}
}

func TestFileScriptRefreshOnNextRunAndWorkerRecovery(t *testing.T) {
	testRefreshOnRecovery(t, false, false)
}

func TestSkillRefreshOnRecovery(t *testing.T) {
	t.Run("reload", func(t *testing.T) { testRefreshOnRecovery(t, true, false) })
	t.Run("catalog unavailable", func(t *testing.T) { testRefreshOnRecovery(t, true, true) })
}

type catalogDriver struct {
	*fakeDriver
	reloads int
	fail    bool
}

func (d *catalogDriver) ReloadSkills(_ context.Context, cwd string, files []string) error {
	d.reloads++
	if d.fail || cwd != "/home/template/workspace" || len(files) != 1 || files[0] != "report/SKILL.md" {
		return errors.New("catalog unavailable")
	}
	return nil
}

func testRefreshOnRecovery(t *testing.T, withSkills, fail bool) {
	t.Helper()
	s, box, first, e := setupHooks(t, true, false)
	ctx := t.Context()
	tickUntil(t, e, func() bool { return box.starts == 1 })
	prior, err := s.Session(ctx, first.SessionID)
	if err != nil {
		t.Fatal(err)
	}
	hooks := prior.Configuration.Hooks
	hash := func(text string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(text))) }
	change := session.FileScripts{ExpectedBeforeRunSHA256: hash(*hooks.BeforeRun), ExpectedAfterRunSHA256: hash(*hooks.AfterRun), BeforeRun: "#!/bin/sh\n# before_run next\n", AfterRun: "#!/bin/sh\n# after_run next\n"}
	manifest := `{"files":[{"path":"report/SKILL.md","previous_sha256":"","content":"report"}]}`
	if withSkills {
		marker := "\n# orpheus-skills-sha256=" + hash(manifest) + "\n"
		change.BeforeRun = strings.Replace(change.BeforeRun, "\n", marker, 1)
		change.AfterRun = strings.Replace(change.AfterRun, "\n", marker, 1)
		s.Profiles.SkillBundles = []config.SkillBundle{{
			Namespace: "mattermost/example", Profile: "p", Template: "codex",
			BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun), Manifest: manifest,
		}}
	}
	s.Profiles.FileScriptUpdates = []config.FileScriptUpdate{{Connector: "mattermost", PreviousBeforeRunSHA256: change.ExpectedBeforeRunSHA256, PreviousAfterRunSHA256: change.ExpectedAfterRunSHA256, BeforeRunSHA256: hash(change.BeforeRun), AfterRunSHA256: hash(change.AfterRun)}}
	request := store.Admission{SessionID: first.SessionID, FileScripts: &change}
	claim := func(anchor string) (bool, error) {
		request.Key = uuid.New()
		metadata := json.RawMessage(fmt.Sprintf(`{"source":"source","workflow":"example","channel":"room","root":"root","anchor":%q,"trigger_post_ids":[%q]}`, anchor, anchor))
		request.Messages = []session.TextMessage{{Text: "continue", ExternalKey: new("mm:v1:source:root:" + anchor), Metadata: metadata}}
		body, err := json.Marshal(map[string]any{"messages": request.Messages, "file_scripts": request.FileScripts})
		if err != nil {
			return false, err
		}
		request.FileScriptDigest = sha256.Sum256(body)
		return s.ClaimFileScriptAttempt(ctx, first.SessionID, request.Key, store.FileScriptClaim{
			Anchor: anchor, TriggerPostIDs: []string{anchor}, RequestSHA256: hash(string(body)),
		}, [sha256.Size]byte{}, "")
	}
	busy := func() {
		if submit, err := claim("next"); submit || err == nil || err.Error() != "session_busy" {
			t.Fatal("reserved a busy session", err)
		}
		if _, err := s.Admit(ctx, request); err == nil || err.Error() != "file_script_attempt_conflict" {
			t.Fatal("changed active run", err)
		}
	}
	busy()
	complete(box.remote)
	waitStatus := func(id uuid.UUID, want session.Status) func() bool {
		return func() bool { run, err := s.Run(ctx, first.SessionID, id); return err == nil && run.Status == want }
	}
	tickUntil(t, e, waitStatus(first.RunID, session.Finalizing))
	busy()
	tickUntil(t, e, waitStatus(first.RunID, session.Completed))
	if len(box.invoked) != 3 || box.invoked[2] != strings.TrimSpace(*hooks.AfterRun) {
		t.Fatal("old run did not finish with original script", box.invoked)
	}
	box.files["saved-file"] = []byte("original")
	if submit, err := claim("next"); err != nil || !submit {
		t.Fatal("missing submission permission", err)
	}
	next, err := s.Admit(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	// Lose the worker after the sandbox writes its result but before the
	// worker reads it. Only the durable operation may resume.
	box.autoResult = false
	tickUntil(t, e, func() bool { return len(box.invoked) == 4 })
	started, err := s.Hook(ctx, next.RunID, "before_run")
	if err != nil || started == nil || box.invoked[3] != strings.TrimSpace(change.BeforeRun) {
		t.Fatal("wrong preparation", err, box.invoked)
	}
	box.completeHook(started.ID.String(), box.invoked[3])
	e.Disconnect()
	replacement := executor(first.SessionID, s, box.remote)
	driver := &catalogDriver{fakeDriver: &fakeDriver{r: box.remote}, fail: fail}
	if withSkills {
		if string(box.files[path.Join("/home/template/.orpheus/hooks", started.ID.String(), "skills.json")]) != manifest {
			t.Fatal("wrong manifest in hook")
		}
		replacement.NewDriver = func(harness.Sandbox) harness.Driver { return driver }
	}
	replacement.Platform = box
	replacement.RunnerBinary = e.RunnerBinary
	t.Cleanup(replacement.Disconnect)
	box.autoResult = true
	if replay, err := s.Admit(ctx, request); err != nil || replay != next {
		t.Fatal("lost response created another run", err)
	}
	if fail {
		tickUntil(t, replacement, waitStatus(next.RunID, session.Failed))
		if box.starts != 1 || driver.reloads != 1 || box.creates != 1 || string(box.files["saved-file"]) != "original" {
			t.Fatal("ran with stale catalog or lost workspace")
		}
		return
	}
	tickUntil(t, replacement, func() bool { return box.starts == 2 })
	if withSkills && driver.reloads != 1 {
		t.Fatal("catalog was not reloaded exactly once")
	}
	complete(box.remote)
	tickUntil(t, replacement, waitStatus(next.RunID, session.Completed))
	if len(box.invoked) != 5 || box.invoked[4] != strings.TrimSpace(change.AfterRun) || box.creates != 1 || box.opens != 1 || string(box.files["saved-file"]) != "original" {
		t.Fatal("workspace replaced or hook duplicated", box.invoked, box.creates, box.opens)
	}
	previous, err := s.Run(ctx, first.SessionID, first.RunID)
	if err != nil || previous.FinalMessage == nil || previous.FinalMessage.Text != "DONE" || len(previous.Hooks) != 3 {
		t.Fatal("original result lost", err)
	}
	if submit, err := claim("later"); err != nil || !submit {
		t.Fatal("independent submission blocked", err)
	}
	if _, err := s.Admit(ctx, request); err == nil || err.Error() != "file_scripts_changed" {
		t.Fatal("accepted stale pair", err)
	}
}

func TestHookResultRecoveredWithoutRelaunch(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	hook, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || hook == nil {
		t.Fatal(hook, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", hook.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: hook.ID.String(), WrapperPID: 200})
	box.files[path.Join(dir, "started.json")] = started
	box.processes = append(box.processes, harness.Process{PID: 200, Env: map[string]string{"ORPHEUS_HOOK_OPERATION_ID": hook.ID.String()}})
	e.Disconnect()
	replacement := executor(a.SessionID, s, box.remote)
	replacement.Platform = box
	replacement.RunnerBinary = func(string) ([]byte, error) { return []byte("runner"), nil }
	t.Cleanup(replacement.Disconnect)
	tick(t, replacement)
	if len(box.invoked) != 1 {
		t.Fatal("hook relaunched after worker replacement")
	}
	hook, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || hook == nil {
		t.Fatal(hook, err)
	}
	box.completeHook(hook.ID.String(), string(box.files[path.Join("/home/template/.orpheus/hooks", hook.ID.String(), "script")]))
	tickUntil(t, replacement, func() bool {
		h, err := s.Hook(t.Context(), a.RunID, "after_create")
		return err == nil && h != nil && h.Status == "completed"
	})
	if len(box.invoked) != 2 || !strings.Contains(box.invoked[0], "after_create") || !strings.Contains(box.invoked[1], "before_run") {
		t.Fatal("recovered hook repeated or next hook did not start", box.invoked)
	}
}

func TestHookResultPublishedDuringProcessListIsNotLost(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	h, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil {
		t.Fatal(h, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", h.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: h.ID.String(), WrapperPID: 200})
	box.files[path.Join(dir, "started.json")] = started
	box.onProcesses = func() { box.completeHook(h.ID.String(), string(box.files[path.Join(dir, "script")])) }
	tick(t, e)
	h, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "completed" {
		t.Fatal(h, err)
	}
}

func TestUncertainHookStartRetriesSameOperation(t *testing.T) {
	s, box, a, e := setupHooks(t, true, false)
	box.lostHookStart = true
	found := false
	for range 15 {
		err := e.Tick(t.Context())
		if errors.Is(err, harness.ErrUncertain) {
			found = true
			break
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if !found {
		t.Fatal("uncertain Start was not reached")
	}
	e.Disconnect()
	tickUntil(t, e, func() bool { return box.startAttempts == 2 })
	h, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "running" || len(box.invoked) != 1 {
		t.Fatal(h, box.invoked, err)
	}
	tickUntil(t, e, func() bool {
		h, err := s.Hook(t.Context(), a.RunID, "after_create")
		return err == nil && h != nil && h.Status == "completed"
	})
}

func TestHookStartRetriesAreBounded(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	box.alwaysLostStart = true
	reconnected := false
	for range 20 {
		err := e.Tick(t.Context())
		if err != nil && !errors.Is(err, harness.ErrUncertain) {
			t.Fatal(err)
		}
		h, err := s.Hook(t.Context(), a.RunID, "after_create")
		if err != nil {
			t.Fatal(err)
		}
		if h != nil && h.Status == "failed" {
			if !reconnected || h.Error == nil || h.Error.Code != "hook_launch_failed" || h.StartAttempts != maxHookStartAttempts || box.startAttempts != maxHookStartAttempts {
				t.Fatal(h, box.startAttempts)
			}
			return
		}
		if box.startAttempts == 2 && !reconnected {
			e.Disconnect()
			reconnected = true
		}
	}
	t.Fatal("hook did not fail after bounded launch attempts")
}

func TestHookResultUsesWorkerTimeAndRecordedTimeout(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	h, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil {
		t.Fatal(h, err)
	}
	box.completeHook(h.ID.String(), "done")
	dir := path.Join("/home/template/.orpheus/hooks", h.ID.String())
	var file hookResultFile
	if err := json.Unmarshal(box.files[path.Join(dir, "result.json")], &file); err != nil {
		t.Fatal(err)
	}
	file.FinishedAt = time.Now().Add(24 * time.Hour)
	box.files[path.Join(dir, "result.json")], _ = json.Marshal(file)
	tick(t, e)
	h, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "completed" || h.FinishedAt == nil || h.FinishedAt.After(time.Now().Add(time.Minute)) {
		t.Fatal(h, err)
	}
}

func TestHookResultHonorsRecordedStopReason(t *testing.T) {
	for _, tc := range []struct {
		reason string
		status string
	}{
		{"timeout", "failed"},
		{"cancelled", "cancelled"},
	} {
		t.Run(tc.reason, func(t *testing.T) {
			s, box, a, e := setupHooks(t, false, false)
			tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
			h, err := s.Hook(t.Context(), a.RunID, "after_create")
			if err != nil || h == nil {
				t.Fatal(h, err)
			}
			if err := s.ChangeHook(t.Context(), a.SessionID, a.RunID, "after_create", func(h *store.HookExecution, _ *store.RunRecord) error {
				h.StopReason = &tc.reason
				h.CancelAttemptedAt = new(time.Now().UTC())
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			box.completeHook(h.ID.String(), "done")
			tick(t, e)
			h, err = s.Hook(t.Context(), a.RunID, "after_create")
			if err != nil || h == nil || h.Status != tc.status {
				t.Fatal(h, err)
			}
		})
	}
}

func TestCancellingPreparationStopsOnlyHook(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	hook, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || hook == nil {
		t.Fatal(hook, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", hook.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: hook.ID.String(), WrapperPID: 200, HookPID: new(201)})
	box.files[path.Join(dir, "started.json")] = started
	box.processes = append(box.processes, harness.Process{PID: 200, Env: map[string]string{"ORPHEUS_HOOK_OPERATION_ID": hook.ID.String()}})
	if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
		t.Fatal(err)
	}
	tick(t, e)
	if len(box.signals) != 1 || !strings.Contains(box.signals[0], "-TERM 201") {
		t.Fatal("hook did not receive SIGTERM", box.signals)
	}
	box.processes = box.processes[:0]
	result, _ := json.Marshal(hookResultFile{OperationID: hook.ID.String(), FinishedAt: time.Now().UTC(), Signal: new(15), OutputCompleteness: "complete", HeadFile: "head.txt"})
	box.files[path.Join(dir, "result.json")] = result
	box.files[path.Join(dir, "head.txt")] = nil
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status == session.Cancelled
	})
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || box.starts != 0 || len(box.invoked) != 1 || run.Hooks[0].Status != "cancelled" || run.Hooks[1].Status != "skipped" || run.Hooks[2].Status != "skipped" {
		t.Fatal(run, box.invoked, err)
	}
}

type readWatch chan string

func (w readWatch) Events() <-chan string { return w }
func (w readWatch) Done() <-chan struct{} { return nil }
func (w readWatch) Close() error          { return nil }

type readRemote struct {
	*hookRemote
	wake       readWatch
	beforeLock func()
	writes     int
}

func (b *readRemote) Watch(context.Context, string) (harness.Watch, error) {
	if b.beforeLock != nil {
		b.beforeLock()
	}
	return b.wake, nil
}

func (b *readRemote) Write(ctx context.Context, name string, data []byte) error {
	b.writes++
	delete(b.files, path.Join(path.Dir(name), "mm-read"))
	b.wake <- "mm-read"
	return b.hookRemote.Write(ctx, name, data)
}

func TestMMReadConfirmation(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	box.completeHook(box.hookEnv[0]["ORPHEUS_HOOK_OPERATION_ID"], box.invoked[0])
	tickUntil(t, e, func() bool { return len(box.invoked) == 2 })
	op := uuid.MustParse(box.hookEnv[1]["ORPHEUS_HOOK_OPERATION_ID"])
	dir := path.Join("/home/template/.orpheus/hooks", op.String())
	b := &readRemote{hookRemote: box, wake: make(readWatch, 1)}
	e.sandbox = b
	pending := path.Join(dir, "mm-read")
	check := func(body string, count int) {
		t.Helper()
		b.files[pending] = []byte(body)
		if err := e.confirmHookReads(t.Context(), dir, a.RunID, op); err != nil || b.writes != count {
			t.Fatalf("confirmations=%d want %d err=%v", b.writes, count, err)
		}
	}
	prefix := a.RunID.String() + ":" + op.String() + ":"
	check(prefix+"../outside", 0)
	check(uuid.NewString()+":"+op.String()+":"+uuid.NewString(), 0)
	check(a.RunID.String()+":"+uuid.NewString()+":"+uuid.NewString(), 0)
	first := uuid.NewString()
	check(prefix+first, 1)
	if string(b.files[path.Join(dir, "mm-ok-"+first)]) != prefix+first {
		t.Fatal("confirmation is not bound to the exact attempt")
	}
	check(prefix+first, 1)
	check(prefix+uuid.NewString(), 2)
	// The tick has already read the pending challenge when cancellation commits.
	b.beforeLock = func() {
		if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
			t.Fatal(err)
		}
	}
	check(prefix+uuid.NewString(), 2)
}

func TestHookTimeoutFailsPreparationWithoutAgent(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	hook, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || hook == nil {
		t.Fatal(hook, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", hook.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: hook.ID.String(), WrapperPID: 200, HookPID: new(201)})
	box.files[path.Join(dir, "started.json")] = started
	box.processes = append(box.processes, harness.Process{PID: 200, Env: map[string]string{"ORPHEUS_HOOK_OPERATION_ID": hook.ID.String()}})
	if _, err := s.Pool.Exec(t.Context(), "UPDATE hook_executions SET deadline_at=now()-interval '1 second' WHERE id=$1", hook.ID); err != nil {
		t.Fatal(err)
	}
	tick(t, e)
	if len(box.signals) != 1 || !strings.Contains(box.signals[0], "-TERM 201") {
		t.Fatal(box.signals)
	}
	result, _ := json.Marshal(hookResultFile{OperationID: hook.ID.String(), FinishedAt: time.Now().UTC(), Signal: new(15), OutputCompleteness: "complete", HeadFile: "head.txt"})
	box.files[path.Join(dir, "result.json")] = result
	box.files[path.Join(dir, "head.txt")] = nil
	box.processes = box.processes[:0]
	tickUntil(t, e, func() bool {
		run, err := s.Run(t.Context(), a.SessionID, a.RunID)
		return err == nil && run.Status.Terminal()
	})
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Failed || run.Error == nil || run.Error.Code != "hook_timeout" || box.starts != 0 || run.Hooks[0].Status != "failed" || run.Hooks[2].Status != "skipped" {
		t.Fatal(run, err)
	}
}

func TestHookForceStopHasHardDeadline(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	h, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil {
		t.Fatal(h, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", h.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: h.ID.String(), WrapperPID: 200, HookPID: new(201)})
	box.files[path.Join(dir, "started.json")] = started
	box.processes = append(box.processes, harness.Process{PID: 200, Env: map[string]string{"ORPHEUS_HOOK_OPERATION_ID": h.ID.String()}})
	if err := s.ChangeHook(t.Context(), a.SessionID, a.RunID, "after_create", func(h *store.HookExecution, _ *store.RunRecord) error {
		h.DeadlineAt = new(time.Now().Add(-time.Minute))
		h.CancelAttemptedAt = new(time.Now().Add(-time.Minute))
		h.StopReason = new("timeout")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tick(t, e)
	h, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "running" || h.KillAttemptedAt == nil || len(box.killed) != 0 || len(box.signals) != 1 || !strings.Contains(box.signals[0], "-KILL 201") {
		t.Fatal(h, box.killed, box.signals, err)
	}
	e.Disconnect()
	tick(t, e)
	if len(box.signals) != 1 || len(box.killed) != 0 {
		t.Fatal("forced stop was repeated after reconnect", box.signals, box.killed)
	}
	output := []byte("hook output before kill")
	box.files[path.Join(dir, "head.txt")] = output
	result, _ := json.Marshal(hookResultFile{OperationID: h.ID.String(), FinishedAt: time.Now().UTC(), Signal: new(9), OutputCompleteness: "complete", OriginalBytes: int64(len(output)), HeadFile: "head.txt"})
	box.files[path.Join(dir, "result.json")] = result
	tick(t, e)
	h, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "failed" || h.Error == nil || h.Error.Code != "hook_timeout" || h.Signal == nil || *h.Signal != 9 || h.OutputCompleteness != "complete" || len(box.killed) != 0 {
		t.Fatal(h, box.killed, err)
	}
}

func TestHookForceStopKillsUnresponsiveWrapper(t *testing.T) {
	s, box, a, e := setupHooks(t, false, false)
	tickUntil(t, e, func() bool { return len(box.invoked) == 1 })
	h, err := s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil {
		t.Fatal(h, err)
	}
	dir := path.Join("/home/template/.orpheus/hooks", h.ID.String())
	started, _ := json.Marshal(hookStarted{OperationID: h.ID.String(), WrapperPID: 200, HookPID: new(201)})
	box.files[path.Join(dir, "started.json")] = started
	box.processes = append(box.processes, harness.Process{PID: 200, Env: map[string]string{"ORPHEUS_HOOK_OPERATION_ID": h.ID.String()}})
	if err := s.ChangeHook(t.Context(), a.SessionID, a.RunID, "after_create", func(h *store.HookExecution, _ *store.RunRecord) error {
		h.DeadlineAt = new(time.Now().Add(-time.Minute))
		h.CancelAttemptedAt = new(time.Now().Add(-time.Minute))
		h.StopReason = new("timeout")
		h.KillAttemptedAt = new(time.Now().Add(-time.Minute))
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	tick(t, e)
	h, err = s.Hook(t.Context(), a.RunID, "after_create")
	if err != nil || h == nil || h.Status != "failed" || h.Error == nil || h.Error.Code != "hook_timeout" || len(box.killed) != 1 || box.killed[0] != 200 {
		t.Fatal(h, box.killed, err)
	}
}

func TestSandboxLossMarksActiveHookUnavailable(t *testing.T) {
	s, box, a, e := setupHooks(t, true, false)
	tickUntil(t, e, func() bool { return box.starts == 1 })
	box.autoResult = false
	complete(box.remote)
	tickUntil(t, e, func() bool { return len(box.invoked) == 3 })
	if err := e.failure(t.Context(), &harness.ExecutionError{Code: "sandbox_lost", Message: "Sandbox is no longer available."}); err != nil {
		t.Fatal(err)
	}
	run, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || run.Status != session.Failed || run.AgentStatus == nil || *run.AgentStatus != session.Completed || run.FinalMessage == nil || run.Hooks[2].Status != "failed" || run.Hooks[2].Error == nil || run.Error == nil || run.Error.Code != "sandbox_lost" {
		t.Fatal(run, err)
	}
}
