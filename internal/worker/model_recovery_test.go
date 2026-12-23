//go:build integration

package worker

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/harness/codex"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type recordingDriver struct {
	*fakeDriver
	agents  []session.AgentConfiguration
	threads []string
	reject  harness.ModelFailure
	batches [][]string
}

func (d *recordingDriver) Start(ctx context.Context, agent session.AgentConfiguration, thread string, texts []string) (string, error) {
	d.agents = append(d.agents, agent)
	d.threads = append(d.threads, thread)
	d.batches = append(d.batches, texts)
	if d.reject != harness.NoModelFailure && len(d.agents) == 1 {
		d.r.injected = append(d.r.injected, texts[:len(texts)-1]...)
		return "", &harness.ModelRejection{Failure: d.reject, Cause: harness.ErrRejected}
	}
	return d.fakeDriver.Start(ctx, agent, thread, texts)
}

// Use real admission persistence, worker, lease verification and native turn
// normalization. No connector, model, sandbox or issuer is contacted.
func modelTask(t *testing.T, agent, connector string, batch ...session.TextMessage) (*store.Store, *remote, session.Acceptance, *Executor, *recordingDriver) {
	t.Helper()
	s, r, a, e := setup(t)
	if len(batch) > 0 {
		var err error
		a, err = s.Accept(t.Context(), store.Admission{Key: uuid.New(), Create: &session.CreateSession{Configuration: session.ConfigurationInput{Agent: session.AgentInput{Profile: "p"}, Sandbox: session.SandboxInput{Template: "codex"}, Limits: session.Limits{RunTimeoutSeconds: 3600}}, Messages: batch}})
		if err != nil {
			t.Fatal(err)
		}
		e = executor(a.SessionID, s, r)
		t.Cleanup(e.Disconnect)
	}
	if agent == "counsel" {
		p := s.Profiles.Profiles["p"]
		p.Auth.BaseURL = "https://counsel.invalid/v1"
		p.Model = new("legal")
		p.MaskInput = true
		s.Profiles.Profiles["p"] = p
		if _, err := s.Pool.Exec(t.Context(), `UPDATE sessions SET configuration = jsonb_set(jsonb_set(jsonb_set(configuration, '{credentials,base_url}', '"https://counsel.invalid/v1"'),'{public,agent,model}','"legal"'),'{input_masked}','true') WHERE id=$1`, a.SessionID); err != nil {
			t.Fatal(err)
		}
	}
	grantModelTask(t, s, r, a, agent, connector)
	d := &recordingDriver{fakeDriver: &fakeDriver{r: r}}
	e.NewDriver = func(harness.Sandbox) harness.Driver { return d }
	return s, r, a, e, d
}

func grantModelTask(t *testing.T, s *store.Store, r *remote, a session.Acceptance, agent, connector string) {
	t.Helper()
	key := strings.Repeat("x", 40)
	t.Setenv("WORKER_PROVIDER_KEY", key)
	now := time.Now().UTC()
	cfg := servicecredentials.Config{Endpoint: "https://issuer.invalid", Protocol: agentcontract.Version, SecretEnv: "WORKER_PROVIDER_KEY", AudienceEndpoint: "https://issuer.invalid/audience", AudienceSecretEnv: "WORKER_PROVIDER_KEY", TokenFile: "~/.kord/run.token"}
	state := workerCredentials(t, s, a, servicecredentials.Grant{ContinuousRun: true, CredentialID: "test", AccessToken: "fixture", ScopeKey: "same", ExpiresAt: now.Add(290 * time.Second), RunExpiresAt: now.Add(1190 * time.Second)}, cfg)
	user := agentcontract.Principal{Namespace: "test", ID: "1", PrincipalID: "5"}
	task := agentcontract.Assignment{Schema: agentcontract.Version, InvocationID: state.Context.InvocationID, ContinuousRun: true, Agent: agent, Author: user, Readers: []agentcontract.Principal{user}, Text: "task",
		Delivery:     agentcontract.Route{Connector: connector, Source: "test", Chat: "-7", Thread: uuid.NewString(), Message: "1"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-7", ChannelType: "telegram-managed", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: now, Epoch: 1, Revision: "version"}}
	if connector == "mattermost" {
		task.Audience.ChannelType = "P"
	}
	if err := task.Seal(key); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(task)
	state.Context.Assignment = new(json.RawMessage(raw))
	state.Context.Subject = session.AccessSubject{Namespace: user.Namespace, ID: user.ID}
	state.RetainedAssignment = true
	if err := s.SaveServiceCredentials(t.Context(), a.SessionID, a.RunID, state); err != nil {
		t.Fatal(err)
	}
	r.credentialCommands = func(cmd string) ([]byte, error) {
		if strings.Contains(cmd, "mktemp") {
			return []byte("/home/template/.kord/.run.fixture"), nil
		}
		return []byte("/home/template/workspace"), nil
	}
}

const missingModel = `{"code":"model_not_found","message":"Unavailable"}`
const interruptedStream = `{"codexErrorInfo":{"responseStreamDisconnected":{"httpStatusCode":null}}}`
const temporaryFailure = `{"codexErrorInfo":{"httpConnectionFailed":{"httpStatusCode":503}}}`

func stopModel(r *remote, reason, text string) {
	i := len(r.turns) - 1
	native := codex.NativeTurn{ID: r.turns[i].NativeID, Status: "completed"}
	if reason != "" {
		native.Status = "failed"
		native.Error = json.RawMessage(reason)
	}
	if text != "" {
		native.Items = []codex.NativeItem{{Type: "agentMessage", ID: "draft", Text: text}}
	}
	turn := codex.Normalize(codex.Thread{ID: "thread", Turns: []codex.NativeTurn{native}}, nil, nil, 1024, nil, nil).Turns[0]
	turn.Items = append(r.turns[i].Items, turn.Items...)
	r.turns[i] = turn
}

func TestModelContinuation(t *testing.T) {
	for _, tc := range []struct{ agent, connector, failure, text string }{
		{"mark", "telegram", missingModel, ""}, {"devkord", "telegram", temporaryFailure, ""}, {"counsel", "telegram", interruptedStream, "partial"},
		{"counsel", "mattermost", missingModel, ""}, {"finance", "mattermost", "", "   "}, {"cxassist", "mattermost", interruptedStream, "draft"},
		{"devkord", "mattermost", "", ""}, {"mark", "mattermost", temporaryFailure, ""},
	} {
		t.Run(tc.agent+"/"+tc.connector, func(t *testing.T) {
			s, r, a, e, d := modelTask(t, tc.agent, tc.connector)
			p := s.Profiles.Profiles["p"]
			p.Model = new("alternative")
			p.Codex.Effort = "high"
			s.Profiles.Profiles["p--ok"] = p
			p.Auth.BaseURL = "https://other.invalid/v1"
			p.Model = new("foreign")
			s.Profiles.Profiles["p--a"] = p
			tick(t, e)
			before, err := s.ServiceCredentials(t.Context(), a.SessionID, a.RunID)
			if err != nil {
				t.Fatal(err)
			}
			stopModel(r, tc.failure, tc.text)
			r.usage = []harness.UsageReport{capReport("turn-1")}
			tick(t, e)
			if r.starts != 2 || r.opens != 1 || r.launches != 1 || r.cancels != 0 || !reflect.DeepEqual(d.threads, []string{"thread", "thread"}) {
				t.Fatalf("starts=%d opens=%d launches=%d cancels=%d threads=%v", r.starts, r.opens, r.launches, r.cancels, d.threads)
			}
			want := d.agents[0]
			if tc.failure == missingModel {
				want.Model = "alternative"
				want.Codex.Effort = "high"
			}
			if !reflect.DeepEqual(want, d.agents[1]) || strings.Contains(r.turns[1].Items[0].Text, "task") || len(r.injected) != 0 {
				t.Fatal("wrong continuation", d.agents)
			}
			if tc.agent == "counsel" && d.agents[0].Model != "legal" {
				t.Fatal("wrong gateway fixture")
			}
			complete(r)
			last := capReport("turn-2")
			last.Total.TotalTokens += 12
			last.Total.OutputTokens += 12
			r.usage = []harness.UsageReport{capReport("turn-1"), last, last}
			tick(t, e)
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || v.Status != session.Completed || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" || v.Usage.TotalTokens != config.DefaultMaxSessionTokens+12 || r.starts != 2 {
				t.Fatal(v, err)
			}
			after, err := s.ServiceCredentials(t.Context(), a.SessionID, a.RunID)
			if err != nil || !reflect.DeepEqual(before, after) {
				t.Fatal("assignment, recipients or access changed", err)
			}
			messages, err := store.Messages(t.Context(), s.Pool, a.RunID)
			if err != nil {
				t.Fatal(err)
			}
			users, answers := 0, 0
			for _, m := range messages {
				if m.Role == "user" {
					users++
				}
				if m.Kind != nil && *m.Kind == "answer" {
					answers++
				}
			}
			if users != 1 || answers != 1 {
				t.Fatal("duplicate user input or final answer", users, answers)
			}
		})
	}
}

func TestModelContinuationNoReplay(t *testing.T) {
	for _, tc := range []struct{ name, failure, text, tool string }{
		{"file", "", "", "completed"}, {"unknown-action", interruptedStream, "", "unknown"}, {"omitted-action", temporaryFailure, "", "running"},
		{"no-compatible-model", missingModel, "", ""}, {"auth", `{"message":"401 unauthorized","code":"model_not_found"}`, "", ""},
		{"unknown", `{"message":"model_not_found"}`, "", ""}, {"answer", "", "done", ""}, {"cancel", temporaryFailure, "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "counsel", "telegram")
			p := s.Profiles.Profiles["p"]
			p.Model = new("foreign")
			p.Auth.BaseURL = "https://other.invalid/v1"
			s.Profiles.Profiles["p--other"] = p
			tick(t, e)
			if tc.tool != "" {
				r.turns[0].Items = append(r.turns[0].Items, harness.Item{Type: "tool", NativeID: "tool", Index: 1, Name: "fileChange", Status: tc.tool, Input: json.RawMessage(`{}`), Result: json.RawMessage(`{"type":"text","text":"report.pdf"}`), Completeness: "complete"})
				tick(t, e)
				if tc.name == "omitted-action" {
					r.turns[0].Items = r.turns[0].Items[:1]
				}
			}
			if tc.name == "cancel" {
				if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
					t.Fatal(err)
				}
			}
			stopModel(r, tc.failure, tc.text)
			tick(t, e)
			if r.starts != 1 {
				t.Fatal("unsafe replay", r.starts)
			}
			if tc.tool != "" {
				var count int
				if err := s.Pool.QueryRow(t.Context(), `SELECT count(*) FROM tool_calls WHERE run_id=$1 AND result->>'text'='report.pdf'`, a.RunID).Scan(&count); err != nil || count != 1 {
					t.Fatal("tool receipt lost", count, err)
				}
			}
		})
	}
}

func TestModelContinuationLostReceipt(t *testing.T) {
	for _, missing := range []bool{false, true} {
		t.Run(map[bool]string{true: "unobserved", false: "adopt"}[missing], func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "finance", "mattermost")
			tick(t, e)
			stopModel(r, interruptedStream, "partial")
			r.lostStartWithoutTurn = missing
			r.lostStart = !missing
			if err := e.Tick(t.Context()); err != nil && !errors.Is(err, harness.ErrUncertain) {
				t.Fatal(err)
			}
			e.Disconnect()
			e = executor(a.SessionID, s, r)
			t.Cleanup(e.Disconnect)
			if !missing {
				complete(r)
			}
			tick(t, e)
			tick(t, e)
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || r.starts != 2 {
				t.Fatal(err, r.starts)
			}
			if missing {
				if v.Status.Terminal() || v.Observation == nil || *v.Observation != "uncertain" {
					t.Fatal("unobserved start was guessed", v)
				}
			} else if v.Status != session.Completed || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" {
				t.Fatal("lost answer", v)
			}
		})
	}
}

func TestModelContinuationRollback(t *testing.T) {
	for _, step := range []string{"usage", "sending", "receipt", "final"} {
		t.Run(step, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "mark", "telegram")
			tick(t, e)
			stopModel(r, temporaryFailure, "draft")
			r.usage = []harness.UsageReport{capReport("turn-1")}
			table, condition := "operations", "NEW.message_id IS NULL AND NEW.kind='start' AND NEW.status='"+step+"'"
			switch step {
			case "usage":
				table, condition = "sessions", "NEW.total_tokens > 0"
			case "receipt":
				condition = "NEW.message_id IS NULL AND NEW.kind='start' AND NEW.status='confirmed'"
			case "final":
				table, condition = "runs", "NEW.status='completed'"
			}
			_, err := s.Pool.Exec(t.Context(), `CREATE SEQUENCE recovery_attempt;
CREATE FUNCTION fail_once() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
 IF `+condition+` THEN
  IF nextval('recovery_attempt') = 1 THEN RAISE EXCEPTION 'test rollback'; END IF;
 END IF;
 RETURN NEW;
END $$;
CREATE TRIGGER fail_once BEFORE UPDATE ON `+table+` FOR EACH ROW EXECUTE FUNCTION fail_once();`)
			if err != nil {
				t.Fatal(err)
			}
			if step == "final" {
				tick(t, e)
				complete(r)
			}
			if err := e.Tick(t.Context()); !errors.Is(err, errStoreAccess) || !strings.Contains(err.Error(), "test rollback") {
				t.Fatal("fault was not exercised", err)
			}
			want := 1
			if step == "receipt" || step == "final" {
				want = 2
			}
			if r.starts != want {
				t.Fatal("send crossed rollback boundary", r.starts)
			}
			tick(t, e)
			if step != "final" {
				complete(r)
				tick(t, e)
			}
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || v.Status != session.Completed || v.Usage.TotalTokens != config.DefaultMaxSessionTokens || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" || r.starts != 2 || r.cancels != 0 {
				t.Fatal(err, v, r.starts)
			}
		})
	}
}

func TestModelContinuationRepeatedEmptyStops(t *testing.T) {
	s, r, a, e, _ := modelTask(t, "devkord", "telegram")
	tick(t, e)
	for range 2 {
		stopModel(r, "", "")
		tick(t, e)
	}
	v, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || !v.Status.Terminal() || r.starts != 2 || v.FinalMessage != nil {
		t.Fatal(err, v, r.starts)
	}
}

func TestContinuousBudgetBeforeAndDuringDispatch(t *testing.T) {
	for _, stage := range []string{"preparation", "dispatch", "active"} {
		t.Run(stage, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "counsel", "mattermost")
			if stage == "active" {
				tick(t, e)
			}
			if stage == "dispatch" {
				// Change the persisted counter after the outer tick's check.
				r.credentialWrite = func(path string, data []byte) error {
					if strings.HasSuffix(path, "/run.json") {
						_, err := s.Pool.Exec(t.Context(), `UPDATE sessions SET total_tokens=$1 WHERE id=$2`, config.DefaultMaxSessionTokens, a.SessionID)
						return err
					}
					return nil
				}
			} else {
				if _, err := s.Pool.Exec(t.Context(), `UPDATE sessions SET total_tokens=$1 WHERE id=$2`, config.DefaultMaxSessionTokens, a.SessionID); err != nil {
					t.Fatal(err)
				}
			}
			tick(t, e)
			rec, run, err := s.Read(t.Context(), a.SessionID)
			if err != nil || rec.TotalTokens != config.DefaultMaxSessionTokens || run == nil || run.Status != session.Running || run.CancelRequestedAt != nil || r.starts != 1 {
				t.Fatal(err, run, r.starts)
			}
			if _, err := s.Cancel(t.Context(), a.SessionID, a.RunID); err != nil {
				t.Fatal(err)
			}
			tick(t, e)
			if r.cancels != 1 || r.starts != 1 {
				t.Fatal("cancellation lost or start repeated")
			}
		})
	}
}

func TestModelRefusedBeforeTurn(t *testing.T) {
	for _, tc := range []struct {
		name     string
		reject   harness.ModelFailure
		expected string
	}{
		{"temporary", harness.ModelTransient, "legal"},
		{"unavailable", harness.ModelUnavailable, "other"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, a, e, d := modelTask(t, "counsel", "telegram", session.TextMessage{Text: "history"}, session.TextMessage{Text: "task"})
			p := s.Profiles.Profiles["p"]
			p.Model = new("other")
			s.Profiles.Profiles["p--other"] = p
			d.reject = tc.reject
			tick(t, e)
			if r.starts != 1 || !reflect.DeepEqual(r.injected, []string{"history"}) || !reflect.DeepEqual(d.batches, [][]string{{"history", "task"}, {"task"}}) || d.agents[1].Model != tc.expected {
				t.Fatal("resubmitted batch or wrong model", d.batches, r.injected, d.agents)
			}
			stopModel(r, interruptedStream, "partial")
			tick(t, e)
			if len(d.agents) != 3 || d.agents[2].Model != tc.expected {
				t.Fatal("lost the confirmed model", d.agents)
			}
			complete(r)
			tick(t, e)
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || v.Status != session.Completed || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" || r.starts != 2 || len(r.injected) != 1 {
				t.Fatal("batch or answer duplicated", err, v)
			}
		})
	}
}

func TestModelContinuationDoesNotReplacePersistedAnswer(t *testing.T) {
	s, r, a, e, _ := modelTask(t, "devkord", "mattermost")
	tick(t, e)
	r.turns[0].Items = append(r.turns[0].Items, harness.Item{Type: "assistant", NativeID: "kept", Index: 1, Kind: new("answer"), Text: "saved"})
	tick(t, e)
	r.turns[0].Items = r.turns[0].Items[:1]
	stopModel(r, "", "")
	tick(t, e)
	v, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || r.starts != 1 || v.FinalMessage == nil || v.FinalMessage.Text != "saved" {
		t.Fatal("answer lost or repeated", err, v, r.starts)
	}
}

func TestModelContinuationNoNewGrantAfterBudget(t *testing.T) {
	s, r, a, e, _ := modelTask(t, "finance", "mattermost")
	tick(t, e)
	r.usage = []harness.UsageReport{capReport("turn-1")}
	complete(r)
	tick(t, e)
	_, err := s.Accept(t.Context(), store.Admission{SessionID: a.SessionID, Key: uuid.New(), Messages: []session.TextMessage{{Text: "next"}}})
	if err == nil || err.Error() != "token_limit_exceeded" {
		t.Fatal("new request inherited previous authorization", err)
	}
}

func TestModelContinuationAfterObservationLoss(t *testing.T) {
	s, r, a, e, _ := modelTask(t, "counsel", "mattermost")
	tick(t, e)
	r.snapshotError = harness.ErrUncertain
	if err := e.Tick(t.Context()); !errors.Is(err, harness.ErrUncertain) || r.starts != 1 {
		t.Fatal(err, r.starts)
	}
	if err := e.observation(t.Context(), "uncertain"); err != nil {
		t.Fatal(err)
	}
	e.Disconnect()
	r.snapshotError = nil
	stopModel(r, interruptedStream, "partial")
	e = executor(a.SessionID, s, r)
	t.Cleanup(e.Disconnect)
	tick(t, e)
	if r.starts != 2 || r.opens != 1 {
		t.Fatal("did not resume confirmed turn", r.starts, r.opens)
	}
	complete(r)
	tick(t, e)
	v, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || v.FinalMessage == nil || v.FinalMessage.Text != "DONE" || r.starts != 2 {
		t.Fatal(err, v)
	}
}

func TestModelContinuationRejectsAmbiguousReceipts(t *testing.T) {
	for _, tc := range []string{"ambiguous", "missing-marker", "rejected", "unknown-item"} {
		t.Run(tc, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "counsel", "telegram")
			tick(t, e)
			stopModel(r, "", "")
			switch tc {
			case "unknown-item":
				r.turns[0].UncertainHistory = true
			case "rejected":
				r.startError = harness.ErrRejected
			default:
				r.lostStart = true
			}
			tick(t, e)
			switch tc {
			case "ambiguous":
				duplicate := r.turns[1]
				duplicate.NativeID = "another"
				r.turns = append(r.turns, duplicate)
			case "missing-marker":
				r.turns[1].Items[0].Text = "task"
			}
			tick(t, e)
			v, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil {
				t.Fatal(err)
			}
			switch tc {
			case "unknown-item":
				if r.starts != 1 {
					t.Fatal("unknown action was repeated")
				}
			case "rejected":
				if r.starts != 2 || v.Status != session.Failed {
					t.Fatal("rejection not terminal", r.starts, v.Status)
				}
			default:
				if r.starts != 2 || v.Status.Terminal() || v.Observation == nil || *v.Observation != "uncertain" {
					t.Fatal("guessed a receipt", r.starts, v.Status)
				}
			}
		})
	}
}

func TestModelContinuationUnknownHistoryAfterReconnect(t *testing.T) {
	for _, tc := range []struct {
		name        string
		lostReceipt bool
		failure     string
	}{
		{"interrupted", false, interruptedStream},
		{"empty after lost receipt", true, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "finance", "mattermost")
			r.lostStart = tc.lostReceipt
			if err := e.Tick(t.Context()); err != nil && !errors.Is(err, harness.ErrUncertain) {
				t.Fatal(err)
			}
			// A new item type has no tool row. A shorter terminal snapshot
			// must not erase the earlier evidence of a possible action.
			turn := codex.Normalize(codex.Thread{ID: "thread", Turns: []codex.NativeTurn{{
				ID: "turn-1", Status: "inProgress", Items: []codex.NativeItem{{ID: "event", Type: "futureToolCall", Status: "inProgress"}},
			}}}, nil, nil, 1024, nil, nil).Turns[0]
			if !turn.UncertainHistory {
				t.Fatal("unrecognized item not detected")
			}
			turn.Items = r.turns[0].Items
			r.turns[0] = turn
			tick(t, e)
			e.Disconnect()
			e = executor(a.SessionID, s, r)
			t.Cleanup(e.Disconnect)
			r.turns[0].UncertainHistory = false
			tick(t, e)
			stopModel(r, tc.failure, "")
			tick(t, e)
			run, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || r.starts != 1 || !run.Status.Terminal() || run.FinalMessage != nil {
				t.Fatalf("unexpected recovery: starts=%d status=%s err=%v", r.starts, run.Status, err)
			}
		})
	}
}

func TestModelContinuationLateUsage(t *testing.T) {
	for _, pending := range []bool{false, true} {
		t.Run(map[bool]string{false: "confirmed", true: "pending receipt"}[pending], func(t *testing.T) {
			s, r, a, e, _ := modelTask(t, "counsel", "telegram")
			tick(t, e)
			stopModel(r, interruptedStream, "partial")
			r.lostStartWithoutTurn = pending
			if err := e.Tick(t.Context()); err != nil && !errors.Is(err, harness.ErrUncertain) {
				t.Fatal(err)
			}
			e.Disconnect()
			e = executor(a.SessionID, s, r)
			t.Cleanup(e.Disconnect)
			first := capReport("turn-1")
			unrelated := capReport("other")
			unrelated.Total.TotalTokens += 1000
			foreign := unrelated
			foreign.ContextID, foreign.TurnID = "other-thread", first.TurnID
			r.usage = []harness.UsageReport{foreign, unrelated, first, first}
			tick(t, e)
			run, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Usage != first.Total || r.starts != 2 || run.Status.Terminal() {
				t.Fatalf("original usage lost or repeated: usage=%+v starts=%d status=%s err=%v", run.Usage, r.starts, run.Status, err)
			}
			if pending {
				if run.Observation == nil || *run.Observation != "uncertain" {
					t.Fatal("usage confirmed an uncertain dispatch")
				}
				return
			}
			last := capReport("turn-2")
			last.Total.TotalTokens += 12
			last.Total.OutputTokens += 12
			r.usage = []harness.UsageReport{first, last, first, last}
			complete(r)
			tick(t, e)
			run, err = s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || run.Usage != last.Total || run.Status != session.Completed || run.FinalMessage == nil || run.FinalMessage.Text != "DONE" || r.starts != 2 {
				t.Fatalf("wrong cumulative usage or result: usage=%+v status=%s starts=%d err=%v", run.Usage, run.Status, r.starts, err)
			}
			record, _, err := s.Read(t.Context(), a.SessionID)
			if err != nil || record.Usage() != last.Total {
				t.Fatal("session and run totals differ", record.Usage(), err)
			}
		})
	}
}
