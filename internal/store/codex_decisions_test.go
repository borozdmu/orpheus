//go:build integration

package store

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

type decisionFixture struct {
	*Store
	session.Acceptance
	initial    servicecredentials.State
	assignment agentcontract.Assignment
	ctx        context.Context
}

func newDecisionFixture(t *testing.T) decisionFixture {
	t.Helper()
	return decisionForAgent(t, false, "second-agent")
}

func decisionForAgent(t *testing.T, private bool, agent string) decisionFixture {
	t.Helper()
	s, accepted, a, _ := runAuthorityForAgent(t, private, agent)
	s.Settings.WorkerPoll = 5 * time.Millisecond
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	t.Cleanup(cancel)
	state, err := s.ServiceCredentials(ctx, accepted.SessionID, accepted.RunID)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Mutate(ctx, accepted.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
		record.ThreadID = new("same-thread")
		run, err := GetRun(ctx, tx, accepted.SessionID, accepted.RunID)
		if err != nil {
			return err
		}
		run.NativeTurnID = new("original-turn")
		return SaveRun(ctx, tx, &run)
	}); err != nil {
		t.Fatal(err)
	}
	return decisionFixture{s, accepted, state, a, ctx}
}

func (f decisionFixture) request(t *testing.T, id uuid.UUID, decision string) agentcontract.DecisionRequest {
	t.Helper()
	a := f.assignment
	r := agentcontract.DecisionRequest{RequestID: uuid.New(), InvocationID: a.InvocationID, AssignmentDigest: a.Confirmation.Digest, Route: a.Delivery, Actor: a.Author, QuestionID: id, Decision: decision}
	if err := r.Sign(strings.Repeat("w", 40)); err != nil {
		t.Fatal(err)
	}
	return r
}

func (f decisionFixture) send(t *testing.T, id uuid.UUID, decision string) []agentcontract.PendingDecision {
	t.Helper()
	r := f.request(t, id, decision)
	out, err := f.ConnectorDecisions(f.ctx, r)
	if err != nil || out.RequestID != r.RequestID || out.InvocationID != r.InvocationID || out.Requests == nil || (id != uuid.Nil && len(out.Requests) != 0) {
		t.Fatalf("unexpected decision response: %+v, %v", out, err)
	}
	return out.Requests
}

type decisionResult struct {
	answer string
	err    error
}

const exampleAction = "Run go test ./internal/store"

func (f decisionFixture) ask(t *testing.T, ctx context.Context, key string, verify func(context.Context) bool) (uuid.UUID, <-chan decisionResult) {
	t.Helper()
	done := make(chan decisionResult, 1)
	go func() {
		answer, err := f.AwaitDecision(ctx, f.SessionID, f.RunID, DecisionTurn{Thread: "same-thread", Turn: "original-turn"}, key, exampleAction, f.initial, verify)
		done <- decisionResult{answer, err}
	}()
	for {
		questions := f.send(t, uuid.Nil, "")
		if len(questions) == 1 && questions[0].ID != uuid.Nil && questions[0].Action == exampleAction {
			return questions[0].ID, done
		}
		select {
		case result := <-done:
			t.Fatalf("worker stopped before reply: %q, %v", result.answer, result.err)
		case <-f.ctx.Done():
			t.Fatal(f.ctx.Err())
		case <-time.After(time.Millisecond):
		}
	}
}

func TestCodexDecisionOnceAndSequential(t *testing.T) {
	f := newDecisionFixture(t)
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	calls := 0
	check := func(context.Context) bool { calls++; return true }
	id, done := f.ask(t, f.ctx, a, check)
	for _, key := range []string{a, b} {
		_, err := f.AwaitDecision(f.ctx, f.SessionID, f.RunID, DecisionTurn{Thread: "same-thread", Turn: "original-turn"}, key, "Competing operation", f.initial, check)
		requireCode(t, err, "decision_conflict")
	}
	if got := f.send(t, uuid.Nil, ""); len(got) != 1 || got[0].ID != id || got[0].Action != exampleAction {
		t.Fatal("pending request replaced")
	}
	f.send(t, id, "accept")
	if result := <-done; result.err != nil || result.answer != "accept" || calls != 1 {
		t.Fatal(result, calls)
	}
	if got := f.send(t, uuid.Nil, ""); len(got) != 0 {
		t.Fatal("consumed decision still pending")
	}
	next, done := f.ask(t, f.ctx, b, check)
	if next == id {
		t.Fatal("reused question ID")
	}
	_, err := f.ConnectorDecisions(f.ctx, f.request(t, id, "accept"))
	requireCode(t, err, "decision_conflict")
	f.send(t, next, "decline")
	if result := <-done; result.err != nil || result.answer != "decline" || calls != 1 {
		t.Fatal(result, calls)
	}
	for _, key := range []string{a, b} {
		_, err = f.AwaitDecision(f.ctx, f.SessionID, f.RunID, DecisionTurn{Thread: "same-thread", Turn: "original-turn"}, key, exampleAction, f.initial, check)
		requireCode(t, err, "decision_conflict")
	}
	row, err := f.GetOperation(f.ctx, id)
	if err != nil || row == nil || row.Status != "confirmed" || !strings.Contains(string(row.Result), "accept") ||
		strings.Contains(string(row.Result), f.initial.Entries["kord"].Grant.AccessToken) || strings.Contains(string(row.Result), f.assignment.Text) {
		t.Fatal("missing or unsafe decision receipt", err)
	}
}

func TestCodexDecisionOriginalConnectorActorAndRoute(t *testing.T) {
	f := newDecisionFixture(t)
	id, done := f.ask(t, f.ctx, strings.Repeat("c", 64), func(context.Context) bool { return true })
	for _, change := range []func(*agentcontract.DecisionRequest){
		func(r *agentcontract.DecisionRequest) { r.Actor.ID = "11" },
		func(r *agentcontract.DecisionRequest) { r.Actor.PrincipalID = "22" },
		func(r *agentcontract.DecisionRequest) { r.Actor.Namespace = "another" },
		func(r *agentcontract.DecisionRequest) { r.Route.Connector = "mattermost" },
		func(r *agentcontract.DecisionRequest) { r.Route.Source = "other-bot" },
		func(r *agentcontract.DecisionRequest) { r.Route.Chat = "11" },
		func(r *agentcontract.DecisionRequest) { r.Route.Thread = "other" },
		func(r *agentcontract.DecisionRequest) { r.Route.Message = "other" },
		func(r *agentcontract.DecisionRequest) { r.AssignmentDigest = strings.Repeat("0", 64) },
		func(r *agentcontract.DecisionRequest) { r.InvocationID = uuid.New() },
	} {
		for _, r := range []agentcontract.DecisionRequest{f.request(t, uuid.Nil, ""), f.request(t, id, "accept")} {
			change(&r)
			if err := r.Sign(strings.Repeat("w", 40)); err != nil {
				t.Fatal(err)
			}
			out, err := f.ConnectorDecisions(f.ctx, r)
			if err == nil || len(out.Requests) > 0 {
				t.Fatal("mismatched assignment accepted")
			}
		}
	}
	r := f.request(t, id, "accept")
	if err := r.Sign(strings.Repeat("x", 40)); err != nil {
		t.Fatal(err)
	}
	_, err := f.ConnectorDecisions(f.ctx, r)
	requireCode(t, err, "decision_unconfirmed")
	r = f.request(t, uuid.Nil, "")
	r.QuestionID, r.Decision = id, "accept"
	_, err = f.ConnectorDecisions(f.ctx, r)
	requireCode(t, err, "decision_unconfirmed")
	f.send(t, id, "decline")
	if result := <-done; result.err != nil || result.answer != "decline" {
		t.Fatal(result)
	}
}

func TestCodexDecisionConcurrentReplies(t *testing.T) {
	f := newDecisionFixture(t)
	id, done := f.ask(t, f.ctx, strings.Repeat("d", 64), func(context.Context) bool { return true })
	start := make(chan struct{})
	replies := make(chan decisionResult, 2)
	for _, answer := range []string{"accept", "decline"} {
		r := f.request(t, id, answer)
		go func() {
			<-start
			_, err := f.ConnectorDecisions(f.ctx, r)
			replies <- decisionResult{answer, err}
		}()
	}
	close(start)
	first, second := <-replies, <-replies
	if first.err != nil {
		first, second = second, first
	}
	if first.err != nil {
		t.Fatal(first.err)
	}
	requireCode(t, second.err, "decision_conflict")
	if result := <-done; result.err != nil || result.answer != first.answer {
		t.Fatal(result, first.answer)
	}
	_, err := f.ConnectorDecisions(f.ctx, f.request(t, id, first.answer))
	requireCode(t, err, "decision_conflict")
}

func TestCodexDecisionVerifyOutsideLock(t *testing.T) {
	for _, test := range []string{"cancel", "finalizing", "next-turn", "revoke", "replace", "expire", "renew", "deny", "context"} {
		t.Run(test, func(t *testing.T) {
			f := newDecisionFixture(t)
			ctx, cancel := context.WithCancel(f.ctx)
			defer cancel()
			checking, release := make(chan struct{}), make(chan struct{})
			key := strings.Repeat("e", 64)
			id, done := f.ask(t, ctx, key, func(ctx context.Context) bool {
				close(checking)
				select {
				case <-release:
					return test != "deny"
				case <-ctx.Done():
					return true
				}
			})
			f.send(t, id, "accept")
			select {
			case <-checking:
			case <-f.ctx.Done():
				t.Fatal("verification never started")
			}
			if got := f.send(t, uuid.Nil, ""); len(got) > 0 {
				t.Fatal("answered question still visible")
			}
			_, err := f.ConnectorDecisions(f.ctx, f.request(t, id, "decline"))
			requireCode(t, err, "decision_conflict")
			switch test {
			case "cancel":
				if _, err = f.Cancel(f.ctx, f.SessionID, f.RunID); err != nil {
					t.Fatal(err)
				}
			case "finalizing", "next-turn":
				err = f.Mutate(f.ctx, f.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
					run, err := GetRun(f.ctx, tx, f.SessionID, f.RunID)
					if err != nil {
						return err
					}
					if test == "next-turn" {
						run.NativeTurnID = new("another-turn")
						return SaveRun(f.ctx, tx, &run)
					}
					run.Status, run.AgentStatus = session.Finalizing, new(session.Completed)
					return PublishRun(f.ctx, tx, record, &run)
				})
				if err != nil {
					t.Fatal(err)
				}
			case "revoke":
				if err = db.New(f.Pool).MarkCredentialsRevoked(f.ctx, f.RunID); err != nil {
					t.Fatal(err)
				}
			case "context":
				cancel()
			case "replace", "expire", "renew":
				fresh, err := f.ServiceCredentials(f.ctx, f.SessionID, f.RunID)
				if err != nil {
					t.Fatal(err)
				}
				entry := fresh.Entries["kord"]
				switch test {
				case "replace":
					entry.Grant.CredentialID = "another-grant"
				case "expire":
					entry.Grant.ExpiresAt = time.Now().Add(-time.Minute)
				case "renew":
					entry.Grant.ExpiresAt = entry.Grant.ExpiresAt.Add(time.Second)
				}
				fresh.Entries["kord"] = entry
				if err = f.SaveServiceCredentials(f.ctx, f.SessionID, f.RunID, fresh); err != nil {
					t.Fatal(err)
				}
			}
			if test == "cancel" || test == "revoke" || test == "finalizing" || test == "expire" || test == "replace" {
				_, err = f.ConnectorDecisions(f.ctx, f.request(t, uuid.Nil, ""))
				requireCode(t, err, "decision_unconfirmed")
			}
			close(release)
			result := <-done
			if test == "renew" {
				if result.err != nil || result.answer != "accept" {
					t.Fatal(result)
				}
				return
			}
			if result.err == nil || result.answer != "" {
				t.Fatal("released unauthorized action", result)
			}
			op, err := f.GetOperation(f.ctx, id)
			var q codexQuestion
			if err != nil || op == nil || op.Status != "failed" || json.Unmarshal(op.Result, &q) != nil || q.Decision != "accept" {
				t.Fatal("lost original answer or spent failed decision", err)
			}
			_, err = f.AwaitDecision(f.ctx, f.SessionID, f.RunID, DecisionTurn{Thread: "same-thread", Turn: "original-turn"}, key, exampleAction, f.initial, func(context.Context) bool { return true })
			if err == nil {
				t.Fatal("reused refused answer")
			}
		})
	}
}

func TestCodexDecisionCancelledWait(t *testing.T) {
	f := newDecisionFixture(t)
	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	verify := func(context.Context) bool { return true }
	id, done := f.ask(t, ctx, strings.Repeat("f", 64), verify)
	cancel()
	if result := <-done; result.err == nil || result.answer != "" {
		t.Fatal(result)
	}
	if got := f.send(t, uuid.Nil, ""); len(got) != 0 {
		t.Fatal("abandoned question visible")
	}
	next, done := f.ask(t, f.ctx, strings.Repeat("1", 64), verify)
	_, err := f.ConnectorDecisions(f.ctx, f.request(t, id, "accept"))
	requireCode(t, err, "decision_conflict")
	f.send(t, next, "decline")
	if result := <-done; result.err != nil || result.answer != "decline" {
		t.Fatal(result)
	}
}

func TestCodexDecisionOperatorAttempt(t *testing.T) {
	t.Run("retained", func(t *testing.T) { checkOperatorAttempt(t, decisionForAgent(t, true, "mark")) })
	t.Run("current", func(t *testing.T) { checkOperatorAttempt(t, decisionForAgent(t, false, "counsel")) })
}
func checkOperatorAttempt(t *testing.T, f decisionFixture) {
	t.Helper()
	key := strings.Repeat("a", 64)
	expires := time.Now().Add(time.Minute).Unix()
	target := "edit_order:651"
	check := func(tool, phase string) error {
		return f.ConfirmMCPDecision(f.ctx, f.assignment.InvocationID, f.assignment.Confirmation.Digest, f.initial.Entries["kord"].Grant.CredentialID, key, "crm", tool, phase, expires, &target)
	}
	if check("edit", "consume") == nil || check("edit", "poll") == nil {
		t.Fatal("unconfirmed spend or poll")
	}
	if err := check("edit", "request"); !errors.Is(err, ErrDecisionPending) {
		t.Fatalf("request: %v", err)
	}
	pending := f.send(t, uuid.Nil, "")
	if len(pending) != 1 || !strings.HasPrefix(pending[0].Action, "Изменить заказ №651 · ") {
		t.Fatal("missing question")
	}
	target = "edit_order:652"
	if check("edit", "poll") == nil {
		t.Fatal("changed target on poll")
	}
	target = "edit_order:651"
	if !errors.Is(check("edit", "poll"), ErrDecisionPending) || check("another", "poll") == nil || check("edit", "request") == nil {
		t.Fatal("incorrect pending state")
	}
	f.send(t, pending[0].ID, "accept")
	if err := check("edit", "poll"); err != nil {
		t.Fatal(err)
	}
	target = "delete_order:651"
	if check("edit", "consume") == nil {
		t.Fatal("changed action on consume")
	}
	target = "edit_order:651"
	if check("another", "consume") == nil {
		t.Fatal("wrong tool")
	}
	if err := check("edit", "consume"); err != nil {
		t.Fatal(err)
	}
	if check("edit", "consume") == nil {
		t.Fatal("replayed answer")
	}
}

func TestCodexDecisionOperatorDeadline(t *testing.T) {
	f := decisionForAgent(t, false, "counsel")
	expires := time.Now().Unix() + 2
	query := func(ctx context.Context, phase string) error {
		return f.ConfirmMCPDecision(ctx, f.assignment.InvocationID, f.assignment.Confirmation.Digest, f.initial.Entries["kord"].Grant.CredentialID, strings.Repeat("c", 64), "crm", "edit", phase, expires, nil)
	}
	ctx, closeRequest := context.WithCancel(f.ctx)
	err := query(ctx, "request")
	closeRequest()
	if !errors.Is(err, ErrDecisionPending) {
		t.Fatal(err)
	}
	pending := f.send(t, uuid.Nil, "")
	if len(pending) != 1 || !errors.Is(query(f.ctx, "poll"), ErrDecisionPending) {
		t.Fatal("request lost on disconnect")
	}
	time.Sleep(time.Until(time.Unix(expires, 0)))
	if len(f.send(t, uuid.Nil, "")) != 0 {
		t.Fatal("expired request still visible")
	}
	if _, err := f.ConnectorDecisions(f.ctx, f.request(t, pending[0].ID, "accept")); err == nil {
		t.Fatal("late consent accepted")
	}
	for _, phase := range []string{"poll", "consume"} {
		if err := query(f.ctx, phase); err == nil || errors.Is(err, ErrDecisionPending) {
			t.Fatal("expired operation", phase)
		}
	}
}

// DecisionHTTPFixture shares the same signed assignment with the public HTTP
// handler test without exporting a production constructor.
func DecisionHTTPFixture(t *testing.T) (*Store, agentcontract.Assignment, string, func(uuid.UUID, string) agentcontract.DecisionRequest) {
	f := decisionForAgent(t, false, "counsel")
	return f.Store, f.assignment, f.initial.Entries["kord"].Grant.CredentialID, func(id uuid.UUID, answer string) agentcontract.DecisionRequest { return f.request(t, id, answer) }
}
