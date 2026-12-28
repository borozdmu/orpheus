package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

const decisionSlot = "codex_decision"

func decisionDenied() error {
	return session.Problem(403, "decision_unconfirmed", "The operation or its original assignment could not be confirmed.")
}

func decisionConflict() error {
	return session.Problem(409, "decision_conflict", "This operation is no longer available or another decision is pending.")
}

// Bind the journal to the sealed authority without copying tokens or assignment
// text into it. Only a renewal's moving timestamps may differ.
func decisionBinding(state servicecredentials.State) (string, error) {
	state.Entries = maps.Clone(state.Entries)
	for code, entry := range state.Entries {
		entry.Grant.ExpiresAt = time.Time{}
		if entry.Grant.ContinuousRun {
			entry.Grant.RunExpiresAt = time.Time{}
		}
		state.Entries[code] = entry
	}
	raw, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// Lock the session first, then the unrevoked credential row. Never call
// Provider under either lock.
func (s *Store) decisionState(ctx context.Context, tx pgx.Tx, sid, rid, invocation uuid.UUID) (servicecredentials.State, error) {
	row, err := db.New(tx).LockScheduleInvocationRun(ctx, invocation)
	if err != nil || row.SessionID != sid || row.ID != rid || row.CancelRequestedAt != nil ||
		(row.Status != session.Starting && row.Status != session.Running) {
		return servicecredentials.State{}, decisionDenied()
	}
	state, err := s.credentials(ctx, tx, sid, rid)
	entry, ok := state.Entries["kord"]
	if err != nil || !ok || state.Context.InvocationID != invocation || state.Context.Assignment == nil ||
		entry.Config.Protocol != agentcontract.Version || entry.Grant.CredentialID == "" || entry.Grant.AccessToken == "" ||
		entry.Grant.ScopeKey == "" || state.Expired(time.Now()) {
		return servicecredentials.State{}, decisionDenied()
	}
	return state, nil
}

// One reusable slot per run points at one immutable request identity. A receipt
// per full request survives every subsequent use of the slot.
type DecisionTurn struct {
	Thread string `json:"thread"`
	Turn   string `json:"turn"`
}

// The run ID survives a model fallback. Re-check the exact turn under the
// session lock, including after the last remote authorization.
func (d DecisionTurn) active(ctx context.Context, tx pgx.Tx, record *SessionRecord, rid uuid.UUID) bool {
	if d.Thread == "" || d.Turn == "" || record.ThreadID == nil || *record.ThreadID != d.Thread {
		return false
	}
	run, err := GetRun(ctx, tx, record.ID, rid)
	return err == nil && run.NativeTurnID != nil && *run.NativeTurnID == d.Turn && run.Status == session.Running &&
		run.AgentStatus == nil && run.CancelRequestedAt == nil && (run.DeadlineAt == nil || time.Now().Before(*run.DeadlineAt))
}

type codexQuestion struct {
	Operation string       `json:"operation,omitempty"`
	Expires   int64        `json:"expires,omitempty"`
	Step      DecisionTurn `json:"step"`
	ID        uuid.UUID    `json:"id"`
	Action    string       `json:"action"`
	Binding   string       `json:"binding"`
	Decision  string       `json:"decision,omitempty"`
}

func currentDecision(ctx context.Context, tx pgx.Tx, sid, rid uuid.UUID) (Operation, codexQuestion, error) {
	op, err := db.New(tx).FindOperation(ctx, db.FindOperationParams{SessionID: sid, RunID: &rid, Kind: decisionSlot})
	var question codexQuestion
	if errors.Is(err, pgx.ErrNoRows) {
		return Operation{}, question, nil
	}
	if err != nil {
		return op, question, err
	}
	if op.Status != "pending" && op.Status != "confirmed" && op.Status != "failed" {
		return op, question, decisionDenied()
	}
	if op.Status == "pending" {
		if json.Unmarshal(op.Result, &question) != nil || question.ID == uuid.Nil || question.Action == "" || question.Binding == "" {
			return op, question, decisionDenied()
		}
		if question.Operation != "" && time.Now().Unix() >= question.Expires {
			if err := finishDecision(ctx, tx, op, question, decisionSlot+":"+question.Operation, "failed"); err != nil {
				return op, question, err
			}
			op.Status = "failed"
			return op, codexQuestion{}, nil
		}
	}
	return op, question, nil
}

func saveDecision(ctx context.Context, tx pgx.Tx, op Operation, question codexQuestion) error {
	raw, err := json.Marshal(question)
	if err != nil {
		return err
	}
	op.Result = raw
	return SaveOperation(ctx, tx, &op)
}

// ConnectorDecisions records a human reply. It never issues or spends a grant.
func (s *Store) ConnectorDecisions(ctx context.Context, r agentcontract.DecisionRequest) (agentcontract.DecisionResponse, error) {
	var empty agentcontract.DecisionResponse
	row, err := db.New(s.Pool).InvocationRun(ctx, r.InvocationID)
	if err != nil {
		return empty, decisionDenied()
	}
	out := agentcontract.DecisionResponse{RequestID: r.RequestID, InvocationID: r.InvocationID, Requests: []agentcontract.PendingDecision{}}
	err = s.Mutate(ctx, row.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
		state, err := s.decisionState(ctx, tx, row.SessionID, row.ID, r.InvocationID)
		if err != nil {
			return err
		}
		if !s.CredentialClient.VerifyDecision(state.Entries["kord"], state.Context, r) {
			return decisionDenied()
		}
		slot, q, err := currentDecision(ctx, tx, row.SessionID, row.ID)
		if err != nil {
			return err
		}
		if q.ID != uuid.Nil {
			binding, err := decisionBinding(state)
			if err != nil || binding != q.Binding || !q.Step.active(ctx, tx, record, row.ID) {
				return decisionDenied()
			}
		}
		if r.QuestionID == uuid.Nil {
			if q.ID != uuid.Nil && q.Decision == "" {
				out.Requests = append(out.Requests, agentcontract.PendingDecision{ID: q.ID, Action: q.Action})
			}
			return nil
		}
		if q.ID != r.QuestionID || q.Decision != "" {
			return decisionConflict()
		}
		q.Decision = r.Decision
		return saveDecision(ctx, tx, slot, q)
	})
	if err != nil {
		return empty, err
	}
	return out, nil
}

func reserveDecision(ctx context.Context, tx pgx.Tx, sid, rid uuid.UUID, slot Operation, kind string, q codexQuestion) error {
	queries := db.New(tx)
	_, err := queries.FindOperation(ctx, db.FindOperationParams{SessionID: sid, RunID: &rid, Kind: kind})
	if err == nil {
		return decisionConflict()
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	params := db.CreateOperationParams{ID: q.ID, SessionID: sid, RunID: &rid, Kind: kind, Parameters: []byte("{}")}
	if _, err = queries.CreateOperation(ctx, params); err != nil {
		return err
	}
	if slot.ID == uuid.Nil {
		params.ID, params.Kind = uuid.New(), decisionSlot
		slot, err = queries.CreateOperation(ctx, params)
		if err != nil {
			return err
		}
	}
	slot.Status = "pending"
	return saveDecision(ctx, tx, slot, q)
}

func finishDecision(ctx context.Context, tx pgx.Tx, slot Operation, q codexQuestion, kind, status string) error {
	receipt, err := db.New(tx).GetSessionOperation(ctx, db.GetSessionOperationParams{SessionID: slot.SessionID, ID: q.ID})
	if err != nil {
		return err
	}
	if receipt.Status != "pending" || receipt.RunID == nil || *receipt.RunID != *slot.RunID || receipt.Kind != kind {
		return decisionConflict()
	}
	receipt.Status = status
	if err = saveDecision(ctx, tx, receipt, q); err != nil {
		return err
	}
	slot.Status, slot.Result = status, nil
	return SaveOperation(ctx, tx, &slot)
}

// AwaitDecision reserves the exact request once. An answer is not returned
// until its receipt and the release of the slot commit together.
func (s *Store) AwaitDecision(ctx context.Context, sid, rid uuid.UUID, step DecisionTurn, key, action string, initial servicecredentials.State, verify func(context.Context) bool) (string, error) {
	if !deliveryKey.MatchString(key) || !utf8.ValidString(action) || strings.TrimSpace(action) == "" || strings.ContainsRune(action, 0) || verify == nil {
		return "", decisionDenied()
	}
	binding, err := decisionBinding(initial)
	if err != nil {
		return "", err
	}
	question := codexQuestion{Step: step, ID: uuid.New(), Action: action, Binding: binding}
	kind := decisionSlot + ":" + key
	registered, verified := false, false
	defer func() {
		if !registered {
			return
		}
		// A cancelled waiter may only retire its own question. Never free
		// another waiter's slot or make this request reusable.
		cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), s.Settings.DatabasePingTimeout)
		defer cancel()
		_ = s.Mutate(cleanup, sid, false, func(tx pgx.Tx, _ *SessionRecord) error {
			slot, q, err := currentDecision(cleanup, tx, sid, rid)
			if err != nil || q.ID != question.ID {
				return err
			}
			return finishDecision(cleanup, tx, slot, q, kind, "failed")
		})
	}()
	for {
		var answer string
		err = s.Mutate(ctx, sid, false, func(tx pgx.Tx, record *SessionRecord) error {
			if !step.active(ctx, tx, record, rid) {
				return decisionDenied()
			}
			state, err := s.decisionState(ctx, tx, sid, rid, initial.Context.InvocationID)
			if err != nil {
				return err
			}
			fresh, err := decisionBinding(state)
			if err != nil || fresh != binding {
				return decisionDenied()
			}
			slot, q, err := currentDecision(ctx, tx, sid, rid)
			if err != nil {
				return err
			}
			if !registered {
				if q.ID != uuid.Nil {
					return decisionConflict()
				}
				return reserveDecision(ctx, tx, sid, rid, slot, kind, question)
			}
			if q.ID != question.ID || q.Step != step || q.Binding != binding || q.Action != action {
				return decisionConflict()
			}
			answer = q.Decision
			switch answer {
			case "":
				return nil
			case "accept":
				if !verified {
					return nil
				}
			case "decline":
			default:
				return decisionDenied()
			}
			return finishDecision(ctx, tx, slot, q, kind, "confirmed")
		})
		if err != nil {
			return "", err
		}
		registered = true
		if answer == "accept" && !verified {
			allowed := verify(ctx)
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if !allowed {
				return "", decisionDenied()
			}
			verified = true
			continue
		}
		if answer != "" {
			registered = false
			if err := ctx.Err(); err != nil {
				return "", err
			}
			return answer, nil
		}
		select {
		case <-ctx.Done():
			return "", ctx.Err()
		case <-time.After(s.Settings.WorkerPoll):
		}
	}
}

var ErrDecisionPending = errors.New("author decision pending")

var writeTarget = regexp.MustCompile(`^(edit|delete)_(order|customer|task|ticket|issue):([1-9][0-9]{0,18})$`)

// Only display a known action and a numeric ID. Never interpolate operation
// arguments or a client-provided label. The full operation remains bound below.
func decisionAction(source, tool, operation string, target *string) (string, error) {
	detail := source + " · " + tool + " · " + operation[:16]
	if target == nil {
		return "Запись через " + detail, nil
	}
	parts := writeTarget.FindStringSubmatch(*target)
	if parts == nil {
		return "", decisionDenied()
	}
	verb := "Изменить"
	if parts[1] == "delete" {
		verb = "Удалить"
	}
	object := map[string]string{"order": "заказ", "customer": "клиента", "task": "задачу", "issue": "задачу", "ticket": "обращение"}[parts[2]]
	return verb + " " + object + " №" + parts[3] + " · " + detail, nil
}

// ConfirmMCPDecision links the operator's immutable attempt to one active
// author decision. The request never carries the source arguments or token.
func (s *Store) ConfirmMCPDecision(ctx context.Context, invocation uuid.UUID, digest, credential, operation, source, tool, phase string, expires int64, target *string) error {
	if !deliveryKey.MatchString(operation) || !deliveryKey.MatchString(digest) || credential == "" || source == "" || tool == "" {
		return decisionDenied()
	}
	row, err := db.New(s.Pool).InvocationRun(ctx, invocation)
	if err != nil {
		return decisionDenied()
	}
	original, err := s.ServiceCredentials(ctx, row.SessionID, row.ID)
	if err != nil || original.Context.InvocationID != invocation || original.Context.Assignment == nil ||
		original.Entries["kord"].Grant.CredentialID != credential {
		return decisionDenied()
	}
	assignment, err := agentcontract.DecodeForAction(*original.Context.Assignment)
	if err != nil || assignment.Confirmation.Digest != digest || !assignment.CorporateMessenger() || assignment.InvocationID != invocation {
		return decisionDenied()
	}
	// The digest identifies the assignment in either mode, but only retained
	// jobs can use the stored witness instead of a current audience check.
	var retainedDigest *string
	if original.RetainedAssignment {
		retainedDigest = &digest
	}
	verify := func(check context.Context) bool {
		return s.ConfirmInvocation(check, invocation, retainedDigest, &row.SessionID, &row.ID) == nil
	}
	if !verify(ctx) {
		return decisionDenied()
	}
	action, err := decisionAction(source, tool, operation, target)
	if err != nil {
		return err
	}
	pending, declined := false, false
	var step DecisionTurn
	err = s.Mutate(ctx, row.SessionID, false, func(tx pgx.Tx, record *SessionRecord) error {
		state, e := s.decisionState(ctx, tx, row.SessionID, row.ID, invocation)
		if e != nil || state.Entries["kord"].Grant.CredentialID != credential || record.ThreadID == nil {
			return decisionDenied()
		}
		if !sameAuthorityState(original, state) {
			return decisionDenied()
		}
		run, e := GetRun(ctx, tx, row.SessionID, row.ID)
		if e != nil || run.NativeTurnID == nil {
			return decisionDenied()
		}
		step = DecisionTurn{Thread: *record.ThreadID, Turn: *run.NativeTurnID}
		if !step.active(ctx, tx, record, row.ID) {
			return decisionDenied()
		}
		if expires <= time.Now().Unix() {
			return decisionDenied()
		}
		switch phase {
		case "request", "poll":
			slot, q, e := currentDecision(ctx, tx, row.SessionID, row.ID)
			if e != nil {
				return e
			}
			binding, e := decisionBinding(state)
			if e != nil {
				return e
			}
			kind := decisionSlot + ":" + operation
			if phase == "request" {
				if q.ID != uuid.Nil {
					return decisionConflict()
				}
				pending = true
				return reserveDecision(ctx, tx, row.SessionID, row.ID, slot, kind, codexQuestion{ID: uuid.New(), Step: step, Action: action, Binding: binding, Operation: operation, Expires: expires})
			}
			if q.ID == uuid.Nil || q.Step != step || q.Action != action || q.Binding != binding || q.Operation != operation || q.Expires != expires {
				return decisionDenied()
			}
			switch q.Decision {
			case "":
				pending = true
				return nil
			case "accept", "decline":
				declined = q.Decision == "decline"
				return finishDecision(ctx, tx, slot, q, kind, "confirmed")
			default:
				return decisionDenied()
			}
		case "consume":
		default:
			return decisionDenied()
		}
		receipt, e := db.New(tx).FindOperation(ctx, db.FindOperationParams{SessionID: row.SessionID, RunID: &row.ID, Kind: decisionSlot + ":" + operation})
		if e != nil || receipt.Status != "confirmed" || receipt.AttemptedAt != nil {
			return decisionDenied()
		}
		var q codexQuestion
		binding, e := decisionBinding(state)
		if e != nil || json.Unmarshal(receipt.Result, &q) != nil || q.ID != receipt.ID || q.Operation != operation || q.Expires != expires || q.Decision != "accept" || q.Action != action || q.Step != step || q.Binding != binding {
			return decisionDenied()
		}
		now := time.Now()
		receipt.AttemptedAt = &now
		return SaveOperation(ctx, tx, &receipt)
	})
	if err != nil {
		return err
	}
	if pending {
		return ErrDecisionPending
	}
	if declined {
		return decisionDenied()
	}
	return nil
}
