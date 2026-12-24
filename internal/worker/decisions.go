package worker

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/harness/codex"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// A driver can serve several runs in the same conversation. Resolve the
// current turn from persistent state, never from the run that started it.
func (e *Executor) decisionContext(ctx context.Context, record *store.SessionRecord, run *store.RunRecord) context.Context {
	for _, service := range record.Configuration.Public.Sandbox.Services {
		if service.Code != "kord" {
			continue
		}
		state, err := e.Store.ServiceCredentials(ctx, record.ID, run.ID)
		if err != nil || state.Context.Assignment == nil || state.Entries["kord"].Config.Protocol != agentcontract.Version {
			return ctx
		}
		a, err := agentcontract.Decode(*state.Context.Assignment)
		if err == nil && a.CorporateMessenger() {
			return codex.WithDecisionHandler(ctx, e.decideOperation)
		}
	}
	return ctx
}

func currentDecisionTurn(ctx context.Context, s *store.Store, sid uuid.UUID, req codex.ServerRequest) (*store.RunRecord, bool) {
	run, err := store.ActiveRun(ctx, s.Pool, sid)
	if err != nil || run == nil || run.Status != session.Running || run.CancelRequestedAt != nil || run.AgentStatus != nil ||
		run.NativeTurnID == nil || *run.NativeTurnID != req.TurnID || run.DeadlineAt != nil && !time.Now().Before(*run.DeadlineAt) {
		return nil, false
	}
	record, err := store.GetSession(ctx, s.Pool, sid, false)
	return run, err == nil && record.ThreadID != nil && *record.ThreadID == req.ThreadID
}

// The driver binds the exact command or patch to the native item. Do not
// copy arbitrary arguments, file paths or text into a prompt or a receipt.
func decisionAction(req codex.ServerRequest, raw json.RawMessage) (method, action string) {
	if sha256.Sum256(raw) != req.ParamsSHA256 || !jsontext.Value(raw).IsValid() {
		return "", ""
	}
	switch req.Method {
	case "item/commandExecution/requestApproval":
		return "command", "execute"
	case "item/fileChange/requestApproval":
		var p struct {
			Changes []struct {
				Kind struct {
					Type string  `json:"type"`
					Move *string `json:"move_path"`
				} `json:"kind"`
			} `json:"changes"`
		}
		if jsonv2.Unmarshal(raw, &p) != nil || len(p.Changes) == 0 {
			return "", ""
		}
		kinds := make([]string, 0, len(p.Changes))
		for _, change := range p.Changes {
			kind := change.Kind.Type
			if kind != "add" && kind != "update" && kind != "delete" {
				return "", ""
			}
			if change.Kind.Move != nil {
				kind += "+move"
			}
			kinds = append(kinds, kind)
		}
		return "file", strings.Join(kinds, ",")
	}
	return "", ""
}

func (e *Executor) decideOperation(ctx context.Context, req codex.ServerRequest, raw json.RawMessage) (codex.UserReply, bool) {
	var empty codex.UserReply
	method, action := decisionAction(req, raw)
	if method == "" || ctx.Err() != nil {
		return empty, false
	}
	run, ok := currentDecisionTurn(ctx, e.Store, e.ID, req)
	if !ok {
		return empty, false
	}
	state, err := e.Store.ServiceCredentials(ctx, e.ID, run.ID)
	entry, present := state.Entries["kord"]
	if err != nil || !present || entry.Config.Protocol != agentcontract.Version || state.Context.Assignment == nil || entry.Grant.ScopeKey == "" || state.Expired(time.Now()) {
		return empty, false
	}
	a, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil || !a.CorporateMessenger() {
		return empty, false
	}
	material, err := json.Marshal(req)
	if err != nil {
		return empty, false
	}
	digest := sha256.Sum256(material)
	key := hex.EncodeToString(digest[:])
	// Only the issuer can supply a disclosure-safe description of a matched
	// operation. A generic allow or a different description cannot be used.
	describe := func(ctx context.Context) string {
		fresh, err := e.Store.ServiceCredentials(ctx, e.ID, run.ID)
		if err != nil || fresh.Context.InvocationID != state.Context.InvocationID ||
			e.Store.VerifyWorkerRetainedSchedule(ctx, e.ID, run.ID, fresh) != nil ||
			e.Store.CredentialClient.ConfirmLease(ctx, entry.Config, "kord", fresh.Context, fresh.RetainedForService("kord"), fresh.ScheduleProof) != nil {
			return ""
		}
		return e.Store.CredentialClient.CheckCodexOperation(ctx, fresh, method, key, action)
	}
	prompt := describe(ctx)
	if prompt == "" {
		return empty, false
	}
	verify := func(ctx context.Context) bool { return describe(ctx) == prompt }
	choice, err := e.Store.AwaitDecision(ctx, e.ID, run.ID, store.DecisionTurn{Thread: req.ThreadID, Turn: req.TurnID}, key, prompt, state, verify)
	if err != nil || ctx.Err() != nil {
		return empty, false
	}
	return codex.UserReply{RunID: run.ID, ScopeKey: entry.Grant.ScopeKey, Request: req, Decision: choice}, true
}
