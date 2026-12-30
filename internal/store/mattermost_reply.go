package store

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

func replyDenied() error {
	return session.Problem(403, "mattermost_reply_unconfirmed", "The selected reply route could not be confirmed.")
}

func sourceKey(task agentcontract.Assignment) string {
	d := task.Delivery
	if r := task.MattermostReply; r != nil {
		d.Chat, d.Thread = r.OriginChat, r.OriginThread
	}
	return d.Source + ":channel:" + d.Chat + ":thread:" + d.Thread
}

func (a Admission) cleanReply(task agentcontract.Assignment) bool {
	c, r := a.Create, task.MattermostReply
	if c == nil || a.Key == uuid.Nil || a.SessionID != uuid.Nil || a.RunID != uuid.Nil ||
		c.AllowMultipleRuns || c.SessionRefusal != nil || a.ScheduleProof != nil || a.RetainAssignment ||
		a.FileScripts != nil || a.ModelProfile != nil || len(a.InputSubjects) != 0 ||
		c.Namespace == nil || *c.Namespace != "mattermost/"+agentcontract.CounselWorkflow ||
		c.ExternalKey == nil || *c.ExternalKey != sourceKey(task) || len(a.Messages) != 1 ||
		a.Messages[0].Text != task.Text || a.Messages[0].ExternalKey == nil ||
		*a.Messages[0].ExternalKey != "mm:v1:"+task.Delivery.Source+":"+r.OriginThread+":"+r.OriginMessage ||
		len(c.Env)+len(c.EnvFrom)+len(c.Services) != 0 || a.AccessContext.Validate() != nil ||
		!a.AccessContext.ContextObservedAt.Equal(task.Confirmation.ObservedAt) ||
		!reflect.DeepEqual(a.AccessContext.ScopeContext, task.ProviderContext) {
		return false
	}
	cfg := c.Configuration
	if cfg.Agent.Model != nil || cfg.Agent.Instructions != nil || cfg.Hooks != nil ||
		len(cfg.Sandbox.Env)+len(cfg.Sandbox.EnvFrom) != 0 || cfg.Sandbox.Template == "" || cfg.Agent.Profile == "" {
		return false
	}
	if r.Mode == "public_text" {
		return len(cfg.Sandbox.Services) == 0
	}
	return slices.Equal(cfg.Sandbox.Services, []string{"kord"})
}

// Public questions retain a signed invocation in the same encrypted run row,
// with no provider credentials, scopes, token files or projected services.
func publicReply(state servicecredentials.State) bool {
	if len(state.Entries) != 0 || state.Context.Assignment == nil || state.RetainedAssignment ||
		state.ScheduleProof != nil || state.Context.Validate() != nil {
		return false
	}
	a, err := agentcontract.Decode(*state.Context.Assignment)
	return err == nil && a.MattermostReply != nil && a.MattermostReply.Mode == "public_text"
}

func unusedInvocation(ctx context.Context, q db.DBTX, id uuid.UUID) error {
	accepted, err := db.New(q).InvocationAccepted(ctx, id)
	if err != nil {
		return err
	}
	if accepted {
		return session.Problem(409, "invocation_already_accepted", "Invocation already has an accepted run. Recover it using the original request key.")
	}
	return nil
}

// Recheck the accepted route before starting the harness, including after a
// worker restart. A public run has no grant to drive the ordinary lease check.
func (s *Store) CheckReplyStart(ctx context.Context, record SessionRecord, runID uuid.UUID, state servicecredentials.State) (*ReplyLaunch, error) {
	if state.Context.Assignment == nil {
		return nil, nil
	}
	task, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil {
		return nil, err
	}
	if task.MattermostReply == nil {
		return nil, nil
	}
	if err := s.checkReply(&task, state, record); err != nil {
		return nil, err
	}
	if record.SandboxID == nil {
		return nil, nil
	} // Provisioning only, no credential publication.
	launch, err := s.replyIsolation(record, runID, task)
	if err != nil {
		return nil, err
	}
	// The witness can arrive after the independently attested window.
	// Keep the original bound for subsequent lease checks and publication.
	if s.confirmReply(ctx, state.Context) != nil || time.Now().Unix() >= launch.Isolation.Until {
		return nil, replyDenied()
	}
	return launch, nil
}

func (s *Store) checkReply(task *agentcontract.Assignment, state servicecredentials.State, record SessionRecord) error {
	cfg := s.Profiles.Services["kord"].ProviderFor(&state.Context)
	if cfg == nil || s.CredentialClient.VerifyAssignment(*cfg, *task) != nil || state.Context.InvocationID != task.InvocationID ||
		record.Namespace == nil || *record.Namespace != "mattermost/"+agentcontract.CounselWorkflow ||
		record.ExternalKey == nil || *record.ExternalKey != sourceKey(*task) ||
		state.RetainedAssignment || state.ScheduleProof != nil || record.AllowMultipleRuns || state.Context.Assignment == nil {
		return replyDenied()
	}
	stored, err := agentcontract.Decode(*state.Context.Assignment)
	if err != nil || stored.Digest() != task.Confirmation.Digest {
		return replyDenied()
	}
	services := record.Configuration.Public.Sandbox.Services
	if task.MattermostReply.Mode == "public_text" {
		if len(services) != 0 || !publicReply(state) {
			return replyDenied()
		}
	} else if state.Context.Validate() != nil || len(services) != 1 || services[0].Code != "kord" || len(state.Entries) != 1 ||
		state.Entries["kord"].Config.Protocol != agentcontract.Version || state.Entries["kord"].Grant.ContinuousRun {
		return replyDenied()
	}
	if !s.replyProfile(*task, record.Configuration) || state.Expired(time.Now()) {
		return replyDenied()
	}
	return nil
}

func replyPart(task agentcontract.Assignment, sid, rid, mid uuid.UUID) string {
	raw, _ := json.Marshal([]any{task.Delivery.Source, agentcontract.CounselWorkflow, sid.String(), rid.String(), mid.String(), 0})
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:])
}

func (s *Store) checkReplyDelivery(ctx context.Context, q db.DBTX, record *SessionRecord, run RunRecord, task agentcontract.Assignment, u DeliveryUpdate) error {
	if *record.Namespace != "mattermost/"+agentcontract.CounselWorkflow || record.AllowMultipleRuns ||
		run.FinalMessageID == nil || *run.FinalMessageID == uuid.Nil || run.Status != session.Completed || run.CancelRequestedAt != nil ||
		run.Error != nil || run.AgentError != nil || run.StopReason != nil || u.Part != 0 || u.Parts != 1 {
		return replyDenied()
	}
	// This is the connector's original pending_post_id. Do not let a caller
	// select a second operation by varying the part number, route or final ID.
	if u.PartID != replyPart(task, record.ID, run.ID, *run.FinalMessageID) {
		return replyDenied()
	}
	if u.Action != "claim" {
		return nil
	}
	m, err := GetMessage(ctx, q, *run.FinalMessageID)
	if err != nil {
		return err
	}
	if m.ID != *run.FinalMessageID || m.RunID != run.ID || m.SessionID != record.ID || m.Role != "assistant" ||
		m.Kind == nil || *m.Kind != "answer" || m.Error != nil {
		return replyDenied()
	}
	return s.MattermostReplyPolicy(ctx, q, *record, run, task, m, u)
}
