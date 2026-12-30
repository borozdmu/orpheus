package agentbox

import (
	"context"
	"slices"
	"time"

	sdk "github.com/abox-dev/sdk/packages/go-sdk"
	"github.com/orpheus-agents/orpheus/internal/harness"
)

// Only the isolation custodian uses this read-only control-plane observation.
// The exact immutable template and egress policy must already have been
// audited for this purpose. Labels alone never certify the template contents.
func (p *Platform) ReplyEnvironment(ctx context.Context, id, session, operation, template string, targets []string, created time.Time, until int64) bool {
	if len(p.owner) > 0 || id == "" || operation == "" || session == "" || template == "" || len(targets) == 0 {
		return false
	}
	labels := map[string]string{"orpheus_session_id": session, "orpheus_operation_id": operation}
	ids, err := p.Find(ctx, labels)
	if err != nil || len(ids) != 1 || ids[0] != id {
		return false
	}
	info, err := p.client.Sandboxes.Info(ctx, id)
	return err == nil && p.matches(id, info, labels) && replyEnvironment(info, template, targets, created, until)
}
func replyEnvironment(s *sdk.SandboxInfo, template string, targets []string, created time.Time, until int64) bool {
	if s == nil || s.State != sdk.SandboxRunning || template == "" || s.TemplateID != template ||
		s.StartedAt.Before(created.Truncate(time.Millisecond)) || s.StartedAt.After(time.Now()) ||
		s.EndAt.Unix() < until || s.AllowInternetAccess == nil || *s.AllowInternetAccess ||
		s.Network == nil || s.Network.AllowPublicTraffic == nil || *s.Network.AllowPublicTraffic ||
		s.Network.Rules != nil || s.Network.MaskRequestHost != nil {
		return false
	}
	return len(targets) > 0 && s.Network.AllowOut != nil && slices.Equal(*s.Network.AllowOut, targets)
}

// This method is selected only for an already authenticated Counsel assignment.
func (p *Platform) CreateReply(ctx context.Context, template string, timeout time.Duration, metadata map[string]string, targets []string) (harness.Sandbox, error) {
	if len(p.owner) > 0 || len(targets) == 0 || len(targets) > 2 {
		return nil, harness.ErrRejected
	}
	return p.create(ctx, &sdk.CreateSandboxOptions{Template: template, Timeout: timeout, Metadata: metadata, AutoPause: new(true), AutoPauseMemory: new(true), AutoResume: new(false), Secure: new(true), AllowInternetAccess: new(false), Network: &sdk.SandboxNetworkConfig{AllowPublicTraffic: new(false), AllowOut: &targets}})
}
