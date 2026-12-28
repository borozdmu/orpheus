package servicecredentials

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

// PublishedDraft is an ephemeral, data-only reply from the configured
// Mattermost receiver. It must not be stored in a grant, message or run env.
type PublishedDraft struct {
	Continuation json.RawMessage `json:"continuation,omitempty"`
	Session      uuid.UUID       `json:"session"`
	Run          uuid.UUID       `json:"run"`
	Invocation   uuid.UUID       `json:"invocation"`
	Assignment   string          `json:"assignment"`
	Name         string          `json:"name"`
	SHA256       string          `json:"sha256"`
	Size         int             `json:"size"`
	Data         []byte          `json:"data"`
}

// Only the first run in a replacement session can be a consumer. The
// receiver locates the unique original and independently checks the live
// roster. Provider checks the source under this invocation at both edges.
func (c Client) PublishedDraft(ctx context.Context, state State, sid, rid uuid.UUID, current func() bool) *PublishedDraft {
	entry, ok := state.Entries["kord"]
	access := state.Context
	if !ok || !entry.Grant.ContinuousRun || !state.RetainedAssignment || state.ScheduleProof != nil || access.Assignment == nil ||
		entry.Config.Protocol != agentcontract.Version || entry.Config.Validate() != nil || sid == uuid.Nil || rid == uuid.Nil {
		return nil
	}
	a, err := agentcontract.Decode(*access.Assignment)
	if err != nil || a.Agent != "devkord" || !a.ContinuousRun || a.ScheduledText != nil || a.ReportJob != nil ||
		a.Delivery.Connector != "mattermost" || a.Audience.ChannelType != "P" || a.Audience.Kind != "exact" || a.Audience.ChannelID != a.Delivery.Chat ||
		a.InvocationID != access.InvocationID || a.Author.ID != access.Subject.ID || a.Author.Namespace != access.Subject.Namespace {
		return nil
	}
	cfg := entry.Config
	secret := c.connectorKey(cfg, a.Delivery)
	if len(secret) < 32 || a.Verify(secret, time.Now()) != nil {
		return nil
	}
	endpoint := cfg.AudienceEndpoint
	if len(cfg.AudienceConnectors) > 0 {
		endpoint = cfg.AudienceConnectors[a.Delivery.Connector+"/"+a.Delivery.Source].Endpoint
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	allowed := func() bool {
		if ctx.Err() != nil || !current() || !time.Now().Before(entry.Grant.ExpiresAt) {
			return false
		}
		yes, err := c.checkAssignment(ctx, entry, uuid.New(), a.InvocationID, a.Confirmation.Digest, map[string]string{"kind": "mattermost_draft_read"},
			session.Problem(403, "source_read_unconfirmed", "Source access could not be confirmed."), nil)
		return err == nil && yes && ctx.Err() == nil && time.Now().Before(entry.Grant.ExpiresAt) && current()
	}
	req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(*access.Assignment))
	if err != nil || !allowed() {
		return nil
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+secret)
	req.Header.Set("X-Orpheus-Witness", "published-draft.v1")
	req.Header.Set("X-Orpheus-Continuation", "thread.v1")
	req.Header.Set("X-Orpheus-Session", sid.String())
	req.Header.Set("X-Orpheus-Run", rid.String())
	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if c.HTTP != nil {
		client.Transport = c.HTTP.Transport
	} else {
		tr := http.DefaultTransport.(*http.Transport).Clone()
		tr.Proxy = nil
		defer tr.CloseIdleConnections()
		client.Transport = tr
	}
	res, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK || res.Header.Get("Content-Type") != "application/json" {
		return nil
	}
	var d PublishedDraft
	decoder := json.NewDecoder(io.LimitReader(res.Body, 18<<20))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&d) != nil || decoder.Decode(new(any)) != io.EOF || d.Session != sid || d.Run != rid || d.Invocation != a.InvocationID ||
		d.Assignment != a.Confirmation.Digest {
		return nil
	}
	if len(d.Continuation) > 0 {
		var selection struct{ Channel, Root, Current, Author string }
		if len(d.Continuation) > 4<<20 || json.Unmarshal(d.Continuation, &selection) != nil ||
			selection.Channel != a.Delivery.Chat || selection.Root != a.Delivery.Thread || selection.Current != a.Delivery.Message || selection.Author != a.Author.ID {
			return nil
		}
	}
	if d.Name != "" || d.Size != 0 || d.SHA256 != "" || d.Data != nil {
		if d.Name == "" || d.Size < 1 || d.Size > 10<<20 || d.Size != len(d.Data) || fmt.Sprintf("%x", sha256.Sum256(d.Data)) != d.SHA256 {
			return nil
		}
	} else if len(d.Continuation) == 0 {
		return nil
	}
	if !allowed() ||
		c.Confirm(ctx, cfg, "kord", access) != nil || ctx.Err() != nil || !time.Now().Before(entry.Grant.ExpiresAt) || !current() {
		return nil
	}
	return &d
}
