package agentcontract

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"unicode/utf8"

	"github.com/google/uuid"
)

const ScheduledFullTextSchema = "schedule-full-text.v1"
const MaxScheduledBriefBytes = 1 << 20
const MaxScheduledPrefixBytes = 16 << 10
const MaxScheduledEnvelopeBytes = 16 << 20

// ScheduledText is signed with all rendered text, and does not confer authority.
// Core admits it only under an independently authenticated purpose request.
type ScheduledText struct {
	Schema       string `json:"schema"`
	WorkspaceID  string `json:"workspace_id"`
	ScheduleID   string `json:"schedule_id"`
	OccurrenceID string `json:"occurrence_id"`
	PrefixBytes  int    `json:"prefix_bytes"`
	BriefSHA256  string `json:"brief_sha256"`
}

func scheduledUUID(value string) bool {
	id, err := uuid.Parse(value)
	return err == nil && id != uuid.Nil && id.String() == value
}

func (a Assignment) validAssignmentText() bool {
	m := a.ScheduledText
	if m == nil {
		return len(a.Text) <= MaxScheduledBriefBytes
	}
	_, parent := a.ProviderContext["mcp_parent"]
	if a.ReportJob != nil || parent || a.Delivery.Connector != "telegram" {
		return false
	}
	if m.Schema != ScheduledFullTextSchema || !scheduledUUID(m.WorkspaceID) || !scheduledUUID(m.ScheduleID) || !scheduledUUID(m.OccurrenceID) || m.PrefixBytes < 0 || m.PrefixBytes > MaxScheduledPrefixBytes || m.PrefixBytes > len(a.Text) || strings.ContainsRune(a.Text, 0) {
		return false
	}
	prefix, brief := a.Text[:m.PrefixBytes], a.Text[m.PrefixBytes:]
	if len(brief) == 0 || len(brief) > MaxScheduledBriefBytes || !utf8.ValidString(prefix) || !utf8.ValidString(brief) || strings.TrimSpace(brief) == "" {
		return false
	}
	digest := sha256.Sum256([]byte(brief))
	return hex.EncodeToString(digest[:]) == m.BriefSHA256
}
