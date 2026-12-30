package agentcontract

import (
	_ "embed"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/google/uuid"
)

// MattermostReply identifies the original question. Delivery always names
// the only permitted destination. Neither one conveys permission by itself.
type MattermostReply struct {
	Mode          string `json:"mode"`
	OriginChat    string `json:"origin_chat"`
	OriginThread  string `json:"origin_thread"`
	OriginMessage string `json:"origin_message"`
}

const CounselWorkflow = "counsel-mattermost-participants"

// Bind the reviewed installation at build time in both the connector SDK
// and Core. Never select the binding from an incoming role or a fallback.
//
//go:embed counsel_reply_instance.txt
var counselReplyInstance string

var counselReplyOrigin = regexp.MustCompile(`^https://([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?[.])+[a-z]{2,63}$`).
	FindString(strings.TrimSuffix(counselReplyInstance, "\n"))

// CounselReplyNamespace pins one exact subject namespace per installation.
// The assigned workflow is still used for invocation IDs and session keys.
func CounselReplyNamespace(instance string) string {
	if counselReplyOrigin == "" {
		return "" // Malformed registration cannot authorize either role.
	}
	if instance == counselReplyOrigin {
		return "mattermost:counsel"
	}
	return "mattermost:" + CounselWorkflow
}

var replySource = regexp.MustCompile("^[0-9a-f]{32}$")
var replyRevision = regexp.MustCompile("^v1:[0-9a-f]{64}$")

// Same tuple and namespace as the Mattermost connector's Key.Invocation.
// In particular, changing the destination never creates another invocation.
func (r MattermostReply) Invocation(source string) uuid.UUID {
	b, _ := json.Marshal([]string{source, CounselWorkflow, r.OriginChat, r.OriginThread, r.OriginMessage})
	return uuid.NewSHA1(uuid.MustParse("1cd37086-3385-5b91-8925-e9f1fd9fe83d"), b)
}

func (a Assignment) validMattermostReply() bool {
	r, d, v := a.MattermostReply, a.Delivery, a.Audience
	var space, agent string
	if a.Agent != "counsel" || d.Connector != "mattermost" || !a.DeliveryJournal || a.ContinuousRun ||
		a.MattermostTeamID != "" || a.RunWindowSeconds != 0 || a.ScheduledText != nil || a.PrivateGroup != nil ||
		a.ReportJob != nil || len(a.ProviderContext) != 2 || len(a.Attachments) != 0 || strings.TrimSpace(a.Text) == "" ||
		json.Unmarshal(a.ProviderContext["agent_id"], &agent) != nil || agent != a.Agent ||
		json.Unmarshal(a.ProviderContext["policy_space_id"], &space) != nil || !plain(space) ||
		!replyRevision.MatchString(a.Confirmation.Revision) || !plain(v.Instance) || len(v.Groups) != 0 ||
		a.Author.Namespace != CounselReplyNamespace(v.Instance) || a.Author.BotID != "" || !mattermostTeamID.MatchString(a.Author.ID) ||
		len(a.Readers) != 1 || a.Readers[0] != a.Author || !replySource.MatchString(d.Source) ||
		!mattermostTeamID.MatchString(r.OriginChat) || !mattermostTeamID.MatchString(r.OriginThread) ||
		!mattermostTeamID.MatchString(r.OriginMessage) || d.Message != r.OriginMessage || r.Invocation(d.Source) != a.InvocationID {
		return false
	}
	switch r.Mode {
	case "public_text":
		// Never set Complete on an unresolved roster. Ordinary Audience.Validate
		// must continue to reject this projection, including on other services.
		return !v.Complete && v.Kind == "public_text" && (v.ChannelType == "P" || v.ChannelType == "G" || v.ChannelType == "O") &&
			d.Chat == r.OriginChat && d.Thread == r.OriginThread
	case "author_dm":
		return v.Validate() == nil && v.ChannelType == "D" && d.Thread == "" && d.Chat != r.OriginChat && mattermostTeamID.MatchString(d.Chat)
	}
	return false
}
