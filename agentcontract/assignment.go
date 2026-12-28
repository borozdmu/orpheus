// Package agentcontract defines the transport-independent corporate assignment.
// It contains identity evidence and delivery routing, never service permissions.
package agentcontract

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

const Version = "corporate-assignment.v1"

type Principal struct {
	BotID       string `json:"bot_id,omitzero"`
	Namespace   string `json:"namespace"`
	ID          string `json:"id"`
	PrincipalID string `json:"principal_id"`
}
type Attachment struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}
type Route struct {
	Connector string `json:"connector"`
	Source    string `json:"source"`
	Chat      string `json:"chat"`
	Thread    string `json:"thread"`
	Message   string `json:"message"`
}
type Confirmation struct {
	Epoch      int64     `json:"epoch"`
	Revision   string    `json:"revision"`
	ObservedAt time.Time `json:"observed_at"`
	Digest     string    `json:"digest"`
	Receipt    string    `json:"receipt"`
}

// PrivateGroup binds an authenticated private request to the group whose data
// policy applies. The delivery route and its readers still describe the requester.
type PrivateGroup struct {
	Author   Principal   `json:"author"`
	UpdateID int64       `json:"update_id"`
	Audience Audience    `json:"audience"`
	Readers  []Principal `json:"readers"`
}

// MaxRunWindowSeconds bounds one signed invocation, not the age of a new request.
const MaxRunWindowSeconds = 7200

// SupportsRunWindow keeps the capability limited to the supported role.
func SupportsRunWindow(agent string, seconds int) bool {
	return agent == "mark" && seconds > 1200 && seconds <= MaxRunWindowSeconds
}

type Assignment struct {
	MattermostReply  *MattermostReply           `json:"mattermost_reply,omitzero"`
	ScheduledText    *ScheduledText             `json:"schedule_text,omitzero"`
	ContinuousRun    bool                       `json:"continuous_run,omitzero"`
	DeliveryJournal  bool                       `json:"delivery_journal,omitzero"`
	MattermostTeamID string                     `json:"mattermost_team_id,omitzero"`
	RunWindowSeconds int                        `json:"run_window_seconds,omitzero"`
	PrivateGroup     *PrivateGroup              `json:"private_group,omitzero"`
	Audience         Audience                   `json:"audience"`
	ProviderContext  map[string]json.RawMessage `json:"provider_context"`
	Schema           string                     `json:"schema"`
	InvocationID     uuid.UUID                  `json:"invocation_id"`
	Agent            string                     `json:"agent"`
	Author           Principal                  `json:"author"`
	Readers          []Principal                `json:"readers"`
	Text             string                     `json:"text"`
	Attachments      []Attachment               `json:"attachments"`
	Delivery         Route                      `json:"delivery"`
	Confirmation     Confirmation               `json:"confirmation"`
	ReportJob        *ReportJob                 `json:"report_job,omitzero"`
}

func plain(s string) bool {
	return s != "" && len(s) <= 256 && strings.TrimSpace(s) == s && !strings.ContainsAny(s, "\x00\r\n")
}

var mattermostTeamID = regexp.MustCompile(`^[a-z0-9]{26}$`)

// UsesDeliveryJournal selects the receipt protocol only. Verify the signed
// assignment and the connector request before recording a delivery.
func (a Assignment) UsesDeliveryJournal() bool {
	return a.ContinuousRun || a.DeliveryJournal && a.Validate() == nil
}

func (a Assignment) ordinaryMattermostDelivery() bool {
	_, parent := a.ProviderContext["mcp_parent"]
	return a.Delivery.Connector == "mattermost" && a.RunWindowSeconds == 0 &&
		a.ScheduledText == nil && a.ReportJob == nil && a.PrivateGroup == nil && !parent && a.Author.BotID == "" &&
		plain(a.Delivery.Thread) && !strings.HasPrefix(a.Delivery.Thread, "space-schedule:") &&
		!strings.HasPrefix(a.Delivery.Message, "space-occurrence:") &&
		(a.Audience.ChannelType == "P" || a.Audience.ChannelType == "D" || a.Audience.ChannelType == "G" || a.Audience.ChannelType == "O")
}

func (a Assignment) Validate() error {
	fail := errors.New("invalid corporate assignment")
	if a.MattermostReply != nil {
		if !a.validMattermostReply() {
			return fail
		}
	} else if a.DeliveryJournal && a.ContinuousRun || (a.DeliveryJournal || a.MattermostTeamID != "") && !a.ordinaryMattermostDelivery() {
		return fail
	}
	if a.MattermostTeamID != "" && (a.Audience.ChannelType != "P" || !mattermostTeamID.MatchString(a.MattermostTeamID)) {
		return fail
	}
	if a.ContinuousRun && !a.RetainedScheduleShape() || a.Audience.ChannelType == "G" && !a.ContinuousRun && !a.DeliveryJournal {
		return fail
	}
	if a.RunWindowSeconds != 0 {
		message, err := strconv.ParseInt(a.Delivery.Message, 10, 64)
		if !SupportsRunWindow(a.Agent, a.RunWindowSeconds) || !a.RetainsPermissions() || a.PrivateGroup != nil || a.Author.BotID != "" || !canonicalID(a.Delivery.Thread) || err != nil || message <= 0 || strconv.FormatInt(message, 10) != a.Delivery.Message {
			return fail
		}
	}
	if a.MattermostReply == nil && a.Audience.Validate() != nil || a.Audience.ChannelID != a.Delivery.Chat {
		return fail
	}
	if a.ReportJob != nil && (!a.ReportJob.valid(a.InvocationID) || (a.Delivery.Connector != "telegram" && a.Delivery.Connector != "mattermost")) {
		return fail
	}
	if a.Schema != Version || a.InvocationID == uuid.Nil || !plain(a.Agent) || !plain(a.Author.PrincipalID) || !plain(a.Author.ID) || !plain(a.Author.Namespace) || a.Confirmation.ObservedAt.IsZero() || len(a.Readers) == 0 || len(a.Readers) > 4096 || !a.validAssignmentText() || len(a.Attachments) > 128 {
		return fail
	}
	_, secretaryQuestion := a.ProviderContext["secretary_question"]
	for _, reader := range a.Readers {
		if strings.HasPrefix(reader.Namespace, "secretary:") && a.Delivery.Connector != "secretary" {
			return fail
		}
	}
	switch {
	case a.Delivery.Connector == "secretary" || a.Audience.ChannelType == "secretary-private" ||
		strings.HasPrefix(a.Audience.Instance, "secretary:") || strings.HasPrefix(a.Author.Namespace, "secretary:") || secretaryQuestion:
		if !a.validSecretaryDialog() {
			return fail
		}
	case a.Delivery.Connector == "skillum" || a.Audience.ChannelType == "skillum-private":
		if !a.validSkillumDialog() {
			return fail
		}
	case a.Delivery.Connector != "telegram" && a.Delivery.Connector != "mattermost":
		return fail
	}
	if !plain(a.Delivery.Source) || !plain(a.Delivery.Chat) || !plain(a.Delivery.Message) {
		return fail
	}
	if !validReaders(a.Readers, a.Author) {
		return fail
	}
	if a.PrivateGroup != nil && !a.validPrivateGroup() {
		return fail
	}
	for _, f := range a.Attachments {
		if !plain(f.ID) || len(f.Name) > 1024 {
			return fail
		}
	}
	return nil
}

func validReaders(readers []Principal, author Principal) bool {
	if len(readers) == 0 || len(readers) > 4096 {
		return false
	}
	seen := map[string]bool{}
	found := false
	for _, r := range readers {
		key := r.Namespace + ":" + r.ID
		if !plain(r.Namespace) || !plain(r.ID) || !plain(r.PrincipalID) || seen[key] {
			return false
		}
		seen[key] = true
		found = found || r == author
	}
	return found
}

func (a Assignment) validPrivateGroup() bool {
	g := a.PrivateGroup
	_, parent := a.ProviderContext["mcp_parent"]
	group, err := strconv.ParseInt(g.Audience.ChannelID, 10, 64)
	owner, errOwner := strconv.ParseInt(a.Author.ID, 10, 64)
	message, errMessage := strconv.ParseInt(a.Delivery.Message, 10, 64)
	interactive := a.ScheduledText == nil && errMessage == nil && message > 0 && strconv.FormatInt(message, 10) == a.Delivery.Message && g.UpdateID > 0 && canonicalID(a.Delivery.Thread)
	scheduled := a.ScheduledText != nil && g.UpdateID == 0 && a.InvocationID.String() == a.ScheduledText.OccurrenceID && a.Delivery.Thread == "space-schedule:"+a.ScheduledText.ScheduleID && a.Delivery.Message == "space-occurrence:"+a.ScheduledText.OccurrenceID
	return !parent && a.ReportJob == nil && len(a.Attachments) == 0 && a.Author.BotID == "" &&
		err == nil && group < 0 && strconv.FormatInt(group, 10) == g.Audience.ChannelID &&
		errOwner == nil && owner > 0 && strconv.FormatInt(owner, 10) == a.Author.ID &&
		(interactive || scheduled) && a.Delivery.Chat == a.Author.ID &&
		a.Delivery.Connector == "telegram" && a.Audience.Kind == "exact" && a.Audience.ChannelType == "telegram-private" &&
		len(a.Readers) == 1 && a.Readers[0] == a.Author && g.Audience.Validate() == nil &&
		g.Audience.Instance == a.Audience.Instance && g.Audience.Kind == "exact" && g.Audience.ChannelType == "telegram-managed" &&
		g.Author.ID == a.Author.ID && g.Author.PrincipalID == a.Author.PrincipalID && g.Author.BotID == "" &&
		validReaders(g.Readers, g.Author) && !slices.ContainsFunc(g.Readers, func(r Principal) bool { return r.Namespace != g.Author.Namespace })
}

// Digest covers the entire immutable assignment, including route, author, text,
// attachments and observation time. Receipt is a server-side witness, not a token.
func (a Assignment) Digest() string {
	a.Confirmation.Digest = ""
	a.Confirmation.Receipt = ""
	a.Readers = slices.Clone(a.Readers)
	slices.SortFunc(a.Readers, func(x, y Principal) int { return strings.Compare(x.Namespace+":"+x.ID, y.Namespace+":"+y.ID) })
	b, _ := json.Marshal(a)
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (a *Assignment) Seal(secret string) error {
	if a.Validate() != nil || len(secret) < 32 {
		return errors.New("audience witness unavailable")
	}
	a.Confirmation.Digest = a.Digest()
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(Version + ":" + a.Confirmation.Digest))
	a.Confirmation.Receipt = hex.EncodeToString(mac.Sum(nil))
	return nil
}

// Verify always uses the original freshness bound for a new admission.
func (a Assignment) Verify(secret string, now time.Time) error {
	return a.verifyWithin(secret, now, 20*time.Minute)
}

// VerifyActive is only for a stored admission. The caller must separately
// establish that the same invocation is still active and its lease is valid.
func (a Assignment) VerifyActive(secret string, now time.Time) error {
	if a.ContinuousRun {
		return a.verifyWithin(secret, now, 0)
	}
	if a.RunWindowSeconds == 0 {
		return a.Verify(secret, now)
	}
	return a.verifyWithin(secret, now, time.Duration(a.RunWindowSeconds)*time.Second)
}

func (a Assignment) verifyWithin(secret string, now time.Time, window time.Duration) error {
	copy := a
	if a.Validate() != nil || now.Before(a.Confirmation.ObservedAt) || window > 0 && now.Sub(a.Confirmation.ObservedAt) > window || copy.Seal(secret) != nil || !hmac.Equal([]byte(a.Confirmation.Digest), []byte(copy.Confirmation.Digest)) || !hmac.Equal([]byte(a.Confirmation.Receipt), []byte(copy.Confirmation.Receipt)) {
		return errors.New("audience witness rejected")
	}
	return nil
}

// DecodeForAction excludes reply-only assignments from operation approvals,
// artifact transfers and schedule authority. Callers still verify their own grants.
func DecodeForAction(raw []byte) (Assignment, error) {
	a, err := Decode(raw)
	if err != nil {
		return Assignment{}, err
	}
	if a.MattermostReply != nil {
		return Assignment{}, errors.New("reply assignment cannot authorize actions")
	}
	return a, nil
}

func Decode(raw []byte) (Assignment, error) {
	var a Assignment
	err := json.Unmarshal(raw, &a)
	if err == nil {
		err = a.Validate()
	}
	return a, err
}
