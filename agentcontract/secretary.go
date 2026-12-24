package agentcontract

import (
	"encoding/json"
	"regexp"
	"strconv"
)

var secretaryInstallation = regexp.MustCompile("^[a-f0-9]{32}$")

func (a Assignment) validSecretaryDialog() bool {
	r := a.Delivery
	ns := "secretary:" + r.Source
	var agent, question string
	positive := func(s string) bool {
		value, err := strconv.ParseInt(s, 10, 64)
		return err == nil && value > 0 && strconv.FormatInt(value, 10) == s
	}
	return r.Connector == "secretary" && a.Agent == "devkord" && secretaryInstallation.MatchString(r.Source) &&
		r.Thread == "" && canonicalID(r.Chat) && canonicalID(r.Message) &&
		a.Audience.Kind == "exact" && a.Audience.ChannelType == "secretary-private" &&
		a.Audience.Instance == ns && a.Author.Namespace == ns && a.Author.BotID == "" &&
		positive(a.Author.ID) && positive(a.Author.PrincipalID) &&
		len(a.Readers) == 1 && a.Readers[0] == a.Author && a.PrivateGroup == nil &&
		len(a.Attachments) == 0 && a.ReportJob == nil && len(a.ProviderContext) == 2 &&
		json.Unmarshal(a.ProviderContext["agent_id"], &agent) == nil && agent == a.Agent &&
		json.Unmarshal(a.ProviderContext["secretary_question"], &question) == nil && question == r.Message
}
