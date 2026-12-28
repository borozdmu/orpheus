package servicecredentials

import (
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestReplyCannotRequestActions(t *testing.T) {
	raw, err := os.ReadFile("../../agentcontract/testdata/mattermost_reply.json")
	var tasks []json.RawMessage
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("reply fixtures")
	}
	for _, task := range tasks {
		a, err := agentcontract.Decode(task)
		if err != nil || a.MattermostReply == nil {
			t.Fatal("invalid reply fixture")
		}
		t.Run(a.MattermostReply.Mode, func(t *testing.T) {
			// Reject by purpose, before any key lookup or provider I/O.
			lookups := 0
			c := Client{LookupSecret: func(string) string { lookups++; return "" }}
			entry := Entry{Config: Config{Protocol: agentcontract.Version}, Grant: Grant{CredentialID: "test"}}
			access := session.AccessContext{Assignment: &task, InvocationID: a.InvocationID,
				Subject: session.AccessSubject{Namespace: a.Author.Namespace, ID: a.Author.ID}}
			if _, _, ok := c.decisionOwner(entry, access); ok || lookups != 0 {
				t.Error("operation entered ordinary approval path")
			}
			lookups = 0
			hash := strings.Repeat("a", 64)
			a.Confirmation.Digest = hash
			task, err = json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			req := SourceRead{Request: uuid.New(), Invocation: a.InvocationID, Assignment: hash,
				Job: "job", Artifact: hash, Source: "test", Revision: "r1", Purpose: "publish", Signature: hash}
			if ok, err := c.CheckSourceRead(t.Context(), entry, access, req); ok || err == nil || lookups != 0 {
				t.Error("file entered ordinary transfer path")
			}
		})
	}
}
