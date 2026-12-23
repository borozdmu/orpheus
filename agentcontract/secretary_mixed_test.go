package agentcontract

import (
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSecretaryRejectMixedRoute(t *testing.T) {
	key := strings.Repeat("k", 32)
	author := Principal{Namespace: "telegram:test", ID: "1", PrincipalID: "42"}
	extra := Principal{Namespace: "secretary:" + strings.Repeat("e", 32), ID: "17", PrincipalID: "5"}
	a := Assignment{Schema: Version, InvocationID: uuid.New(), Agent: "mark", Author: author, Readers: []Principal{author, extra}, Text: "fixture", Delivery: Route{Connector: "telegram", Source: "test", Chat: "-1001", Message: "1"}, Audience: Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-1001", ChannelType: "telegram-managed", Complete: true}, Confirmation: Confirmation{ObservedAt: time.Now().UTC()}}
	if a.Seal(key) == nil && a.Verify(key, time.Now()) == nil {
		t.Fatal("mixed reader accepted by Go")
	}
}
