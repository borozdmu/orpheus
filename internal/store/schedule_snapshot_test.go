package store

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/agentcontract"
)

func TestLocalScheduleSnapshotFieldAllowlist(t *testing.T) {
	typ := reflect.TypeFor[LocalScheduleAssignmentSnapshot]()
	want := []string{"Schema", "RequestID", "Challenge", "Purpose", "InvocationID", "CredentialID", "AssignmentDigest", "Agent", "OperatorBinding", "SessionProfile", "LocalRetained", "Kind", "Delivery", "Policy", "ObservedAt", "ExpiresAt"}
	if typ.NumField() != len(want) {
		t.Fatalf("unexpected snapshot fields: %d", typ.NumField())
	}
	for i, name := range want {
		if typ.Field(i).Name != name {
			t.Fatalf("unexpected field %s", typ.Field(i).Name)
		}
	}
	if _, err := json.Marshal(LocalScheduleAssignmentSnapshot{}); err == nil {
		t.Fatal("snapshot serialization accepted")
	}
}

func TestLocalScheduleRequestRedactsBearer(t *testing.T) {
	req := LocalScheduleSnapshotRequest{Credential: "synthetic-secret"}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("request serialization accepted")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if strings.Contains(fmt.Sprintf(format, req), req.Credential) {
			t.Fatal("request formatting disclosed bearer")
		}
	}
}

func TestLocalSnapshotGuardIsNotAConfidentialityBoundary(t *testing.T) {
	snapshot := LocalScheduleAssignmentSnapshot{Delivery: ScheduleSide{Actor: ScheduleSubject{ID: "synthetic-private-id"}}}
	if _, err := json.Marshal(snapshot); err == nil {
		t.Fatal("top-level guard did not reject serialization")
	}
	if raw, err := json.Marshal(snapshot.Delivery); err != nil || !strings.Contains(string(raw), "synthetic-private-id") {
		t.Fatal("nested value is not protected by the top-level guard")
	}
	type alternate LocalScheduleAssignmentSnapshot
	if raw, err := json.Marshal(alternate(snapshot)); err != nil || !strings.Contains(string(raw), "synthetic-private-id") {
		t.Fatal("alternate type is not protected by the top-level guard")
	}
	if !strings.Contains(fmt.Sprintf("%+v", snapshot), "synthetic-private-id") {
		t.Fatal("formatted logging is not protected by the top-level guard")
	}
}

func TestLocalScheduleProjectionReaderAndBotSafety(t *testing.T) {
	author := agentcontract.Principal{Namespace: "telegram:dm", ID: "10", PrincipalID: "21"}
	bot := agentcontract.Principal{Namespace: "telegram:dm", ID: "11", PrincipalID: "22", BotID: "bot-42"}
	audience := agentcontract.Audience{Kind: "exact", Instance: "telegram", ChannelType: "telegram-private", ChannelID: "10", Complete: true}
	side, ok := scheduleProjection(author, []agentcontract.Principal{author, bot}, audience)
	if !ok || side.Readers[1].BotID == nil || *side.Readers[1].BotID != "bot-42" {
		t.Fatal("bot identity lost")
	}
	if _, ok := scheduleProjection(bot, []agentcontract.Principal{bot}, audience); ok {
		t.Fatal("bot actor accepted")
	}
	duplicate := bot
	duplicate.PrincipalID = author.PrincipalID
	if _, ok := scheduleProjection(author, []agentcontract.Principal{author, duplicate}, audience); ok {
		t.Fatal("duplicate principal accepted")
	}
	bad := bot
	bad.BotID = "bad\nvalue"
	if _, ok := scheduleProjection(author, []agentcontract.Principal{author, bad}, audience); ok {
		t.Fatal("invalid bot accepted")
	}
	if _, ok := scheduleProjection(author, []agentcontract.Principal{author}, agentcontract.Audience{}); ok {
		t.Fatal("unconfirmed audience accepted")
	}
}
