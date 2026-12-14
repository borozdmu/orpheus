package store

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"reflect"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
)

func TestLocalScheduleSnapshotFieldAllowlist(t *testing.T) {
	typ := reflect.TypeFor[LocalScheduleAssignmentSnapshot]()
	want := []string{"Schema", "RequestID", "Challenge", "Purpose", "InvocationID", "CredentialID", "AssignmentDigest", "Agent", "OperatorBinding", "SessionProfile", "LocalRetained", "Kind", "Delivery", "DeliveryRoute", "Policy", "ObservedAt", "ExpiresAt"}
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

func TestScheduleCredentialProofProviderVector(t *testing.T) {
	// Matches Provider’s core_credential_proof in schedule-v2-wire-vectors.json.
	const want = "2756a44c0939b59187bb6f68e021f631b2b802625c7a116b865217a8716d32f5"
	req := LocalScheduleSnapshotRequest{
		RequestID:        uuid.MustParse("00000000-0000-4000-8000-000000000001"),
		InvocationID:     uuid.MustParse("00000000-0000-4000-8000-000000000002"),
		CredentialID:     "00000000-0000-4000-8000-000000000003",
		AssignmentDigest: strings.Repeat("cd", 32),
	}
	for i := range req.Challenge {
		req.Challenge[i] = 0xab
	}
	proof := scheduleCredentialProof(req, "kordrun_"+strings.Repeat("a", 43))
	if hex.EncodeToString(proof[:]) != want {
		t.Fatal("Provider and Core proof framing disagree")
	}
}

func TestLocalScheduleRequestRedactsProof(t *testing.T) {
	req := LocalScheduleSnapshotRequest{CredentialProof: [32]byte{1, 2, 3}}
	if _, err := json.Marshal(req); err == nil {
		t.Fatal("request serialization accepted")
	}
	for _, format := range []string{"%v", "%+v", "%#v"} {
		if got := fmt.Sprintf(format, req); got != "[redacted schedule snapshot request]" {
			t.Fatal("request formatting disclosed proof")
		}
	}
}

func TestLocalSnapshotAndRouteRejectGenericJSONAndRedactLogs(t *testing.T) {
	snapshot := LocalScheduleAssignmentSnapshot{
		Delivery:      ScheduleSide{Actor: ScheduleSubject{ID: "synthetic-private-id"}},
		DeliveryRoute: ScheduleDeliveryRoute{Chat: "synthetic-private-chat", Thread: "synthetic-private-thread"},
	}
	assertRedacted := func(s string) {
		t.Helper()
		for _, v := range []string{snapshot.Delivery.Actor.ID, snapshot.DeliveryRoute.Chat, snapshot.DeliveryRoute.Thread} {
			if strings.Contains(s, v) {
				t.Fatal("local snapshot or route leaked a private field")
			}
		}
	}
	for _, value := range []any{snapshot, &snapshot, snapshot.DeliveryRoute, &snapshot.DeliveryRoute} {
		if data, err := json.Marshal(value); err == nil || len(data) != 0 {
			t.Fatal("generic serialization accepted a local snapshot or route")
		}
		for _, format := range []string{"%v", "%+v", "%#v"} {
			assertRedacted(fmt.Sprintf(format, value))
		}
		var logs bytes.Buffer
		slog.New(slog.NewJSONHandler(&logs, nil)).Info("synthetic snapshot guard", "value", value)
		assertRedacted(logs.String())
	}
}

func TestLocalSnapshotGuardIsNotAConfidentialityBoundary(t *testing.T) {
	// In-process direct access and alternate types can still reveal data.
	route := ScheduleDeliveryRoute{Chat: "synthetic-private-chat"}
	type alternate ScheduleDeliveryRoute
	if raw, err := json.Marshal(alternate(route)); err != nil || !strings.Contains(string(raw), route.Chat) {
		t.Fatal("unexpected behavior for unguarded alternate type")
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
