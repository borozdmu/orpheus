package schedulewire

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/store"
)

type goldenCase struct {
	Name   string `json:"name"`
	Accept bool   `json:"accept"`
	Raw    string `json:"raw"`
}

func golden(t *testing.T) []goldenCase {
	t.Helper()
	raw, e := os.ReadFile(filepath.Join("..", "..", "testdata", "schedule-wire", "golden.json"))
	if e != nil {
		t.Fatal(e)
	}
	var c []goldenCase
	if e = json.Unmarshal(raw, &c); e != nil {
		t.Fatal(e)
	}
	return c
}
func expectation() Expectations {
	var c [32]byte
	for i := range c {
		c[i] = 0xa1
	}
	return Expectations{RequestID: "11111111-1111-4111-8111-111111111111", Challenge: c, InvocationID: "22222222-2222-4222-8222-222222222222", CredentialID: "33333333-3333-4333-8333-333333333333", AssignmentDigest: strings.Repeat("b2", 32), Now: time.Date(2026, 12, 10, 12, 0, 30, 0, time.UTC)}
}
func TestSharedGolden(t *testing.T) {
	for _, tc := range golden(t) {
		t.Run(tc.Name, func(t *testing.T) {
			v, e := Decode([]byte(tc.Raw))
			if !tc.Accept {
				if e == nil {
					t.Fatal("accepted invalid snapshot")
				}
				return
			}
			if e != nil {
				t.Fatal(e)
			}
			expected := expectation()
			if tc.Name == "year-9999" {
				expected.Now = time.Date(9999, 12, 31, 23, 59, 58, 0, time.UTC)
			}
			if e = v.Correlate(expected); e != nil {
				t.Fatal(e)
			}
			if tc.Name == "private-group" && (v.Snapshot().Kind != "private_group" || v.Snapshot().Policy.Audience.ChannelID == v.Snapshot().Delivery.Audience.ChannelID) {
				t.Fatal("private audience collapsed")
			}
		})
	}
}
func TestCorrelateIsNotAuthentication(t *testing.T) {
	v, e := Decode([]byte(golden(t)[0].Raw))
	if e != nil {
		t.Fatal(e)
	}
	bad := expectation()
	bad.Challenge[0] ^= 1
	if v.Correlate(bad) == nil {
		t.Fatal("wrong challenge")
	}
	expired := expectation()
	expired.Now = time.Date(2026, 12, 10, 12, 1, 1, 0, time.UTC)
	if v.Correlate(expired) == nil {
		t.Fatal("expired")
	}
	if v.Correlate(expectation()) != nil || v.Correlate(expectation()) != nil {
		t.Fatal("this codec deliberately does not enforce nonce replay")
	}
}
func TestInvalidUnicodeAndBound(t *testing.T) {
	if _, e := Decode([]byte{0xff}); e == nil {
		t.Fatal("invalid UTF8")
	}
	if _, e := Decode([]byte("{" + strings.Repeat(" ", MaxBytes) + "}")); e == nil {
		t.Fatal("oversized")
	}
	raw := strings.Replace(golden(t)[0].Raw, "synthetic", `\ud800`, 1)
	if _, e := Decode([]byte(raw)); e == nil {
		t.Fatal("unpaired surrogate")
	}
}
func TestFormattingRedactsStructuredValues(t *testing.T) {
	u, err := Decode([]byte(golden(t)[0].Raw))
	if err != nil {
		t.Fatal(err)
	}
	s := u.Snapshot()
	values := []any{u, s, s.Delivery, s.Delivery.Actor, []Subject{s.Delivery.Actor}, s.Delivery.Audience, Group{Instance: "sensitive-instance", TeamID: "sensitive-team", Revision: "sensitive-revision"}, expectation()}
	for _, v := range values {
		for _, format := range []string{"%v", "%+v", "%#v"} {
			out := fmt.Sprintf(format, v)
			for _, secret := range []string{"telegram:synthetic", "sensitive-instance", "sensitive-team", "11111111-1111-4111-8111-111111111111", "b2b2b2b2"} {
				if strings.Contains(out, secret) {
					t.Fatalf("formatted value leaked identifiers")
				}
			}
		}
	}
}

func TestLocalSnapshotExplicitProjection(t *testing.T) {
	e := expectation()
	audience := agentcontract.Audience{Kind: "exact", Instance: "https://api.telegram.org", ChannelID: "123", ChannelType: "telegram-private", Complete: true}
	actor := store.ScheduleSubject{Namespace: "telegram:synthetic", ID: "123", PrincipalID: "12"}
	side := store.ScheduleSide{Actor: actor, Audience: audience, Readers: []store.ScheduleSubject{actor}}
	s := store.LocalScheduleAssignmentSnapshot{Schema: "local_schedule_snapshot.v1", Purpose: store.LocalScheduleAssignmentSnapshotPurpose, RequestID: uuid.MustParse(e.RequestID), Challenge: e.Challenge, InvocationID: uuid.MustParse(e.InvocationID), CredentialID: e.CredentialID, AssignmentDigest: e.AssignmentDigest, Agent: "mark", SessionProfile: "synthetic", LocalRetained: true, Kind: "ordinary", Delivery: side, Policy: side, ObservedAt: time.Date(2026, 12, 10, 12, 0, 0, 123456789, time.UTC), ExpiresAt: time.Date(2026, 12, 10, 12, 1, 0, 123456999, time.UTC)}
	// The original type intentionally refuses JSON. The explicit narrow projection
	// excludes all fields other than those in the offline schema.
	if _, err := json.Marshal(s); err == nil {
		t.Fatal("local snapshot guard unexpectedly removed")
	}
	wire, err := FromLocalSnapshot(s)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Encode(wire)
	if err != nil {
		t.Fatal(err)
	}
	var expected, actual any
	if err = json.Unmarshal([]byte(golden(t)[0].Raw), &expected); err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &actual); err != nil {
		t.Fatal(err)
	}
	want, _ := json.Marshal(expected)
	got, _ := json.Marshal(actual)
	if string(want) != string(got) {
		t.Fatalf("projection does not match shared fixture")
	}
}
