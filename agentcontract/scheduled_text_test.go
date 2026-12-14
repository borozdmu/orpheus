package agentcontract

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestOccurrenceWitnessPreservesFullRenderedBrief(t *testing.T) {
	secret := strings.Repeat("w", 40)
	scope := OccurrenceWitnessConfig{Source: "bot", WorkspaceID: uuid.NewString(), KeyID: "box-scheduled-witness", Key: [32]byte{9}}
	const prefix = "---\nsource: orpheus_space\nзадание: Полный отчёт\nчасовой_пояс: Europe/Moscow\n---\n\n"
	owner := Principal{Namespace: "telegram:team", ID: "100", PrincipalID: "200"}
	base := Assignment{Schema: Version, Agent: "Проект α", Author: owner, Readers: []Principal{owner}, Delivery: Route{Connector: "telegram", Source: scope.Source, Chat: "-10", Thread: uuid.NewString(), Message: "300"}, Audience: Audience{Kind: "exact", Instance: "telegram", ChannelID: "-10", ChannelType: "telegram-managed", Complete: true}}
	makeAssignment := func(brief string) Assignment {
		a := base
		a.InvocationID, a.Confirmation = uuid.New(), Confirmation{ObservedAt: time.Now().UTC()}
		hash := sha256.Sum256([]byte(brief))
		a.Text = prefix + brief
		a.ScheduledText = &ScheduledText{Schema: ScheduledFullTextSchema, WorkspaceID: scope.WorkspaceID, ScheduleID: uuid.NewString(), OccurrenceID: a.InvocationID.String(), PrefixBytes: len(prefix), BriefSHA256: hex.EncodeToString(hash[:])}
		return a
	}
	for _, tc := range []struct{ name, unit string }{{"angle bracket", "<"}, {"Greek", "α"}, {"line separator", "\u2028"}} {
		t.Run(tc.name, func(t *testing.T) {
			brief := strings.Repeat(tc.unit, MaxScheduledBriefBytes/len(tc.unit)) + strings.Repeat("A", MaxScheduledBriefBytes%len(tc.unit))
			a := makeAssignment(brief)
			if err := a.Seal(secret); err != nil {
				t.Fatal(err)
			}
			var confirmed atomic.Int32
			handler := ConnectorHandlerWithScheduledText(func() string { return secret }, nil, nil, nil,
				func(_ context.Context, p OccurrenceWitnessProof) (OccurrenceWitnessConfig, error) {
					if p.ScheduleID != a.ScheduledText.ScheduleID || p.OccurrenceID != a.ScheduledText.OccurrenceID {
						return OccurrenceWitnessConfig{}, occurrenceWitnessDenied
					}
					return scope, nil
				}, func(_ context.Context, _ OccurrenceWitnessConfig, got Assignment) error {
					confirmed.Add(1)
					if got.Text != prefix+brief || got.ScheduledText.BriefSHA256 != a.ScheduledText.BriefSHA256 {
						return occurrenceWitnessDenied
					}
					return nil
				})
			server := httptest.NewTLSServer(handler)
			defer server.Close()
			endpoint := server.URL + occurrenceWitnessPath
			if _, err := ConfirmOccurrence(t.Context(), server.Client(), endpoint, secret, a, scope); err != nil {
				t.Fatal(err)
			}
			raw, err := json.Marshal(a)
			if err != nil {
				t.Fatal(err)
			}
			r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, endpoint, bytes.NewReader(raw))
			if err != nil {
				t.Fatal(err)
			}
			r.Header.Set("Authorization", "Bearer "+secret)
			if err := SignOccurrenceWitnessRequest(r, a, scope, time.Now()); err != nil {
				t.Fatal(err)
			}
			for _, want := range []int{200, 403} {
				call := r.Clone(t.Context())
				call.Body, err = r.GetBody()
				if err != nil {
					t.Fatal(err)
				}
				response, err := server.Client().Do(call)
				if err != nil {
					t.Fatal(err)
				}
				_ = response.Body.Close()
				if response.StatusCode != want {
					t.Fatalf("occurrence witness status=%d want %d", response.StatusCode, want)
				}
			}
			if confirmed.Load() != 2 {
				t.Fatal("replay reached protected callback")
			}
		})
	}
	for _, brief := range []string{"A\x00B", strings.Repeat("x", MaxScheduledBriefBytes+1)} {
		a := makeAssignment(brief)
		if err := a.Seal(secret); err == nil {
			t.Fatal("invalid full text was signed")
		}
	}
	legacy := makeAssignment(strings.Repeat("x", MaxScheduledBriefBytes))
	legacy.ScheduledText = nil
	if err := legacy.Seal(secret); err == nil {
		t.Fatal("legacy Assignment enlarged without the purpose")
	}
}

func TestScheduledPrivateGroupDoesNotInventHumanUpdate(t *testing.T) {
	secret := strings.Repeat("w", 40)
	dm := Principal{Namespace: "telegram:dm", ID: "100", PrincipalID: "200"}
	policy := dm
	policy.Namespace = "telegram:team"
	occurrence, schedule := uuid.New(), uuid.New()
	sum := sha256.Sum256([]byte("brief"))
	a := Assignment{Schema: Version, InvocationID: occurrence, Agent: "Проект α", Author: dm, Readers: []Principal{dm}, Delivery: Route{Connector: "telegram", Source: "bot", Chat: dm.ID, Thread: "space-schedule:" + schedule.String(), Message: "space-occurrence:" + occurrence.String()}, Audience: Audience{Kind: "exact", Instance: "telegram", ChannelID: dm.ID, ChannelType: "telegram-private", Complete: true}, Confirmation: Confirmation{ObservedAt: time.Now().UTC()}, Text: "brief",
		PrivateGroup:  &PrivateGroup{Author: policy, Readers: []Principal{policy}, Audience: Audience{Kind: "exact", Instance: "telegram", ChannelID: "-10", ChannelType: "telegram-managed", Complete: true}},
		ScheduledText: &ScheduledText{Schema: ScheduledFullTextSchema, WorkspaceID: uuid.NewString(), ScheduleID: schedule.String(), OccurrenceID: occurrence.String(), BriefSHA256: hex.EncodeToString(sum[:])}}
	if err := a.Seal(secret); err != nil || a.RetainsPermissions() || !a.RetainedTelegramShape() {
		t.Fatal("incorrect scheduling-specific private shape", err)
	}
	without := a
	without.ScheduledText = nil
	if err := without.Seal(secret); err == nil {
		t.Fatal("legacy uses a fabricated scheduled identity")
	}
	forged := a
	forged.Delivery.Chat = "11"
	if err := forged.Seal(secret); err == nil {
		t.Fatal("scheduled policy group redirected the delivery DM")
	}
}
