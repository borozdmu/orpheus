package agentcontract

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

type deliveryLoop struct{ http.Handler }

func (l deliveryLoop) RoundTrip(r *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	l.ServeHTTP(w, r)
	return w.Result(), nil
}
func TestCounselWitnessSeparation(t *testing.T) {
	raw, err := os.ReadFile("testdata/mattermost_reply.json")
	var tasks []Assignment
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("fixtures")
	}
	for _, a := range tasks {
		t.Run(a.MattermostReply.Mode, func(t *testing.T) {
			key := strings.Repeat("x", 40)
			endpoint := "https://receiver.invalid/witness"
			ctx := t.Context()
			a.Confirmation.ObservedAt = time.Now().UTC()
			if a.Seal(key) != nil {
				t.Fatal("seal")
			}
			secret := func() string { return key }
			normal, deliveries := 0, 0
			b := ReplyDelivery{uuid.New(), uuid.New(), uuid.New(), uuid.New(), strings.Repeat("a", 64)}
			h := MattermostReplyDeliveryHandler(secret, func(_ context.Context, x Assignment, got ReplyDelivery) error {
				if x.Digest() != a.Digest() || got != b {
					t.Fatal("mismatch")
				}
				deliveries++
				return nil
			}, Handler(secret, func(context.Context, Assignment) error { normal++; return nil }))
			client := &http.Client{Transport: deliveryLoop{h}}
			ordinary, err := Confirm(ctx, client, endpoint, key, a)
			if err != nil || normal != 1 || deliveries != 0 {
				t.Fatal("ordinary")
			}
			issued, err := ConfirmReplyDelivery(ctx, client, endpoint, key, a, b)
			if err != nil || deliveries != 1 || normal != 1 {
				t.Fatal("delivery", err)
			}
			replay := func(value any) *http.Client {
				return &http.Client{Transport: deliveryLoop{http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(value) })}}
			}
			for _, check := range []func(context.Context, *http.Client, string, string, Assignment) (Witness, error){Confirm, ConfirmActive, ConfirmReportStage} {
				if _, err := check(ctx, replay(issued), endpoint, key, a); err == nil {
					t.Fatal("accepted delivery receipt as authority")
				}
			}
			for _, other := range []any{ordinary, issued} {
				if _, err := ConfirmReplyDelivery(ctx, replay(other), endpoint, key, a, b); err == nil {
					t.Fatal("wrong purpose or reused challenge")
				}
			}
			if _, err := ConfirmReplyDelivery(ctx, &http.Client{Transport: deliveryLoop{Handler(secret, func(context.Context, Assignment) error { normal++; return nil })}}, endpoint, key, a, b); err == nil || normal != 1 {
				t.Fatal("fallback to ordinary admission")
			}
			for _, change := range []func(*http.Request){
				func(r *http.Request) { r.Header.Del("X-Orpheus-Witness") },
				func(r *http.Request) { r.Header.Add("X-Orpheus-Witness", activeRunWitness) },
				func(r *http.Request) { r.Header.Set("X-Orpheus-Witness", activeRunWitness) },
				func(r *http.Request) { r.Header.Del(replyDeliveryHeader) },
			} {
				bad := &http.Client{Transport: deliveryLoop{http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { change(r); h.ServeHTTP(w, r) })}}
				if _, err := ConfirmReplyDelivery(ctx, bad, endpoint, key, a, b); err == nil || normal != 1 || deliveries != 1 {
					t.Fatal("mixed request")
				}
			}
			t.Log("delivery response rejected for admission, active run, report stage and second challenge")
		})
	}
}
