package agentcontract

import (
	"context"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestScheduleBodyProofExactLengthAndFreshRetry(t *testing.T) {
	secret := strings.Repeat("w", 40)
	id := uuid.NewString()
	makeRequest := func() *http.Request {
		t.Helper()
		r, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "https://core.invalid/api/v1/sessions", strings.NewReader("exact synthetic bytes"))
		if err != nil {
			t.Fatal(err)
		}
		r.Header.Set("Idempotency-Key", id)
		if err := SignLargeScheduleRequest(r, "protected-key", secret); err != nil {
			t.Fatal(err)
		}
		return r
	}
	first, retry := makeRequest(), makeRequest()
	p, err := ParseScheduleBodyProof(first, time.Now())
	if err != nil || !VerifyScheduleBodyProof(first, p, secret) {
		t.Fatal("valid prebody proof denied", err)
	}
	if first.Header.Get(ScheduleBodyNonceHeader) == retry.Header.Get(ScheduleBodyNonceHeader) || first.Header.Get(ScheduleBodyDigestHeader) != retry.Header.Get(ScheduleBodyDigestHeader) || first.Header.Get(ScheduleRequestHeader) != retry.Header.Get(ScheduleRequestHeader) {
		t.Fatal("retry changed final body authority or reused nonce")
	}
	first.ContentLength++
	changed, err := ParseScheduleBodyProof(first, time.Now())
	if err != nil || VerifyScheduleBodyProof(first, changed, secret) {
		t.Fatal("authenticated length was not checked", err)
	}
	if _, err := ParseScheduleBodyProof(retry, time.Now().Add(11*time.Second)); err == nil {
		t.Fatal("expired prebody proof accepted")
	}
}

func TestOccurrenceWitnessRejectsExpiredPostLookupReservation(t *testing.T) {
	start := time.Unix(1000, 0)
	p := OccurrenceWitnessProof{IssuedAt: "1000", KeyID: "fixture", Challenge: "first"}
	cfg := OccurrenceWitnessConfig{WorkspaceID: "fixture-workspace"}
	var replay occurrenceReplay
	if !p.fresh(start.Add(9 * time.Second)) {
		t.Fatal("fixture did not start with live proof")
	}
	afterLookup := start.Add(11 * time.Second)
	if replay.reserve(p, cfg, afterLookup) || replay.reserve(p, cfg, afterLookup) {
		t.Fatal("expired post-lookup challenge was reserved or replayed")
	}
	p.IssuedAt, p.Challenge = strconv.FormatInt(afterLookup.Unix(), 10), "new challenge"
	if !replay.reserve(p, cfg, afterLookup) || replay.reserve(p, cfg, afterLookup) {
		t.Fatal("fresh retry nonce was not admitted exactly once")
	}
}

func TestOccurrenceEnrollmentStuckCallbacksRemainBounded(t *testing.T) {
	slots := make(chan struct{}, 2)
	entered := make(chan struct{}, 2)
	release := make(chan struct{})
	defer close(release)
	lookup := func(ctx context.Context, _ OccurrenceWitnessProof) (OccurrenceWitnessConfig, error) {
		if _, ok := ctx.Deadline(); !ok {
			t.Error("pre-auth lookup lacked deadline")
		}
		entered <- struct{}{}
		<-release // Deliberately ignore cancellation to test bounded containment.
		return OccurrenceWitnessConfig{}, nil
	}
	done := make(chan error, 2)
	for range 2 {
		go func() {
			_, err := lookupOccurrenceEnrollment(t.Context(), slots, lookup, OccurrenceWitnessProof{})
			done <- err
		}()
	}
	for range 2 {
		select {
		case <-entered:
		case <-time.After(time.Second):
			t.Fatal("lookup fixture did not occupy bounded slots")
		}
	}
	for range 10 {
		_, err := lookupOccurrenceEnrollment(t.Context(), slots, func(context.Context, OccurrenceWitnessProof) (OccurrenceWitnessConfig, error) {
			t.Error("unexpected excess callback")
			return OccurrenceWitnessConfig{}, nil
		}, OccurrenceWitnessProof{})
		if err == nil {
			t.Fatal("excess lookup accepted")
		}
	}
	for range 2 {
		select {
		case err := <-done:
			if err == nil {
				t.Fatal("blocked callback escaped deadline")
			}
		case <-time.After(3 * time.Second):
			t.Fatal("blocked callback held caller past deadline")
		}
	}
}
