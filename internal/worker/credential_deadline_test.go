package worker

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestExecutionDeadline(t *testing.T) {
	issued := time.Date(2026, 11, 5, 15, 44, 29, 0, time.UTC)
	settings := config.DefaultSettings()
	for _, tc := range []struct {
		name     string
		delay    time.Duration
		timeout  int
		absolute []time.Duration
		want     time.Duration
	}{
		{"unprotected", 4 * time.Second, 1200, nil, 1204 * time.Second},
		{"zero absolute ignored", 4 * time.Second, 1200, []time.Duration{0}, 1204 * time.Second},
		{"preparation consumed lifetime", 4 * time.Second, 1200, []time.Duration{1200 * time.Second}, 1169 * time.Second},
		{"long preparation", 10 * time.Minute, 1200, []time.Duration{1200 * time.Second}, 1169 * time.Second},
		{"short configured limit", 4 * time.Second, 60, []time.Duration{1200 * time.Second}, 64 * time.Second},
		{"maximum configured limit", 4 * time.Second, 2147483647, []time.Duration{1200 * time.Second}, 1169 * time.Second},
		{"three continuous grants", time.Minute, 7200, []time.Duration{2 * time.Hour, 2 * time.Hour, 2 * time.Hour}, 7169 * time.Second},
		{"one legacy grant still bounds continuous run", time.Minute, 7200, []time.Duration{2 * time.Hour, 20 * time.Minute}, 1169 * time.Second},
		{"earliest service wins", 4 * time.Second, 1200, []time.Duration{1200 * time.Second, 500 * time.Second}, 469 * time.Second},
		{"inside stop window", 1180 * time.Second, 1200, []time.Duration{1200 * time.Second}, 1169 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			state := servicecredentials.State{Entries: map[string]servicecredentials.Entry{}}
			for i, absolute := range tc.absolute {
				grant := servicecredentials.Grant{ExpiresAt: issued.Add(time.Minute)}
				if absolute != 0 {
					grant.RunExpiresAt = issued.Add(absolute)
				}
				state.Entries[string(rune('a'+i))] = servicecredentials.Entry{Grant: grant}
			}
			got := executionDeadline(issued.Add(tc.delay), tc.timeout, state, settings, nil)
			if want := issued.Add(tc.want); !got.Equal(want) {
				t.Fatalf("deadline = %v, want %v", got, want)
			}
			// Lease renewal does not change the absolute execution bound.
			for code, entry := range state.Entries {
				entry.Grant.ExpiresAt = issued.Add(5 * time.Minute)
				state.Entries[code] = entry
			}
			if renewed := executionDeadline(issued.Add(tc.delay), tc.timeout, state, settings, nil); !renewed.Equal(got) {
				t.Fatal("lease renewal moved deadline", renewed, got)
			}
		})
	}
}

func TestExecutionDeadlineHonorsLargeCancellationWindows(t *testing.T) {
	now := time.Now().UTC()
	absolute := now.Add(20 * time.Minute)
	state := servicecredentials.State{Entries: map[string]servicecredentials.Entry{
		"kord": {Grant: servicecredentials.Grant{RunExpiresAt: absolute}},
	}}
	for _, tc := range []struct {
		grace, poll time.Duration
	}{
		{20 * time.Minute, time.Second},
		{2 * time.Hour, time.Second},
		{time.Second, 2 * time.Hour},
		{time.Duration(1<<63 - 1), time.Duration(1<<63 - 1)},
	} {
		settings := config.Settings{CancelGrace: tc.grace, WorkerPoll: tc.poll}
		got := executionDeadline(now, 1200, state, settings, nil)
		if !got.Before(now) || !got.Before(absolute.Add(-tc.grace)) {
			t.Fatalf("unsafe cancellation window (%v, %v): %v", tc.grace, tc.poll, got)
		}
	}
}

func TestReplyIsolationDeadline(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	settings := config.DefaultSettings()
	settings.CancelGrace, settings.WorkerPoll = 30*time.Second, time.Second
	for _, tc := range []struct {
		name                            string
		isolation, grant, timeout, want int
	}{
		{"public", 90, 0, 600, 59},
		{"private", 90, 300, 600, 59},
		{"shorter grant", 90, 70, 600, 39},
		{"shorter timeout", 90, 0, 40, 40},
		{"no time to stop", 31, 0, 600, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var state servicecredentials.State
			if tc.grant > 0 {
				state.Entries = map[string]servicecredentials.Entry{
					"kord": {Grant: servicecredentials.Grant{RunExpiresAt: now.Add(time.Duration(tc.grant) * time.Second)}},
				}
			}
			var reply store.ReplyLaunch
			reply.Isolation.Until = now.Unix() + int64(tc.isolation)
			got := executionDeadline(now, tc.timeout, state, settings, &reply)
			if got.Sub(now) != time.Duration(tc.want)*time.Second {
				t.Fatalf("stop in %v, want %ds", got.Sub(now), tc.want)
			}
		})
	}
}

func TestReplyRecoveryWindow(t *testing.T) {
	now := time.Unix(1800000000, 0).UTC()
	run := store.RunRecord{ExecutionStartedAt: &now, DeadlineAt: new(now.Add(time.Minute))}
	if replyTimedOut(run, now) || !replyTimedOut(run, *run.DeadlineAt) {
		t.Fatal("wrong recovery window")
	}
	run.DeadlineAt = nil
	if !replyTimedOut(run, now) {
		t.Fatal("restored access without a stop time")
	}
	p := deliveryParams{ThreadID: new("same"), Reply: &store.ReplyLaunch{Sandbox: "original"},
		PreviousTurns: []string{}, PreviousItems: []string{}}
	p.Reply.Isolation.Until = now.Unix() + 90
	raw, err := json.Marshal(p)
	if err != nil || !p.matchesStart(raw) {
		t.Fatal("saved start changed")
	}
	p.Reply.Isolation.Until++
	if p.matchesStart(raw) {
		t.Fatal("extended saved isolation")
	}
	p.Reply.Isolation.Until--
	p.ThreadID = new("other")
	if p.matchesStart(raw) {
		t.Fatal("replaced thread")
	}
}
