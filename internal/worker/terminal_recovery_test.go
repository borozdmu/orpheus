//go:build integration

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
)

type terminalDriver struct {
	*fakeDriver
	read func(string, string, string) (harness.Snapshot, error)
}

func (d *terminalDriver) RecoverTerminal(_ context.Context, thread, path, turn string) (harness.Snapshot, error) {
	return d.read(thread, path, turn)
}

func TestObservationOutageDeliversCompletedTurnWithoutRestart(t *testing.T) {
	s, r, a, e := setup(t)
	tick(t, e)
	tick(t, e) // Persist native turn identity before simulating observation loss.
	complete(r)
	r.snapshotError = errors.New("observation timeout")
	reads := 0
	e.NewDriver = func(harness.Sandbox) harness.Driver {
		return &terminalDriver{fakeDriver: &fakeDriver{r: r}, read: func(thread, path, turn string) (harness.Snapshot, error) {
			reads++
			if thread != "thread" || path != "/history" || turn != r.turns[0].NativeID {
				t.Fatal(thread, path, turn)
			}
			return harness.Snapshot{Turns: r.turns, Path: &path, Offset: 100}, nil
		}}
	}
	tick(t, e)
	tick(t, e)
	view, err := s.Run(t.Context(), a.SessionID, a.RunID)
	if err != nil || view.Status != session.Completed || reads != 1 || r.starts != 1 || r.launches != 1 {
		t.Fatal(view, err, reads, r.starts, r.launches)
	}
}

func TestObservationRecoveryDoesNotCompleteWrongOrUnfinishedTurn(t *testing.T) {
	for _, invalid := range []string{"running", "wrong_turn", "wrong_path", "unavailable", "denied"} {
		t.Run(invalid, func(t *testing.T) {
			s, r, a, e := setup(t)
			tick(t, e)
			tick(t, e)
			cause := errors.New("observation timeout")
			if invalid == "denied" {
				cause = harness.ErrRejected
			}
			r.snapshotError = cause
			reads := 0
			e.NewDriver = func(harness.Sandbox) harness.Driver {
				return &terminalDriver{fakeDriver: &fakeDriver{r: r}, read: func(_, path, turn string) (harness.Snapshot, error) {
					reads++
					if invalid == "unavailable" {
						return harness.Snapshot{}, cause
					}
					state := session.Completed
					if invalid == "running" {
						state = session.Running
					}
					if invalid == "wrong_turn" {
						turn = "other"
					}
					if invalid == "wrong_path" {
						path = "/other"
					}
					return harness.Snapshot{Turns: []harness.Turn{{NativeID: turn, Status: state}}, Path: &path, Offset: 100}, nil
				}}
			}
			if err := e.Tick(t.Context()); !errors.Is(err, cause) {
				t.Fatal(err)
			}
			view, err := s.Run(t.Context(), a.SessionID, a.RunID)
			if err != nil || view.Status != session.Running || r.starts != 1 || invalid == "denied" && reads != 0 {
				t.Fatal(view, err, reads)
			}
		})
	}
}
