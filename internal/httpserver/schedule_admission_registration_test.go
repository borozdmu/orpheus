package httpserver

import (
	"testing"

	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/store"
)

func TestScheduleAdmissionRegistration(t *testing.T) {
	s := &store.Store{Settings: config.DefaultSettings(), Schedule: &servicecredentials.ScheduleVerifier{}}
	h, err := Handler(s, t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if !ScheduleAdmissionRegistered(h, s) {
		t.Fatal("the generated admission routes were not registered")
	}
	other := &store.Store{Settings: s.Settings, Schedule: s.Schedule}
	if ScheduleAdmissionRegistered(h, other) {
		t.Fatal("registered for a foreign store")
	}
	s.Schedule = &servicecredentials.ScheduleVerifier{}
	if ScheduleAdmissionRegistered(h, s) {
		t.Fatal("accepted replacement verifier")
	}
}
