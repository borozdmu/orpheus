//go:build live

package worker

import (
	"context"
	"errors"
	"testing"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/harness"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store"
)

// Exercise admission while the real deletion is claimed but not yet acknowledged.
type checkedDeletion struct {
	harness.Platform
	before func(string)
}

func (p *checkedDeletion) Delete(ctx context.Context, id string) error {
	p.before(id)
	return p.Platform.Delete(ctx, id)
}

func checkExpiredAdmission(t *testing.T, ctx context.Context, s *store.Store, sid uuid.UUID) {
	t.Helper()
	_, err := s.Accept(ctx, store.Admission{Key: uuid.New(), SessionID: sid, Messages: []session.TextMessage{{Text: "continue"}}})
	problem, ok := errors.AsType[*session.APIError](err)
	if !ok || problem.Status != 409 || problem.Problem.Code != "session_unavailable" {
		t.Fatal("expected expired session rejection", err)
	}
}

// Check the history source used by connectors. Never seed the successor with a copy.
func checkRetainedConversation(t *testing.T, ctx context.Context, s *store.Store, old session.Acceptance, create session.CreateSession) {
	t.Helper()
	original := create.Messages[0].Text
	create.Messages = []session.TextMessage{{Text: "new question"}}
	next, err := s.Accept(ctx, store.Admission{Key: uuid.New(), Create: &create})
	if err != nil || next.SessionID == old.SessionID {
		t.Fatal("successor admission failed", err)
	}
	if _, err := s.Cancel(ctx, next.SessionID, next.RunID); err != nil {
		t.Fatal(err)
	}
	page, err := s.ListSessions(ctx, 3, "", store.ListFilter{Namespace: create.Namespace, ExternalKey: create.ExternalKey, Order: "asc"})
	if err != nil || len(page.Items) != 2 || page.Items[0].ID != old.SessionID || page.Items[1].ID != next.SessionID {
		t.Fatal("conversation sessions differ", err)
	}
	history, err := s.History(ctx, page.Items[0].ID, nil, 100, "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, item := range history.Items {
		if m := item.Message; m != nil && m.RunID == old.RunID && m.Role == "user" && m.Text == original {
			return
		}
	}
	t.Fatal("original user message missing after sandbox deletion")
}
