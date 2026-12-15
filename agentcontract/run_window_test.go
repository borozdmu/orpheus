package agentcontract

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestSignedRunWindow(t *testing.T) {
	now := time.Now().UTC()
	key := strings.Repeat("w", 32)
	user := Principal{Namespace: "tg:test", ID: "1", PrincipalID: "4"}
	a := Assignment{Schema: Version, InvocationID: uuid.New(), Agent: "mark", Author: user, Readers: []Principal{user}, Text: "prepare the workbook",
		Delivery:     Route{Connector: "telegram", Source: "test", Chat: "-7", Thread: uuid.NewString(), Message: "1"},
		Audience:     Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-7", ChannelType: "telegram-managed", Complete: true},
		Confirmation: Confirmation{ObservedAt: now, Epoch: 1, Revision: "v1"}}
	original := a.Digest()
	if err := json.Unmarshal([]byte(`{"run_window_seconds":7200}`), &a); err != nil {
		t.Fatal(err)
	}
	if err := a.Seal(key); err != nil || a.Digest() == original {
		t.Fatal("run window is not signed", err)
	}
	if a.Verify(key, now.Add(21*time.Minute)) == nil {
		t.Fatal("old input reused for a new admission")
	}
}

func TestSignedRunWindowActiveOnly(t *testing.T) {
	key := strings.Repeat("w", 32)
	user := Principal{Namespace: "tg:test", ID: "1", PrincipalID: "4"}
	a := Assignment{Schema: Version, InvocationID: uuid.New(), Agent: "mark", Author: user, Readers: []Principal{user}, Text: "prepare the workbook", RunWindowSeconds: 7200,
		Delivery:     Route{Connector: "telegram", Source: "test", Chat: "-7", Thread: uuid.NewString(), Message: "1"},
		Audience:     Audience{Kind: "exact", Instance: "https://test.invalid", ChannelID: "-7", ChannelType: "telegram-managed", Complete: true},
		Confirmation: Confirmation{ObservedAt: time.Now().UTC().Add(-65 * time.Minute), Epoch: 1, Revision: "v1"}}
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	calls := 0
	handler := Handler(func() string { return key }, func(_ context.Context, _ Assignment) error { calls++; return nil })
	check := func(witness string, want int) {
		t.Helper()
		raw, _ := json.Marshal(a)
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("X-Orpheus-Witness", witness)
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != want {
			t.Fatalf("witness %q: got %d want %d", witness, rec.Code, want)
		}
	}
	check("", http.StatusForbidden)
	check("active-run.v1", http.StatusOK)
	a.RunWindowSeconds--
	check("active-run.v1", http.StatusForbidden)
	a.RunWindowSeconds = 3600
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	check("active-run.v1", http.StatusForbidden)
	a.RunWindowSeconds = 0
	a.Confirmation.ObservedAt = time.Now().UTC()
	if err := a.Seal(key); err != nil {
		t.Fatal(err)
	}
	check("active-run.v1", http.StatusForbidden)
	if calls != 1 {
		t.Fatal("wrong live roster checks", calls)
	}
	a.RunWindowSeconds = 7200
	for _, change := range []func(*Assignment){
		func(b *Assignment) { b.RunWindowSeconds = 7201 }, func(b *Assignment) { b.RunWindowSeconds = 1200 },
		func(b *Assignment) { b.Agent = "other" }, func(b *Assignment) { b.Delivery.Connector = "mattermost" },
		func(b *Assignment) { b.Delivery.Message = "space-occurrence:" + uuid.NewString() },
		func(b *Assignment) {
			b.ProviderContext = map[string]json.RawMessage{"mcp_parent": json.RawMessage(`{}`)}
		},
		func(b *Assignment) {
			b.ReportJob = &ReportJob{JobID: uuid.New(), InputSHA256: strings.Repeat("f", 64), BindingSHA256: strings.Repeat("a", 64)}
		},
	} {
		b := a
		change(&b)
		if b.Seal(key) == nil {
			t.Fatal("accepted invalid run window")
		}
	}
}
