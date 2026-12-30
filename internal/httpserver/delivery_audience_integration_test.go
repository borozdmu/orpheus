//go:build integration

package httpserver

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/client"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestProtectedDeliveryJournal(t *testing.T) {
	for _, agent := range []string{"counsel", "finance"} {
		for _, scenario := range []string{"revoked_before_claim", "revoked_after_claim", "revoked_after_preflight", "revoked_after_failure", "send_not_started"} {
			t.Run(agent+"/"+scenario, func(t *testing.T) {
				testProtectedDelivery(t, agent, scenario)
			})
		}
	}
	t.Run("other_agent", func(t *testing.T) { testProtectedDelivery(t, "mark", "other_agent") })
	t.Run("ordinary_journal", func(t *testing.T) { testProtectedDelivery(t, "counsel", "ordinary_journal") })
}

func testProtectedDelivery(t *testing.T, agent, scenario string) {
	server, s := testServer(t)
	ctx := t.Context()
	secret := strings.Repeat("k", 40)
	t.Setenv("DELIVERY_WITNESS", secret)
	const body = `{"namespace":"mattermost/participant","external_key":"source:channel:room:thread:root","messages":[{"text":"question"}],"configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"}}}`
	run := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", body, uuid.NewString(), 202))
	actor := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	a := agentcontract.Assignment{
		Schema: agentcontract.Version, ContinuousRun: scenario != "ordinary_journal", DeliveryJournal: scenario == "ordinary_journal",
		InvocationID: uuid.New(), Agent: agent, Text: "question",
		Author: actor, Readers: []agentcontract.Principal{actor, {Namespace: "mm", ID: "peer", PrincipalID: "43"}},
		Delivery:     agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "root", Message: "request"},
		Audience:     agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: "P", Complete: true},
		Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC().Add(-time.Hour)},
	}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	s.Profiles.Services = map[string]config.Service{"kord": {Provider: &servicecredentials.Config{
		Protocol: agentcontract.Version, Endpoint: "https://provider.invalid", SecretEnv: "PROVIDER_KEY", TokenFile: "~/.kord/run.token",
		AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/source": {Endpoint: "https://connector.invalid", SecretEnv: "DELIVERY_WITNESS"}},
	}}}
	// As in TestNativeDeliveryJournal, the finished run has no usable credential.
	access, err := json.Marshal(map[string]any{"assignment": a, "invocation_id": a.InvocationID, "subject": session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Pool.Exec(ctx, `INSERT INTO run_service_credentials(run_id,invocation_id,access_context,scopes,ciphertext,revoked_at)
    VALUES ($1,$2,$3,'{}','unreadable',now())`, run.RunID, a.InvocationID, access); err != nil {
		t.Fatal(err)
	}

	parts := [2]string{strings.Repeat("a", 64), strings.Repeat("b", 64)}
	replies := [2]string{strings.Repeat("p", 26), strings.Repeat("q", 26)}
	const lostAck = 0 // Close the response unread and recover only from the saved run.
	post := func(action client.DeliveryUpdateAction, part int, id uuid.UUID, want int) session.DeliveryDecision {
		t.Helper()
		update := client.DeliveryUpdate{Action: action, PartID: parts[part], Part: part, Parts: len(parts)}
		if action == "receipt_verified" {
			update.ReplyID = &replies[part]
		}
		req, err := client.NewRecordDeliveryRequest(server.URL, run.SessionID, run.RunID, &client.RecordDeliveryParams{IdempotencyKey: id}, update)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer key")
		if err := agentcontract.SignDeliveryRequest(req, secret, run.SessionID, run.RunID); err != nil {
			t.Fatal(err)
		}
		res, err := server.Client().Do(req.WithContext(ctx))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if want == lostAck {
			return session.DeliveryDecision{}
		}
		if res.StatusCode != want {
			t.Fatalf("%s part %d: HTTP %d, want %d", action, part, res.StatusCode, want)
		}
		var d session.DeliveryDecision
		if want == 200 {
			if err := json.NewDecoder(res.Body).Decode(&d); err != nil {
				t.Fatal(err)
			}
			if d.Send && action != "claim" {
				t.Fatalf("%s granted send", action)
			}
		} else {
			var failure client.ErrorResponse
			if err := json.NewDecoder(res.Body).Decode(&failure); err != nil {
				t.Fatal(err)
			}
			if want == 403 && failure.Error.Code != "delivery_unconfirmed" || want == 422 && failure.Error.Code != "invalid_delivery" {
				t.Fatalf("%s part %d: unexpected refusal %s", action, part, failure.Error.Code)
			}
		}
		return d
	}
	restart := func() {
		t.Helper()
		server.Close()
		h, err := Handler(s, ctx)
		if err != nil {
			t.Fatal(err)
		}
		server = httptest.NewServer(h)
		t.Cleanup(server.Close)
	}
	check := func(rows int, want ...session.DeliveryAttempt) {
		t.Helper()
		path := strings.TrimSuffix(agentcontract.DeliveryPath(run.SessionID, run.RunID), "/deliveries")
		view := decodeHTTP[session.Run](t, externalRequest(t, server, "GET", path, "", "", 200))
		if !slices.Equal(view.Deliveries, want) {
			t.Fatalf("deliveries = %+v, want %+v", view.Deliveries, want)
		}
		var n int
		if err := s.Pool.QueryRow(ctx, `SELECT count(*) FROM operations WHERE run_id=$1 AND starts_with(kind,'mattermost_delivery:')`, run.RunID).Scan(&n); err != nil || n != rows {
			t.Fatalf("journal rows = %d, want %d: %v", n, rows, err)
		}
	}

	first := uuid.New()
	current := session.DeliveryAttempt{AttemptID: first, PartID: parts[0], Part: 0, Parts: 2, Status: "sending", Reason: "send_unconfirmed"}
	if scenario == "other_agent" || scenario == "ordinary_journal" {
		if d := post("claim", 0, first, 200); !d.Send || d.Attempt != current {
			t.Fatalf("unprotected claim: %+v", d)
		}
		post("send_not_started", 0, first, 403)
		post("audience_revoked", 0, first, 403)
		check(1, current)
		return
	}

	post("send_not_started", 0, uuid.New(), 422)
	switch scenario {
	case "revoked_before_claim":
		check(0)
	case "revoked_after_preflight":
		post("pre_send_check", 0, first, 200)
		current.Status, current.Reason = "failed", "pre_send_check"
		check(1, current)
	default:
		if d := post("claim", 0, first, 200); !d.Send || d.Attempt != current {
			t.Fatalf("claim: %+v", d)
		}
		post("send_not_started", 0, uuid.New(), 422)
		post("audience_revoked", 0, uuid.New(), 422)
	}
	if scenario == "revoked_after_failure" || scenario == "send_not_started" {
		post("send_not_started", 0, first, lostAck)
		restart()
		current.Status, current.Reason = "failed", "send_not_started"
		check(1, current)
		if d := post("send_not_started", 0, first, 200); d.Send || d.Attempt != current {
			t.Fatalf("failure replay: %+v", d)
		}
		if d := post("claim", 0, first, 200); d.Send || d.Attempt != current {
			t.Fatalf("old claim reopened: %+v", d)
		}
	}
	if scenario != "send_not_started" {
		id := first
		if scenario == "revoked_after_failure" || scenario == "revoked_after_preflight" {
			id = uuid.New()
		}
		post("audience_revoked", 0, id, lostAck)
		restart()
		current.Status, current.Reason = "failed", "audience_revoked"
		check(1, current)
		for _, action := range []client.DeliveryUpdateAction{"audience_revoked", "claim", "pre_send_check"} {
			if d := post(action, 0, uuid.New(), 200); d.Send || d.Attempt != current {
				t.Fatalf("%s reopened refusal: %+v", action, d)
			}
		}
		post("send_not_started", 0, first, 422)
		post("claim", 1, uuid.New(), 403) // A stale receiver cannot start the next part.
		check(1, current)
		return
	}

	retry := uuid.New()
	current.AttemptID, current.Status, current.Reason = retry, "sending", "send_unconfirmed"
	if d := post("claim", 0, retry, 200); !d.Send || d.Attempt != current {
		t.Fatalf("retry: %+v", d)
	}
	post("send_not_started", 0, first, 422)
	if d := post("claim", 0, uuid.New(), 200); d.Send || d.Attempt != current {
		t.Fatalf("duplicate retry: %+v", d)
	}
	// Mattermost may have committed the post. Only its receipt can settle the retry.
	post("send_unconfirmed", 0, retry, 200)
	restart()
	current.Status = "uncertain"
	check(2, current)
	post("send_not_started", 0, retry, 422)
	post("audience_revoked", 0, retry, 422)
	if d := post("claim", 0, uuid.New(), 200); d.Send || d.Attempt != current {
		t.Fatalf("uncertain retry: %+v", d)
	}
	post("receipt_verified", 0, retry, lostAck)
	restart()
	current.Status, current.Reason, current.ReplyID = "confirmed", "receipt_verified", replies[0]
	check(2, current)
	post("send_not_started", 0, retry, 422)
	post("audience_revoked", 0, retry, 422)
	if d := post("claim", 0, uuid.New(), 200); d.Send || d.Attempt != current {
		t.Fatalf("replayed first part: %+v", d)
	}
	second := uuid.New()
	if d := post("claim", 1, second, 200); !d.Send || d.Attempt.AttemptID != second {
		t.Fatalf("next part: %+v", d)
	}
	post("receipt_verified", 1, second, 200)
	restart()
	next := session.DeliveryAttempt{AttemptID: second, PartID: parts[1], Part: 1, Parts: 2, Status: "confirmed", Reason: "receipt_verified", ReplyID: replies[1]}
	for i, want := range []session.DeliveryAttempt{current, next} {
		if d := post("claim", i, uuid.New(), 200); d.Send || d.Attempt != want {
			t.Fatalf("replayed part %d: %+v", i, d)
		}
	}
	check(3, current, next)
}
