//go:build integration

package httpserver

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestNativeDeliveryJournal(t *testing.T) {
	t.Run("continuous", func(t *testing.T) { testNativeDeliveryJournal(t, true, "P") })
	for _, channel := range []string{"P", "G"} {
		t.Run(channel, func(t *testing.T) { testNativeDeliveryJournal(t, false, channel) })
	}
}

func testNativeDeliveryJournal(t *testing.T, continuous bool, channel string) {
	server, s := testServer(t)
	ctx := t.Context()
	secret := strings.Repeat("k", 40)
	t.Setenv("DELIVERY_WITNESS", secret)
	const body = `{"namespace":"mattermost/participant","external_key":"source:channel:room:thread:root","messages":[{"text":"private-text"}],"configuration":{"agent":{"profile":"default"},"sandbox":{"template":"codex"}}}`
	run := decodeHTTP[session.Acceptance](t, externalRequest(t, server, "POST", "/api/v1/sessions", body, uuid.NewString(), 202))
	actor := agentcontract.Principal{Namespace: "mm", ID: "owner", PrincipalID: "42"}
	a := agentcontract.Assignment{Schema: agentcontract.Version, ContinuousRun: continuous, DeliveryJournal: !continuous, InvocationID: uuid.New(), Agent: "mark", Author: actor, Readers: []agentcontract.Principal{actor}, Delivery: agentcontract.Route{Connector: "mattermost", Source: "source", Chat: "room", Thread: "root", Message: "request"}, Audience: agentcontract.Audience{Kind: "exact", Instance: "source", ChannelID: "room", ChannelType: channel, Complete: true}, Confirmation: agentcontract.Confirmation{ObservedAt: time.Now().UTC().Add(-time.Hour)}, Text: "private-text"}
	if !continuous && channel == "P" {
		a.MattermostTeamID = strings.Repeat("x", 26)
	}
	if channel == "G" {
		a.Readers = append(a.Readers, agentcontract.Principal{Namespace: "mm", ID: "peer", PrincipalID: "43"})
	}
	if err := a.Seal(secret); err != nil {
		t.Fatal(err)
	}
	s.Profiles.Services = map[string]config.Service{"kord": {Provider: &servicecredentials.Config{Protocol: agentcontract.Version, Endpoint: "https://provider.invalid", SecretEnv: "PROVIDER_KEY", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/source": {Endpoint: "https://connector.invalid", SecretEnv: "DELIVERY_WITNESS"}}}}}
	access, err := json.Marshal(map[string]any{"assignment": a, "invocation_id": a.InvocationID, "subject": session.AccessSubject{Namespace: actor.Namespace, ID: actor.ID}})
	if err != nil {
		t.Fatal(err)
	}
	// Model a completed assignment. No plaintext token is needed, and the
	// revoked credential cannot be opened, renewed or used to contact Provider.
	if _, err = s.Pool.Exec(ctx, "INSERT INTO run_service_credentials(run_id,invocation_id,access_context,scopes,ciphertext,revoked_at) VALUES ($1,$2,$3,'{}','unreadable',now())", run.RunID, a.InvocationID, access); err != nil {
		t.Fatal(err)
	}
	post := func(srv *httptest.Server, token, key, action, part, reply string, id uuid.UUID, want int) session.DeliveryDecision {
		var d session.DeliveryDecision
		obj := map[string]any{"action": action, "part_id": part, "part": 0, "parts": 2}
		if reply != "" {
			obj["reply_id"] = reply
		}
		raw, _ := json.Marshal(obj)
		req, err := http.NewRequestWithContext(ctx, "POST", srv.URL+agentcontract.DeliveryPath(run.SessionID, run.RunID), bytes.NewReader(raw))
		if err != nil {
			t.Error(err)
			return d
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Idempotency-Key", id.String())
		if err = agentcontract.SignDeliveryRequest(req, key, run.SessionID, run.RunID); err != nil {
			t.Error(err)
			return d
		}
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Error(err)
			return d
		}
		defer func() { _ = resp.Body.Close() }()
		data, err := io.ReadAll(resp.Body)
		if err != nil || resp.StatusCode != want || bytes.Contains(data, []byte("private-text")) {
			t.Errorf("delivery status %d, want %d", resp.StatusCode, want)
			return d
		}
		if want == 200 && json.Unmarshal(data, &d) != nil {
			t.Error("response")
		}
		return d
	}
	part, other := strings.Repeat("a", 64), strings.Repeat("b", 64)
	reply := strings.Repeat("p", 26)
	// Even a correctly authenticated delivery client cannot turn a historical
	// run or an altered assignment into a fresh permission to send.
	legacy := a
	legacy.ContinuousRun, legacy.DeliveryJournal = false, false
	legacy.Audience.ChannelType = "P"
	legacy.MattermostTeamID = ""
	if err := legacy.Seal(secret); err != nil {
		t.Fatal(err)
	}
	tampered := a
	tampered.Text = "changed"
	unsigned := legacy
	unsigned.DeliveryJournal = true
	deniedTasks := []agentcontract.Assignment{legacy, tampered, unsigned}
	if a.MattermostTeamID != "" {
		changed := a
		changed.MattermostTeamID = strings.Repeat("b", 26)
		deniedTasks = append(deniedTasks, changed)
	}
	for _, change := range []func(*agentcontract.Assignment){
		func(x *agentcontract.Assignment) { x.InvocationID = uuid.New() },
		func(x *agentcontract.Assignment) { x.Delivery.Thread = "different" },
		func(x *agentcontract.Assignment) { x.Delivery.Chat = "other"; x.Audience.ChannelID = "other" },
		func(x *agentcontract.Assignment) {
			x.Author.ID = "other"
			x.Readers = []agentcontract.Principal{x.Author}
		},
		func(x *agentcontract.Assignment) { x.Confirmation.ObservedAt = time.Now().Add(time.Hour) },
	} {
		otherTask := a
		change(&otherTask)
		if err := otherTask.Seal(secret); err != nil {
			t.Fatal(err)
		}
		deniedTasks = append(deniedTasks, otherTask)
	}
	for _, denied := range deniedTasks {
		raw, err := json.Marshal(denied)
		if err != nil {
			t.Fatal(err)
		}
		if _, err = s.Pool.Exec(ctx, "UPDATE run_service_credentials SET access_context=jsonb_set(access_context,'{assignment}', $1::jsonb) WHERE run_id=$2", raw, run.RunID); err != nil {
			t.Fatal(err)
		}
		post(server, "key", secret, "claim", part, "", uuid.New(), 403)
		post(server, "key", secret, "pre_send_check", part, "", uuid.New(), 403)
	}
	var count int
	if err = s.Pool.QueryRow(ctx, "SELECT count(*) FROM operations WHERE run_id=$1 AND kind LIKE 'mattermost_delivery:%'", run.RunID).Scan(&count); err != nil || count != 0 {
		t.Fatal("denied delivery persisted", err, count)
	}
	if _, err = s.Pool.Exec(ctx, "UPDATE run_service_credentials SET access_context=$1 WHERE run_id=$2", access, run.RunID); err != nil {
		t.Fatal(err)
	}
	post(server, "wrong", secret, "claim", part, "", uuid.New(), 401)
	post(server, "key", strings.Repeat("z", 40), "claim", part, "", uuid.New(), 403)
	post(server, "key", secret, "receipt_verified", part, reply, uuid.New(), 422)
	post(server, "key", secret, "claim", part, reply, uuid.New(), 422)
	var wg sync.WaitGroup
	wins := make(chan uuid.UUID, 6)
	for range 6 {
		wg.Go(func() {
			id := uuid.New()
			result := post(server, "key", secret, "claim", part, "", id, 200)
			if result.Send {
				if result.Attempt.AttemptID != id || result.Attempt.Status != "sending" {
					t.Error("claim mismatch")
				}
				wins <- id
			}
		})
	}
	wg.Wait()
	close(wins)
	if len(wins) != 1 {
		t.Fatalf("concurrent winners: %d", len(wins))
	}
	owner := <-wins
	if post(server, "key", secret, "claim", part, "", owner, 200).Send {
		t.Fatal("same request replay")
	}
	post(server, "key", secret, "send_rejected", part, "", uuid.New(), 422)
	first := post(server, "key", secret, "send_unconfirmed", part, "", owner, 200)
	if first.Send || first.Attempt.Status != "uncertain" {
		t.Fatal("missing uncertainty")
	}
	post(server, "key", secret, "send_rejected", part, "", owner, 422)
	handler, err := Handler(s, ctx)
	if err != nil {
		t.Fatal(err)
	}
	restarted := httptest.NewServer(handler)
	defer restarted.Close()
	prior := post(restarted, "key", secret, "claim", part, "", uuid.New(), 200)
	if prior.Send || prior.Attempt != first.Attempt {
		t.Fatal("lost claim on restart")
	}
	own := uuid.New()
	if !post(restarted, "key", secret, "claim", other, "", own, 200).Send {
		t.Fatal("independent blocked")
	}
	post(restarted, "key", secret, "send_rate_limited", other, "", own, 200)
	if post(restarted, "key", secret, "claim", other, "", own, 200).Send {
		t.Fatal("old attempt resumed")
	}
	// Simulate a transaction that started before the previous failed row
	// committed, or the database wall clock moving backwards. Neither may
	// let a second client send while the retry is in flight.
	if _, err = s.Pool.Exec(ctx, "UPDATE operations SET created_at=clock_timestamp()+interval '1 day' WHERE id=$1", own); err != nil {
		t.Fatal(err)
	}
	retry := uuid.New()
	if !post(restarted, "key", secret, "claim", other, "", retry, 200).Send {
		t.Fatal("rate limit blocked safe retry")
	}
	for range 3 {
		wg.Go(func() {
			d := post(restarted, "key", secret, "claim", other, "", uuid.New(), 200)
			if d.Send || d.Attempt.AttemptID != retry {
				t.Error("previous failure granted a second claim")
			}
		})
	}
	wg.Wait()
	post(restarted, "key", secret, "send_rejected", other, "", retry, 200)
	if post(restarted, "key", secret, "claim", other, "", uuid.New(), 200).Send {
		t.Fatal("permanent failure replayed")
	}
	for range 2 {
		confirmed := post(restarted, "key", secret, "receipt_verified", part, reply, owner, 200)
		if confirmed.Send || confirmed.Attempt.Status != "confirmed" || confirmed.Attempt.ReplyID != reply {
			t.Fatal("receipt mismatch")
		}
	}
	post(restarted, "key", secret, "receipt_verified", part, strings.Repeat("q", 26), owner, 422)
	post(restarted, "key", secret, "send_unconfirmed", part, "", owner, 422)
	if post(restarted, "key", secret, "claim", part, "", uuid.New(), 200).Send {
		t.Fatal("sent again")
	}
	view := decodeHTTP[session.Run](t, externalRequest(t, restarted, "GET", strings.TrimSuffix(agentcontract.DeliveryPath(run.SessionID, run.RunID), "/deliveries"), "", "", 200))
	if len(view.Deliveries) != 2 || view.Deliveries[0].ReplyID != reply || view.Deliveries[1].Reason != "send_rejected" {
		t.Fatal("missing card status")
	}
	if err = s.Pool.QueryRow(ctx, "SELECT count(*) FROM operations WHERE run_id=$1 AND kind=$2", run.RunID, "mattermost_delivery:"+part).Scan(&count); err != nil || count != 1 {
		t.Fatal("duplicate delivery", err, count)
	}
	var leaked bool
	if err = s.Pool.QueryRow(ctx, "SELECT EXISTS(SELECT 1 FROM operations WHERE run_id=$1 AND (parameters::text || result::text) LIKE '%private-text%')", run.RunID).Scan(&leaked); err != nil || leaked {
		t.Fatal("unsafe operation", err)
	}
}
