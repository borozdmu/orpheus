package store

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/orpheus-agents/orpheus/agentcontract"
	"github.com/orpheus-agents/orpheus/internal/config"
	"github.com/orpheus-agents/orpheus/internal/secret"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/store/db"
)

// Only the SQL transport is simulated. Exercise SQLC, encrypted state,
// invocation guard and the locked delivery transition without a listener.
type replyTx struct {
	pgx.Tx                      `json:"-"`
	Session                     db.Session
	Row                         db.RunServiceCredential
	Creation, Start             db.Operation
	History                     []db.HistoryRow
	Run                         db.Run
	Prior                       db.GetIdempotencyRow
	Key                         uuid.UUID
	Answer                      db.Message
	Op                          db.Operation
	Accepted, Claims, Confirmed int
	Locked                      int64
}
type replyRow struct{ data any }

func (r replyRow) Scan(dst ...any) error {
	if r.data == nil {
		return pgx.ErrNoRows
	}
	v := reflect.ValueOf(r.data)
	if v.Kind() == reflect.Bool {
		*dst[0].(*bool) = v.Bool()
		return nil
	}
	if v.NumField() != len(dst) {
		return errors.New("unexpected SQLC result")
	}
	for i, x := range dst {
		reflect.ValueOf(x).Elem().Set(v.Field(i))
	}
	return nil
}
func (tx *replyTx) QueryRow(_ context.Context, sql string, args ...any) pgx.Row {
	switch strings.Fields(sql)[2] {
	case "CurrentSandboxCreate":
		return replyRow{tx.Creation}
	case "GetSession":
		if args[0] == tx.Run.SessionID {
			return replyRow{tx.Session}
		}
	case "GetIdempotency":
		if args[0] == "create" && args[1] == "sessions" && args[2] == tx.Key {
			return replyRow{tx.Prior}
		}
	case "InvocationAccepted":
		return replyRow{args[0] == tx.Row.InvocationID}
	case "GetServiceCredentials":
		if args[0] == tx.Row.RunID {
			return replyRow{tx.Row}
		}
	case "GetRun":
		if args[0] == tx.Run.SessionID && args[1] == tx.Run.ID {
			return replyRow{tx.Run}
		}
	case "GetMessage":
		if args[0] == tx.Answer.ID {
			return replyRow{tx.Answer}
		}
	case "FindOperation":
		if args[1] == "start" && args[0] == tx.Start.SessionID && *args[2].(*uuid.UUID) == tx.Run.ID && *args[3].(*uuid.UUID) == *tx.Start.MessageID {
			return replyRow{tx.Start}
		}
		if args[0] == tx.Op.SessionID && args[1] == tx.Op.Kind && *args[2].(*uuid.UUID) == *tx.Op.RunID {
			return replyRow{tx.Op}
		}
	case "CreateDeliveryOperation":
		tx.Claims++
		tx.Op = db.Operation{ID: args[0].(uuid.UUID), SessionID: args[1].(uuid.UUID), RunID: args[2].(*uuid.UUID), Kind: args[3].(string)}
		return replyRow{tx.Op}
	default:
		panic(strings.Fields(sql)[2])
	}
	return replyRow{}
}
func (tx *replyTx) Exec(_ context.Context, sql string, args ...any) (pgconn.CommandTag, error) {
	switch strings.Fields(sql)[2] {
	case "AdvisoryLock":
		tx.Locked = args[0].(int64)
	case "InsertServiceCredentials":
		tx.Accepted++
		tx.Row = db.RunServiceCredential{RunID: args[0].(uuid.UUID), AccessContext: args[1].(json.RawMessage), Scopes: args[2].(json.RawMessage), Ciphertext: args[3].(string), InvocationID: args[4].(uuid.UUID)}
	case "SaveOperation":
		if tx.Op.ID != args[0] {
			panic("wrong attempt")
		}
		tx.Op.Status, tx.Op.Result = args[1].(string), args[2].(json.RawMessage)
		if tx.Op.Status == "confirmed" {
			tx.Confirmed++
		}
	default:
		panic(strings.Fields(sql)[2])
	}
	return pgconn.NewCommandTag("UPDATE 1"), nil
}

type replyRows struct {
	pgx.Rows
	items []db.HistoryRow
}

func (r *replyRows) Next() bool { return len(r.items) > 0 }
func (r *replyRows) Err() error { return nil }
func (r *replyRows) Close()     {}
func (r *replyRows) Scan(dst ...any) error {
	row := replyRow{r.items[0]}
	r.items = r.items[1:]
	return row.Scan(dst...)
}
func (tx *replyTx) Query(_ context.Context, sql string, args ...any) (pgx.Rows, error) {
	if strings.Fields(sql)[2] != "History" || args[6] != tx.Run.SessionID {
		panic("unexpected history")
	}
	return &replyRows{items: tx.History}, nil
}

type replyTransport struct{ http.Handler }

func (r replyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	return w.Result(), nil
}

func TestCounselRestore(t *testing.T) { runCounsel(t, 0, "") }
func TestCounselBoundRestore(t *testing.T) {
	registered, err := os.ReadFile("../../agentcontract/counsel_reply_instance.txt")
	if err != nil {
		t.Fatal(err)
	}
	runCounsel(t, 0, strings.TrimSuffix(string(registered), "\n"))
}
func TestCounselDelayedDelivery(t *testing.T) {
	for _, delay := range []time.Duration{1199 * time.Second, 1200 * time.Second, 1201 * time.Second} {
		t.Run(delay.String(), func(t *testing.T) { runCounsel(t, delay, "") })
	}
}
func runCounsel(t *testing.T, delay time.Duration, origin string) {
	raw, err := os.ReadFile("../../agentcontract/testdata/mattermost_reply.json")
	var tasks []agentcontract.Assignment
	if err != nil || json.Unmarshal(raw, &tasks) != nil || len(tasks) != 2 {
		t.Fatal("fixtures")
	}
	for _, task := range tasks {
		t.Run(task.MattermostReply.Mode, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx := t.Context()
				connector, issuer := strings.Repeat("x", 40), strings.Repeat("y", 40)
				if origin != "" {
					task.Audience.Instance = origin
					task.Author.Namespace = "mattermost:counsel"
					task.Readers = []agentcontract.Principal{task.Author}
					source := sha256.Sum256([]byte(origin + "\n" + strings.Repeat("b", 26)))
					task.Delivery.Source = hex.EncodeToString(source[:16])
					task.InvocationID = task.MattermostReply.Invocation(task.Delivery.Source)
				}
				task.Confirmation.ObservedAt = time.Now().UTC()
				if err := task.Seal(connector); err != nil {
					t.Fatal(err)
				}
				r := task.MattermostReply
				public := r.Mode == "public_text"
				answer := "Срок договора определяет время его действия. Срок исполнения показывает, когда нужно исполнить конкретное обязательство."
				if !public {
					answer = "Личный ответ по вымышленному договору автора. Срок исполнения указан в пункте 4."
				}
				signed, _ := json.Marshal(task)
				access := &session.AccessContext{Subject: session.AccessSubject{Namespace: task.Author.Namespace, ID: task.Author.ID}, ScopeContext: task.ProviderContext, Assignment: new(json.RawMessage(signed)), InvocationID: task.InvocationID, ContextObservedAt: task.Confirmation.ObservedAt}
				m := session.TextMessage{ExternalKey: new("mm:v1:" + task.Delivery.Source + ":" + r.OriginThread + ":" + r.OriginMessage), Text: task.Text}
				create := &session.CreateSession{Namespace: new("mattermost/" + agentcontract.CounselWorkflow), ExternalKey: new(sourceKey(task)), AccessContext: access, Messages: []session.TextMessage{m}}
				create.Configuration.Agent.Profile = "fictional"
				create.Configuration.Sandbox.Template = "isolated"
				record := SessionRecord{ID: uuid.New(), Namespace: create.Namespace, ExternalKey: create.ExternalKey}
				record.Configuration.Public.Agent.Profile = "fictional"
				record.Configuration.Public.Sandbox.Template = "isolated"
				if !public {
					create.Configuration.Sandbox.Services = []string{"kord"}
					record.Configuration.Public.Sandbox.Services = []session.Service{{Code: "kord"}}
				}
				a := Admission{Key: uuid.New(), Create: create, reply: &task, counselInvocation: true}
				a.normalize()
				if a.validate() != nil || !a.cleanReply(task) {
					t.Fatal("invalid fixture")
				}
				for _, modify := range []func(*session.CreateSession){
					func(c *session.CreateSession) { c.AllowMultipleRuns = true },
					func(c *session.CreateSession) { c.Messages = []session.TextMessage{{Text: "history"}, m} },
					func(c *session.CreateSession) { c.Configuration.Sandbox.Services = []string{"kord", "files"} },
					func(c *session.CreateSession) { c.Configuration.Hooks = &session.HooksInput{BeforeRun: new("other")} },
					func(c *session.CreateSession) { c.Configuration.Agent.Instructions = new("other") },
					func(c *session.CreateSession) { c.EnvFrom = []string{"shared"} },
					func(c *session.CreateSession) { c.ExternalKey = new("other") },
				} {
					copy := *create
					modify(&copy)
					bad := a
					bad.Create = &copy
					bad.normalize()
					if bad.cleanReply(task) {
						t.Fatal("unclean input accepted")
					}
				}
				cfg := servicecredentials.Config{Protocol: agentcontract.Version, SecretEnv: "ISSUER", Endpoint: "https://issuer.invalid/issue", TokenFile: "~/.kord/run.token", AudienceConnectors: map[string]servicecredentials.AudienceConnector{"mattermost/" + task.Delivery.Source: {Endpoint: "https://receiver.invalid/witness", SecretEnv: "CONNECTOR"}}}
				var calls, checks int
				current := true
				mux := http.NewServeMux()
				mux.Handle("/witness", agentcontract.Handler(func() string { return connector }, func(_ context.Context, x agentcontract.Assignment) error {
					checks++
					if !current || x.Digest() != task.Digest() {
						return errors.New("revoked")
					}
					return nil
				}))
				mux.HandleFunc("/issue", func(w http.ResponseWriter, req *http.Request) {
					calls++
					var body struct {
						Operation  string `json:"operation"`
						Assignment struct {
							Author       agentcontract.Principal
							Readers      []agentcontract.Principal
							Audience     agentcontract.Audience
							Confirmation struct{ Digest string }
						}
					}
					if public || req.Header.Get("Authorization") != "Bearer "+issuer || json.NewDecoder(req.Body).Decode(&body) != nil ||
						body.Operation != "issue_assignment" || body.Assignment.Author != task.Author || !reflect.DeepEqual(body.Assignment.Readers, task.Readers) ||
						body.Assignment.Audience.ChannelType != "D" || body.Assignment.Audience.ChannelID != task.Delivery.Chat || body.Assignment.Confirmation.Digest != task.Digest() {
						t.Fatal("unexpected authority")
					}
					_ = json.NewEncoder(w).Encode(servicecredentials.Grant{CredentialID: "fictional", AccessToken: "simulation", ScopeKey: "author-only", ExpiresAt: time.Now().Add(time.Minute), RunExpiresAt: time.Now().Add(5 * time.Minute)})
				})
				client := servicecredentials.Client{HTTP: &http.Client{Transport: replyTransport{mux}}, LookupSecret: func(name string) string {
					if name == "CONNECTOR" {
						return connector
					}
					if name == "ISSUER" {
						return issuer
					}
					return ""
				}}
				cipher, err := secret.New(base64.URLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32)))
				if err != nil {
					t.Fatal(err)
				}
				s := Store{Profiles: config.Profiles{Services: map[string]config.Service{"kord": {AssignmentProvider: &cfg}}}, Cipher: cipher, CredentialClient: client}
				if delay == 0 {
					// Start without pre-set invocation or reply flags. Stop at
					// the first idempotency read, before any database connection.
					pool, err := pgxpool.ParseConfig("host=/unused user=fixture sslmode=disable")
					if err != nil {
						t.Fatal(err)
					}
					reached := errors.New("reached idempotency read")
					pool.BeforeConnect = func(context.Context, *pgx.ConnConfig) error { return reached }
					probe := s
					probe.Pool, err = pgxpool.NewWithConfig(ctx, pool)
					if err != nil {
						t.Fatal(err)
					}
					defer probe.Pool.Close()
					req := Admission{Key: a.Key, Create: create}
					if _, err := probe.Admit(ctx, req); !errors.Is(err, reached) {
						t.Fatal("valid signed reply did not reach idempotency read", err)
					}
					probe.CredentialClient.LookupSecret = func(string) string { return strings.Repeat("z", 40) }
					_, err = probe.Admit(ctx, req)
					if problem, ok := errors.AsType[*session.APIError](err); !ok || problem.Problem.Code != "mattermost_reply_unconfirmed" {
						t.Fatal("wrong key was not rejected before database access", err)
					}
				}
				if _, err := s.issueCredentials(ctx, a); err == nil || calls != 0 {
					t.Fatal("admitted without policy")
				}
				sid, rid, mid := record.ID, uuid.New(), uuid.New()
				tx := &replyTx{Run: db.Run{ID: rid, SessionID: sid, CreatedAt: time.Now(), Status: session.Completed, FinalMessageID: &mid}, Answer: db.Message{ID: mid, SessionID: sid, RunID: rid, Text: answer, Role: "assistant", Kind: new("answer")}}
				// These two external authorities are fictional. Neither private key
				// is available to the policy, connector, model or delivery sender.
				isoPub, isoKey, _ := ed25519.GenerateKey(nil)
				reviewPub, reviewKey, _ := ed25519.GenerateKey(nil)
				p := &config.ReplyPolicy{TemplateID: "immutable", KordHost: "kord.invalid", Source: task.Delivery.Source, Profile: "fictional", Template: "isolated", Evidence: t.TempDir(), IsolationKey: base64.StdEncoding.EncodeToString(isoPub), ReviewKey: base64.StdEncoding.EncodeToString(reviewPub)}
				s.Profiles.MattermostReply = p
				s.Profiles.Profiles = map[string]config.Profile{"fictional": {Harness: "codex", Model: new("fictional-model"), Auth: config.Auth{Mode: "api_key", APIKeyEnv: "MODEL", BaseURL: "https://model.invalid/v1"}}}
				s.Profiles.Templates = map[string]config.Template{"isolated": {}}
				create.Configuration.Limits = session.Limits{RunTimeoutSeconds: 600, MaxSessionTokens: 20000}
				record.Configuration, err = config.Resolve(create.Configuration, s.Profiles, nil, 0)
				if err != nil {
					t.Fatal(err)
				}
				sign := func(key ed25519.PrivateKey, e replyEvidence, kind string) {
					t.Helper()
					if e.Issued == 0 {
						e.Issued = time.Now().Unix()
						e.Until = e.Issued + 600
					}
					raw, _ := json.Marshal(e)
					seal, _ := json.Marshal(replySeal{Issued: e.Issued, Until: e.Until, Signature: ed25519.Sign(key, raw)})
					if err := os.WriteFile(filepath.Join(p.Evidence, rid.String()+"."+kind+".json"), seal, 0600); err != nil {
						t.Fatal(err)
					}
				}
				shared := cfg
				shared.SecretEnv = "CONNECTOR"
				if client.VerifyAssignment(shared, task) == nil {
					t.Fatal("shared issuer and connector reference")
				}
				missing := cfg
				missing.AudienceConnectors = nil
				missing.AudienceSecretEnv = "CONNECTOR"
				missing.AudienceEndpoint = "https://receiver.invalid/witness"
				if client.VerifyAssignment(missing, task) == nil {
					t.Fatal("unbound source")
				}
				p.Source = strings.Repeat("0", 32)
				if _, err := s.issueCredentials(ctx, a); err == nil || calls != 0 || checks != 0 {
					t.Fatal("wrong installation reached issuer or witness")
				}
				p.Source = task.Delivery.Source
				current = false
				if _, err := s.issueCredentials(ctx, a); err == nil || calls != 0 {
					t.Fatal("revoked before admission")
				}
				current = true
				if err := unusedInvocation(ctx, tx, task.InvocationID); err != nil {
					t.Fatal(err)
				}
				state, err := s.issueCredentials(ctx, a)
				if err != nil || checks != 2 || public && (calls != 0 || len(state.Entries) != 0) || !public && (calls != 1 || len(state.Entries) != 1) {
					t.Fatalf("issue %v witness %d provider %d", err, checks, calls)
				}
				for _, alter := range []func(*session.ResolvedConfiguration){
					func(c *session.ResolvedConfiguration) { c.Public.Agent.Model = "other" },
					func(c *session.ResolvedConfiguration) { c.Public.Agent.Instructions = "group" },
					func(c *session.ResolvedConfiguration) { c.Public.Sandbox.Services = []session.Service{{Code: "extra"}} },
					func(c *session.ResolvedConfiguration) { c.Public.Hooks.BeforeRun = new("script") },
					func(c *session.ResolvedConfiguration) { c.Credentials.Mode = "account" },
					func(c *session.ResolvedConfiguration) { c.Credentials.BaseURL = "https://other.invalid" },
					func(c *session.ResolvedConfiguration) { c.Public.Sandbox.Template = "other" },
				} {
					bad := record
					alter(&bad.Configuration)
					if s.checkCredentials(ctx, tx, bad, a, state) == nil {
						t.Fatal("unapproved profile")
					}
				}
				if err := s.checkCredentials(ctx, tx, record, a, state); err != nil || tx.Locked != LockKey("invocation:"+task.InvocationID.String()) {
					t.Fatalf("admission lock %v", err)
				}
				if err := s.insertCredentials(ctx, tx, record, rid, state); err != nil || tx.Accepted != 1 || tx.Row.InvocationID != task.InvocationID {
					t.Fatal("not persisted", err)
				}
				digest, err := fingerprint(a)
				if err != nil {
					t.Fatal(err)
				}
				tx.Key = a.Key
				tx.Prior = db.GetIdempotencyRow{Fingerprint: digest, SessionID: sid, RunID: rid, MessageID: uuid.New()}
				restart := func() {
					raw, err := json.Marshal(tx)
					if err != nil {
						t.Fatal(err)
					}
					tx = &replyTx{}
					if json.Unmarshal(raw, tx) != nil {
						t.Fatal("restart")
					}
					s = Store{Profiles: s.Profiles, Cipher: cipher, CredentialClient: client}
				}
				restart()
				saved, err := s.credentials(ctx, tx, sid, rid)
				if err != nil || saved.Context.InvocationID != task.InvocationID || publicReply(saved) != public {
					t.Fatal("encrypted restart", err)
				}
				if delay == 0 {
					testOperator(t, s, tx, record, task, isoKey, true)
				}
				record.SandboxID = new("synthetic-box")
				record.LaunchID = new(uuid.New())
				record.ProcessID = new(101)
				record.ThreadID = new("fresh")
				if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil {
					t.Fatal("absence of isolation proof")
				}
				iso := expectedReply(task, record, rid, *record.SandboxID)
				sign(reviewKey, iso, "isolation")
				if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil {
					t.Fatal("reviewer attesting sandbox")
				}
				for _, alter := range []func(*replyEvidence){
					func(e *replyEvidence) { e.Sandbox = "other" },
					func(e *replyEvidence) { e.Run = uuid.New() },
					func(e *replyEvidence) { e.Purpose = "tools-and-group-history" },
					func(e *replyEvidence) { e.Issued = time.Now().Unix() - 120; e.Until = e.Issued + 20 },
				} {
					bad := iso
					alter(&bad)
					sign(isoKey, bad, "isolation")
					if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil {
						t.Fatal("isolation mismatch")
					}
				}
				sign(isoKey, iso, "isolation")
				// A restored reply cannot take its author from a different role,
				// even when the subject ID and the signed assignment still match.
				mismatched := saved
				mismatched.Context.Subject.Namespace += "-unrelated"
				// The initial check precedes sandbox provisioning and must bind
				// the same author just as the post-provisioning check does.
				unprovisioned := record
				unprovisioned.SandboxID = nil
				if launch, err := s.CheckReplyStart(ctx, unprovisioned, rid, saved); err != nil || launch != nil {
					t.Fatal("valid provisioning stage rejected", err)
				}
				if launch, err := s.CheckReplyStart(ctx, unprovisioned, rid, mismatched); err == nil || launch != nil {
					t.Fatal("pre-provisioning accepted another namespace")
				}
				stranger := saved
				stranger.Context.Subject.ID = strings.Repeat("z", 26)
				for _, other := range []servicecredentials.State{mismatched, stranger} {
					changedAuthor := *create
					changedAuthor.AccessContext = &other.Context
					if _, err := s.Admit(ctx, Admission{Key: a.Key, Create: &changedAuthor}); err == nil {
						t.Fatal("original key admitted a mismatched author")
					} else if problem, ok := errors.AsType[*session.APIError](err); !ok || problem.Problem.Code != "invalid_assignment" {
						t.Fatal("unexpected admission failure", err)
					}
					if launch, err := s.CheckReplyStart(ctx, record, rid, other); err == nil || launch != nil {
						t.Fatal("restored reply started with another author or namespace")
					}
				}
				if _, err := s.CheckReplyStart(ctx, record, rid, saved); err != nil {
					t.Fatal("verified launch", err)
				}
				current = false
				if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil {
					t.Fatal("revoked before launch")
				}
				current = true
				start := RunRecord{ID: rid, SessionID: sid, Number: 1, Status: session.Running}
				user := session.Message{ID: tx.Prior.MessageID, SessionID: sid, RunID: rid, Role: "user", Text: task.Text, DeliveryStatus: new("delivered")}
				msg := []MessageRecord{{Message: user}}
				if _, err := s.PrepareReplyTurn(ctx, record, start, saved, record.Configuration.Public.Agent, msg, false); err == nil {
					t.Fatal("native history")
				}
				launch, err := s.PrepareReplyTurn(ctx, record, start, saved, record.Configuration.Public.Agent, msg, true)
				if err != nil || launch == nil {
					t.Fatal("turn blocked", err)
				}
				tx.Run.ExecutionStartedAt = new(time.Now())
				tx.Run.NativeTurnID = new("one-turn")
				tx.Run.Number = 1
				tx.Session = db.Session(record)
				originalHandler := mux
				client.HTTP = &http.Client{Transport: replyTransport{agentcontract.MattermostReplyDeliveryHandler(func() string { return connector }, func(_ context.Context, x agentcontract.Assignment, b agentcontract.ReplyDelivery) error {
					hash := sha256.Sum256([]byte(answer))
					if !current || x.Digest() != task.Digest() || b.RunID != rid || b.SessionID != sid || b.FinalMessageID != mid || b.TextSHA256 != hex.EncodeToString(hash[:]) || tx.Accepted != 1 {
						return errors.New("delivery denied")
					}
					return nil
				}, originalHandler)}}
				params, _ := json.Marshal(map[string]any{"reply": launch})
				result, _ := json.Marshal(map[string]any{"turn_id": "one-turn"})
				tx.Start = db.Operation{ID: uuid.New(), SessionID: sid, RunID: &rid, MessageID: &user.ID, Kind: "start", Status: "confirmed", Parameters: params, Result: result}
				tx.Answer.CreatedAt = time.Now()
				tx.Run.FinishedAt = new(time.Now())
				inputRaw, _ := json.Marshal(user)
				projected, _ := messageRecord(tx.Answer, nil)
				outputRaw, _ := json.Marshal(projected.Message)
				tx.History = []db.HistoryRow{{Type: "message.updated", Data: inputRaw}, {Type: "message.updated", Data: outputRaw}}
				s.CredentialClient.LookupSecret = func(string) string { return "" }
				if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil {
					t.Fatal("launch without key")
				}
				restart()
				if s.checkCredentials(ctx, tx, record, Admission{RunID: rid, Messages: []session.TextMessage{m}}, servicecredentials.State{}) == nil {
					t.Fatal("steer admitted")
				}
				tx.Row.RevokedAt = new(time.Now())
				if prior, found, err := s.replay(ctx, tx, a, "create", "sessions", digest); err != nil || !found || prior.SessionID != sid || prior.RunID != rid || prior.MessageID != tx.Prior.MessageID {
					t.Fatal("lost original acceptance", err)
				}
				if _, _, err := s.replay(ctx, tx, a, "create", "sessions", "other"); err == nil {
					t.Fatal("changed input accepted")
				}
				if unusedInvocation(ctx, tx, task.InvocationID) == nil {
					t.Fatal("lost accepted invocation")
				}
				other := task
				choice := *r
				other.MattermostReply = &choice
				if public {
					choice.Mode = "author_dm"
					other.Delivery.Chat = strings.Repeat("u", 26)
					other.Delivery.Thread = ""
					other.Audience.Kind, other.Audience.ChannelType, other.Audience.Complete = "exact", "D", true
				} else {
					choice.Mode = "public_text"
					other.Delivery.Chat, other.Delivery.Thread = choice.OriginChat, choice.OriginThread
					other.Audience.Kind, other.Audience.ChannelType, other.Audience.Complete = "public_text", "P", false
				}
				other.Audience.ChannelID = other.Delivery.Chat
				if other.Seal(connector) != nil || other.Digest() == task.Digest() || unusedInvocation(ctx, tx, choice.Invocation(other.Delivery.Source)) == nil {
					t.Fatal("rerouted after acceptance")
				}
				// Ordinary and recovery paths share the very same invocation lock.
				ordinary := state
				ordinary.Entries = map[string]servicecredentials.Entry{"kord": {Grant: servicecredentials.Grant{ExpiresAt: time.Now().Add(time.Minute), RunExpiresAt: time.Now().Add(time.Minute)}}}
				requireReplayConflict := func(label string, err error) {
					t.Helper()
					problem, ok := errors.AsType[*session.APIError](err)
					if !ok || problem == nil || problem.Problem.Code != "invocation_already_accepted" {
						t.Fatal(label, err)
					}
				}
				requireReplayConflict("ordinary replay", s.checkCredentials(ctx, tx, record, Admission{Create: create}, ordinary))
				requireReplayConflict("second acceptance", s.checkCredentials(ctx, tx, record, a, state))
				// The same question can reappear after restart through the ordinary
				// connector with a different author namespace and a valid new grant.
				// Its invocation must still be consumed even without the early check.
				again := task
				again.MattermostReply = nil
				again.Author.Namespace = mismatched.Context.Subject.Namespace
				again.Readers = []agentcontract.Principal{again.Author}
				again.Delivery.Chat, again.Delivery.Thread = r.OriginChat, r.OriginThread
				again.Audience.ChannelID = r.OriginChat
				again.Audience.Kind, again.Audience.ChannelType, again.Audience.Complete = "exact", "P", true
				if again.Seal(connector) != nil || client.VerifyAssignment(cfg, again) != nil {
					t.Fatal("invalid ordinary assignment")
				}
				raw, err := json.Marshal(again)
				if err != nil {
					t.Fatal(err)
				}
				ordinary.Context = mismatched.Context
				ordinary.Context.Assignment = new(json.RawMessage(raw))
				retryCreate := *create
				retryCreate.Configuration.Sandbox.Services = []string{"kord"}
				retryCreate.AccessContext = &ordinary.Context
				retry := Admission{Key: a.Key, Create: &retryCreate}
				retry.normalize()
				if err := retry.validate(); err != nil {
					t.Fatal(err)
				}
				changedDigest, err := fingerprint(retry)
				if err != nil || changedDigest == digest {
					t.Fatal("changed author not represented in fingerprint", err)
				}
				if _, found, err := s.replay(ctx, tx, retry, "create", "sessions", changedDigest); found || err == nil {
					t.Fatal("receipt exposed to another namespace")
				} else if problem, ok := errors.AsType[*session.APIError](err); !ok || problem.Problem.Code != "idempotency_conflict" {
					t.Fatal("unexpected replay failure", err)
				}
				retry.Key = uuid.New()
				if _, found, err := s.replay(ctx, tx, retry, "create", "sessions", changedDigest); found || err != nil {
					t.Fatal("new key must reach the invocation guard", err)
				}
				tx.Locked = 0
				requireReplayConflict("re-keyed ordinary replay after namespace change", s.checkCredentials(ctx, tx, record, retry, ordinary))
				if tx.Locked != LockKey("invocation:"+task.InvocationID.String()) || tx.Accepted != 1 || tx.Claims != 0 {
					t.Fatal("replay changed the original acceptance")
				}
				t.Log("restart: mismatched author rejected, re-keyed ordinary retry blocked, original acceptance retained")
				b, _ := json.Marshal([]any{task.Delivery.Source, agentcontract.CounselWorkflow, sid.String(), rid.String(), mid.String(), 0})
				h := sha256.Sum256(b)
				part := hex.EncodeToString(h[:])
				outputHash := sha256.Sum256([]byte(answer))
				sentText := hex.EncodeToString(outputHash[:])
				transition := func(action string, attempt uuid.UUID, part string, reply *string) (session.DeliveryDecision, error) {
					var binding *string
					if action == "claim" && sentText != "" {
						binding = &sentText
					}
					body, _ := json.Marshal(map[string]any{"action": action, "part_id": part, "part": 0, "parts": 1, "reply_id": reply, "text_sha256": binding})
					req, _ := http.NewRequest("POST", agentcontract.DeliveryPath(sid, rid), bytes.NewReader(body))
					req.Header.Set("Idempotency-Key", attempt.String())
					if agentcontract.SignDeliveryRequest(req, connector, sid, rid) != nil {
						t.Fatal("delivery signature")
					}
					u := DeliveryUpdate{TextSHA256: binding, PartID: part, Parts: 1, Action: action, AttemptID: attempt, Digest: sha256.Sum256(body), Signature: req.Header.Get(agentcontract.AssignmentRequestHeader), ReplyID: reply}
					var out session.DeliveryDecision
					if err := s.confirmReplyClaim(ctx, tx, sid, rid, &u); err != nil {
						return out, err
					}
					err := s.deliveryTransition(ctx, sid, rid, u, false, &out, errors.New("bad transition"))(tx, &record)
					return out, err
				}
				deny := func(reason string, p string) {
					t.Helper()
					if out, err := transition("claim", uuid.New(), p, nil); err == nil || out.Send || tx.Claims != 0 {
						t.Fatalf("unsafe claim %s", reason)
					}
				}
				deny("missing independent approval", part)
				if delay == 0 {
					testOperator(t, s, tx, record, task, reviewKey, false)
				}
				review := iso
				review.Final = mid
				review.Text = answer
				review.Purpose = "orpheus.mm.v1/review/author-only"
				if public {
					review.Purpose = "orpheus.mm.v1/review/allowed-for-everyone"
				}
				sign(isoKey, review, "review")
				deny("runtime cannot approve text", part)
				for _, alter := range []func(*replyEvidence){
					func(e *replyEvidence) { e.Text = sentText },
					func(e *replyEvidence) { e.Text += " extra" },
					func(e *replyEvidence) { e.Purpose = "other" },
					func(e *replyEvidence) { e.Author.PrincipalID = "999" },
					func(e *replyEvidence) { e.Destination.Chat = strings.Repeat("x", 26) },
					func(e *replyEvidence) { e.Digest = "other" },
					func(e *replyEvidence) { e.Run = uuid.New() },
					func(e *replyEvidence) { e.Final = uuid.New() },
					func(e *replyEvidence) { e.Issued = time.Now().Unix() - 120; e.Until = e.Issued + 10 },
				} {
					bad := review
					alter(&bad)
					sign(reviewKey, bad, "review")
					deny("mismatched review", part)
				}
				sign(reviewKey, review, "review")
				sentText = ""
				deny("absent binding", part)
				sentText = strings.Repeat("a", 64)
				deny("changed submitted bytes", part)
				sentText = hex.EncodeToString(outputHash[:])
				// A previously accepted request and an authentic review must
				// still match both the saved author and the locked session.
				priorAccess := tx.Row.AccessContext
				for _, other := range []servicecredentials.State{mismatched, stranger} {
					wrongAuthor, err := json.Marshal(other.Context)
					if err != nil {
						t.Fatal(err)
					}
					tx.Row.AccessContext = wrongAuthor
					deny("different author or namespace at release", part)
				}
				tx.Row.AccessContext = priorAccess
				// Keep the original in tx.Session for preflight, then simulate
				// a different role being read under the session lock.
				priorRole := record.Namespace
				record.Namespace = new("mattermost/unrelated-role")
				deny("different session role after verification", part)
				record.Namespace = priorRole
				p.Source = strings.Repeat("0", 32)
				deny("source changed after admission", part)
				p.Source = task.Delivery.Source
				current = false
				deny("revoked before release", part)
				current = true
				tx.History = append(tx.History, db.HistoryRow{Type: "tool_call.updated", Data: json.RawMessage("{}")})
				deny("unexpected tool", part)
				tx.History = tx.History[:2]
				tx.Start.Status = "uncertain"
				deny("uncertain launch", part)
				tx.Start.Status = "confirmed"
				deny("second part", strings.Repeat("b", 64))
				tx.Run.CancelRequestedAt = new(time.Now())
				deny("cancel", part)
				tx.Run.CancelRequestedAt = nil
				tx.Answer.Text += " extra"
				deny("different answer", part)
				tx.Answer.Text = answer
				s.CredentialClient.LookupSecret = func(string) string { return strings.Repeat("z", 40) }
				deny("wrong key", part)
				restart()
				if delay > 0 {
					original := bytes.Clone(tx.Row.AccessContext)
					previous := calls
					time.Sleep(delay)
					restart()
					deny("expired review is not authority", part)
					sign(reviewKey, review, "review")
					current = false
					deny("expired or withdrawn permission", part)
					current = true
					if delay > 20*time.Minute {
						if _, err := s.CheckReplyStart(ctx, record, rid, saved); err == nil || client.VerifyAssignment(cfg, task) == nil || client.Confirm(ctx, cfg, "kord", *access) == nil {
							t.Fatal("stale accepted for new work")
						}
						if _, err := s.issueCredentials(ctx, a); err == nil {
							t.Fatal("issued credentials for stale input")
						}
					}
					if calls != previous || !bytes.Equal(original, tx.Row.AccessContext) {
						t.Fatal("grant or assignment changed")
					}
					t.Logf("delay=%v original bytes retained, no fresh issue, expired approval and withdrawn audience rejected", delay)
				}
				attempt := uuid.New()
				if d, err := transition("claim", attempt, part, nil); err != nil || !d.Send {
					t.Fatal("claim", err)
				}
				restart()
				if d, err := transition("claim", uuid.New(), part, nil); err != nil || d.Send {
					t.Fatal("duplicate send", err)
				}
				if _, err := transition("send_unconfirmed", attempt, part, nil); err != nil {
					t.Fatal(err)
				}
				restart()
				current = false
				reply := strings.Repeat("p", 26)
				for range 2 {
					d, err := transition("receipt_verified", attempt, part, &reply)
					if err != nil || d.Send || d.Attempt.Status != "confirmed" || d.Attempt.ReplyID != reply {
						t.Fatal("late receipt", err)
					}
					restart()
				}
				if _, err := transition("receipt_verified", attempt, part, new(strings.Repeat("q", 26))); err == nil {
					t.Fatal("replaced receipt")
				}
				if d, _ := transition("claim", uuid.New(), part, nil); d.Send {
					t.Fatal("sent again after revocation")
				}
				if tx.Accepted != 1 || tx.Claims != 1 || tx.Confirmed != 1 {
					t.Fatal("duplicate")
				}
				t.Logf("synthetic invocation=%s accepted=%d grants=%d send_decisions=%d confirmed=%d", task.InvocationID, tx.Accepted, calls, tx.Claims, tx.Confirmed)
			})
		})
	}
}
