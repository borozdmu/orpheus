package codex

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

const questionParams = `{"threadId":"t","turnId":"u","itemId":"i","isBlocking":true,"questions":[{"id":"q","header":"Test","question":"Private prompt?"}]}`
const fileParams = `{"threadId":"t","turnId":"u","itemId":"i","startedAtMs":123}`
const commandParams = `{"threadId":"t","turnId":"u","itemId":"i","startedAtMs":123,"command":"private command","approvalId":"approval-1"}`

func serverFrame(method, id, params string) []byte {
	return []byte(`{"id":` + id + `,"method":"` + method + `","params":` + params + `}`)
}

func requestReply(t *testing.T, ctx context.Context, method, id, params string) string {
	t.Helper()
	var reply []byte
	rpc := NewRPC(nil, time.Second)
	rpc.stream = &testStream{write: func(raw []byte) {
		if reply != nil {
			t.Fatal("duplicate response")
		}
		reply = raw
	}}
	rpc.receive(ctx, serverFrame(method, id, params))
	var result struct {
		ID     json.RawMessage `json:"id"`
		Result json.RawMessage `json:"result"`
		Error  *RPCError       `json:"error"`
	}
	if err := json.Unmarshal(reply, &result); err != nil || string(result.ID) != id || result.Error != nil || len(result.Result) == 0 {
		t.Fatalf("invalid server reply %s", reply)
	}
	return string(result.Result)
}

func TestServerRequestNoAuthority(t *testing.T) {
	for _, test := range []struct{ method, params, want string }{
		{"item/tool/requestUserInput", questionParams, `{"answers":{}}`},
		{"item/commandExecution/requestApproval", commandParams, `{"decision":"decline"}`},
		{"item/fileChange/requestApproval", fileParams, `{"decision":"decline"}`},
	} {
		t.Run(test.method, func(t *testing.T) {
			if got := requestReply(t, t.Context(), test.method, "9", test.params); got != test.want {
				t.Fatal(got)
			}
		})
	}
}

// These are synthetic records, not answers taken from the Codex request.
type recordedDecisions struct {
	user                      UserReply
	run                       uuid.UUID
	scope                     string
	confirmed, allowed, taken bool
}

func (s *recordedDecisions) TakeUserReply(ServerRequest) (UserReply, bool) {
	if s.taken {
		return UserReply{}, false
	}
	s.taken = true
	return s.user, s.confirmed
}
func (s *recordedDecisions) ProviderAccess(ServerRequest) (uuid.UUID, string, bool) {
	return s.run, s.scope, s.allowed
}

func decisionsFor(method, id, params string) *recordedDecisions {
	run := uuid.New()
	return &recordedDecisions{
		run: run, scope: "original", confirmed: true, allowed: true,
		user: UserReply{
			RunID: run, ScopeKey: "original",
			Request: ServerRequest{Method: method, ID: id, ThreadID: "t", TurnID: "u", ItemID: "i", ParamsSHA256: sha256.Sum256([]byte(params))},
		},
	}
}

func TestServerRequestInputOnlyForVerifiedQuestions(t *testing.T) {
	const method = "item/tool/requestUserInput"
	const id = `"request-5"`
	for name, edit := range map[string]func(*recordedDecisions){
		"recorded answer":      nil,
		"no human":             func(s *recordedDecisions) { s.confirmed = false },
		"provider refusal":     func(s *recordedDecisions) { s.allowed = false },
		"scope changed":        func(s *recordedDecisions) { s.scope = "other" },
		"extra question":       func(s *recordedDecisions) { s.user.Answers["foreign"] = []string{"private"} },
		"approval is not data": func(s *recordedDecisions) { s.user.Decision = "accept" },
		"changed prompt":       func(s *recordedDecisions) { s.user.Request.ParamsSHA256 = sha256.Sum256([]byte("other")) },
	} {
		t.Run(name, func(t *testing.T) {
			s := decisionsFor(method, id, questionParams)
			s.user.Answers = map[string][]string{"q": {"Синий"}}
			want := `{"answers":{"q":{"answers":["Синий"]}}}`
			if edit != nil {
				edit(s)
				want = `{"answers":{}}`
			}
			ctx := WithRequestDecisions(t.Context(), s)
			if got := requestReply(t, ctx, method, id, questionParams); got != want {
				t.Fatal(got)
			}
		})
	}
}

func TestServerRequestApprovalBoundToActionAndGrant(t *testing.T) {
	const method = "item/commandExecution/requestApproval"
	for name, edit := range map[string]func(*recordedDecisions){
		"unconfirmed":         func(s *recordedDecisions) { s.confirmed = false },
		"human declined":      func(s *recordedDecisions) { s.user.Decision = "decline" },
		"provider declined":   func(s *recordedDecisions) { s.allowed = false },
		"no decision":         func(s *recordedDecisions) { s.user.Decision = "" },
		"session approval":    func(s *recordedDecisions) { s.user.Decision = "acceptForSession" },
		"missing grant":       func(s *recordedDecisions) { s.scope = ""; s.user.ScopeKey = "" },
		"another run":         func(s *recordedDecisions) { s.run = uuid.New() },
		"string ID vs number": func(s *recordedDecisions) { s.user.Request.ID = `"12"` },
		"another method":      func(s *recordedDecisions) { s.user.Request.Method = "item/fileChange/requestApproval" },
		"another thread":      func(s *recordedDecisions) { s.user.Request.ThreadID = "other" },
		"another turn":        func(s *recordedDecisions) { s.user.Request.TurnID = "other" },
		"another item":        func(s *recordedDecisions) { s.user.Request.ItemID = "other" },
		"another command": func(s *recordedDecisions) {
			s.user.Request.ParamsSHA256 = sha256.Sum256([]byte(strings.Replace(commandParams, "private", "other", 1)))
		},
		"mixed input": func(s *recordedDecisions) { s.user.Answers = map[string][]string{"q": {"yes"}} },
	} {
		t.Run(name, func(t *testing.T) {
			s := decisionsFor(method, "12", commandParams)
			s.user.Decision = "accept"
			edit(s)
			if got := requestReply(t, WithRequestDecisions(t.Context(), s), method, "12", commandParams); got != `{"decision":"decline"}` {
				t.Fatal(got)
			}
		})
	}
}

func TestServerRequestRejectsUntrustedFieldsAndInvalidFrames(t *testing.T) {
	const method = "item/commandExecution/requestApproval"
	params := strings.TrimSuffix(commandParams, "}") + `,"confirmed":true,"decision":"accept","allowed":true,"scopeKey":"original"}`
	if got := requestReply(t, t.Context(), method, "42", params); got != `{"decision":"decline"}` {
		t.Fatal(got)
	}
	for _, tc := range []struct {
		method, id, params string
		code               int
	}{
		{"tool/requestUserInput", "7", questionParams, -32601},
		{"unknown", "7", commandParams, -32601},
		{"item/tool/requestUserInput", "7", `{"threadId":"t","turnId":"u","itemId":"i","questions":[{"id":"q"}]}`, -32602},
		{method, "null", commandParams, -32600},
		{method, `{"private":42}`, commandParams, -32600},
		{method, "7", `{"command":"private"}`, -32602},
		{"item/tool/requestUserInput", "7", `{"threadId":"t","turnId":"u","itemId":"i","questions":[{"id":"q","header":"a","question":"q?"},{"id":"q","header":"b","question":"p?"}]}`, -32602},
	} {
		s := decisionsFor(tc.method, tc.id, tc.params)
		reply := serverReply(WithRequestDecisions(t.Context(), s), rpcMessage{Method: tc.method, ID: json.RawMessage(tc.id), Params: json.RawMessage(tc.params)})
		raw, err := json.Marshal(reply)
		if err != nil || reply.Error == nil || reply.Error.Code != tc.code || reply.Result != nil || s.taken || strings.Contains(string(raw), "private") {
			t.Errorf("unexpected reply %s", raw)
		}
	}
}

func TestServerRequestReconnect(t *testing.T) {
	const method = "item/commandExecution/requestApproval"
	const accept = `{"id":12,"result":{"decision":"accept"}}`
	const deny = `{"id":12,"result":{"decision":"decline"}}`
	for _, tc := range []struct {
		name          string
		first, failed bool
		scope, want   string
	}{
		{"unused current response", false, false, "original", accept},
		{"consumed before reconnect", true, false, "original", deny},
		{"unknown write outcome", true, true, "original", deny},
		{"changed grant before reconnect", false, false, "replacement", deny},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := decisionsFor(method, "12", commandParams)
			s.user.Decision = "accept"
			for i := range 2 {
				writes := make(chan string, 2)
				stream := &testStream{out: make(chan []byte, 2), errout: make(chan []byte), write: func(raw []byte) { writes <- strings.TrimSpace(string(raw)) }}
				box := &testBox{stream: stream}
				driver := New(box, time.Second, 4096)
				ctx := WithRequestDecisions(t.Context(), s)
				if i == 0 {
					if _, err := driver.rpc.Launch(ctx, "fake", nil, ""); err != nil {
						t.Fatal(err)
					}
					if !tc.first {
						_ = driver.Close()
						continue
					}
				} else {
					s.scope = tc.scope
					if err := driver.Attach(ctx, 123); err != nil {
						t.Fatal(err)
					}
				}
				if i == 0 && tc.failed {
					stream.writeErr = errors.New("lost response")
				}
				frame := append(serverFrame(method, "12", commandParams), '\n')
				stream.out <- frame[:7]
				stream.out <- frame[7:]
				close(stream.out)
				close(stream.errout)
				select {
				case <-driver.rpc.done:
				case <-time.After(2 * time.Second):
					t.Fatal("reader stuck")
				}
				if err := driver.Close(); err != nil {
					t.Fatal(err)
				}
				if i == 0 && tc.failed {
					if !s.taken || len(writes) != 0 {
						t.Fatal("failed write not consumed")
					}
					continue
				}
				want := tc.want
				if i == 0 {
					want = accept
				}
				if len(writes) != 1 || <-writes != want {
					t.Fatalf("incorrect response on connection %d", i)
				}
			}
		})
	}
}

func TestServerRequestFileDecisionIsForOneItem(t *testing.T) {
	const method = "item/fileChange/requestApproval"
	for _, decision := range []string{"accept", "cancel", "decline"} {
		t.Run(decision, func(t *testing.T) {
			s := decisionsFor(method, "41", fileParams)
			s.user.Decision = decision
			ctx := WithRequestDecisions(t.Context(), s)
			if got := requestReply(t, ctx, method, "41", fileParams); got != `{"decision":"`+decision+`"}` {
				t.Fatal(got)
			}
			if got := requestReply(t, ctx, method, "41", fileParams); got != `{"decision":"decline"}` {
				t.Fatal("consumed decision replayed")
			}
		})
	}
}

func TestServerRequestChangedOperationCannotUseOldReply(t *testing.T) {
	for _, tc := range []struct{ name, method, before, after, want string }{
		{"new approval callback", "item/commandExecution/requestApproval", commandParams, strings.Replace(commandParams, "approval-1", "approval-2", 1), `{"decision":"decline"}`},
		{"new question with same ID", "item/tool/requestUserInput", questionParams, strings.Replace(questionParams, "Private prompt?", "Other question?", 1), `{"answers":{}}`},
		{"new file request", "item/fileChange/requestApproval", fileParams, strings.Replace(fileParams, ":123", ":456", 1), `{"decision":"decline"}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := decisionsFor(tc.method, "1", tc.before)
			if tc.before == questionParams {
				s.user.Answers = map[string][]string{"q": {"old"}}
			} else {
				s.user.Decision = "accept"
			}
			if got := requestReply(t, WithRequestDecisions(t.Context(), s), tc.method, "1", tc.after); got != tc.want {
				t.Fatal("old decision reused", got)
			}
		})
	}
}

func TestServerRequestSingleChangeCannotGrantDirectory(t *testing.T) {
	const method = "item/fileChange/requestApproval"
	for _, tc := range []struct{ name, root, decision, want string }{
		{"one change", "null", "accept", "accept"},
		{"directory", `"/synthetic"`, "accept", "decline"},
		{"explicit cancellation", `"/synthetic"`, "cancel", "cancel"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			params := strings.TrimSuffix(fileParams, "}") + `,"grantRoot":` + tc.root + "}"
			s := decisionsFor(method, "1", params)
			s.user.Decision = tc.decision
			if got := requestReply(t, WithRequestDecisions(t.Context(), s), method, "1", params); got != `{"decision":"`+tc.want+`"}` {
				t.Fatal(got)
			}
		})
	}
}

const (
	decisionCommand = "item/commandExecution/requestApproval"
	decisionFile    = "item/fileChange/requestApproval"
	decisionInput   = "item/tool/requestUserInput"
	testChanges     = `[{"path":"a.txt","kind":{"type":"update","move_path":"b.txt"},"diff":"-old\n+new"},{"path":"c","kind":{"type":"add"},"diff":"+test"}]`
	fileStart       = `{"method":"item/started","params":{"threadId":"t","turnId":"u","item":{"id":"i","type":"fileChange","status":"inProgress","changes":` + testChanges + `}}}`
	fileDone        = `{"method":"item/completed","params":{"threadId":"t","turnId":"u","item":{"id":"i","type":"fileChange","status":"completed"}}}`
)

// The sandbox sends only synthetic frames. Ordinary RPC calls get an immediate
// echo so they can be used to exercise both directions while a decision waits.
func decisionBox() (*testBox, chan string) {
	stream := &testStream{out: make(chan []byte, 16), errout: make(chan []byte)}
	replies := make(chan string, 16)
	stream.write = func(raw []byte) {
		var req rpcMessage
		if json.Unmarshal(raw, &req) == nil && req.Method != "" {
			stream.out <- []byte(`{"id":` + string(req.ID) + `,"result":{}}` + "\n")
			return
		}
		replies <- strings.TrimSpace(string(raw))
	}
	return &testBox{stream: stream}, replies
}

func testDecision(req ServerRequest) UserReply {
	return UserReply{Request: req, RunID: uuid.New(), ScopeKey: "scope", Decision: "accept"}
}

func TestDecisionHandlerDoesNotBlockRPC(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		box, replies := decisionBox()
		d := New(box, time.Second, 4096)
		defer func() { _ = d.Close() }()
		release := make(chan struct{})
		started := false
		ctx := WithDecisionHandler(t.Context(), func(ctx context.Context, req ServerRequest, raw json.RawMessage) (UserReply, bool) {
			if string(raw) != commandParams || req != decisionsFor(decisionCommand, "1", commandParams).user.Request {
				t.Error("operation changed")
			}
			started = true
			select {
			case <-release:
			case <-ctx.Done():
				t.Error("transport deadline cancelled the decision")
			}
			return testDecision(req), true
		})
		if _, err := d.rpc.Launch(ctx, "test", nil, ""); err != nil {
			t.Fatal(err)
		}
		frame := append(serverFrame(decisionCommand, "1", commandParams), '\n')
		box.stream.out <- frame[:4]
		box.stream.out <- frame[4:]
		synctest.Wait()
		if !started {
			t.Fatal("no decision")
		}
		box.stream.out <- []byte(`{"method":"account/rateLimits/updated","params":{}}` + "\n")
		if err := d.rpc.Call(ctx, "thread/read", nil, nil); err != nil {
			t.Fatal(err)
		}
		time.Sleep(3 * time.Second)
		if !d.AccountLimitsDirty() || len(replies) != 0 {
			t.Fatal("blocked notification or premature reply")
		}
		close(release)
		synctest.Wait()
		if len(replies) != 1 || <-replies != `{"id":1,"result":{"decision":"accept"}}` {
			t.Fatal("missing or duplicate approval")
		}
	})
}

func TestDecisionHandlerFileBinding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		box, replies := decisionBox()
		d := New(box, time.Second, 4096)
		defer func() { _ = d.Close() }()
		calls := 0
		var first UserReply
		ctx := WithDecisionHandler(t.Context(), func(_ context.Context, req ServerRequest, raw json.RawMessage) (UserReply, bool) {
			calls++
			if req.ParamsSHA256 != sha256.Sum256(raw) {
				t.Error("wrong operation hash")
			}
			if calls == 1 {
				if string(raw) != strings.TrimSuffix(fileParams, "}")+`,"changes":`+testChanges+`}` {
					t.Errorf("wrong file request %s", raw)
				}
				first = testDecision(req)
			} else if first.Request.ParamsSHA256 == req.ParamsSHA256 {
				t.Error("changed diff did not affect identity")
			}
			return first, true
		})
		if err := d.Attach(ctx, 123); err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ name, start, params, want string }{
			{"missing", "", fileParams, "decline"},
			{"foreign thread", strings.Replace(fileStart, `"t"`, `"other"`, 1), fileParams, "decline"},
			{"foreign turn", strings.Replace(fileStart, `"u"`, `"other"`, 1), fileParams, "decline"},
			{"foreign item", strings.Replace(fileStart, `"i"`, `"other"`, 1), fileParams, "decline"},
			{"wrong type", strings.Replace(fileStart, "fileChange", "commandExecution", 1), fileParams, "decline"},
			{"empty", strings.Replace(fileStart, testChanges, "[]", 1), fileParams, "decline"},
			{"missing diff", strings.Replace(fileStart, `"diff"`, `"other"`, 1), fileParams, "decline"},
			{"empty path", strings.Replace(fileStart, "a.txt", "", 1), fileParams, "decline"},
			{"wrong kind", strings.Replace(fileStart, "update", "bad", 1), fileParams, "decline"},
			{"injected changes", fileStart, strings.TrimSuffix(fileParams, "}") + `,"changes":[]}`, "decline"},
			{"session root", fileStart, strings.TrimSuffix(fileParams, "}") + `,"grantRoot":"/"}`, "decline"},
			{"exact", fileStart, fileParams, "accept"},
			{"old reply", strings.Replace(fileStart, "+new", "+changed", 1), fileParams, "decline"},
			{"completed", fileDone, fileParams, "decline"},
		} {
			if tc.start != "" {
				box.stream.out <- []byte(tc.start + "\n")
			}
			box.stream.out <- append(serverFrame(decisionFile, "1", tc.params), '\n')
			synctest.Wait()
			if len(replies) != 1 || <-replies != `{"id":1,"result":{"decision":"`+tc.want+`"}}` {
				t.Fatal(tc.name)
			}
		}
		if calls != 2 {
			t.Fatalf("invalid request reached the handler, calls=%d", calls)
		}
	})
}

func TestDecisionHandlerCancellation(t *testing.T) {
	for _, tc := range []struct{ name, notification string }{
		{"cancel", ""}, {"interrupt", ""}, {"close", ""}, {"stdout EOF", ""}, {"reattach", ""},
		{"item completed", fileDone},
		{"recovered turn", ""}, {"recovered item", ""},
		{"item replaced", strings.Replace(fileStart, "+new", "+edited", 1)},
		{"patch changed", `{"method":"item/fileChange/patchUpdated","params":{"threadId":"t","turnId":"u","itemId":"i","changes":[]}}`},
		{"turn completed", `{"method":"turn/completed","params":{"threadId":"t","turn":{"id":"u","status":"completed"}}}`},
		{"new model turn", `{"method":"turn/started","params":{"threadId":"t","turn":{"id":"next"}}}`},
		{"resolved", `{"method":"serverRequest/resolved","params":{"threadId":"t","requestId":"r"}}`},
		{"thread closed", `{"method":"thread/closed","params":{"threadId":"t"}}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				box, replies := decisionBox()
				d := New(box, time.Second, 4096)
				defer func() { _ = d.Close() }()
				release := make(chan struct{})
				var waiting context.Context
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				ctx = WithDecisionHandler(ctx, func(c context.Context, req ServerRequest, _ json.RawMessage) (UserReply, bool) {
					waiting = c
					<-release // Deliberately return an approval even after cancellation.
					return testDecision(req), true
				})
				if _, err := d.rpc.Launch(ctx, "test", nil, ""); err != nil {
					t.Fatal(err)
				}
				box.stream.out <- []byte(fileStart + "\n")
				frame := append(serverFrame(decisionFile, `"r"`, fileParams), '\n')
				box.stream.out <- frame
				synctest.Wait()
				if waiting == nil || waiting.Err() != nil {
					t.Fatal("missing pending request")
				}
				switch tc.name {
				case "cancel":
					cancel()
				case "interrupt":
					if err := d.Interrupt(ctx, "t", "u"); err != nil {
						t.Fatal(err)
					}
				case "close":
					if err := d.Close(); err != nil {
						t.Fatal(err)
					}
				case "recovered turn", "recovered item":
					status := "inProgress"
					if tc.name == "recovered turn" {
						status = "completed"
					}
					box.stream.write = func(raw []byte) {
						var request rpcMessage
						if json.Unmarshal(raw, &request) != nil || request.Method != "thread/read" {
							t.Error("unexpected write during recovery")
							return
						}
						box.stream.out <- []byte(`{"id":` + string(request.ID) + `,"result":{"thread":{"id":"t","turns":[{"id":"u","status":"` + status + `","items":[{"id":"i","type":"fileChange","status":"completed"}]}]}}}` + "\n")
					}
					if _, err := d.Snapshot(ctx, "t", nil, 0); err != nil {
						t.Fatal(err)
					}
				case "stdout EOF":
					close(box.stream.out)
				case "reattach":
					next, writes := decisionBox()
					box.stream = next.stream
					if err := d.Attach(ctx, 123); err != nil {
						t.Fatal(err)
					}
					next.stream.out <- frame
					synctest.Wait()
					if len(writes) != 1 || <-writes != `{"id":"r","result":{"decision":"decline"}}` {
						t.Fatal("reused item on Attach")
					}
					close(release)
					synctest.Wait()
					if len(writes) != 0 {
						t.Fatal("late write on new stream")
					}
				default:
					box.stream.out <- []byte(tc.notification + "\n")
				}
				synctest.Wait()
				if waiting.Err() == nil {
					t.Error("decision still active")
				}
				if tc.name != "reattach" {
					close(release)
				}
				synctest.Wait()
				if len(replies) != 0 {
					t.Fatal("late write on old stream")
				}
			})
		})
	}
}

func TestDecisionHandlerRejectsUnboundReplies(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		box, replies := decisionBox()
		d := New(box, time.Second, 4096)
		defer func() { _ = d.Close() }()
		local := decisionsFor(decisionCommand, "1", commandParams)
		local.user.Decision = "accept"
		ctx := WithRequestDecisions(t.Context(), local)
		ctx = WithDecisionHandler(ctx, func(_ context.Context, req ServerRequest, _ json.RawMessage) (UserReply, bool) {
			reply := testDecision(req)
			switch req.ID {
			case "1":
				return reply, false
			case "2":
				reply.RunID = uuid.Nil
			case "3":
				reply.ScopeKey = ""
			case "4":
				reply.Request.ItemID = "neighbor"
			case "5":
				reply.Decision = "acceptForSession"
			case "6":
				reply.Request.ID = "1"
			case "7":
				reply.Request.Method = decisionFile
			case "8":
				reply.Request.ParamsSHA256 = sha256.Sum256([]byte("other"))
			case "9":
				reply.Answers = map[string][]string{"q": {"yes"}}
			case "10":
				reply.Request.TurnID = "next"
			case "11":
				reply.Request.ThreadID = "other"
			case "12":
				reply.Decision = ""
				reply.Answers = map[string][]string{"q": {"test"}}
			default:
				t.Error("unexpected request", req.ID)
			}
			return reply, true
		})
		if err := d.Attach(ctx, 123); err != nil {
			t.Fatal(err)
		}
		for id := range strings.FieldsSeq("1 2 3 4 5 6 7 8 9 10 11") {
			box.stream.out <- append(serverFrame(decisionCommand, id, commandParams), '\n')
			synctest.Wait()
			if len(replies) != 1 || <-replies != `{"id":`+id+`,"result":{"decision":"decline"}}` {
				t.Fatal(id)
			}
		}
		if local.taken {
			t.Fatal("fell back to a different source")
		}
		box.stream.out <- append(serverFrame(decisionInput, "12", questionParams), '\n')
		synctest.Wait()
		if len(replies) != 1 || <-replies != `{"id":12,"result":{"answers":{"q":{"answers":["test"]}}}}` {
			t.Fatal("answers lost")
		}
	})
}

func TestDecisionHandlerConcurrentRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		box, replies := decisionBox()
		d := New(box, time.Second, 4096)
		defer func() { _ = d.Close() }()
		release := make(chan struct{})
		entered := make(chan string, 4)
		ctx := WithDecisionHandler(t.Context(), func(ctx context.Context, req ServerRequest, _ json.RawMessage) (UserReply, bool) {
			entered <- req.ID
			select {
			case <-release:
			case <-ctx.Done():
			}
			return testDecision(req), true
		})
		if err := d.Attach(ctx, 123); err != nil {
			t.Fatal(err)
		}
		start := `{"method":"item/started","params":{"threadId":"t","turnId":"u","item":{"id":"i","type":"commandExecution","command":"private command"}}}`
		box.stream.out <- []byte(start + "\n")
		box.stream.out <- append(serverFrame(decisionCommand, "1", strings.Replace(commandParams, "private", "other", 1)), '\n')
		box.stream.out <- append(serverFrame(decisionCommand, "2", commandParams), '\n')
		box.stream.out <- append(serverFrame(decisionCommand, `"2"`, strings.Replace(commandParams, `"i"`, `"nested"`, 1)), '\n')
		synctest.Wait()
		if len(entered) != 2 || len(replies) != 1 || <-replies != `{"id":1,"result":{"decision":"decline"}}` {
			t.Fatal("mismatched command or blocked request")
		}
		box.stream.out <- []byte(`{"method":"serverRequest/resolved","params":{"threadId":"t","requestId":2}}` + "\n")
		synctest.Wait()
		close(release)
		synctest.Wait()
		if len(replies) != 1 || <-replies != `{"id":"2","result":{"decision":"accept"}}` {
			t.Fatal("wrong callback cancelled")
		}
	})
}
