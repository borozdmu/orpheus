package codex

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/orpheus-agents/orpheus/internal/harness"
)

type RPCError struct {
	modelFailure  harness.ModelFailure
	Code          int    `json:"code"`
	NativeMessage string `json:"-"`
}

func (e *RPCError) UnmarshalJSON(raw []byte) error {
	var wire struct {
		Code    int             `json:"code"`
		Message string          `json:"message"`
		Data    json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(raw, &wire); err != nil {
		return err
	}
	e.Code, e.NativeMessage = wire.Code, wire.Message
	e.modelFailure = harness.NoModelFailure
	if wire.Code != 401 && wire.Code != 403 {
		e.modelFailure = modelFailure(wire.Data)
	}
	return nil
}

func (e *RPCError) Error() string { return "harness rejected RPC request" }
func (e *RPCError) Unwrap() error { return harness.ErrRejected }

type notification struct {
	Method string          `json:"method"`
	Params json.RawMessage `json:"params"`
}
type rpcMessage struct {
	ID         json.RawMessage `json:"id"`
	Method     string          `json:"method"`
	Params     json.RawMessage `json:"params"`
	Result     json.RawMessage `json:"result"`
	Error      *RPCError       `json:"error"`
	localError error
}

var errResponseTooLarge = errors.New("RPC response exceeds the observation limit")

type RPC struct {
	sandbox         harness.Sandbox
	timeout         time.Duration
	stream          harness.Stream
	cancel          context.CancelFunc
	done            chan struct{}
	writeMu         sync.Mutex
	mu              sync.Mutex
	pending         map[string]chan rpcMessage
	notifications   []notification
	dirty           bool
	limitsDirty     bool
	limitsChanged   chan struct{}
	authInvalidated bool
	disconnected    bool
	decisions       *decisionState
}

func NewRPC(s harness.Sandbox, timeout time.Duration) *RPC {
	return &RPC{sandbox: s, timeout: timeout, pending: map[string]chan rpcMessage{}, limitsChanged: make(chan struct{}, 1)}
}
func (r *RPC) Launch(ctx context.Context, command string, env map[string]string, cwd string) (int, error) {
	streamCtx, cancel := context.WithCancel(ctx)
	stream, pid, err := r.sandbox.Start(streamCtx, command, env, cwd)
	if err != nil {
		cancel()
		return 0, err
	}
	r.begin(streamCtx, cancel, stream)
	return pid, nil
}
func (r *RPC) Attach(ctx context.Context, pid int) error {
	streamCtx, cancel := context.WithCancel(ctx)
	stream, err := r.sandbox.Attach(streamCtx, pid)
	if err != nil {
		cancel()
		return err
	}
	r.begin(streamCtx, cancel, stream)
	return nil
}
func (r *RPC) begin(ctx context.Context, cancel context.CancelFunc, stream harness.Stream) {
	if r.cancel != nil {
		r.cancel()
		<-r.done
	}
	r.decisions = nil
	if h := decisionHandler(ctx); h != nil {
		r.decisions = &decisionState{
			handler: h, stream: stream,
			turns:   make(map[decisionTurn]map[string]startedItem),
			pending: make(map[string]*pendingDecision),
		}
	}
	r.stream = stream
	r.cancel = cancel
	r.done = make(chan struct{})
	r.mu.Lock()
	r.disconnected = false
	r.mu.Unlock()
	go r.read(ctx)
}
func (r *RPC) read(ctx context.Context) {
	defer close(r.done)
	if r.decisions != nil {
		defer r.cancel()
	}
	defer func() {
		r.mu.Lock()
		r.disconnected = true
		r.dirty = true
		r.mu.Unlock()
	}()
	stdout, stderr := r.stream.Stdout(), r.stream.Stderr()
	var buffer []byte
	discard := false
	for stdout != nil || stderr != nil {
		select {
		case <-ctx.Done():
			return
		case _, ok := <-stderr:
			if !ok {
				stderr = nil
			}
		case chunk, ok := <-stdout:
			if !ok {
				stdout = nil
				if r.decisions != nil {
					r.cancel()
				}
				continue
			}
			for len(chunk) > 0 {
				line, rest, complete := bytes.Cut(chunk, []byte{'\n'})
				if !discard {
					if len(buffer)+len(line) > 16<<20 {
						buffer = nil
						discard = true
						if r.decisions != nil {
							r.decisions.invalidate()
						}
						r.mu.Lock()
						r.dirty = true
						r.notifications = nil
						// The ID may occur after the truncated body. Fail all pending
						// calls as uncertain; only read operations may recover/retry.
						for _, ch := range r.pending {
							select {
							case ch <- rpcMessage{localError: errResponseTooLarge}:
							default:
							}
						}
						r.mu.Unlock()
					} else {
						buffer = append(buffer, line...)
					}
				}
				if !complete {
					break
				}
				if !discard && len(bytes.TrimSpace(buffer)) > 0 {
					r.receive(ctx, buffer)
				}
				buffer = nil
				discard = false
				chunk = rest
			}
		}
	}
}
func (r *RPC) markDirty() { r.mu.Lock(); r.dirty = true; r.mu.Unlock() }

// ServerRequest identifies one exact operation. ID is the original JSON string
// or integer. ParamsSHA256 also binds the command, approvalId or questions,
// which may change even if the native item ID is reused.
type ServerRequest struct {
	Method, ID, ThreadID, TurnID, ItemID string
	ParamsSHA256                         [sha256.Size]byte
}

// UserReply is a verified human response, never a field of an app-server frame.
type UserReply struct {
	Request  ServerRequest
	RunID    uuid.UUID
	ScopeKey string
	Answers  map[string][]string
	Decision string
}

// RequestDecisions reads trusted records for the current assignment. Both
// lookups must be local and nonblocking: the stdout reader cannot wait for
// a person or issue another RPC. TakeUserReply must consume a verified reply
// once, even across Attach or an uncertain write. ProviderAccess reports the
// existing Provider decision for this operation without requesting a new grant.
type RequestDecisions interface {
	TakeUserReply(ServerRequest) (UserReply, bool)
	ProviderAccess(ServerRequest) (runID uuid.UUID, scopeKey string, allowed bool)
}

type decisionsKey struct{}

// WithRequestDecisions binds the trusted source to the Launch or Attach
// context. No response or authority is cached on the RPC or in the sandbox.
func WithRequestDecisions(ctx context.Context, source RequestDecisions) context.Context {
	return context.WithValue(ctx, decisionsKey{}, source)
}

func verifiedReply(ctx context.Context, req ServerRequest) (UserReply, bool) {
	source, ok := ctx.Value(decisionsKey{}).(RequestDecisions)
	if !ok || ctx.Err() != nil {
		return UserReply{}, false
	}
	reply, ok := source.TakeUserReply(req)
	if !ok || reply.Request != req || reply.RunID == uuid.Nil || reply.ScopeKey == "" {
		return UserReply{}, false
	}
	run, scope, allowed := source.ProviderAccess(req)
	return reply, allowed && run == reply.RunID && scope == reply.ScopeKey && ctx.Err() == nil
}

type serverError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type serverResponse struct {
	ID     json.RawMessage `json:"id"`
	Result any             `json:"result,omitempty"`
	Error  *serverError    `json:"error,omitempty"`
}

func serverReply(ctx context.Context, m rpcMessage) serverResponse {
	return replyFor(m, func(req ServerRequest) (UserReply, bool) { return verifiedReply(ctx, req) })
}

func replyFor(m rpcMessage, lookup func(ServerRequest) (UserReply, bool)) serverResponse {
	var number int64
	if len(m.ID) == 0 || bytes.Equal(m.ID, []byte("null")) || (m.ID[0] != '"' && json.Unmarshal(m.ID, &number) != nil) {
		return serverResponse{Error: &serverError{-32600, "Invalid request ID"}}
	}
	const input = "item/tool/requestUserInput"
	switch m.Method {
	case input, "item/commandExecution/requestApproval", "item/fileChange/requestApproval":
	default:
		return serverResponse{ID: m.ID, Error: &serverError{-32601, "Client requests are not supported"}}
	}

	var params struct {
		ThreadID  string  `json:"threadId"`
		TurnID    string  `json:"turnId"`
		ItemID    string  `json:"itemId"`
		GrantRoot *string `json:"grantRoot"`
		Questions []struct {
			ID       string  `json:"id"`
			Header   *string `json:"header"`
			Question *string `json:"question"`
		} `json:"questions"`
	}
	invalid := serverResponse{ID: m.ID, Error: &serverError{-32602, "Invalid request parameters"}}
	if json.Unmarshal(m.Params, &params) != nil || params.ThreadID == "" || params.TurnID == "" || params.ItemID == "" {
		return invalid
	}
	req := ServerRequest{
		Method: m.Method, ID: string(m.ID), ThreadID: params.ThreadID,
		TurnID: params.TurnID, ItemID: params.ItemID, ParamsSHA256: sha256.Sum256(m.Params),
	}
	if m.Method != input {
		// Never authorize the session or persist an execution/network policy.
		decision := "decline"
		if reply, ok := lookup(req); ok && len(reply.Answers) == 0 {
			switch reply.Decision {
			case "accept":
				// A file grantRoot requests writes for the rest of the session.
				// A single-operation decision cannot grant that authority.
				if m.Method != "item/fileChange/requestApproval" || params.GrantRoot == nil {
					decision = "accept"
				}
			case "decline", "cancel":
				decision = reply.Decision
			}
		}
		return serverResponse{ID: m.ID, Result: map[string]string{"decision": decision}}
	}

	if len(params.Questions) == 0 {
		return invalid
	}
	ids := make(map[string]bool, len(params.Questions))
	for _, q := range params.Questions {
		if q.ID == "" || ids[q.ID] || q.Header == nil || q.Question == nil {
			return invalid
		}
		ids[q.ID] = true
	}
	type answer struct {
		Answers []string `json:"answers"`
	}
	answers := make(map[string]answer)
	if reply, ok := lookup(req); ok && reply.Decision == "" {
		for id, values := range reply.Answers {
			if !ids[id] || len(values) == 0 {
				clear(answers)
				break
			}
			answers[id] = answer{values}
		}
	}
	return serverResponse{ID: m.ID, Result: map[string]any{"answers": answers}}
}

func (r *RPC) respond(ctx context.Context, message rpcMessage) {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	if ctx.Err() != nil {
		r.markDirty()
		return
	}
	reply := serverReply(ctx, message)
	if ctx.Err() != nil || r.writeLocked(ctx, reply) != nil {
		// The server may have received the reply. Never resend it.
		r.markDirty()
	}
}

func (r *RPC) receive(ctx context.Context, line []byte) {
	var message rpcMessage
	if json.Unmarshal(line, &message) != nil {
		if r.decisions != nil {
			r.decisions.invalidate()
		}
		r.markDirty()
		return
	}
	if message.Method != "" {
		if message.ID != nil {
			if r.decisions != nil {
				r.decisions.respond(ctx, r, message)
			} else {
				r.respond(ctx, message)
			}
			return
		}
		if r.decisions != nil {
			r.decisions.observe(message)
		}
		switch message.Method {
		case "account/rateLimits/updated":
			r.mu.Lock()
			r.limitsDirty = true
			r.signalLimits()
			r.mu.Unlock()
		case "account/updated":
			var update map[string]json.RawMessage
			_ = json.Unmarshal(message.Params, &update)
			var mode string
			authMode, present := update["authMode"]
			invalidated := present && (json.Unmarshal(authMode, &mode) != nil || mode != "chatgpt")
			r.mu.Lock()
			if invalidated {
				r.authInvalidated = true
			}
			r.limitsDirty = true
			r.signalLimits()
			r.mu.Unlock()
		case "item/completed", "item/started", "turn/completed", "turn/started", "thread/tokenUsage/updated":
			r.mu.Lock()
			switch {
			case r.dirty:
				// A complete read will replace this incomplete notification batch.
			case len(r.notifications) < 1024:
				r.notifications = append(r.notifications, notification{message.Method, message.Params})
			default:
				r.dirty = true
				r.notifications = nil
			}
			r.mu.Unlock()
		}
		return
	}
	var id string
	if json.Unmarshal(message.ID, &id) != nil {
		return
	}
	r.mu.Lock()
	ch := r.pending[id]
	if ch != nil {
		select {
		case ch <- message:
		default:
		}
	}
	r.mu.Unlock()
}

// signalLimits is called with mu held and never blocks the stdout reader.
func (r *RPC) signalLimits() {
	select {
	case r.limitsChanged <- struct{}{}:
	default:
	}
}
func (r *RPC) limitsEvents() <-chan struct{} { return r.limitsChanged }
func (r *RPC) takeLimitsDirty() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	dirty := r.limitsDirty
	r.limitsDirty = false
	return dirty
}
func (r *RPC) accountStatus() (disconnected, invalidated bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.disconnected, r.authInvalidated
}
func (r *RPC) accountInitialized() {
	r.mu.Lock()
	r.authInvalidated = false
	r.mu.Unlock()
}
func (r *RPC) write(ctx context.Context, v any) error {
	r.writeMu.Lock()
	defer r.writeMu.Unlock()
	return r.writeLocked(ctx, v)
}

func (r *RPC) writeLocked(ctx context.Context, v any) error {
	return writeTo(ctx, r.stream, v)
}

func writeTo(ctx context.Context, stream harness.Stream, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	if stream == nil {
		return harness.ErrUncertain
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	_, err = stream.Write(ctx, raw)
	return err
}
func (r *RPC) Call(ctx context.Context, method string, params any, dest any) error {
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	id := uuid.NewString()
	ch := make(chan rpcMessage, 1)
	r.mu.Lock()
	r.pending[id] = ch
	r.mu.Unlock()
	defer func() { r.mu.Lock(); delete(r.pending, id); r.mu.Unlock() }()
	err := r.write(ctx, struct {
		ID     string `json:"id"`
		Method string `json:"method"`
		Params any    `json:"params"`
	}{id, method, params})
	if err != nil {
		if errors.Is(err, harness.ErrRejected) {
			return err
		}
		return harness.ErrUncertain
	}
	select {
	case <-ctx.Done():
		return harness.ErrUncertain
	case <-r.done:
		return harness.ErrUncertain
	case reply := <-ch:
		if reply.localError != nil {
			return errors.Join(harness.ErrUncertain, reply.localError)
		}
		if reply.Error != nil {
			return reply.Error
		}
		if dest != nil {
			if len(reply.Result) == 0 {
				return harness.ErrUncertain
			}
			if err := json.Unmarshal(reply.Result, dest); err != nil {
				return harness.ErrUncertain
			}
		}
		return nil
	}
}
func (r *RPC) Initialize(ctx context.Context) error {
	err := r.Call(ctx, "initialize", map[string]any{"clientInfo": map[string]string{"name": "orpheus", "version": "0.1.0"}}, nil)
	if e, ok := errors.AsType[*RPCError](err); ok && strings.Contains(strings.ToLower(e.NativeMessage), "already initialized") {
		return nil
	}
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, r.timeout)
	defer cancel()
	return r.write(ctx, map[string]string{"method": "initialized"})
}
func (r *RPC) updates() (bool, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.notifications) > 0, r.dirty || r.disconnected
}
func (r *RPC) drain() ([]notification, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	n, dirty := r.notifications, r.dirty
	r.notifications = nil
	r.dirty = false
	return n, dirty
}
func (r *RPC) Close() error {
	if r.cancel == nil {
		return nil
	}
	r.cancel()
	err := r.stream.Close()
	<-r.done
	return err
}

// DecisionHandler verifies the author and Provider access for this exact
// request and consumes the decision once, including across reconnects. It must
// honor ctx cancellation. For file changes the JSON and its hash include the
// changes array from the matching item/started on this connection.
type DecisionHandler func(context.Context, ServerRequest, json.RawMessage) (UserReply, bool)

type decisionHandlerKey struct{}

// WithDecisionHandler enables interactive decisions for Launch or Attach and
// the associated thread/start or thread/resume.
func WithDecisionHandler(ctx context.Context, h DecisionHandler) context.Context {
	return context.WithValue(ctx, decisionHandlerKey{}, h)
}

func decisionHandler(ctx context.Context) DecisionHandler {
	h, _ := ctx.Value(decisionHandlerKey{}).(DecisionHandler)
	return h
}

type decisionTurn struct {
	Thread string `json:"threadId"`
	Turn   string `json:"turnId"`
}

type decisionItem struct {
	decisionTurn
	Item string `json:"itemId"`
}

type startedItem struct {
	ID      string          `json:"id"`
	Type    string          `json:"type"`
	Status  string          `json:"status"`
	Command string          `json:"command"`
	Cwd     string          `json:"cwd"`
	Changes json.RawMessage `json:"changes"`
}

type pendingDecision struct {
	item   decisionItem
	cancel context.CancelFunc
}

// One state per connection. Never reconstruct approval authority from history.
// A nil map marks a finished turn. A zero startedItem marks a retired item.
type decisionState struct {
	handler DecisionHandler
	stream  harness.Stream
	mu      sync.Mutex
	turns   map[decisionTurn]map[string]startedItem
	pending map[string]*pendingDecision
}

func (d *decisionState) invalidate() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, p := range d.pending {
		p.cancel()
	}
	for _, items := range d.turns {
		for id := range items {
			items[id] = startedItem{}
		}
	}
}

// finishTurn also retires requests observed before item/started. An Attach
// may receive a command or a question without a lifecycle notification.
func (d *decisionState) finishTurn(turn decisionTurn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.retireTurn(turn)
}

func (d *decisionState) retireTurn(turn decisionTurn) {
	d.turns[turn] = nil
	for _, p := range d.pending {
		if p.item.decisionTurn == turn {
			p.cancel()
		}
	}
}

// A full read or durable recovery can reveal a completion missed on stdout.
// Never use historical items to authorize a new request.
func (d *decisionState) reconcile(thread string, turns []harness.Turn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, turn := range turns {
		key := decisionTurn{thread, turn.NativeID}
		if turn.Status.Terminal() {
			d.retireTurn(key)
			continue
		}
		for _, item := range turn.Items {
			switch item.Status {
			case "completed", "failed", "cancelled":
				d.recordItem(decisionItem{key, item.NativeID}, startedItem{})
			}
		}
	}
}

func (d *decisionState) recordItem(key decisionItem, item startedItem) {
	items, seen := d.turns[key.decisionTurn]
	if !seen {
		items = make(map[string]startedItem)
		d.turns[key.decisionTurn] = items
	}
	if items == nil {
		return
	}
	for _, p := range d.pending {
		if p.item == key {
			p.cancel()
		}
	}
	items[key.Item] = item
}

func (d *decisionState) observe(m rpcMessage) {
	switch m.Method {
	case "item/started", "item/completed", "item/fileChange/patchUpdated",
		"turn/completed", "turn/started", "thread/closed", "serverRequest/resolved":
	default:
		return
	}
	var event struct {
		decisionItem
		ItemData startedItem `json:"item"`
		TurnData struct {
			ID string `json:"id"`
		} `json:"turn"`
		RequestID json.RawMessage `json:"requestId"`
	}
	if json.Unmarshal(m.Params, &event) != nil || event.Thread == "" {
		d.invalidate()
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	switch m.Method {
	case "serverRequest/resolved":
		if p := d.pending[string(event.RequestID)]; p != nil && p.item.Thread == event.Thread {
			p.cancel()
		}
	case "turn/completed":
		d.retireTurn(decisionTurn{event.Thread, event.TurnData.ID})
	case "thread/closed", "turn/started":
		for turn, items := range d.turns {
			if items != nil && turn.Thread == event.Thread && (m.Method == "thread/closed" || turn.Turn != event.TurnData.ID) {
				d.retireTurn(turn)
			}
		}
	default:
		if m.Method != "item/fileChange/patchUpdated" {
			event.Item = event.ItemData.ID
		}
		var item startedItem
		if m.Method == "item/started" && (event.ItemData.Status == "" || event.ItemData.Status == "inProgress") {
			item = event.ItemData
		}
		d.recordItem(event.decisionItem, item)
	}
}

func validChanges(raw json.RawMessage) bool {
	var changes []struct {
		Path string `json:"path"`
		Kind struct {
			Type string  `json:"type"`
			Move *string `json:"move_path"`
		} `json:"kind"`
		Diff *string `json:"diff"`
	}
	if json.Unmarshal(raw, &changes) != nil || len(changes) == 0 {
		return false
	}
	for _, c := range changes {
		if strings.TrimSpace(c.Path) == "" || c.Diff == nil ||
			(c.Kind.Type != "add" && c.Kind.Type != "delete" && c.Kind.Type != "update") ||
			(c.Kind.Move != nil && (c.Kind.Type != "update" || strings.TrimSpace(*c.Kind.Move) == "")) {
			return false
		}
	}
	return true
}

// Use only the item captured on the reader when the request arrived.
func bindAction(m *rpcMessage, item startedItem, seen bool) bool {
	if seen && item.ID == "" {
		return false
	}
	switch m.Method {
	case "item/fileChange/requestApproval":
		var params struct {
			Changes   json.RawMessage `json:"changes"`
			GrantRoot *string         `json:"grantRoot"`
		}
		if item.Type != "fileChange" || !validChanges(item.Changes) ||
			json.Unmarshal(m.Params, &params) != nil || params.GrantRoot != nil || params.Changes != nil {
			return false
		}
		// Preserve every original parameter, including the native timestamp.
		m.Params = append(m.Params[:len(m.Params)-1], `,"changes":`...)
		m.Params = append(m.Params, item.Changes...)
		m.Params = append(m.Params, '}')
	case "item/commandExecution/requestApproval":
		var params struct {
			Command string `json:"command"`
			Cwd     string `json:"cwd"`
		}
		if json.Unmarshal(m.Params, &params) != nil || strings.TrimSpace(params.Command) == "" {
			return false
		}
		return !seen || item.Type == "commandExecution" && params.Command == item.Command && params.Cwd == item.Cwd
	case "item/tool/requestUserInput":
		return !seen || item.Type != "fileChange" && item.Type != "commandExecution"
	default:
		return false
	}
	return true
}

func (d *decisionState) respond(ctx context.Context, r *RPC, m rpcMessage) {
	var key decisionItem
	valid := json.Unmarshal(m.Params, &key) == nil && key.Thread != "" && key.Turn != "" && key.Item != ""
	id := string(m.ID)
	ctx, cancel := context.WithCancel(ctx)
	p := &pendingDecision{key, cancel}
	d.mu.Lock()
	if old := d.pending[id]; old != nil {
		// Two outstanding operations cannot share a response ID.
		old.cancel()
		valid = false
	}
	d.pending[id] = p
	items, known := d.turns[key.decisionTurn]
	if valid && !known {
		items = make(map[string]startedItem)
		d.turns[key.decisionTurn] = items
	}
	item, seen := items[key.Item]
	d.mu.Unlock()

	go func() {
		defer func() {
			cancel()
			d.mu.Lock()
			if d.pending[id] == p {
				delete(d.pending, id)
			}
			d.mu.Unlock()
		}()
		allowed := valid && items != nil && ctx.Err() == nil && bindAction(&m, item, seen)
		reply := replyFor(m, func(req ServerRequest) (UserReply, bool) {
			if !allowed || ctx.Err() != nil {
				return UserReply{}, false
			}
			answer, ok := d.handler(ctx, req, m.Params)
			return answer, ok && ctx.Err() == nil && answer.Request == req && answer.RunID != uuid.Nil && answer.ScopeKey != ""
		})
		if ctx.Err() != nil {
			return
		}
		// Only the write is subject to the transport timeout. Never hold
		// writeMu while waiting for the user or a Provider verification.
		r.writeMu.Lock()
		defer r.writeMu.Unlock()
		if ctx.Err() != nil {
			return
		}
		writeCtx, stop := context.WithTimeout(ctx, r.timeout)
		defer stop()
		if err := writeTo(writeCtx, d.stream, reply); err != nil && ctx.Err() == nil {
			r.markDirty()
		}
	}()
}
