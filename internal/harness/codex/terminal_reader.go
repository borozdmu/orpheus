package codex

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"time"

	"github.com/orpheus-agents/orpheus/internal/harness"
)

const terminalHistoryLimit = 32 << 20

// RecoverTerminal does not need process RPC, a shell, or a running app-server.
// Only an exact native turn with its explicit completion event may be returned.
func (d *Driver) RecoverTerminal(ctx context.Context, thread, path, turn string) (harness.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	stream, err := d.rpc.sandbox.Read(ctx, path)
	if err != nil {
		return harness.Snapshot{}, err
	}
	defer func() { _ = stream.Close() }()
	raw, err := io.ReadAll(io.LimitReader(stream, terminalHistoryLimit+1))
	if err != nil {
		return harness.Snapshot{}, err
	}
	if len(raw) > terminalHistoryLimit {
		return harness.Snapshot{}, harness.ErrUncertain
	}
	return terminalSnapshot(raw, thread, path, turn, d.limit)
}

func terminalSnapshot(raw []byte, thread, path, target string, limit int) (harness.Snapshot, error) {
	if thread == "" || target == "" || path == "" {
		return harness.Snapshot{}, harness.ErrUncertain
	}
	reader := bufio.NewReader(bytes.NewReader(raw))
	confirmed, current, finished := false, "", false
	started := false
	turn := NativeTurn{ID: target, Status: "completed"}
	completed := map[string]bool{}
	orders := map[string]int64{}
	offset := int64(0)
records:
	for sequence := int64(0); ; sequence++ {
		line, err := reader.ReadBytes('\n')
		if errors.Is(err, io.EOF) {
			break // An incomplete tail never proves completion.
		}
		if err != nil {
			return harness.Snapshot{}, err
		}
		offset += int64(len(line))
		var record struct {
			Type      string `json:"type"`
			Timestamp string `json:"timestamp"`
			Payload   struct {
				ID     string          `json:"id"`
				Type   string          `json:"type"`
				TurnID string          `json:"turn_id"`
				Item   json.RawMessage `json:"item"`
			} `json:"payload"`
		}
		if json.Unmarshal(line, &record) != nil {
			return harness.Snapshot{}, harness.ErrUncertain
		}
		p := record.Payload
		if record.Type == "session_meta" {
			if p.ID != thread || confirmed {
				return harness.Snapshot{}, harness.ErrUncertain
			}
			confirmed = true
		}
		if record.Type != "event_msg" || !confirmed {
			continue
		}
		if p.Type == "task_started" {
			current = p.TurnID
			if current == target {
				started = true
			}
		}
		tid := p.TurnID
		if tid == "" {
			tid = current
		}
		if tid != target || !started {
			continue
		}
		if finished || p.Type == "error" || p.Type == "turn_aborted" {
			return harness.Snapshot{}, harness.ErrUncertain
		}
		switch p.Type {
		case "task_complete":
			finished = true
			break records
		case "item_started", "item_completed":
			item, err := terminalItem(p.Item)
			if err != nil {
				return harness.Snapshot{}, err
			}
			if item.ID == "" {
				return harness.Snapshot{}, harness.ErrUncertain
			}
			if _, ok := orders[item.ID]; !ok {
				orders[item.ID] = sequence
			}
			index := slices.IndexFunc(turn.Items, func(v NativeItem) bool { return v.ID == item.ID })
			if index < 0 {
				turn.Items = append(turn.Items, item)
			} else {
				turn.Items[index] = item
			}
			if p.Type == "item_completed" {
				completed[item.ID] = true
			}
		}
	}
	if !finished || !slices.ContainsFunc(turn.Items, func(item NativeItem) bool {
		return item.Type == "agentMessage" && completed[item.ID] && item.Phase != "commentary" && item.Text != ""
	}) {
		return harness.Snapshot{}, harness.ErrUncertain
	}
	// Never turn an incomplete assistant placeholder into a final answer.
	turn.Items = slices.DeleteFunc(turn.Items, func(item NativeItem) bool {
		return item.Type == "agentMessage" && !completed[item.ID]
	})
	snapshot := Normalize(Thread{ID: thread, Turns: []NativeTurn{turn}}, completed, nil, limit, orders, nil)
	snapshot.Path, snapshot.Offset = &path, offset
	return snapshot, nil
}

func terminalItem(raw json.RawMessage) (NativeItem, error) {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return NativeItem{}, harness.ErrUncertain
	}
	projected := map[string]json.RawMessage{}
	for key, value := range fields {
		parts := strings.Split(key, "_")
		var name strings.Builder
		name.WriteString(parts[0])
		for _, part := range parts[1:] {
			if part != "" {
				name.WriteString(strings.ToUpper(part[:1]) + part[1:])
			}
		}
		projected[name.String()] = value
	}
	raw, err := json.Marshal(projected)
	if err != nil {
		return NativeItem{}, err
	}
	var item NativeItem
	if json.Unmarshal(raw, &item) != nil || item.Type == "" {
		return NativeItem{}, harness.ErrUncertain
	}
	item.Type = strings.ToLower(item.Type[:1]) + item.Type[1:]
	if item.Type == "agentMessage" {
		item.Text = ""
		for _, part := range item.Content {
			item.Text += part.Text
		}
	}
	// Native command output may be only its last chunk; Normalize marks it
	// truncated. Existing complete results are retained by Store.Reconcile.
	return item, nil
}
