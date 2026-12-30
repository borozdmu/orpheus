package codex

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestCounselRuntime(t *testing.T) {
	t.Setenv("FICTIONAL_MODEL", "simulation")
	source := session.Credentials{Mode: "api_key", APIKeyEnv: "FICTIONAL_MODEL", BaseURL: "https://model.invalid/v1"}
	for _, mode := range []string{"public_text", "author_dm"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			box := gatewayFilesystem(t)

			d := New(box, time.Second, 4096)
			defer func() { _ = d.Close() }()
			if d.RestrictReply(mode) != nil {
				t.Fatal("mode")
			}
			path := filepath.Join(box.home, "config.toml")
			if os.WriteFile(path, []byte("[mcp_servers.company]\nurl='https://company.invalid'"), 0600) != nil {
				t.Fatal("file")
			}
			if d.PrepareLaunch(ctx, source) == nil || box.startCalls != 0 {
				t.Fatal("inherited MCP")
			}
			if os.WriteFile(path, nil, 0600) != nil {
				t.Fatal("reset simulation")
			}
			if err := d.PrepareLaunch(ctx, source); err != nil {
				t.Fatal(err)
			}
			if _, err := d.Launch(ctx, nil, box.home, source); err != nil {
				t.Fatal(err)
			}
			for _, part := range []string{"read-only", "features.shell_tool=false", "features.memories=false", "features.multi_agent=false", "web_search="} {
				if !strings.Contains(box.startCommand, part) {
					t.Fatal("missing launch restriction", part)
				}
			}
			if strings.Contains(box.startCommand, "danger-full-access") || mode == "public_text" && !strings.Contains(box.startCommand, "mcp_servers={}") {
				t.Fatal("unrestricted launch")
			}
			agent := session.AgentConfiguration{Model: "fictional-model"}
			for _, scenario := range []string{"history", "network", "wrong_model", "full_access", "clean"} {
				t.Run(scenario, func(t *testing.T) {
					calls := 0
					rpc, b := newRPC(t, func(req map[string]json.RawMessage) any {
						method := string(req["method"])
						var result any
						switch method {
						case `"thread/start"`:
							var params map[string]any
							if json.Unmarshal(req["params"], &params) != nil || params["sandbox"] != "read-only" || params["approvalPolicy"] != "never" || params["threadId"] != nil {
								t.Fatal("unexpected context request")
							}
							policy, model := "readOnly", agent.Model
							var turns []NativeTurn
							switch scenario {
							case "history":
								turns = []NativeTurn{{ID: "old"}}
							case "wrong_model":
								model = "untrusted"
							case "full_access":
								policy = "dangerFullAccess"
							}
							result = map[string]any{"thread": Thread{ID: "fresh", Turns: turns}, "model": model, "sandbox": map[string]any{"type": policy, "networkAccess": scenario == "network"}}
						case `"turn/start"`:
							calls++
							var body struct {
								Input    []struct{ Text string }
								ThreadID string
							}
							if json.Unmarshal(req["params"], &body) != nil || len(body.Input) != 1 || body.Input[0].Text != "question" || body.ThreadID != "fresh" {
								t.Fatal("unexpected model input")
							}
							result = map[string]any{"turn": NativeTurn{ID: "turn"}}
						default:
							t.Fatal("unexpected RPC", method)
						}
						return map[string]any{"id": req["id"], "result": result}
					})
					driver := New(b, time.Second, 4096)
					driver.rpc = rpc
					if driver.RestrictReply(mode) != nil {
						t.Fatal("mode")
					}
					if _, err := driver.OpenContext(ctx, agent, "/isolated", new("old")); err == nil {
						t.Fatal("resumed group")
					}
					thread, err := driver.OpenContext(ctx, agent, "/isolated", nil)
					if scenario != "clean" {
						if err == nil || calls != 0 {
							t.Fatal("unsafe context")
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					if _, err := driver.Start(ctx, agent, thread.NativeID, []string{"history", "question"}); err == nil {
						t.Fatal("injected history")
					}
					if _, err := driver.Start(ctx, agent, thread.NativeID, []string{"question"}); err != nil || calls != 1 {
						t.Fatal("clean turn", err)
					}
					if _, err := driver.Start(ctx, agent, thread.NativeID, []string{"question"}); err == nil || calls != 1 {
						t.Fatal("second turn")
					}
					if driver.Steer(ctx, thread.NativeID, "turn", "extra") == nil {
						t.Fatal("steer")
					}
				})
			}
		})
	}
}

// A shutdown may interrupt PrepareLaunch after its atomic rename but before
// the worker sends Start. Reopening must accept only the same gateway.
func TestCounselPreparedGatewayRecovery(t *testing.T) {
	for _, mode := range []string{"public_text", "author_dm"} {
		t.Run(mode, func(t *testing.T) {
			box := gatewayFilesystem(t)

			path := filepath.Join(box.home, "config.toml")
			if mode == "author_dm" {
				if err := os.WriteFile(path, []byte("[mcp_servers.kord]\ncommand='fixture'\n"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			prepare := func(url string) error {
				d := New(box, time.Second, 4096)
				defer func() { _ = d.Close() }()
				if err := d.RestrictReply(mode); err != nil {
					t.Fatal(err)
				}
				return d.PrepareLaunch(t.Context(), session.Credentials{Mode: "api_key", APIKeyEnv: "MODEL", BaseURL: url})
			}
			const url = "https://model.invalid/v1"
			if err := prepare(url); err != nil {
				t.Fatal(err)
			}
			first, err := os.ReadFile(path)
			if err != nil || len(first) == 0 {
				t.Fatal("no prepared config")
			}
			if err := prepare(url); err != nil {
				t.Fatal("lost rename response blocked recovery", err)
			}
			again, err := os.ReadFile(path)
			if err != nil || string(first) != string(again) || box.startCalls != 0 {
				t.Fatal("changed setup or started process")
			}
			if prepare("https://changed.invalid/v1") == nil {
				t.Fatal("accepted different gateway")
			}
			for _, extra := range []string{"[model_providers.extra]\nname='other'", "[features]\nshell_tool=true", "[mcp_servers.extra]\ncommand='other'", "[model_providers.counsel_gateway.http_headers]\nextra='other'"} {
				if err := os.WriteFile(path, []byte(string(first)+"\n"+extra+"\n"), 0600); err != nil {
					t.Fatal(err)
				}
				if prepare(url) == nil {
					t.Fatal("accepted additional configuration")
				}
			}
		})
	}
}
