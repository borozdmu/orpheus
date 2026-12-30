package agentbox

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	sdk "github.com/abox-dev/sdk/packages/go-sdk"
)

type memoryControl func(*http.Request) (*http.Response, error)

func (f memoryControl) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestCounselBox(t *testing.T) {
	ctx := context.Background()
	start := time.Now().UTC().Add(-time.Second)
	deadline := start.Add(2 * time.Minute).Unix()
	targets := []string{"model.invalid", "personal.invalid"}
	meta := map[string]string{"orpheus_session_id": "session", "orpheus_operation_id": "op"}
	list := `[{"sandboxID":"sbx","state":"running"}]`
	detail := map[string]any{"sandboxID": "sbx", "templateID": "pinned", "state": "running", "startedAt": start, "endAt": start.Add(5 * time.Minute), "metadata": meta, "allowInternetAccess": false, "network": map[string]any{"allowPublicTraffic": false, "allowOut": targets}}
	creates := 0
	transport := memoryControl(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host != "control.invalid" {
			t.Fatal("unexpected SDK host")
		}
		raw, code := "", 200
		switch r.Method + " " + r.URL.Path {
		case "GET /v2/sandboxes":
			raw = list
		case "GET /sandboxes/sbx":
			b, _ := json.Marshal(detail)
			raw = string(b)
		case "POST /sandboxes":
			creates++
			var req struct {
				Template string                    `json:"templateID"`
				Internet *bool                     `json:"allow_internet_access"`
				Secure   *bool                     `json:"secure"`
				Metadata map[string]string         `json:"metadata"`
				Network  *sdk.SandboxNetworkConfig `json:"network"`
			}
			if json.NewDecoder(r.Body).Decode(&req) != nil || req.Template != "selected" || req.Internet == nil || *req.Internet || req.Secure == nil || !*req.Secure ||
				req.Metadata["orpheus_operation_id"] != "op" || req.Network == nil || req.Network.AllowPublicTraffic == nil || *req.Network.AllowPublicTraffic ||
				req.Network.AllowOut == nil || !slices.Equal(*req.Network.AllowOut, targets) {
				t.Fatal("unrestricted sandbox request")
			}
			code, raw = 400, `{"message":"refuse fixture"}`
		default:
			t.Fatal("unexpected SDK action")
		}
		return &http.Response{StatusCode: code, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(raw)), Request: r}, nil
	})
	c, err := sdk.NewClient(sdk.WithAPIKey("fixture"), sdk.WithAPIURL("https://control.invalid"), sdk.WithHTTPClient(&http.Client{Transport: transport}))
	if err != nil {
		t.Fatal(err)
	}
	p := &Platform{client: c}
	if _, err = p.CreateReply(ctx, "selected", 5*time.Minute, meta, targets); err == nil || creates != 1 {
		t.Fatal("unexpected create behavior")
	}
	check := func(ctx context.Context) bool {
		return p.ReplyEnvironment(ctx, "sbx", "session", "op", "pinned", targets, start, deadline)
	}
	if !check(ctx) {
		t.Fatal("SDK observation rejected")
	}
	for k, v := range map[string]any{"state": "paused", "templateID": "other", "metadata": map[string]string{"orpheus_session_id": "session"}, "startedAt": start.Add(-time.Hour), "endAt": start, "allowInternetAccess": true, "network": nil} {
		old := detail[k]
		detail[k] = v
		if check(ctx) {
			t.Fatal("unverified", k)
		}
		detail[k] = old
	}
	for _, net := range []any{
		map[string]any{"allowOut": targets},
		map[string]any{"allowPublicTraffic": true, "allowOut": targets},
		map[string]any{"allowPublicTraffic": false, "allowOut": []string{"model.invalid", "*"}},
		map[string]any{"allowPublicTraffic": false, "allowOut": targets, "rules": map[string]any{"other.invalid": []any{}}},
	} {
		old := detail["network"]
		detail["network"] = net
		if check(ctx) {
			t.Fatal("ambiguous network")
		}
		detail["network"] = old
	}
	list = `[{"sandboxID":"sbx"},{"sandboxID":"other"}]`
	if check(ctx) || creates != 1 {
		t.Fatal("ambiguous operation or fallback")
	}
}
