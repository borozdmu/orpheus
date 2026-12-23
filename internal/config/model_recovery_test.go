package config

import (
	"testing"

	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestFallbackModelStaysWithinOriginalProcessing(t *testing.T) {
	p := Profile{Harness: "codex", Model: new("legal"), MaskInput: true, Auth: Auth{Mode: "api_key", APIKeyEnv: "GATEWAY", BaseURL: "https://counsel.invalid/v1"}}
	catalog := Profiles{Templates: map[string]Template{"test": {}}, Profiles: map[string]Profile{"counsel": p}}
	current, err := Resolve(session.ConfigurationInput{Agent: session.AgentInput{Profile: "counsel"}, Sandbox: session.SandboxInput{Template: "test"}, Limits: session.Limits{RunTimeoutSeconds: 60}}, catalog, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	current.InputMasked = true
	selected := session.ModelSelection{Profile: "counsel", Model: "legal", Effort: "high"}
	p.Model = new("other")
	catalog.Profiles["other--x"] = p
	catalog.Profiles["counsel-other"] = p
	for name, change := range map[string]func(*Profile){
		"gateway":  func(p *Profile) { p.Auth.BaseURL = "https://other.invalid/v1" },
		"direct":   func(p *Profile) { p.Auth.BaseURL = "" },
		"identity": func(p *Profile) { p.Auth.APIKeyEnv = "OTHER" },
		"mask":     func(p *Profile) { p.MaskInput = false },
		"alias":    func(p *Profile) { p.Model = new("legal") },
		"harness":  func(p *Profile) { p.Harness = "different" },
	} {
		other := p
		change(&other)
		catalog.Profiles["counsel--"+name] = other
	}
	if got := FallbackModel(catalog, current, selected); got != nil {
		t.Fatal("unapproved fallback", got)
	}
	catalog.Profiles["counsel--allowed"] = p
	p.Codex.Effort = "high"
	catalog.Profiles["counsel--same-effort"] = p
	got := FallbackModel(catalog, current, selected)
	if got == nil || got.Profile != "counsel--same-effort" || got.Model != "other" || got.Effort != "high" {
		t.Fatal(got)
	}
}
