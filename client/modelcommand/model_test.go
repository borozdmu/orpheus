package modelcommand

import (
	"strings"
	"testing"

	api "github.com/orpheus-agents/orpheus/client"
)

func TestModelCatalogIsScopedToWorkflow(t *testing.T) {
	items := []api.Profile{
		{Name: "mark", Model: new("alpha"), Codex: api.CodexProfile{Effort: new(api.CodexProfileEffortHigh)}},
		{Name: "mark--fast", Model: new("beta"), Codex: api.CodexProfile{Effort: new(api.CodexProfileEffortLow)}},
		{Name: "finance", Model: new("other")},
	}
	name, msg := Select(items, "mark", "mark--fast", nil)
	if name != "" || !strings.Contains(msg, "Текущая настройка: beta low") || strings.Contains(msg, "other") {
		t.Fatal(name, msg)
	}
	name, msg = Select(items, "mark", "mark", []string{"beta", "low"})
	if name != "mark--fast" || !strings.Contains(msg, "новых разговоров") || !strings.Contains(msg, "beta low") {
		t.Fatal(name)
	}
	for _, args := range [][]string{{"beta", "high"}, {"other", "default"}, {"beta"}} {
		if name, _ := Select(items, "mark", "mark", args); name != "" {
			t.Fatalf("accepted %q", args)
		}
	}
}

func TestDuplicatePairUsesBaseAndAppearsOnce(t *testing.T) {
	base := api.Profile{Name: "bot", Model: new("alpha")}
	variant := base
	variant.Name = "bot--alternative"
	for _, items := range [][]api.Profile{{base, variant}, {variant, base}} {
		name, _ := Select(items, "bot", "bot", []string{"alpha", "default"})
		if name != base.Name {
			t.Fatalf("selected %q", name)
		}
		_, hint := Select(items, "bot", "bot", nil)
		if strings.Count(hint, "\nalpha default\n") != 1 || strings.Count(hint, "alpha default") != 2 {
			t.Fatal(hint)
		}
	}
}

func TestGPTVersionFloorOnlyAffectsDisplay(t *testing.T) {
	items := []api.Profile{
		{Name: "bot", Model: new("gpt-5.99-old")},
		{Name: "bot--six", Model: new("gpt-6.0")},
		{Name: "bot--new", Model: new("gpt-6.2-sol")},
		{Name: "bot--later", Model: new("gpt-10")},
		{Name: "bot--bad", Model: new("gpt-6bad")},
		{Name: "another", Model: new("gpt-7")},
		{Name: "bot--unknown"},
	}
	_, hint := SelectGPT(items, "bot", "bot", nil)
	for _, old := range []string{"gpt-7", "gpt-6bad"} {
		name, reply := SelectGPT(items, "bot", "bot", []string{old, "default"})
		if name != "" || strings.Contains(hint, old) || strings.Contains(reply, old) {
			t.Fatal(name, hint, reply)
		}
	}
	name, msg := SelectGPT(items, "bot", "bot", []string{"gpt-5.99-old", "default"})
	if name != "bot" || !strings.Contains(msg, "следующего задания") || strings.Contains(hint+msg, "gpt-5.99-old") || !strings.Contains(hint, "скрыта") {
		t.Fatal(name, hint, msg)
	}
	for _, p := range items[1:4] {
		name, reply := SelectGPT(items, "bot", "bot", []string{*p.Model, "default"})
		if name != p.Name || !strings.Contains(hint, *p.Model) || !strings.Contains(reply, "следующего задания") || !strings.Contains(reply, *p.Model) {
			t.Fatal(p.Name, name, hint)
		}
	}
	if *items[0].Model != "gpt-5.99-old" {
		t.Fatal("modified original profile")
	}
}

func TestParticipantAndAdminCatalogs(t *testing.T) {
	items := []api.Profile{
		{Name: "bot", Model: new("GPT-5.9")},
		{Name: "bot--six", Model: new("GPT-6")},
		{Name: "bot--other", Model: new("other-2")},
	}
	_, hint := SelectGPT(items, "bot", "bot", nil)
	if strings.Contains(hint, "GPT-5.9") || !strings.Contains(hint, "GPT-6 default") || !strings.Contains(hint, "other-2 default") {
		t.Fatal(hint)
	}
	for _, p := range items {
		args := []string{*p.Model, "default"}
		name, reply := SelectGPT(items, "bot", "bot--six", args)
		if name != p.Name || !strings.Contains(reply, "следующего задания") || strings.Contains(reply, "GPT-5.9") {
			t.Fatal(name, reply)
		}
	}
	_, hint = Select(items, "bot", "bot", nil)
	name, reply := Select(items, "bot", "bot--six", []string{"GPT-5.9", "default"})
	if !strings.Contains(hint, "GPT-5.9 default") || name != "bot" || !strings.Contains(reply, "новых разговоров") {
		t.Fatal(hint, name, reply)
	}
}

func TestNonGPTCatalogStillBoundToProfile(t *testing.T) {
	items := []api.Profile{{Name: "counsel", Model: new("deepseek-v3")}, {Name: "another", Model: new("foreign")}}
	_, hint := SelectGPT(items, "counsel", "counsel", nil)
	name, _ := SelectGPT(items, "counsel", "counsel", []string{"deepseek-v3", "default"})
	if name != "counsel" || !strings.Contains(hint, "deepseek-v3") || strings.Contains(hint, "foreign") {
		t.Fatal(name, hint)
	}
}
