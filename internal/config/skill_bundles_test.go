package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestSkillBindings(t *testing.T) {
	raw := `{"files":[{"path":"report/SKILL.md","previous_sha256":"","content":"report"}]}`
	script := func(command string) string {
		return "#!/bin/sh\n" + skillPrefix + scriptHash(raw) + "\n" + command + "\n"
	}
	before, after := script("prepare"), script("collect")
	binding := fmt.Sprintf(`
[[skill_bundles]]
namespace="telegram/test"
profile="default"
template="codex"
before_run_sha256="%s"
after_run_sha256="%s"
manifest='%s'
`, scriptHash(before), scriptHash(after), raw)
	p, err := ReadProfiles(strings.NewReader(serviceProfiles + binding))
	if err != nil {
		t.Fatal(err)
	}
	for _, bad := range []string{binding + binding, strings.Replace(binding, "codex", "unknown", 1), strings.Replace(binding, "telegram/", "other/", 1), binding + "combined_before_run_sha256='bad'\n", strings.Replace(binding, raw, "{}", 1)} {
		if _, err := ReadProfiles(strings.NewReader(serviceProfiles + bad)); err == nil {
			t.Fatal("accepted invalid binding")
		}
	}
	pinned := func(previous, target string) string {
		return binding + fmt.Sprintf("previous_combined_before_run_sha256=%q\ncombined_before_run_sha256=%q\n", scriptHash(previous), scriptHash(target))
	}
	first, second := pinned("original", "target"), pinned("rollback", "target")
	for _, pair := range []string{first + second, second + first} {
		if _, err := ReadProfiles(strings.NewReader(serviceProfiles + pair)); err != nil {
			t.Fatal("rejected two pinned predecessors", err)
		}
	}
	for name, conflict := range map[string]string{
		"duplicate":                first + second + first,
		"different target":         first + pinned("rollback", "other"),
		"different manifest bytes": first + strings.Replace(second, raw, raw+" ", 1),
		"unpinned first":           binding + first,
		"unpinned last":            first + binding,
	} {
		if _, err := ReadProfiles(strings.NewReader(serviceProfiles + conflict)); err == nil {
			t.Errorf("accepted conflicting bindings (%s)", name)
		}
	}
	ns := "telegram/test"
	c := session.Configuration{Agent: session.AgentConfiguration{Profile: "default"}, Sandbox: session.SandboxConfiguration{Template: "codex"}, Hooks: session.HooksConfiguration{BeforeRun: &before, AfterRun: &after}}
	if got, err := p.SessionSkills(&ns, c); err != nil || got != raw {
		t.Fatal(err)
	}
	if _, err := p.SessionSkills(new("telegram/other"), c); err == nil {
		t.Fatal("cross-workflow manifest")
	}
	for _, edit := range []func(*session.Configuration){
		func(c *session.Configuration) { c.Agent.Profile = "other" },
		func(c *session.Configuration) { c.Sandbox.Template = "other" },
		func(c *session.Configuration) { c.Hooks.AfterRun = nil },
		func(c *session.Configuration) { c.Hooks.AfterRun = new(after + "extra") },
		func(c *session.Configuration) { c.Hooks.BeforeRun = new(script("unknown")) },
		func(c *session.Configuration) {
			c.Hooks.BeforeRun = new(strings.Replace(before, scriptHash(raw), scriptHash("other"), 1))
		},
	} {
		other := c
		edit(&other)
		if _, err := p.SessionSkills(&ns, other); err == nil {
			t.Fatal("accepted a different skill binding")
		}
	}
	p.SkillBundles[0].Manifest += " "
	if _, err := p.SessionSkills(&ns, c); err == nil {
		t.Fatal("accepted a changed manifest")
	}
}
func TestSkillServiceRefresh(t *testing.T) {
	p, input := hookProfiles()
	oldBefore, oldAfter := "#!/bin/sh\n# prepare\n", "#!/bin/sh\n# export\n"
	input.Hooks = &session.HooksInput{BeforeRun: &oldBefore, AfterRun: &oldAfter}
	input.Sandbox.Services = []string{"report"}
	p.Services["report"] = Service{BeforeRun: new("#!/bin/sh\n# old\n")}
	p.Services["unselected"] = Service{BeforeRun: new("#!/bin/sh\n# another\n")}
	prev, err := Resolve(input, p, nil, DefaultMaxSessionTokens)
	if err != nil {
		t.Fatal(err)
	}
	raw := `{"files":[{"path":"report/SKILL.md","previous_sha256":"","content":"approved"}]}`
	before, after := strings.Replace(oldBefore, "# prepare", skillPrefix+scriptHash(raw)+"\n# first", 1), strings.Replace(oldAfter, "# export", skillPrefix+scriptHash(raw)+"\n# second", 1)
	input.Hooks = &session.HooksInput{BeforeRun: &before, AfterRun: &after}
	p.Services["report"] = Service{BeforeRun: new("#!/bin/sh\n# new\n")}
	next, err := Resolve(input, p, nil, DefaultMaxSessionTokens)
	if err != nil {
		t.Fatal(err)
	}
	previous := scriptHash(*prev.Public.Hooks.BeforeRun)
	change := session.FileScripts{ExpectedBeforeRunSHA256: previous, ExpectedAfterRunSHA256: scriptHash(oldAfter), BeforeRun: before, AfterRun: after}
	p.FileScriptUpdates = []FileScriptUpdate{{Connector: "mattermost", PreviousBeforeRunSHA256: scriptHash(oldBefore), PreviousAfterRunSHA256: scriptHash(oldAfter), BeforeRunSHA256: scriptHash(before), AfterRunSHA256: scriptHash(after)}}
	ns := "mattermost/test"
	b := SkillBundle{Namespace: ns, Profile: "default", Template: "template", BeforeRunSHA256: scriptHash(before), AfterRunSHA256: scriptHash(after), Manifest: raw}
	p.SkillBundles = []SkillBundle{b}
	got, err := p.RefreshSessionScripts(ns, prev.Public, change)
	if err != nil || !reflect.DeepEqual(frozenBeforeRun(session.Configuration{Hooks: got, Sandbox: prev.Public.Sandbox}), []string{before, "#!/bin/sh\n# old\n"}) {
		t.Fatal("unapproved change of service", err)
	}
	p.SkillBundles[0].PreviousCombined = previous
	p.SkillBundles[0].Combined = scriptHash(*next.Public.Hooks.BeforeRun)
	got, err = p.RefreshSessionScripts(ns, prev.Public, change)
	if err != nil || !reflect.DeepEqual(got, next.Public.Hooks) {
		t.Fatal("approved snapshot not installed", err)
	}
	p.Services["report"] = Service{BeforeRun: new("#!/bin/sh\n# changed again\n")}
	if _, err := p.RefreshSessionScripts(ns, prev.Public, change); err == nil {
		t.Fatal("drift in service catalog")
	}
	if _, err := p.SessionSkills(&ns, next.Public); err != nil {
		t.Fatal("accepted snapshot depended on later drift", err)
	}
	p.SkillBundles = nil
	if _, err := p.RefreshSessionScripts(ns, prev.Public, change); err == nil {
		t.Fatal("no approved skill bundle")
	}
}

func TestSkillRefreshAfterRollback(t *testing.T) {
	for _, connector := range []string{"telegram", "mattermost"} {
		t.Run(connector, func(t *testing.T) {
			p, input := hookProfiles()
			ns := connector + "/test"
			input.Sandbox.Services = []string{"report"}
			old := Service{BeforeRun: new("#!/bin/sh\n# original installer\n")}
			updated := Service{BeforeRun: new("#!/bin/sh\n# updated installer\n")}
			manifest := func(from, to string) string {
				return fmt.Sprintf(`{"files":[{"path":"report/SKILL.md","previous_sha256":"%s","content":"%s"}]}`, scriptHash(from), to)
			}
			forward, reverse := manifest("old", "new"), manifest("new", "old")
			snapshot := func(raw string, installer Service) session.Configuration {
				t.Helper()
				header := "#!/bin/sh\n"
				if raw != "" {
					header += skillPrefix + scriptHash(raw) + "\n"
				}
				input.Hooks = &session.HooksInput{BeforeRun: new(header + "# prepare\n"), AfterRun: new(header + "# export\n")}
				p.Services["report"] = installer
				c, err := Resolve(input, p, nil, DefaultMaxSessionTokens)
				if err != nil {
					t.Fatal(err)
				}
				return c.Public
			}
			initial := snapshot("", old)
			restored := snapshot(reverse, old)
			target := snapshot(forward, updated)
			approve := func(from, to session.Configuration, raw string) {
				before, after := *FileScriptBeforeRunSHA256(to), scriptHash(*to.Hooks.AfterRun)
				p.FileScriptUpdates = append(p.FileScriptUpdates, FileScriptUpdate{
					Connector: connector, PreviousBeforeRunSHA256: *FileScriptBeforeRunSHA256(from),
					PreviousAfterRunSHA256: scriptHash(*from.Hooks.AfterRun), BeforeRunSHA256: before, AfterRunSHA256: after,
				})
				p.SkillBundles = append(p.SkillBundles, SkillBundle{
					Namespace: ns, Profile: to.Agent.Profile, Template: to.Sandbox.Template,
					BeforeRunSHA256: before, AfterRunSHA256: after, Manifest: raw,
					PreviousCombined: scriptHash(*from.Hooks.BeforeRun), Combined: scriptHash(*to.Hooks.BeforeRun),
				})
			}
			approve(initial, target, forward)
			approve(target, restored, reverse)
			approve(restored, target, forward)
			if err := p.validateSkillBundles(); err != nil {
				t.Fatal("original and rolled-back sessions must share one target", err)
			}
			change := func(from, to session.Configuration) session.FileScripts {
				return session.FileScripts{
					ExpectedBeforeRunSHA256: scriptHash(*from.Hooks.BeforeRun), ExpectedAfterRunSHA256: scriptHash(*from.Hooks.AfterRun),
					BeforeRun: frozenBeforeRun(to)[0], AfterRun: *to.Hooks.AfterRun,
				}
			}
			refresh := func(from, to session.Configuration, raw string) session.Configuration {
				t.Helper()
				hooks, err := p.RefreshSessionScripts(ns, from, change(from, to))
				if err != nil || !reflect.DeepEqual(hooks, to.Hooks) {
					t.Fatal("wrong installer transition", err)
				}
				from.Hooks = hooks
				if got, err := p.SessionSkills(&ns, from); err != nil || got != raw {
					t.Fatal("wrong stored bundle", err)
				}
				return from
			}
			first := refresh(initial, target, forward)
			p.Services["report"] = old
			back := refresh(first, restored, reverse)
			p.Services["report"] = updated
			refresh(back, target, forward)
			refresh(initial, target, forward)

			// A recognized connector pair cannot authorize a different service wrapper.
			other := snapshot(reverse, Service{BeforeRun: new("#!/bin/sh\n# unrelated installer\n")})
			p.Services["report"] = updated
			if _, err := p.RefreshSessionScripts(ns, other, change(other, target)); err == nil {
				t.Fatal("unapproved predecessor accepted")
			}
			if _, err := p.RefreshSessionScripts(ns, back, change(initial, target)); err == nil {
				t.Fatal("accepted a different session's expected hashes")
			}
			p.FileScriptUpdates = p.FileScriptUpdates[:2]
			if _, err := p.RefreshSessionScripts(ns, back, change(back, target)); err == nil {
				t.Fatal("missing connector transition accepted")
			}
		})
	}
}
