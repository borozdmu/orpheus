package config

import (
	"fmt"
	"reflect"
	"strings"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/session"
)

func TestFileScriptUpdateProfiles(t *testing.T) {
	hash := scriptHash("program")
	rule := fmt.Sprintf(`
[[file_script_updates]]
connector = "telegram"
previous_before_run_sha256 = "%[1]s"
previous_after_run_sha256 = "%[1]s"
before_run_sha256 = "%[2]s"
after_run_sha256 = "%[2]s"
`, hash, scriptHash("next"))
	p, err := ReadProfiles(strings.NewReader(serviceProfiles + rule))
	if err != nil || len(p.FileScriptUpdates) != 1 || p.FileScriptUpdates[0].PreviousAfterRunSHA256 != hash {
		t.Fatal("missing rule", err)
	}
	for _, invalid := range []string{strings.Replace(rule, "telegram", "other", 1), strings.Replace(rule, hash, "", 1), strings.Replace(rule, hash, strings.ToUpper(hash), 1), strings.Replace(rule, hash, strings.Repeat("x", 64), 1), rule + "path='elsewhere'\n"} {
		if _, err := ReadProfiles(strings.NewReader(serviceProfiles + invalid)); err == nil {
			t.Fatal("accepted invalid file script transition")
		}
	}
}

func TestFileScriptRefreshPreservesServicePrograms(t *testing.T) {
	p, in := hookProfiles()
	oldBefore, oldAfter := "#!/bin/sh\n# original\n", "#!/bin/sh\n# result\n"
	newBefore, newAfter := "#!/bin/sh\n# next\n", "#!/bin/sh\n# next result\n"
	in.Hooks = &session.HooksInput{BeforeRun: &oldBefore, AfterRun: &oldAfter, AfterCreate: new("#!/bin/sh\n# once"), BeforeRemove: new("#!/bin/sh\n# last"), TimeoutSeconds: new(72)}
	p.Services = map[string]Service{"a": {BeforeRun: new("#!/bin/sh\necho a\n")}, "b": {BeforeRun: new("#!/usr/bin/env python3\nprint(2)\n")}}
	in.Sandbox.Services = []string{"b", "a"}
	old, err := Resolve(in, p, nil, DefaultMaxSessionTokens)
	if err != nil {
		t.Fatal(err)
	}
	in.Hooks.BeforeRun = &newBefore
	in.Hooks.AfterRun = &newAfter
	target, err := Resolve(in, p, nil, DefaultMaxSessionTokens)
	if err != nil {
		t.Fatal(err)
	}
	// Service selection and bytes belong to the session, even across a catalog change.
	p.Services = map[string]Service{"b": {BeforeRun: new("#!/bin/sh\necho changed\n")}}
	rule := FileScriptUpdate{Connector: "mattermost", PreviousBeforeRunSHA256: scriptHash(oldBefore), PreviousAfterRunSHA256: scriptHash(oldAfter), BeforeRunSHA256: scriptHash(newBefore), AfterRunSHA256: scriptHash(newAfter)}
	p.FileScriptUpdates = []FileScriptUpdate{rule}
	if digest := FileScriptBeforeRunSHA256(old.Public); digest == nil || *digest != rule.PreviousBeforeRunSHA256 || *digest == scriptHash(*old.Public.Hooks.BeforeRun) {
		t.Fatal("connector digest includes service code")
	}
	change := session.FileScripts{ExpectedBeforeRunSHA256: scriptHash(*old.Public.Hooks.BeforeRun), ExpectedAfterRunSHA256: scriptHash(oldAfter), BeforeRun: newBefore, AfterRun: newAfter}
	// Mattermost local workflows can install during preparation without
	// exporting any files. They can compare the program but cannot add a hook.
	local := old.Public
	local.Hooks.AfterRun = nil
	if digest := FileScriptBeforeRunSHA256(local); digest == nil || *digest != rule.PreviousBeforeRunSHA256 {
		t.Fatal("missing local preparation digest")
	}
	if _, err := p.RefreshFileScripts("mattermost", local, change); err == nil {
		t.Fatal("added an exporter to a local session")
	}
	got, err := p.RefreshFileScripts("mattermost", old.Public, change)
	if err != nil || !reflect.DeepEqual(got, target.Public.Hooks) {
		t.Fatal("changed service scripts, hook order or lifecycle", err)
	}
	reverse := session.FileScripts{ExpectedBeforeRunSHA256: scriptHash(*got.BeforeRun), ExpectedAfterRunSHA256: scriptHash(newAfter), BeforeRun: oldBefore, AfterRun: oldAfter}
	if _, err := p.RefreshFileScripts("mattermost", target.Public, reverse); err == nil {
		t.Fatal("implicit downgrade")
	}
	p.FileScriptUpdates = append(p.FileScriptUpdates, FileScriptUpdate{Connector: "mattermost", PreviousBeforeRunSHA256: rule.BeforeRunSHA256, PreviousAfterRunSHA256: rule.AfterRunSHA256, BeforeRunSHA256: rule.PreviousBeforeRunSHA256, AfterRunSHA256: rule.PreviousAfterRunSHA256})
	restored, err := p.RefreshFileScripts("mattermost", target.Public, reverse)
	if err != nil || !reflect.DeepEqual(restored, old.Public.Hooks) {
		t.Fatal("approved rollback did not restore exact pair", err)
	}
	if _, err := p.RefreshFileScripts("telegram", old.Public, change); err == nil {
		t.Fatal("foreign connector")
	}
	for _, invalid := range []string{*old.Public.Hooks.BeforeRun + "echo extra\n", strings.Replace(*old.Public.Hooks.BeforeRun, "chmod 700", "chmod 777", 1), serviceHookHeader + serviceHookStart + "?'", "#!/bin/sh\n# unknown\n"} {
		modified := old.Public
		modified.Hooks.BeforeRun = &invalid
		stale := change
		stale.ExpectedBeforeRunSHA256 = scriptHash(invalid)
		if strings.HasPrefix(invalid, serviceHookHeader) && FileScriptBeforeRunSHA256(modified) != nil {
			t.Fatal("reported a malformed wrapper as current")
		}
		if _, err := p.RefreshFileScripts("mattermost", modified, stale); err == nil {
			t.Fatal("accepted unknown program or edited wrapper")
		}
	}
	for _, invalid := range []string{"missing shebang", "#!/bin/sh\n\x00", "#!/bin/sh\n" + strings.Repeat("x", 50000)} {
		change.BeforeRun = invalid
		p.FileScriptUpdates[0].BeforeRunSHA256 = scriptHash(invalid)
		if _, err := p.RefreshFileScripts("mattermost", old.Public, change); err == nil {
			t.Fatal("bypassed existing hook validation")
		}
	}
}

func TestPublishedDraftInstaller(t *testing.T) {
	const installer = "#!/bin/sh\nset -eu # orpheus-published-draft-v1\nexit 0\n"
	var current session.Configuration
	current.Hooks.BeforeRun = new(installer)
	if !PublishedDraftInstaller(current) {
		t.Fatal("plain connector")
	}
	current.Sandbox.Services = []session.Service{{Code: "kord"}}
	for _, first := range []bool{false, true} {
		scripts := []string{installer, "#!/bin/sh\nexit 0\n"}
		if !first {
			scripts[0], scripts[1] = scripts[1], scripts[0]
		}
		hooks, err := combineBeforeRun(current.Hooks, scripts)
		if err != nil {
			t.Fatal(err)
		}
		current.Hooks = hooks
		if PublishedDraftInstaller(current) != first {
			t.Fatal("only the first script is the connector")
		}
		current.Hooks.BeforeRun = new(*hooks.BeforeRun + "\n")
		if PublishedDraftInstaller(current) {
			t.Fatal("invalid service wrapper")
		}
	}
}
