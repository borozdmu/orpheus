package config

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"

	"github.com/orpheus-agents/orpheus/internal/session"
)

// FileScriptUpdate pins one directed transition of the connector programs.
// Only the operator's profile file supplies these hashes.
type FileScriptUpdate struct {
	Connector               string `toml:"connector"`
	PreviousBeforeRunSHA256 string `toml:"previous_before_run_sha256"`
	PreviousAfterRunSHA256  string `toml:"previous_after_run_sha256"`
	BeforeRunSHA256         string `toml:"before_run_sha256"`
	AfterRunSHA256          string `toml:"after_run_sha256"`
}

func (u FileScriptUpdate) validate() error {
	if u.Connector != "telegram" && u.Connector != "mattermost" {
		return errors.New("invalid file script connector")
	}
	for _, hash := range []string{u.PreviousBeforeRunSHA256, u.PreviousAfterRunSHA256, u.BeforeRunSHA256, u.AfterRunSHA256} {
		if _, err := hex.DecodeString(hash); err != nil || len(hash) != 2*sha256.Size || strings.ToLower(hash) != hash {
			return errors.New("invalid file script SHA-256")
		}
	}
	return nil
}

func scriptHash(script string) string {
	h := sha256.Sum256([]byte(script))
	return hex.EncodeToString(h[:])
}

// RefreshFileScripts compares the effective GET snapshot but only permits
// replacing the pinned connector programs. Never re-resolve service hooks.
func (p Profiles) RefreshFileScripts(connector string, current session.Configuration, change session.FileScripts) (session.HooksConfiguration, error) {
	hooks := current.Hooks
	if hooks.BeforeRun == nil || hooks.AfterRun == nil || scriptHash(*hooks.BeforeRun) != change.ExpectedBeforeRunSHA256 || scriptHash(*hooks.AfterRun) != change.ExpectedAfterRunSHA256 {
		return hooks, session.Problem(409, "file_scripts_changed", "The session's file scripts do not match the expected pair.")
	}
	denied := session.Problem(403, "file_scripts_denied", "This file script transition is not approved.")
	programs := frozenBeforeRun(current)
	if len(programs) == 0 || !slices.Contains(p.FileScriptUpdates, FileScriptUpdate{
		Connector: connector, PreviousBeforeRunSHA256: scriptHash(programs[0]), PreviousAfterRunSHA256: change.ExpectedAfterRunSHA256,
		BeforeRunSHA256: scriptHash(change.BeforeRun), AfterRunSHA256: scriptHash(change.AfterRun),
	}) {
		return hooks, denied
	}
	if _, err := resolveHooks(&session.HooksInput{BeforeRun: &change.BeforeRun, AfterRun: &change.AfterRun}); err != nil {
		return hooks, err
	}
	hooks.BeforeRun = &change.BeforeRun
	hooks.AfterRun = &change.AfterRun
	if len(programs) == 1 {
		return hooks, nil
	}
	programs[0] = change.BeforeRun
	return combineBeforeRun(hooks, programs)
}

// PublishedDraftInstaller identifies the connector script, including the
// canonical service wrapper. A marker in an unrelated installer is ignored.
func PublishedDraftInstaller(current session.Configuration) bool {
	programs := frozenBeforeRun(current)
	return len(programs) > 0 && strings.HasPrefix(programs[0], "#!/bin/sh\nset -eu # orpheus-published-draft-v1\n")
}

// FileScriptBeforeRunSHA256 lets connectors compare both of their programs
// without having to understand the orchestrator's service wrapper.
func FileScriptBeforeRunSHA256(current session.Configuration) *string {
	programs := frozenBeforeRun(current)
	if len(programs) == 0 {
		return nil
	}
	return new(scriptHash(programs[0]))
}

// A compound hook has no separate column for the transport program. Require
// the exact canonical wrapper before reusing its frozen service programs.
func frozenBeforeRun(current session.Configuration) []string {
	hooks := current.Hooks
	if hooks.BeforeRun == nil {
		return nil
	}
	text := *hooks.BeforeRun
	body, wrapped := strings.CutPrefix(text, serviceHookHeader)
	if !wrapped {
		return []string{text}
	}
	var programs []string
	for line := range strings.Lines(body) {
		encoded, ok := strings.CutPrefix(line, serviceHookStart)
		if !ok {
			continue
		}
		encoded, _, _ = strings.Cut(encoded, "'")
		decoded, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			return nil
		}
		programs = append(programs, string(decoded))
	}
	if len(programs) < 2 || len(programs)-1 > len(current.Sandbox.Services) {
		return nil
	}
	original, err := combineBeforeRun(hooks, programs)
	if err != nil || *original.BeforeRun != text {
		return nil
	}
	return programs
}
