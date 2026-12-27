package config

import (
	"errors"
	"strings"

	"github.com/orpheus-agents/orpheus/internal/session"
	"github.com/orpheus-agents/orpheus/internal/skills"
)

// The operator supplies the bytes. A connector requests only a pinned pair
// of programs, never a path, service selection, or script from the catalog.
type SkillBundle struct {
	Namespace        string `toml:"namespace"`
	Profile          string `toml:"profile"`
	Template         string `toml:"template"`
	BeforeRunSHA256  string `toml:"before_run_sha256"`
	AfterRunSHA256   string `toml:"after_run_sha256"`
	Manifest         string `toml:"manifest"`
	PreviousCombined string `toml:"previous_combined_before_run_sha256"`
	Combined         string `toml:"combined_before_run_sha256"`
}

func (p Profiles) validateSkillBundles() error {
	type target struct {
		manifest, combined string
		predecessors       map[string]bool
	}
	seen := map[[5]string]target{}
	for _, b := range p.SkillBundles {
		connector, workflow, _ := strings.Cut(b.Namespace, "/")
		_, profile := p.Profiles[b.Profile]
		_, template := p.Templates[b.Template]
		key := [5]string{b.Namespace, b.Profile, b.Template, b.BeforeRunSHA256, b.AfterRunSHA256}
		if !profile || !template || workflow == "" || (connector != "telegram" && connector != "mattermost") || !skills.ValidHash(b.BeforeRunSHA256) || !skills.ValidHash(b.AfterRunSHA256) {
			return errors.New("invalid skill bundle binding")
		}
		if b.PreviousCombined != "" || b.Combined != "" {
			if !skills.ValidHash(b.PreviousCombined) || !skills.ValidHash(b.Combined) {
				return errors.New("invalid service installer transition")
			}
		}
		// A rollback marks the restored scripts, so the same target may have
		// several exact predecessors. Its stored snapshot must stay unambiguous.
		if prior, ok := seen[key]; ok {
			if prior.manifest != b.Manifest || prior.combined != b.Combined || prior.predecessors[b.PreviousCombined] {
				return errors.New("conflicting or duplicate skill bundle binding")
			}
			prior.predecessors[b.PreviousCombined] = true
			continue
		}
		if _, err := skills.Parse(b.Manifest); err != nil {
			return err
		}
		seen[key] = target{b.Manifest, b.Combined, map[string]bool{b.PreviousCombined: true}}
	}
	return nil
}

const skillPrefix = "# orpheus-skills-sha256="

func skillMarker(script string) (string, bool) {
	_, body, _ := strings.Cut(script, "\n")
	line, _, _ := strings.Cut(body, "\n")
	return strings.CutPrefix(line, skillPrefix)
}

func denySkills() error {
	return session.Problem(403, "file_scripts_denied", "The skill bundle is not approved for this session.")
}

func (p Profiles) bundleFor(namespace *string, c session.Configuration, previousCombined string) (*SkillBundle, error) {
	if c.Hooks.BeforeRun == nil && c.Hooks.AfterRun == nil {
		return nil, nil
	}
	var before, after string
	if c.Hooks.BeforeRun != nil {
		if programs := frozenBeforeRun(c); len(programs) > 0 {
			before = programs[0]
		}
	}
	if c.Hooks.AfterRun != nil {
		after = *c.Hooks.AfterRun
	}
	digest, on := skillMarker(before)
	other, paired := skillMarker(after)
	if !on && !paired {
		return nil, nil
	}
	if namespace == nil || !on || !paired || digest != other || !skills.ValidHash(digest) {
		return nil, denySkills()
	}
	beforeHash, afterHash := scriptHash(before), scriptHash(after)
	for i := range p.SkillBundles {
		b := &p.SkillBundles[i]
		if previousCombined != "" && b.Combined != "" && b.PreviousCombined != previousCombined {
			continue
		}
		if b.Namespace == *namespace && b.Profile == c.Agent.Profile && b.Template == c.Sandbox.Template && b.BeforeRunSHA256 == beforeHash && b.AfterRunSHA256 == afterHash && skills.Digest(b.Manifest) == digest {
			return b, nil
		}
	}
	return nil, denySkills()
}

// SessionSkills validates the stored snapshot at admission and again before
// launching the hook. An absent bundle never silently runs the old skill.
func (p Profiles) SessionSkills(namespace *string, c session.Configuration) (string, error) {
	b, err := p.bundleFor(namespace, c, "")
	if err != nil || b == nil {
		return "", err
	}
	if b.Combined != "" && scriptHash(*c.Hooks.BeforeRun) != b.Combined {
		return "", denySkills()
	}
	return b.Manifest, nil
}

// RefreshSessionScripts preserves the service snapshot unless the operator
// pinned both full programs and the session still selects those services.
func (p Profiles) RefreshSessionScripts(namespace string, current session.Configuration, change session.FileScripts) (session.HooksConfiguration, error) {
	connector, _, _ := strings.Cut(namespace, "/")
	hooks, err := p.RefreshFileScripts(connector, current, change)
	if err != nil {
		return hooks, err
	}
	next := current
	next.Hooks = hooks
	// RefreshFileScripts already matched this digest against the full stored hook.
	b, err := p.bundleFor(&namespace, next, change.ExpectedBeforeRunSHA256)
	if err != nil {
		return hooks, err
	}
	if b == nil {
		if _, marked := skillMarker(*current.Hooks.AfterRun); marked {
			return hooks, denySkills()
		}
		return hooks, nil
	}
	if b.Combined == "" {
		return hooks, nil
	}
	for _, svc := range current.Sandbox.Services {
		if _, ok := p.Services[svc.Code]; !ok {
			return hooks, denySkills()
		}
	}
	hooks.BeforeRun = &change.BeforeRun
	hooks, err = appendServiceBeforeRun(hooks, current.Sandbox.Services, p)
	if err != nil {
		return hooks, err
	}
	if scriptHash(*hooks.BeforeRun) != b.Combined {
		return hooks, denySkills()
	}
	return hooks, nil
}
