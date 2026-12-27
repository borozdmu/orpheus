package codex

import (
	"context"
	"errors"
	"path"
)

// The app-server caches its catalog across turns. Refresh only this directory
// before turn/start and never restart or fork the conversation.
func (d *Driver) ReloadSkills(ctx context.Context, cwd string, files []string) error {
	var reply struct {
		Data []struct {
			Cwd    string
			Skills []struct {
				Path    string
				Enabled bool
			}
			Errors []struct{ Path string }
		}
	}
	if err := d.rpc.Call(ctx, "skills/list", map[string]any{"cwds": []string{cwd}, "forceReload": true}, &reply); err != nil {
		return err
	}
	if len(reply.Data) != 1 || reply.Data[0].Cwd != cwd {
		return errors.New("skill reload did not confirm the workspace")
	}
	// Codex lists skill entry points, not the bundle's supporting files.
	updated := make(map[string]bool, len(files))
	for _, file := range files {
		updated[path.Join(path.Dir(cwd), ".agents/skills", file)] = false
	}
	for _, problem := range reply.Data[0].Errors {
		if _, changed := updated[problem.Path]; problem.Path == "" || changed {
			return errors.New("updated skill rejected by Codex")
		}
	}
	for _, skill := range reply.Data[0].Skills {
		if _, changed := updated[skill.Path]; changed {
			updated[skill.Path] = skill.Enabled
		}
	}
	for file, enabled := range updated {
		if path.Base(file) == "SKILL.md" && !enabled {
			return errors.New("updated skill missing or disabled in Codex")
		}
	}
	return nil
}
