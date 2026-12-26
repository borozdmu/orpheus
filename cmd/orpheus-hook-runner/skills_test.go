package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/orpheus-agents/orpheus/internal/skills"
)

func skillText(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
func skillSet(t *testing.T, first, second, old string) string {
	t.Helper()
	raw, err := json.Marshal(map[string]any{"files": []skills.File{
		{Path: "report/SKILL.md", Previous: &old, Content: &first},
		{Path: "report/scripts/guard.py", Previous: &old, Content: &second},
	}})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestSkillFiles(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".agents", "skills", "report")
	first := filepath.Join(root, "SKILL.md")
	second := filepath.Join(root, "scripts", "guard.py")
	old := skillSet(t, "old", "old", "")
	if err := installSkills(home, old, skills.Digest(old)); err != nil {
		t.Fatal(err)
	}
	next := skillSet(t, "new", "new", skills.Digest("old"))
	write := func(name, text string) {
		t.Helper()
		if err := os.WriteFile(name, []byte(text), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(second, "edited")
	if installSkills(home, next, skills.Digest(next)) == nil || skillText(t, first) != "old" || skillText(t, second) != "edited" {
		t.Fatal("overwrote a draft or changed the first file on a conflict")
	}
	write(second, "old")
	if installSkills(home, next, skills.Digest(old)) == nil || skillText(t, first) != "old" {
		t.Fatal("accepted wrong manifest")
	}
	// A new run after interruption may already have the first target.
	write(first, "new")
	back := skillSet(t, "old", "old", skills.Digest("new"))
	for _, item := range []struct{ raw, want string }{{next, "new"}, {next, "new"}, {back, "old"}} {
		if err := installSkills(home, item.raw, skills.Digest(item.raw)); err != nil || skillText(t, first) != item.want || skillText(t, second) != item.want {
			t.Fatal("incomplete transition", err)
		}
	}
}
func TestSkillRejectsAliases(t *testing.T) {
	for _, name := range []string{".agents", ".agents/skills", ".agents/skills/report", ".agents/skills/report/SKILL.md"} {
		t.Run(name, func(t *testing.T) {
			home := t.TempDir()
			filename := filepath.Join(home, name)
			if err := os.MkdirAll(filepath.Dir(filename), 0700); err != nil {
				t.Fatal(err)
			}
			draft := filepath.Join(home, "workspace")
			if err := os.Mkdir(draft, 0700); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(draft, filename); err != nil {
				t.Fatal(err)
			}
			raw := skillSet(t, "new", "new", "")
			if installSkills(home, raw, skills.Digest(raw)) == nil {
				t.Fatal("followed a link")
			}
			if entries, err := os.ReadDir(draft); err != nil || len(entries) != 0 {
				t.Fatal("workspace changed")
			}
		})
	}
}
func TestSkillRunner(t *testing.T) {
	home := t.TempDir()
	workspace := filepath.Join(home, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	raw := skillSet(t, "approved", "approved", "")
	for _, ok := range []bool{false, true} {
		dir := t.TempDir()
		script := filepath.Join(dir, "script")
		if err := os.WriteFile(script, []byte("#!/bin/sh\nset -eu\ncat ../.agents/skills/report/SKILL.md > seen\n"), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "skills.json"), []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		expected := skills.Digest(raw)
		if !ok {
			expected = skills.Digest("bad")
		}
		if err := run("test", dir, script, workspace, 128, expected); err != nil {
			t.Fatal(err)
		}
		var r result
		if err := json.Unmarshal([]byte(skillText(t, filepath.Join(dir, "result.json"))), &r); err != nil {
			t.Fatal(err)
		}
		if ok != (r.ExitCode != nil && *r.ExitCode == 0) {
			t.Fatal("unexpected hook status")
		}
		file := filepath.Join(workspace, "seen")
		if ok {
			if skillText(t, file) != "approved" {
				t.Fatal("stale skill")
			}
		} else if _, err := os.Stat(file); !os.IsNotExist(err) {
			t.Fatal("ran before verification")
		}
	}
}

func TestSkillVerifyAfterServiceInstall(t *testing.T) {
	home := t.TempDir()
	workspace := filepath.Join(home, "workspace")
	if err := os.Mkdir(workspace, 0700); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	raw := skillSet(t, "approved", "approved", "")
	script := filepath.Join(dir, "script")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho changed > ../.agents/skills/report/SKILL.md\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "skills.json"), []byte(raw), 0600); err != nil {
		t.Fatal(err)
	}
	if err := run("test", dir, script, workspace, 128, skills.Digest(raw)); err != nil {
		t.Fatal(err)
	}
	var r result
	if err := json.Unmarshal([]byte(skillText(t, filepath.Join(dir, "result.json"))), &r); err != nil || r.ExitCode != nil {
		t.Fatal("reported success after a conflicting installer", err)
	}
}

func TestSkillReturnAndReapplyWithAddition(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, ".agents", "skills", "report")
	entry, note := filepath.Join(root, "SKILL.md"), filepath.Join(root, "note.md")
	file := func(name, old, target string) skills.File {
		if old != "" {
			old = skills.Digest(old)
		}
		return skills.File{Path: "report/" + name, Previous: &old, Content: &target}
	}
	install := func(files ...skills.File) error {
		t.Helper()
		raw, err := json.Marshal(map[string][]skills.File{"files": files})
		if err != nil {
			t.Fatal(err)
		}
		return installSkills(home, string(raw), skills.Digest(string(raw)))
	}
	if err := install(file("SKILL.md", "", "old")); err != nil {
		t.Fatal(err)
	}
	forward := []skills.File{file("SKILL.md", "old", "new"), file("note.md", "", "text")}
	for range 2 {
		if err := install(forward...); err != nil || skillText(t, entry) != "new" || skillText(t, note) != "text" {
			t.Fatal("addition did not survive reapplication", err)
		}
		if err := install(file("SKILL.md", "new", "old")); err != nil || skillText(t, entry) != "old" || skillText(t, note) != "text" {
			t.Fatal("return changed the added file", err)
		}
	}
	if err := os.WriteFile(note, []byte("edited"), 0600); err != nil {
		t.Fatal(err)
	}
	if install(forward...) == nil || skillText(t, note) != "edited" || skillText(t, entry) != "old" {
		t.Fatal("replaced a changed note or partially updated the bundle")
	}
}

func TestSkillPreservesPermissions(t *testing.T) {
	defer syscall.Umask(syscall.Umask(0022))
	home := t.TempDir()
	name := filepath.Join(home, ".agents/skills/report/scripts/guard.py")
	install := func(raw string) {
		t.Helper()
		if err := installSkills(home, raw, skills.Digest(raw)); err != nil {
			t.Fatal(err)
		}
	}
	stat := func() os.FileInfo {
		t.Helper()
		info, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		return info
	}
	install(skillSet(t, "old", "old", ""))
	if mode := stat().Mode(); mode != 0600 {
		t.Fatalf("new file mode %o", mode)
	}
	if err := os.Chmod(name, 0775); err != nil {
		t.Fatal(err)
	}
	before := stat().Sys().(*syscall.Stat_t)
	install(skillSet(t, "new", "new", skills.Digest("old")))
	info := stat()
	after := info.Sys().(*syscall.Stat_t)
	if info.Mode() != 0775 || before.Uid != after.Uid || before.Gid != after.Gid || skillText(t, name) != "new" {
		t.Fatalf("replacement mode %o, owner %d:%d", info.Mode(), after.Uid, after.Gid)
	}
}

func TestSkillModeChangedBeforeReplacement(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	for name, content := range map[string]string{"original": "old", "stage": "new"} {
		if err := root.WriteFile(name, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	previous, access, err := skillVersion(root, "original")
	if err != nil {
		t.Fatal(err)
	}
	if err := root.Chmod("original", 0400); err != nil {
		t.Fatal(err)
	}
	if publishSkill(root, "original", "stage", previous, access) == nil {
		t.Fatal("ignored concurrent mode change")
	}
	current, latest, err := skillVersion(root, "original")
	if err != nil || current != previous || latest.mode != 0400 {
		t.Fatal("lost original file or mode change", err)
	}
}

func TestSkillRejectsGroupChange(t *testing.T) {
	home := t.TempDir()
	raw := skillSet(t, "old", "old", "")
	if err := installSkills(home, raw, skills.Digest(raw)); err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(home, ".agents/skills/report")
	name := filepath.Join(dir, "scripts/guard.py")
	info, err := os.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	groups, err := os.Getgroups()
	if err != nil {
		t.Fatal(err)
	}
	for _, gid := range groups {
		if gid == int(info.Sys().(*syscall.Stat_t).Gid) || os.Chown(name, -1, gid) != nil {
			continue
		}
		next := skillSet(t, "new", "new", skills.Digest("old"))
		if installSkills(home, next, skills.Digest(next)) == nil || skillText(t, name) != "old" || skillText(t, filepath.Join(dir, "SKILL.md")) != "old" {
			t.Fatal("replaced files despite a different group")
		}
		return
	}
	t.Skip("no alternate group available")
}
