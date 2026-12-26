package main

import (
	"crypto/rand"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/orpheus-agents/orpheus/internal/skills"
)

// The session is idle until the entire set is verified. Stage every change
// first. A retry after interruption accepts only the old or the target bytes.
func installSkills(home, raw, digest string) error {
	if skills.Digest(raw) != digest {
		return errors.New("skill manifest changed")
	}
	files, err := skills.Parse(raw)
	if err != nil {
		return err
	}
	base, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = base.Close() }()
	root, err := skillFolder(base, ".agents/skills", true)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	type replacement struct {
		parent      *os.Root
		name, stage string
		previous    string
		access      skillAccess
	}
	var pending []replacement
	for _, file := range files {
		folder, name := filepath.Split(file.Path)
		parent, err := skillFolder(root, strings.TrimSuffix(folder, "/"), true)
		if err != nil {
			return err
		}
		defer func() { _ = parent.Close() }()
		current, access, err := skillVersion(parent, name)
		if err != nil {
			return err
		}
		if current == skills.Digest(*file.Content) {
			continue
		}
		if current != *file.Previous {
			return errors.New("skill predecessor changed")
		}
		stage := ".orpheus-" + rand.Text()
		out, err := parent.OpenFile(stage, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
		if err != nil {
			return err
		}
		defer func() { _ = parent.Remove(stage) }()
		_, writeErr := out.WriteString(*file.Content)
		// Creation applies umask. Restore the exact mode only for replacements.
		if writeErr == nil && current != "" {
			info, err := out.Stat()
			if err != nil {
				writeErr = err
			} else if staged := accessOf(info); staged.uid != access.uid || staged.gid != access.gid {
				writeErr = errors.New("skill replacement owner or group differs")
			} else {
				writeErr = out.Chmod(access.mode)
			}
		}
		if err := errors.Join(writeErr, out.Close()); err != nil {
			return err
		}
		pending = append(pending, replacement{parent, name, stage, current, access})
	}
	for _, p := range pending {
		if err := publishSkill(p.parent, p.name, p.stage, p.previous, p.access); err != nil {
			return err
		}
	}
	return nil
}

type skillAccess struct {
	mode     fs.FileMode
	uid, gid uint32
}

func accessOf(info fs.FileInfo) skillAccess {
	stat := info.Sys().(*syscall.Stat_t)
	return skillAccess{info.Mode(), stat.Uid, stat.Gid}
}

func publishSkill(parent *os.Root, name, stage, previous string, access skillAccess) error {
	if previous == "" {
		return parent.Link(stage, name)
	}
	// Rename replaces the inode, including its owner and group.
	staged, err := parent.Lstat(stage)
	if err != nil || accessOf(staged) != access {
		return errors.New("skill replacement permissions differ")
	}
	current, latest, err := skillVersion(parent, name)
	if err != nil || current != previous || latest != access {
		return errors.New("skill changed before installation")
	}
	return parent.Rename(stage, name)
}

func verifySkills(home, raw string) error {
	files, err := skills.Parse(raw)
	if err != nil {
		return err
	}
	base, err := os.OpenRoot(home)
	if err != nil {
		return err
	}
	defer func() { _ = base.Close() }()
	for _, file := range files {
		dir, name := filepath.Split(".agents/skills/" + file.Path)
		parent, err := skillFolder(base, strings.TrimSuffix(dir, "/"), false)
		if err != nil {
			return err
		}
		current, _, err := skillVersion(parent, name)
		_ = parent.Close()
		if err != nil || current != skills.Digest(*file.Content) {
			return errors.New("skill installation not confirmed")
		}
	}
	return nil
}

// Descend one real directory at a time. A link inside the home directory
// must not redirect an update to workspace files or another skill.
func skillFolder(root *os.Root, path string, create bool) (*os.Root, error) {
	dir, err := root.OpenRoot(".")
	if err != nil {
		return nil, err
	}
	if path == "" {
		return dir, nil
	}
	for part := range strings.SplitSeq(path, "/") {
		info, err := dir.Lstat(part)
		if create && errors.Is(err, fs.ErrNotExist) {
			if err = dir.Mkdir(part, 0700); err == nil {
				info, err = dir.Lstat(part)
			}
		}
		if err != nil || !info.IsDir() {
			_ = dir.Close()
			return nil, errors.New("invalid skill directory")
		}
		next, err := dir.OpenRoot(part)
		_ = dir.Close()
		if err != nil {
			return nil, err
		}
		dir = next
	}
	return dir, nil
}

func skillVersion(root *os.Root, name string) (string, skillAccess, error) {
	info, err := root.Lstat(name)
	if errors.Is(err, fs.ErrNotExist) {
		return "", skillAccess{}, nil
	}
	if err != nil || !info.Mode().IsRegular() {
		return "", skillAccess{}, errors.New("invalid skill file")
	}
	data, err := root.ReadFile(name)
	if err != nil {
		return "", skillAccess{}, err
	}
	digest := skills.Digest(string(data))
	latest, err := root.Lstat(name)
	if err != nil || !os.SameFile(info, latest) || accessOf(info) != accessOf(latest) {
		return "", skillAccess{}, errors.New("skill changed while reading")
	}
	return digest, accessOf(latest), nil
}
