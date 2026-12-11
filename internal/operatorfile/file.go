// Package operatorfile restricts schedule provisioning to root-owned files in
// protected directories. Do not mount these files into agent sandboxes.
package operatorfile

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

var ErrUnsafe = errors.New("unsafe operator file")

// Group parses a numeric, non-root dedicated service group.
func Group(text string) (int, error) {
	gid, err := strconv.ParseUint(text, 10, 31)
	if err != nil || gid == 0 || strconv.FormatUint(gid, 10) != text {
		return 0, ErrUnsafe
	}
	return int(gid), nil
}

// Parent walks from / using pinned directory descriptors, never following
// symlinks. No unprivileged user can replace names along a validated chain.
func Parent(path string) (*os.File, string, error) {
	if !filepath.IsAbs(path) || path == "/" || filepath.Clean(path) != path || strings.ContainsRune(path, 0) {
		return nil, "", ErrUnsafe
	}
	flags := unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC | unix.O_NOFOLLOW
	fd, err := unix.Open("/", flags, 0)
	if err != nil {
		return nil, "", ErrUnsafe
	}
	dir := filepath.Dir(path)
	for component := range strings.SplitSeq(strings.TrimPrefix(dir, "/"), "/") {
		if !secureDirectory(fd) {
			_ = unix.Close(fd)
			return nil, "", ErrUnsafe
		}
		if component == "" {
			continue
		}
		next, err := unix.Openat(fd, component, flags, 0)
		_ = unix.Close(fd)
		if err != nil {
			return nil, "", openError(err)
		}
		fd = next
	}
	if !secureDirectory(fd) {
		_ = unix.Close(fd)
		return nil, "", ErrUnsafe
	}
	return os.NewFile(uintptr(fd), dir), filepath.Base(path), nil
}

func openError(err error) error {
	if errors.Is(err, os.ErrNotExist) {
		return os.ErrNotExist
	}
	return ErrUnsafe
}

func secureDirectory(fd int) bool {
	var st unix.Stat_t
	return unix.Fstat(fd, &st) == nil && st.Uid == 0 && st.Mode&unix.S_IFMT == unix.S_IFDIR && st.Mode&0022 == 0
}

func Valid(info os.FileInfo, gid int) bool {
	return rootRegular(info) && int(info.Sys().(*syscall.Stat_t).Gid) == gid && info.Mode().Perm() == 0640
}

func rootRegular(info os.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && st.Uid == 0 && st.Nlink == 1 && info.Mode().IsRegular() && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0
}

func Read(path string, gid, minSize, maxSize int) ([]byte, error) {
	return read(path, gid, minSize, maxSize, Valid)
}

// ReadCredential reads an immutable root-provisioned PEM file. Only public
// material may be world-readable; private keys must be in the service GID.
func ReadCredential(path string, gid int, public bool) ([]byte, error) {
	return read(path, gid, 1, 16<<10, func(info os.FileInfo, gid int) bool {
		return rootRegular(info) && (public && info.Mode().Perm() == 0444 ||
			info.Mode().Perm() == 0440 && int(info.Sys().(*syscall.Stat_t).Gid) == gid)
	})
}

func read(path string, gid, minSize, maxSize int, valid func(os.FileInfo, int) bool) ([]byte, error) {
	if os.Geteuid() == 0 || gid <= 0 {
		return nil, ErrUnsafe
	}
	parent, name, err := Parent(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = parent.Close() }()
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, openError(err)
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	before, err := f.Stat()
	if err != nil || !valid(before, gid) || !NoExtendedACL(f) || before.Size() < int64(minSize) || before.Size() > int64(maxSize) {
		return nil, ErrUnsafe
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(maxSize)+1))
	if err != nil || int64(len(raw)) != before.Size() {
		return nil, ErrUnsafe
	}
	after, err := f.Stat()
	if err != nil || !valid(after, gid) || !NoExtendedACL(f) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, ErrUnsafe
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(after, named) {
		return nil, ErrUnsafe
	}
	return raw, nil
}
