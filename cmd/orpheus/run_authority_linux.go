//go:build linux

package main

import (
	"errors"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"golang.org/x/sys/unix"
)

func runAuthorityListener(cfg runAuthoritySettings) (net.Listener, error) {
	invalid := errors.New("untrusted run authority socket activation")
	if os.Geteuid() == 0 || os.Getenv("LISTEN_PID") != strconv.Itoa(os.Getpid()) {
		return nil, invalid
	}
	count, err := strconv.Atoi(os.Getenv("LISTEN_FDS"))
	names := strings.Split(os.Getenv("LISTEN_FDNAMES"), ":")
	if err != nil || count < 1 || count > 256 || len(names) != count {
		return nil, invalid
	}
	index := -1
	for i, name := range names {
		if name == cfg.SocketFDName {
			if index != -1 {
				return nil, invalid
			}
			index = i
		}
	}
	if index == -1 {
		return nil, invalid
	}
	fd := 3 + index
	unix.CloseOnExec(fd)
	gid, err := operatorfile.Group(cfg.SocketGID)
	if err != nil {
		return nil, invalid
	}
	parent, name, err := operatorfile.Parent(cfg.SocketPath)
	if err != nil {
		return nil, invalid
	}
	defer func() { _ = parent.Close() }()
	var st unix.Stat_t
	if unix.Fstatat(int(parent.Fd()), name, &st, unix.AT_SYMLINK_NOFOLLOW) != nil || st.Uid != 0 || int(st.Gid) != gid || st.Mode != unix.S_IFSOCK|0660 || st.Nlink != 1 {
		return nil, invalid
	}
	if _, err := unix.Getxattr(cfg.SocketPath, "system.posix_acl_access", nil); !errors.Is(err, unix.ENODATA) {
		return nil, invalid
	}
	// Getsockname compares the bound name, not the current filesystem inode.
	// After unlink/rebind it may still match the old descriptor; TLS proves
	// the identity of the peer reached via the current name before HTTP.
	sock, err := unix.Getsockname(fd)
	addr, ok := sock.(*unix.SockaddrUnix)
	listening, listenErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
	sockType, typeErr := unix.GetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_TYPE)
	if err != nil || !ok || addr.Name != cfg.SocketPath || listenErr != nil || listening != 1 || typeErr != nil || sockType != unix.SOCK_STREAM {
		return nil, invalid
	}
	f := os.NewFile(uintptr(fd), cfg.SocketFDName)
	defer func() { _ = f.Close() }()
	return net.FileListener(f)
}
