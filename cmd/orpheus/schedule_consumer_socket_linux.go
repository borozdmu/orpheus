//go:build linux

package main

import (
	"encoding/binary"
	"net"

	"golang.org/x/sys/unix"
)

// Linux UNIX_DIAG_VFS maps the live socket cookie to its bound filesystem
// inode. Getsockname alone goes on reporting an old name after unlink/rebind.
// UNIX_DIAG_SHUTDOWN is needed because SO_ACCEPTCONN can still be set after
// shutdown(SHUT_RDWR). This is a read of kernel state, not a connection.
func listeningUnixSocket(listener net.Listener, path unix.Stat_t) bool {
	l, ok := listener.(*net.UnixListener)
	if !ok {
		return false
	}
	c, err := l.SyscallConn()
	if err != nil {
		return false
	}
	var inode uint32
	var cookie uint64
	if err = c.Control(func(fd uintptr) {
		var st unix.Stat_t
		v, err := unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_ACCEPTCONN)
		if err != nil || v != 1 || unix.Fstat(int(fd), &st) != nil || st.Ino == 0 || st.Ino > uint64(^uint32(0)) {
			return
		}
		cookie, err = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
		if err == nil {
			inode = uint32(st.Ino)
		}
	}); err != nil || inode == 0 || cookie == 0 {
		return false
	}
	return matchUnixDiag(inode, cookie, path)
}

func matchUnixDiag(inode uint32, cookie uint64, path unix.Stat_t) bool {
	// linux/sock_diag.h and linux/unix_diag.h.
	const (
		sockDiagByFamily = 20
		showVFS          = 2
		diagVFS          = 1
		diagShutdown     = 6
		listen           = 10
	)
	fd, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.NETLINK_SOCK_DIAG)
	if err != nil {
		return false
	}
	defer func() { _ = unix.Close(fd) }()
	timeout := unix.Timeval{Usec: 50000}
	if unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &timeout) != nil {
		return false
	}
	bo := binary.NativeEndian
	var msg [40]byte // nlmsghdr (16), unix_diag_req (24)
	bo.PutUint32(msg[:4], uint32(len(msg)))
	bo.PutUint16(msg[4:6], sockDiagByFamily)
	bo.PutUint16(msg[6:8], unix.NLM_F_REQUEST)
	bo.PutUint32(msg[8:12], 1)
	msg[16] = unix.AF_UNIX
	bo.PutUint32(msg[20:24], ^uint32(0)) // all states; require LISTEN below
	bo.PutUint32(msg[24:28], inode)
	bo.PutUint32(msg[28:32], showVFS)
	bo.PutUint32(msg[32:36], uint32(cookie))
	bo.PutUint32(msg[36:40], uint32(cookie>>32))
	if unix.Sendto(fd, msg[:], unix.MSG_DONTWAIT, &unix.SockaddrNetlink{Family: unix.AF_NETLINK}) != nil {
		return false
	}
	var reply [256]byte
	n, _, flags, sender, err := unix.Recvmsg(fd, reply[:], nil, 0)
	kernel, ok := sender.(*unix.SockaddrNetlink)
	if err != nil || flags&unix.MSG_TRUNC != 0 || !ok || kernel.Pid != 0 || n < 32 || int(bo.Uint32(reply[:4])) != n || bo.Uint16(reply[4:6]) != sockDiagByFamily || bo.Uint32(reply[8:12]) != 1 {
		return false
	}
	r := reply[16:n]
	if r[0] != unix.AF_UNIX || r[1] != unix.SOCK_STREAM || r[2] != listen || bo.Uint32(r[4:8]) != inode || bo.Uint32(r[8:12]) != uint32(cookie) || bo.Uint32(r[12:16]) != uint32(cookie>>32) {
		return false
	}
	vfs, open := false, false
	for attrs := r[16:]; len(attrs) > 0; {
		if len(attrs) < 4 {
			return false
		}
		size := int(bo.Uint16(attrs[:2]))
		aligned := (size + 3) &^ 3
		if size < 4 || aligned > len(attrs) {
			return false
		}
		switch bo.Uint16(attrs[2:4]) {
		case diagVFS:
			// The diagnostic ABI uses the low 32 inode bits and kernel dev_t.
			dev := unix.Major(path.Dev)<<20 | unix.Minor(path.Dev)
			if vfs || size != 12 || bo.Uint32(attrs[4:8]) != uint32(path.Ino) || bo.Uint32(attrs[8:12]) != dev {
				return false
			}
			vfs = true
		case diagShutdown:
			if open || size != 5 || attrs[4] != 0 {
				return false
			}
			open = true
		}
		attrs = attrs[aligned:]
	}
	return vfs && open
}
