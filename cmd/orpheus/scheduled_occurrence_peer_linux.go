//go:build linux

package main

import (
	"net"

	"golang.org/x/sys/unix"
)

func occurrencePeerUID(conn net.Conn, expected uint32) bool {
	socket, ok := conn.(*net.UnixConn)
	if !ok || expected == 0 {
		return false
	}
	raw, err := socket.SyscallConn()
	if err != nil {
		return false
	}
	matched := false
	err = raw.Control(func(fd uintptr) {
		peer, e := unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
		matched = e == nil && peer != nil && peer.Uid == expected
	})
	return err == nil && matched
}
