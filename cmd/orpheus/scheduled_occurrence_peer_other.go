//go:build !linux

package main

import "net"

func occurrencePeerUID(_ net.Conn, _ uint32) bool { return false }
