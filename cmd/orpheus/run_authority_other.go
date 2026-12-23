//go:build !linux

package main

import (
	"errors"
	"net"
)

func runAuthorityListener(_ runAuthoritySettings) (net.Listener, error) {
	return nil, errors.New("protected socket activation requires Linux")
}
