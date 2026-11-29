package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/crypto/ssh/agent"
)

func TestSourceSignerUsesOnlyEnrolledKey(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keys := agent.NewKeyring()
	if err = keys.Add(agent.AddedKey{PrivateKey: priv}); err != nil {
		t.Fatal(err)
	}
	// macOS limits Unix socket names to 104 bytes; its per-user temp prefix can be longer.
	dir, err := os.MkdirTemp("/tmp", "orpheus-sign-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "issuer.sock")
	listener, err := net.Listen("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	for range 2 {
		go func() {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_ = agent.ServeAgent(keys, conn)
		}()
	}
	sign := sourceSigner(t.Context(), socket)
	data := []byte("source publication test")
	sig, err := sign(pub, data)
	if err != nil || !ed25519.Verify(pub, data, sig) {
		t.Fatal("enrolled key", err)
	}
	other, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = sign(other, data); err == nil {
		t.Fatal("different key")
	}
}
