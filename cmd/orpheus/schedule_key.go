package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strconv"

	"github.com/orpheus-agents/orpheus/internal/operatorfile"
	"github.com/orpheus-agents/orpheus/internal/servicecredentials"
	"golang.org/x/sys/unix"
)

// generateScheduleKey provisions a new key and never opens an existing entry.
// A failed creation is not automatically removed: an operator must inspect it.
func generateScheduleKey(path, gid, keyID, epoch string, out io.Writer) error {
	if os.Geteuid() != 0 || !servicecredentials.ValidScheduleKeyID(keyID) {
		return errors.New("invalid schedule key generation request")
	}
	group, err := operatorfile.Group(gid)
	if err != nil {
		return errors.New("invalid schedule key group")
	}
	n, err := strconv.ParseUint(epoch, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != epoch {
		return errors.New("invalid schedule key epoch")
	}
	parent, name, err := operatorfile.Parent(path)
	if err != nil {
		return errors.New("unsafe schedule key directory")
	}
	defer func() { _ = parent.Close() }()
	var secret [32]byte
	_, _ = rand.Read(secret[:]) // crypto/rand terminates the process on entropy failure.
	encoded := make([]byte, hex.EncodedLen(len(secret)))
	hex.Encode(encoded, secret[:])
	defer clear(secret[:])
	defer clear(encoded)
	fd, err := unix.Openat(int(parent.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
	if err != nil {
		return errors.New("cannot exclusively create schedule key")
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }()
	if !operatorfile.NoExtendedACL(f) {
		return errors.New("cannot prove schedule key ACL isolation")
	}
	written, err := f.Write(encoded)
	if err != nil || written != len(encoded) || f.Sync() != nil {
		return errors.New("cannot write schedule key")
	}
	if f.Chown(0, group) != nil || f.Chmod(0640) != nil || f.Sync() != nil {
		return errors.New("cannot protect schedule key")
	}
	st, err := f.Stat()
	if err != nil || !operatorfile.Valid(st, group) || !operatorfile.NoExtendedACL(f) || st.Size() != int64(len(encoded)) {
		return errors.New("invalid created schedule key")
	}
	named, err := os.Lstat(path)
	if err != nil || !os.SameFile(st, named) || f.Close() != nil || parent.Sync() != nil {
		return errors.New("cannot confirm schedule key creation")
	}
	return json.NewEncoder(out).Encode(struct {
		KeyID string `json:"key_id"`
		Epoch uint64 `json:"epoch"`
	}{keyID, n})
}
