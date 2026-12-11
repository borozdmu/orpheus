//go:build linux

package operatorfile

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// Without an extended access ACL, mode 0640 limits read access to root and the
// dedicated GID. Refuse filesystems that cannot prove ACL absence.
func NoExtendedACL(f *os.File) bool {
	_, err := unix.Fgetxattr(int(f.Fd()), "system.posix_acl_access", nil)
	return errors.Is(err, unix.ENODATA)
}
