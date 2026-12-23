//go:build !linux

package operatorfile

import "os"

// Schedule signer isolation is supported only on validated Linux filesystems.
func NoExtendedACL(_ *os.File) bool { return false }
