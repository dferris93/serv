//go:build darwin || freebsd || netbsd

package security

import (
	"os"
	"syscall"
)

// SameChangeTime compares the filesystem change timestamps of two stat snapshots.
func SameChangeTime(a, b os.FileInfo) bool {
	return a.Sys().(*syscall.Stat_t).Ctimespec == b.Sys().(*syscall.Stat_t).Ctimespec
}
