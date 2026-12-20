//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd || solaris

package handler

import (
	"os"

	"golang.org/x/sys/unix"
)

// The claim belongs to this open file description and ends on Close.
func claimFile(f *os.File) error {
	return unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
}

// Signed uploads can publish concurrently, but must still exclude a
// cooperating unsigned listener's directory-wide duplicate scan.
func claimDrop(f *os.File, signed bool) error {
	if !signed {
		return claimFile(f)
	}
	return unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
}
