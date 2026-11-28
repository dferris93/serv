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
