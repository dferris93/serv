//go:build aix || dragonfly || linux || openbsd || solaris

package handler

import (
	"os"
	"syscall"
)

func sameChangeTime(a, b os.FileInfo) bool {
	return a.Sys().(*syscall.Stat_t).Ctim == b.Sys().(*syscall.Stat_t).Ctim
}
