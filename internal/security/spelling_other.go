//go:build !linux

package security

import "os"

func requiresExactNames(dir *os.File) bool { return false }
