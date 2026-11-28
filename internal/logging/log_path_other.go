//go:build !darwin

package logging

import (
	"os"
	"strconv"
)

func descriptorLogPath(file *os.File) (string, error) {
	return os.Readlink("/proc/self/fd/" + strconv.FormatUint(uint64(file.Fd()), 10))
}
