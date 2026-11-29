//go:build !linux

package logging

import (
	"errors"
	"io"
	"os"
)

func appendInheritedFile(file *os.File) (io.Writer, error) {
	return nil, errors.ErrUnsupported
}
