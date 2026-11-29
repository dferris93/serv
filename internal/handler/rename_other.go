//go:build !linux && !darwin

package handler

import (
	"errors"
	"os"
)

func renameNoReplace(from *os.File, fromName string, to *os.File, toName string) error {
	return errors.ErrUnsupported
}
