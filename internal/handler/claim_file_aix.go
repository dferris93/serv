package handler

import (
	"errors"
	"os"
)

func claimFile(f *os.File) error { return errors.ErrUnsupported }

func claimDrop(f *os.File, signed bool) error { return errors.ErrUnsupported }
