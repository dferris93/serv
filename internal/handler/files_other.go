//go:build !linux

package handler

import (
	"errors"
	"os"
)

func exchangeFiles(stage *privateDir, name string) error { return errors.ErrUnsupported }

// Destructive handoffs need an enforceable guard against existing writers.
func guardRemoval(f *os.File) (func(), error) { return nil, errors.ErrUnsupported }
func removalGuardIntact(f *os.File) bool      { return false }

func checkDownloadRemoval(file *os.File, parent *os.Root) error { return errors.ErrUnsupported }

func copyAccessACL(dir *os.Root, name string, original os.FileInfo, temp *os.File) error { return nil }
