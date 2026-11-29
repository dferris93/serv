package security

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// AbsoluteConfigPath preserves the kernel's lookup order for configuration
// paths. filepath.Abs and filepath.Join clean ".." before following symlinks.
// Retain the configured spelling so that key rotation follows the same
// path that the operating system opens, even across a symlink and "..".
func AbsoluteConfigPath(path string) (string, error) {
	if filepath.IsAbs(path) {
		return path, nil
	}
	cwd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	return cwd + string(os.PathSeparator) + path, nil
}

// ReadConfigInput reads the same regular file that startup registered for
// protection. Opening nonblocking also lets a replaced FIFO fail promptly.
func ReadConfigInput(path string, protected []SensitiveFile) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%q must be a regular file", path)
	}
	if protected != nil {
		abs, err := AbsoluteConfigPath(path)
		if err != nil {
			return nil, err
		}
		found := false
		for _, input := range protected {
			if input.ConfiguredPath == abs && sameInputVersion(info, input.Info) {
				found = true
				break
			}
		}
		if !found {
			return nil, fmt.Errorf("configuration input %q changed during startup", path)
		}
	}
	// Fix the read budget to the observed size. A growing file or a virtual
	// regular file with indeterminate size is not a stable configuration.
	data, err := io.ReadAll(io.LimitReader(f, info.Size()))
	if err != nil {
		return nil, err
	}
	var extra [1]byte
	if n, err := f.Read(extra[:]); n != 0 || err != io.EOF {
		return nil, fmt.Errorf("configuration input %q has unstable size", path)
	}
	after, err := f.Stat()
	if err != nil {
		return nil, err
	}
	current, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) != info.Size() || !sameInputVersion(info, after) || !sameInputVersion(info, current) {
		return nil, fmt.Errorf("configuration input %q changed while reading", path)
	}
	return data, nil
}

func sameInputVersion(a, b os.FileInfo) bool {
	return os.SameFile(a, b) && a.Size() == b.Size() && a.ModTime().Equal(b.ModTime()) && SameChangeTime(a, b)
}
