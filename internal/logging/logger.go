package logging

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"serv/internal/security"
)

// Diagnostics may share a shell redirection with the rejected access log.
// In that case even explaining the failure on stderr would damage the input.
func NewDiagnosticLogger(file *os.File, protected ...os.FileInfo) *log.Logger {
	var out io.Writer = file
	if err := checkLogDestination(file, protected, false); err != nil {
		out = io.Discard
	}
	return log.New(out, "", log.LstdFlags)
}

func NewLogger(path string, protected ...os.FileInfo) (*log.Logger, func() error, error) {
	file := os.Stdout
	closeLog := func() error { return nil }
	if path != "" && path != "-" {
		if strings.EqualFold(filepath.Base(path), ".htaccess") {
			return nil, nil, fmt.Errorf("access log cannot be a .htaccess file")
		}
		info, err := os.Stat(path)
		if err == nil && !safeNamedLog(info) {
			return nil, nil, fmt.Errorf("access log must name a regular file, a standard output stream, or the null device")
		}
		flags := os.O_WRONLY | os.O_APPEND | syscall.O_NONBLOCK
		file, err = os.OpenFile(path, flags, 0)
		if os.IsNotExist(err) {
			// Never create the target of a dangling symlink.
			file, err = os.OpenFile(path, flags|os.O_CREATE|os.O_EXCL, 0640)
			if os.IsExist(err) {
				// A second server may just have created the requested file.
				file, err = os.OpenFile(path, flags, 0)
			}
		}
		if err != nil {
			return nil, nil, err
		}
		closeLog = file.Close
	}
	if err := checkLogDestination(file, protected, path != "" && path != "-"); err != nil {
		_ = closeLog()
		return nil, nil, err
	}
	return log.New(file, "", 0), closeLog, nil
}

func safeNamedLog(info os.FileInfo) bool {
	if info.Mode().IsRegular() {
		return true
	}
	if isBlockDevice(info.Mode()) {
		return false
	}
	for _, stream := range []*os.File{os.Stdout, os.Stderr} {
		if st, err := stream.Stat(); err == nil && os.SameFile(info, st) {
			return true
		}
	}
	null, err := os.Stat(os.DevNull)
	return err == nil && os.SameFile(info, null)
}

func isBlockDevice(mode os.FileMode) bool {
	return mode&os.ModeDevice != 0 && mode&os.ModeCharDevice == 0
}

func checkLogDestination(file *os.File, protected []os.FileInfo, named bool) error {
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		if isBlockDevice(info.Mode()) || (named && !safeNamedLog(info)) {
			return fmt.Errorf("unsafe access log destination")
		}
		return nil
	}
	for _, input := range protected {
		if os.SameFile(info, input) {
			return fmt.Errorf("access log shares a file with a configured TLS or credential input")
		}
	}
	actual, err := descriptorLogPath(file)
	if err != nil {
		actual = file.Name()
	}
	return validateLogPath(actual, info)
}

func validateLogPath(candidate string, info os.FileInfo) error {
	// A stream such as /dev/stderr can stat as the redirected file even when
	// the platform cannot resolve the descriptor to its underlying pathname.
	if candidate == "" {
		return fmt.Errorf("cannot identify regular log destination")
	}
	name, err := security.AbsoluteConfigPath(candidate)
	if err != nil {
		return err
	}
	name, err = filepath.EvalSymlinks(name)
	if err != nil {
		return err
	}
	switch name {
	case "/dev/stdin", "/dev/stdout", "/dev/stderr":
		return fmt.Errorf("cannot identify redirected log destination")
	}
	if strings.HasPrefix(name, "/dev/fd/") || strings.HasPrefix(name, "/proc/") {
		return fmt.Errorf("cannot identify redirected log destination")
	}
	current, err := os.Lstat(name)
	if err != nil {
		return err
	}
	if !current.Mode().IsRegular() || !os.SameFile(info, current) {
		return fmt.Errorf("log destination changed before use")
	}
	if current.Sys().(*syscall.Stat_t).Nlink != 1 || strings.EqualFold(filepath.Base(name), ".htaccess") {
		return fmt.Errorf("access log must use a single file distinct from .htaccess")
	}
	return nil
}
