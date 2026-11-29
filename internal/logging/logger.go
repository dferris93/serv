package logging

import (
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"serv/internal/security"
)

// Diagnostics may share a shell redirection with the rejected access log.
// In that case even explaining the failure on stderr would damage the input.
func NewDiagnosticLogger(file *os.File, protected ...os.FileInfo) (*log.Logger, func() error) {
	out, closeOutput, err := inheritedLogStream(file, protected)
	if err != nil {
		return log.New(io.Discard, "", log.LstdFlags), func() error { return nil }
	}
	return log.New(out, "", log.LstdFlags), closeOutput
}

// LogFile returns the actual file used for records so access controls can
// protect it even when the writer supplies per-write append semantics.
func LogFile(w io.Writer) *os.File {
	switch out := w.(type) {
	case *os.File:
		return out
	case interface{ logFile() *os.File }:
		return out.logFile()
	}
	return nil
}

// Recheck inputs after flag parsing without reopening an inherited stream.
func ProtectDiagnostics(logger *log.Logger, inputs []os.FileInfo) {
	if file := LogFile(logger.Writer()); file != nil {
		if _, err := checkedLogPath(file, inputs, false); err != nil {
			logger.SetOutput(io.Discard)
		}
	}
}

func NewLogger(path string, protected ...os.FileInfo) (*log.Logger, func() error, error) {
	if path == "" || path == "-" {
		file, closeFile, err := inheritedLogStream(os.Stdout, protected)
		if err != nil {
			return nil, nil, err
		}
		return log.New(file, "", 0), closeFile, nil
	}
	if err := checkLogName(path); err != nil {
		return nil, nil, err
	}
	info, err := os.Stat(path)
	if err == nil && !safeNamedLog(info) {
		return nil, nil, fmt.Errorf("access log must name a regular file, a standard output stream, or the null device")
	}
	flags := os.O_WRONLY | os.O_APPEND | syscall.O_NONBLOCK | syscall.O_NOCTTY
	file, err := os.OpenFile(path, flags, 0)
	if os.IsNotExist(err) {
		parent, name := filepath.Split(path)
		var dir *os.Root
		dir, err = openLogParent(parent)
		if err != nil {
			return nil, nil, err
		}
		defer dir.Close()
		if security.NeedsStoredSpelling(name) {
			if err := checkNewLogSpelling(dir, name); err != nil {
				return nil, nil, err
			}
		}
		// Never create the target of a dangling symlink, or follow a moved
		// parent alias into a private recovery directory.
		file, err = dir.OpenFile(name, flags|os.O_CREATE|os.O_EXCL, 0640)
		if os.IsExist(err) {
			// A second server may just have created the requested file.
			file, err = dir.OpenFile(name, flags, 0)
		}
	}
	if err != nil {
		return nil, nil, err
	}
	if _, err := checkedLogPath(file, protected, true); err != nil {
		file.Close()
		return nil, nil, err
	}
	return log.New(file, "", 0), file.Close, nil
}

// Compare the absent name against a policy entry using a freshly created
// private child of the pinned parent. No candidate file enters the public
// directory until its name passes the filesystem's own comparison.
func checkNewLogSpelling(dir *os.Root, name string) (err error) {
	parentFD, err := dir.Open(".")
	if err != nil {
		return err
	}
	defer parentFD.Close()
	probeName := security.UploadTempPrefix + "log-" + rand.Text()
	if err := dir.Mkdir(probeName, 0700); err != nil {
		return err
	}
	created, err := dir.Lstat(probeName)
	if err != nil || !created.IsDir() || created.Mode().Perm() != 0700 ||
		int(created.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return fmt.Errorf("cannot verify private log name check")
	}
	defer func() {
		current, statErr := dir.Lstat(probeName)
		if statErr == nil && os.SameFile(created, current) {
			err = errors.Join(err, unix.Unlinkat(int(parentFD.Fd()), probeName, unix.AT_REMOVEDIR))
		}
	}()
	probe, err := dir.OpenRoot(probeName)
	if err != nil {
		return err
	}
	defer probe.Close()
	opened, err := probe.Stat(".")
	if err != nil || !os.SameFile(opened, created) {
		return fmt.Errorf("log name check directory changed")
	}
	// A directory is sufficient to exercise native name comparison. Its
	// exclusive creation and directory-only removal never truncate a file.
	fd, err := probe.Open(".")
	if err != nil {
		return err
	}
	defer fd.Close()
	if err := probe.Mkdir(name, 0700); err != nil {
		return err
	}
	defer func() { err = errors.Join(err, unix.Unlinkat(int(fd.Fd()), name, unix.AT_REMOVEDIR)) }()
	_, err = probe.Lstat(".htaccess")
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return fmt.Errorf("log destination uses the filesystem's policy filename")
}

func openLogParent(parent string) (*os.Root, error) {
	abs, err := security.AbsoluteConfigPath(parent)
	if err != nil {
		return nil, err
	}
	dir, err := os.OpenRoot(abs)
	if err != nil {
		return nil, err
	}
	f, err := dir.Open(".")
	if err != nil {
		dir.Close()
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err == nil {
		_, err = verifiedDescriptorPath(f, info)
	}
	if err != nil {
		dir.Close()
		return nil, err
	}
	return dir, nil
}

// A service manager can hand us a regular stdout/stderr positioned inside an
// existing file. Reopen that inode for atomic append without changing the
// offset or status flags shared with the parent process.
func inheritedLogStream(file *os.File, protected []os.FileInfo) (io.Writer, func() error, error) {
	name, err := checkedLogPath(file, protected, false)
	if err != nil {
		return nil, nil, err
	}
	borrowed := func() error { return nil }
	if name == "" {
		return file, borrowed, nil // pipe, terminal or other accepted stream
	}
	flags, err := unix.FcntlInt(file.Fd(), unix.F_GETFL, 0)
	if err != nil {
		return nil, nil, err
	}
	if flags&unix.O_ACCMODE == unix.O_RDONLY {
		return nil, nil, fmt.Errorf("regular log stream is read-only")
	}
	// Even an initially append-mode descriptor may share flags with a process
	// that clears O_APPEND later. Use an independent open description.
	reopened, err := os.OpenFile(name, os.O_WRONLY|os.O_APPEND|syscall.O_NONBLOCK|syscall.O_NOCTTY, 0)
	if errors.Is(err, os.ErrPermission) || errors.Is(err, syscall.EROFS) {
		// The service may have inherited a writable fd before dropping
		// privileges. Retain that authority without changing its shared flags.
		if _, err := checkedLogPath(file, protected, false); err != nil {
			return nil, nil, err
		}
		out, fallbackErr := appendInheritedFile(file)
		if fallbackErr != nil {
			return nil, nil, fmt.Errorf("cannot open log for append: %w", errors.Join(err, fallbackErr))
		}
		return out, borrowed, nil
	}
	if err != nil {
		return nil, nil, err
	}
	original, err := file.Stat()
	if err == nil {
		var current os.FileInfo
		current, err = reopened.Stat()
		if err == nil && !os.SameFile(original, current) {
			err = fmt.Errorf("log destination changed before opening for append")
		}
	}
	if err == nil {
		_, err = checkedLogPath(reopened, protected, true)
	}
	if err != nil {
		reopened.Close()
		return nil, nil, err
	}
	return reopened, reopened.Close, nil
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

func checkedLogPath(file *os.File, protected []os.FileInfo, named bool) (string, error) {
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		if isBlockDevice(info.Mode()) || (named && !safeNamedLog(info)) {
			return "", fmt.Errorf("unsafe access log destination")
		}
		return "", nil
	}
	for _, input := range protected {
		if os.SameFile(info, input) {
			return "", fmt.Errorf("access log shares a file with a configured TLS or credential input")
		}
	}
	return verifiedDescriptorPath(file, info)
}

// Identify the opened log or its pinned creation directory before using it.
func verifiedDescriptorPath(file *os.File, info os.FileInfo) (string, error) {
	actual, err := descriptorLogPath(file)
	if err != nil {
		return file.Name(), validateLogPath(file.Name(), info)
	}
	return verifyReportedLogPath(actual, info)
}

var errLogIdentityChanged = errors.New("log destination changed before use")

func verifyReportedLogPath(name string, info os.FileInfo) (string, error) {
	err := validateLogPath(name, info)
	if os.IsNotExist(err) || errors.Is(err, errLogIdentityChanged) {
		if named, marked := strings.CutSuffix(name, " (deleted)"); marked {
			// Linux ext4 casefold can invalidate the dentry used for creation
			// while the file still has a name. Require the same verified inode
			// and every normal destination check before using that name.
			return named, validateLogPath(named, info)
		}
	}
	return name, err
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
	if !os.SameFile(info, current) {
		return errLogIdentityChanged
	}
	if !current.IsDir() && current.Sys().(*syscall.Stat_t).Nlink != 1 {
		return fmt.Errorf("access log must use a single-link file")
	}
	if err := checkLogName(name); err != nil {
		return err
	}
	if security.NeedsStoredSpelling(name) {
		// A descriptor can report a stored filename that the filesystem also
		// resolves as .htaccess, or an alias for a reserved ancestor.
		root, err := os.OpenRoot("/")
		if err != nil {
			return err
		}
		defer root.Close()
		rel := strings.TrimPrefix(filepath.ToSlash(name), "/")
		reason := security.EvaluateResolvedPathACL(security.PathACLContext{
			Tree: security.Tree{Root: root}, RelPath: rel, AllowDotFiles: true, TargetInfo: info,
		}, rel, nil)
		if reason != security.PathACLAllowed {
			return fmt.Errorf("cannot verify log destination: %s", reason)
		}
	}
	return nil
}

func checkLogName(name string) error {
	for part := range strings.SplitSeq(filepath.ToSlash(name), "/") {
		if security.IsHtaccessPath(part) || security.IsUploadTempName(part) {
			return fmt.Errorf("log destination uses a reserved file or directory name")
		}
	}
	return nil
}
