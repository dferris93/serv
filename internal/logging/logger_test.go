package logging

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func captureStdout(t *testing.T, fn func()) string {
	t.Helper()

	old := os.Stdout
	reader, writer, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe stdout: %v", err)
	}
	os.Stdout = writer
	defer func() {
		os.Stdout = old
		_ = writer.Close()
		_ = reader.Close()
	}()

	fn()

	if err := writer.Close(); err != nil {
		t.Fatalf("close stdout writer: %v", err)
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		t.Fatalf("read stdout: %v", err)
	}
	return string(data)
}

func TestNewLoggerStdout(t *testing.T) {
	cases := []struct {
		name string
		path string
	}{
		{name: "empty", path: ""},
		{name: "dash", path: "-"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			output := captureStdout(t, func() {
				logger, closeFn, err := NewLogger(tc.path)
				if err != nil {
					t.Fatalf("NewLogger(%q) error: %v", tc.path, err)
				}
				if logger == nil {
					t.Fatalf("NewLogger(%q) returned nil logger", tc.path)
				}
				if closeFn == nil {
					t.Fatalf("NewLogger(%q) returned nil close function", tc.path)
				}

				logger.Print("hello")
				if err := closeFn(); err != nil {
					t.Fatalf("close logger for %q: %v", tc.path, err)
				}
			})
			if !strings.Contains(output, "hello") {
				t.Fatalf("expected stdout to contain log message for %q, got %q", tc.path, output)
			}
		})
	}
}

func TestNewLoggerFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "access.log")

	logger, closeFn, err := NewLogger(path)
	if err != nil {
		t.Fatalf("NewLogger file error: %v", err)
	}
	if logger == nil {
		t.Fatal("NewLogger file returned nil logger")
	}
	if closeFn == nil {
		t.Fatal("NewLogger file returned nil close function")
	}

	logger.Print("hello")
	if err := closeFn(); err != nil {
		t.Fatalf("close file logger: %v", err)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read log file: %v", err)
	}
	if !strings.Contains(string(data), "hello") {
		t.Fatalf("expected log file to contain message, got %q", string(data))
	}
}

func TestDiagnosticLoggerPreservesProtectedInput(t *testing.T) {
	root := t.TempDir()
	input := filepath.Join(root, "config")
	const original = "configuration bytes\n"
	if err := os.WriteFile(input, []byte(original), 0600); err != nil {
		t.Fatal(err)
	}
	protected, err := os.Stat(input)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, path string
		visible    bool
	}{
		{"redirected to protected file", input, false},
		{"ordinary diagnostics", filepath.Join(root, "stderr.log"), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			output, err := os.OpenFile(tc.path, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0600)
			if err != nil {
				t.Fatal(err)
			}
			logger := NewDiagnosticLogger(output, protected)
			logger.Print("diagnostic message")
			if err := output.Close(); err != nil {
				t.Fatal(err)
			}
			got, err := os.ReadFile(tc.path)
			if err != nil {
				t.Fatal(err)
			}
			if tc.visible {
				if !strings.Contains(string(got), "diagnostic message") {
					t.Fatalf("diagnostic output %q", got)
				}
			} else if string(got) != original {
				t.Fatalf("protected input changed to %q", got)
			}
		})
	}
}

func TestRegularLogPathMustIdentifyTheOpenFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "access.log")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(root, "linked.log")
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{path, alias} {
		if err := validateLogPath(name, info); err != nil {
			t.Fatalf("valid log %q: %v", name, err)
		}
	}
	for _, name := range []string{"", filepath.Join(root, "missing"), "/dev/fd/nonexistent"} {
		if err := validateLogPath(name, info); err == nil {
			t.Errorf("accepted unresolved path %q", name)
		}
	}
	// A pseudo-path may stat as a regular file and even match the supplied
	// identity. Verifying it must never require writing to a pseudo-file.
	if st, err := os.Stat("/proc/self/status"); err == nil {
		if err := validateLogPath("/proc/self/status", st); err == nil {
			t.Error("accepted a proc pseudo-path as a regular log")
		}
	}
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := validateLogPath(path, info); err == nil {
		t.Fatal("accepted missing original path")
	}
	if err := os.WriteFile(path, []byte("different inode"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := validateLogPath(path, info); err == nil {
		t.Fatal("accepted a replacement file with a different identity")
	}
}

func TestStandardTerminalCanReceiveLogs(t *testing.T) {
	// Use a disposable pseudo-terminal master. The standard pipe case is
	// exercised by TestNewLoggerStdout.
	terminal, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("cannot open a disposable pseudo-terminal: %v", err)
	}
	defer terminal.Close()
	stdout := os.Stdout
	os.Stdout = terminal
	defer func() { os.Stdout = stdout }()
	_, closeLog, err := NewLogger("-")
	if err != nil {
		t.Fatal(err)
	}
	if err := closeLog(); err != nil {
		t.Fatal(err)
	}
}

func TestLogDestinationPreservesConfigurationInputs(t *testing.T) {
	for _, kind := range []string{"same file", "symlink", "hardlink", "redirected stdout", "policy alias", "dangling link"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			input := filepath.Join(root, "credentials.json")
			path := filepath.Join(root, "access.log")
			if kind == "policy alias" {
				input = filepath.Join(root, ".htaccess")
			}
			const payload = "unchanged configuration\n"
			if err := os.WriteFile(input, []byte(payload), 0600); err != nil {
				t.Fatal(err)
			}
			info, err := os.Stat(input)
			if err != nil {
				t.Fatal(err)
			}
			protected := []os.FileInfo{info}
			missing := filepath.Join(root, "missing")
			switch kind {
			case "same file":
				path = input
			case "hardlink":
				err = os.Link(input, path)
			case "symlink", "policy alias":
				if kind == "policy alias" {
					protected = nil
				}
				err = os.Symlink(input, path)
			case "dangling link":
				err = os.Symlink(missing, path)
			case "redirected stdout":
				f, err := os.OpenFile(input, os.O_APPEND|os.O_WRONLY, 0)
				if err != nil {
					t.Fatal(err)
				}
				old := os.Stdout
				os.Stdout = f
				defer func() { os.Stdout = old; f.Close() }()
				path = "-"
			}
			if err != nil {
				t.Fatal(err)
			}
			_, closeFile, err := NewLogger(path, protected...)
			if err == nil {
				closeFile()
				t.Fatal("unsafe log destination accepted")
			}
			data, err := os.ReadFile(input)
			if err != nil || string(data) != payload {
				t.Fatalf("input changed: %q (%v)", data, err)
			}
			if _, err := os.Lstat(missing); !os.IsNotExist(err) {
				t.Fatalf("created a dangling link target: %v", err)
			}
		})
	}
}

func TestNamedFIFOLogFailsPromptly(t *testing.T) {
	name := filepath.Join(t.TempDir(), "queue")
	if err := syscall.Mkfifo(name, 0600); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, closeFile, err := NewLogger(name)
		if err == nil {
			closeFile()
		}
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("accepted FIFO as a named log")
		}
	case <-time.After(2 * time.Second):
		// Release an open blocked on a missing reader before failing the test.
		if f, err := os.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK, 0); err == nil {
			defer f.Close()
		}
		t.Fatal("opening named log waited for a FIFO reader")
	}
}
