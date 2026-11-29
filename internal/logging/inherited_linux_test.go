package logging

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"golang.org/x/sys/unix"
)

func TestInheritedWriterAppendsWithReadOnlyPath(t *testing.T) {
	for _, tc := range []struct {
		name  string
		flags int
	}{
		{"positioned descriptor", os.O_WRONLY},
		{"caller changes append flag", os.O_WRONLY | os.O_APPEND},
	} {
		t.Run(tc.name, func(t *testing.T) {
			const previous = "previous records\n"
			path := filepath.Join(t.TempDir(), "log")
			if err := os.WriteFile(path, []byte(previous), 0600); err != nil {
				t.Fatal(err)
			}
			out, err := os.OpenFile(path, tc.flags, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			if _, err := out.Seek(2, io.SeekStart); err != nil {
				t.Fatal(err)
			}
			if err := out.Chmod(0400); err != nil {
				t.Fatal(err)
			}
			stdout := os.Stdout
			os.Stdout = out
			defer func() { os.Stdout = stdout }()
			logger, closeLogger, err := NewLogger("-")
			if err != nil {
				t.Fatal(err)
			}
			defer closeLogger()
			logFile := LogFile(logger.Writer())
			if logFile == nil {
				t.Fatal("log writer did not expose the file for access checks")
			}
			identity, err := logFile.Stat()
			if err != nil {
				t.Fatal(err)
			}
			original, err := out.Stat()
			if err != nil || !os.SameFile(original, identity) {
				t.Fatalf("protected log descriptor did not match the inherited file: %v", err)
			}
			if tc.flags&os.O_APPEND != 0 {
				flags, err := unix.FcntlInt(out.Fd(), unix.F_GETFL, 0)
				if err != nil {
					t.Fatal(err)
				}
				if _, err := unix.FcntlInt(out.Fd(), unix.F_SETFL, flags&^unix.O_APPEND); err != nil {
					t.Fatal(err)
				}
			}
			if err := logger.Output(1, "new record"); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile(path)
			if err != nil || string(data) != previous+"new record\n" {
				t.Fatalf("appended log %q, %v", data, err)
			}
			if pos, err := out.Seek(0, io.SeekCurrent); err != nil || pos != 2 {
				t.Fatalf("inherited offset = %d, %v", pos, err)
			}
			diag, closeDiagnostic := NewDiagnosticLogger(out)
			defer closeDiagnostic()
			ProtectDiagnostics(diag, []os.FileInfo{original})
			diag.Print("suppressed after protected input resolution")
			got, err := os.ReadFile(path)
			if err != nil || string(got) != string(data) {
				t.Fatalf("protected diagnostic input changed: %q (%v)", got, err)
			}
		})
	}
}
