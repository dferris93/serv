package logging

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLogNamePreservesReservedUnicodePrefix(t *testing.T) {
	if err := checkLogName("saved/.\u017ferv-upload-hold-example/report"); err == nil {
		t.Fatal("reserved directory accepted as a log ancestor")
	}
	if err := checkLogName("saved/.\u017ferv-uploader/report"); err != nil {
		t.Fatalf("ordinary directory rejected: %v", err)
	}
}

func TestNewLogSpellingCleansUpPrivateProbe(t *testing.T) {
	root := t.TempDir()
	parent, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	for _, tc := range []struct {
		name    string
		allowed bool
	}{{".htaccess", false}, {"résumé.log", true}} {
		err := checkNewLogSpelling(parent, tc.name)
		if (err == nil) != tc.allowed {
			t.Fatalf("check %q returned %v, want allowed=%t", tc.name, err, tc.allowed)
		}
		if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
			t.Fatalf("after checking %q: entries=%v, error=%v", tc.name, entries, err)
		}
	}
	const name = "résumé.log"
	log, closeLog, err := NewLogger(filepath.Join(root, name))
	if err != nil {
		t.Fatal(err)
	}
	log.Print("record")
	if err := closeLog(); err != nil {
		t.Fatal(err)
	}
	if data, err := parent.ReadFile(name); err != nil || string(data) != "record\n" {
		t.Fatalf("ordinary log: %q, %v", data, err)
	}
	if entries, err := os.ReadDir(root); err != nil || len(entries) != 1 {
		t.Fatalf("expected only the log after creation: %v, %v", entries, err)
	}
}

func TestReportedLogPathWithDeletedMarker(t *testing.T) {
	const marker = " (deleted)"
	for _, tc := range []struct {
		label, basename                       string
		addMarker, unlink, replace, collision bool
		allowed                               bool
	}{
		{label: "casefold creation keeps its name", basename: "résumé.log", addMarker: true, allowed: true},
		{label: "unlinked file", basename: "report.log", addMarker: true, unlink: true},
		{label: "replaced file", basename: "report.log", addMarker: true, unlink: true, replace: true},
		{label: "protected file", basename: ".htaccess", addMarker: true},
		{label: "literal marked filename", basename: "report.log" + marker, allowed: true},
		{label: "literal marked name belongs to another file", basename: "report.log", addMarker: true, collision: true, allowed: true},
		{label: "both names belong to other files", basename: "report.log", addMarker: true, unlink: true, replace: true, collision: true},
	} {
		t.Run(tc.label, func(t *testing.T) {
			name := filepath.Join(t.TempDir(), tc.basename)
			file, err := os.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			defer file.Close()
			info, err := file.Stat()
			if err != nil {
				t.Fatal(err)
			}
			if tc.unlink {
				if err := os.Remove(name); err != nil {
					t.Fatal(err)
				}
			}
			if tc.replace {
				if err := os.WriteFile(name, []byte("new file"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			reported := name
			if tc.addMarker {
				reported += marker
			}
			if tc.collision {
				if err := os.WriteFile(reported, []byte("literal name"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			actual, err := verifyReportedLogPath(reported, info)
			if (err == nil) != tc.allowed || (tc.allowed && actual != name) {
				t.Fatalf("verified path %q, error %v; want allowed=%t, name=%q", actual, err, tc.allowed, name)
			}
			if tc.collision {
				if data, err := os.ReadFile(reported); err != nil || string(data) != "literal name" {
					t.Fatalf("marked file changed: %q, error %v", data, err)
				}
				expected := ""
				if tc.replace {
					expected = "new file"
				}
				if data, err := os.ReadFile(name); err != nil || string(data) != expected {
					t.Fatalf("unmarked file changed: %q, error %v", data, err)
				}
			}
		})
	}
}

func TestLogCreationUsesValidatedParent(t *testing.T) {
	root := t.TempDir()
	active := filepath.Join(root, "logs")
	archived := filepath.Join(root, "archived")
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	parent, err := openLogParent(active)
	if err != nil {
		t.Fatal(err)
	}
	defer parent.Close()
	if err := os.Rename(active, archived); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(active, 0700); err != nil {
		t.Fatal(err)
	}
	file, err := parent.OpenFile("access.log", os.O_WRONLY|os.O_APPEND|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(archived, "access.log")); err != nil {
		t.Fatalf("log missing from pinned parent: %v", err)
	}
	if _, err := os.Stat(filepath.Join(active, "access.log")); !os.IsNotExist(err) {
		t.Fatalf("replacement directory modified: %v", err)
	}
}
