package handler

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

func TestReplacementFallbackRetiresOriginalAndStaging(t *testing.T) {
	requireReadLease(t)
	publicDir := t.TempDir()
	dir, err := os.OpenRoot(publicDir)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	const name = "report"
	oldPath := filepath.Join(publicDir, name)
	reviewWrite(t, oldPath, "previous version")
	original, err := dir.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer original.Close()
	before, err := original.Stat()
	if err != nil {
		t.Fatal(err)
	}
	release, err := guardRemoval(original)
	if err != nil {
		t.Fatal(err)
	}
	defer release()
	stage, err := newPrivateDir(dir, publicDir, "stage")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.close()
	if err := stage.Root.WriteFile(name, []byte("uploaded version"), 0600); err != nil {
		t.Fatal(err)
	}
	uploaded, err := stage.Root.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := replaceWithoutExchange(t.Context(), dir, stage, name, before, uploaded, original, func() error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	displaced, err := original.Stat()
	if err != nil || displaced.Sys().(*syscall.Stat_t).Nlink != 0 {
		t.Fatalf("displaced file still has a directory entry: %v, %v", displaced, err)
	}
	if err := stage.retirePublishedEntry(name, observed, uploaded); err != nil {
		t.Fatal(err)
	}
	requireContent(t, oldPath, "uploaded version")
	now, err := dir.Stat(name)
	if err != nil || !os.SameFile(uploaded, now) || now.Sys().(*syscall.Stat_t).Nlink != 1 {
		t.Fatalf("published file after retirement: %v, %v", now, err)
	}
	entries, err := os.ReadDir(publicDir)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("published directory: %v, %v", entries, err)
	}
}

func TestRestoreKeepsRecoveryCopyUntilPublicDirectorySync(t *testing.T) {
	for _, syncFails := range []bool{false, true} {
		label := "success"
		if syncFails {
			label = "public sync fails"
		}
		t.Run(label, func(t *testing.T) {
			base := t.TempDir()
			dir, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			held, err := newPrivateDir(dir, base, "hold")
			if err != nil {
				t.Fatal(err)
			}
			defer held.close()
			const name = "file.txt"
			if err := held.Root.WriteFile(name, []byte("version to restore"), 0600); err != nil {
				t.Fatal(err)
			}
			if syncFails {
				// Linux permits linkat through this directory fd, but fsync
				// rejects it. The restore therefore reaches the sync boundary.
				parent, err := os.OpenFile(base, unix.O_PATH|unix.O_DIRECTORY, 0)
				if err != nil {
					t.Fatal(err)
				}
				held.public.Close()
				held.public = parent
			}
			err = restoreEntry(held, name)
			requireContent(t, filepath.Join(base, name), "version to restore")
			visible, statErr := dir.Stat(name)
			if statErr != nil {
				t.Fatal(statErr)
			}
			if syncFails {
				if !errors.Is(err, syscall.EBADF) || !strings.Contains(err.Error(), held.entryPath(name)) {
					t.Fatalf("expected sync failure with recovery location, got %v", err)
				}
				recovery, err := held.Root.Stat(name)
				if err != nil || !os.SameFile(visible, recovery) {
					t.Fatalf("retained recovery copy: %v, %v", recovery, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if _, err := dir.Stat(held.name); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("retired recovery directory still present: %v", err)
			}
			if visible.Sys().(*syscall.Stat_t).Nlink != 1 {
				t.Fatal("restored file has a leftover hardlink")
			}
		})
	}
}

func TestRetirementReportsPrivateDirectorySyncFailure(t *testing.T) {
	base := t.TempDir()
	dir, err := os.OpenRoot(base)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	stage, err := newPrivateDir(dir, base, "stage")
	if err != nil {
		t.Fatal(err)
	}
	defer stage.close()
	const name = "report"
	if err := stage.Root.WriteFile(name, []byte("public version"), 0600); err != nil {
		t.Fatal(err)
	}
	published, err := stage.Root.Stat(name)
	if err != nil {
		t.Fatal(err)
	}
	if err := stage.publish(name); err != nil {
		t.Fatal(err)
	}
	private, err := os.OpenFile(filepath.Join(base, stage.name), unix.O_PATH|unix.O_DIRECTORY, 0)
	if err != nil {
		t.Fatal(err)
	}
	stage.fd.Close()
	stage.fd = private // unlinkat can use this fd, while sync must fail.
	if err := stage.retireEntry(name, published); !errors.Is(err, syscall.EBADF) {
		t.Fatalf("retirement with a failed sync returned %v", err)
	}
	requireContent(t, filepath.Join(base, name), "public version")
	if _, err := stage.Root.Stat(name); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected the private unlink to have completed: %v", err)
	}
	if _, err := dir.Stat(stage.name); err != nil {
		t.Fatalf("retirement removed its directory before confirming the private unlink: %v", err)
	}
}

func TestUncertainFallbackPreservesBothRecoveryFiles(t *testing.T) {
	requireReadLease(t)
	for _, reason := range []string{"changed upload", "changed directory"} {
		t.Run(reason, func(t *testing.T) {
			base := t.TempDir()
			dir, err := os.OpenRoot(base)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			const name = "report"
			public := filepath.Join(base, name)
			reviewWrite(t, public, "prior report")
			old, err := dir.Open(name)
			if err != nil {
				t.Fatal(err)
			}
			defer old.Close()
			original, err := old.Stat()
			if err != nil {
				t.Fatal(err)
			}
			release, err := guardRemoval(old)
			if err != nil {
				t.Fatal(err)
			}
			defer release()

			stage, err := newPrivateDir(dir, base, "stage")
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(stage.close)
			if err := stage.Root.WriteFile(name, []byte("completed upload"), 0600); err != nil {
				t.Fatal(err)
			}
			staged, err := stage.Root.Stat(name)
			if err != nil {
				t.Fatal(err)
			}
			expectedUpload := staged
			checkParent := func() error { return nil }
			if reason == "changed upload" {
				expectedUpload = original
			} else {
				checkParent = func() error {
					return errors.New("destination directory changed after sync")
				}
			}
			_, err = replaceWithoutExchange(t.Context(), dir, stage, name, original, expectedUpload, old, checkParent)
			if !errors.Is(err, errUploadPublished) {
				t.Fatalf("expected uncertain publication, got %v", err)
			}
			stage.discardUnpublished(name, staged, err)
			stagePath := stage.entryPath(name)
			held, globErr := filepath.Glob(filepath.Join(base, ".serv-upload-hold-*", name))
			if globErr != nil || len(held) != 1 || !strings.Contains(err.Error(), held[0]) {
				t.Fatalf("recovery location after %v: %v, %v", err, held, globErr)
			}
			requireContent(t, public, "completed upload")
			requireContent(t, stagePath, "completed upload")
			requireContent(t, held[0], "prior report")
		})
	}
}
