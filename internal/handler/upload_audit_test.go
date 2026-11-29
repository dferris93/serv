package handler

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestStagedUploadChecksPolicyIdentityBeforeReading(t *testing.T) {
	for _, name := range []string{".htaccess", "résumé.txt", "notes", "raw-\xff"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			h := newTestHandler(t, dir)
			h.UploadEnabled = true
			target, err := h.resolveUploadTarget(name)
			if err != nil {
				t.Fatal(err)
			}
			src := io.Reader(strings.NewReader("local bytes"))
			if name == ".htaccess" {
				// Exercise the native storage guard separately from the URL ACL.
				src = duringRead(func() { t.Fatal("read body before verifying staged policy identity") })
			}
			err = h.writeUploadedFile(t.Context(), h.Root, name, src, false, &target)
			if name == ".htaccess" {
				if err == nil {
					t.Fatal("accepted the staged policy inode")
				}
				entries, err := os.ReadDir(dir)
				if err != nil || len(entries) != 0 {
					t.Fatalf("directory after rejection = %v, %v", entries, err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireContent(t, filepath.Join(dir, name), "local bytes")
		})
	}
}

func TestRetirePublishedEntryKeepsRecoveryUntilPublicNameMatches(t *testing.T) {
	for _, copyKind := range []string{"separate original", "linked copy"} {
		for _, publicState := range []string{"unchanged", "missing", "replaced"} {
			t.Run(copyKind+"/"+publicState, func(t *testing.T) {
				dir := t.TempDir()
				parent := testTree(t, dir).Root
				stage, err := newPrivateDir(parent, dir, "stage")
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(stage.close)
				const name = "report"
				const original, upload = "original bytes", "uploaded bytes"
				public, recovery := filepath.Join(dir, name), stage.entryPath(name)
				reviewWrite(t, public, upload)
				privateBytes := original
				if copyKind == "linked copy" {
					if err := os.Link(public, recovery); err != nil {
						t.Fatal(err)
					}
					privateBytes = upload
				} else {
					reviewWrite(t, recovery, original)
				}
				published, err := os.Lstat(public)
				if err != nil {
					t.Fatal(err)
				}
				private, err := os.Lstat(recovery)
				if err != nil {
					t.Fatal(err)
				}

				if publicState != "unchanged" {
					if err := os.Rename(public, public+".previous"); err != nil {
						t.Fatal(err)
					}
				}
				if publicState == "replaced" {
					reviewWrite(t, public, "another version")
				}
				err = stage.retirePublishedEntry(name, published, private)
				if publicState == "unchanged" {
					if err != nil {
						t.Fatal(err)
					}
					requireContent(t, public, upload)
					if _, err := os.Lstat(filepath.Dir(recovery)); !errors.Is(err, os.ErrNotExist) {
						t.Fatalf("retired directory remains: %v", err)
					}
					return
				}

				if err == nil || !strings.Contains(err.Error(), recovery) {
					t.Fatalf("expected the retained recovery path, got %v", err)
				}
				requireContent(t, recovery, privateBytes)
				saved, err := os.Lstat(recovery)
				if err != nil || !os.SameFile(private, saved) {
					t.Fatalf("recovery file identity changed: %v", err)
				}
				if publicState == "replaced" {
					requireContent(t, public, "another version")
				} else if _, err := os.Lstat(public); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("missing public file was recreated: %v", err)
				}
			})
		}
	}
}

func TestUploadStoresOnlyCompleteRequestBodies(t *testing.T) {
	for _, operation := range []string{"create", "overwrite", "drop"} {
		for _, tc := range []struct {
			name   string
			body   string
			size   int64
			status int
		}{
			{"short", "part", 8, http.StatusBadRequest},
			{"long", "whole", 4, http.StatusBadRequest},
			{"empty", "", 0, http.StatusCreated},
			{"unknown length", "stream", -1, http.StatusCreated},
		} {
			t.Run(operation+"/"+tc.name, func(t *testing.T) {
				dir := t.TempDir()
				h := newTestHandler(t, dir)
				h.UploadEnabled = operation != "drop"
				path := filepath.Join(dir, "report")
				if operation == "overwrite" {
					requireReadLease(t)
					h.UploadOverwrite = true
					reviewWrite(t, path, "previous bytes")
				}
				if operation == "drop" {
					h.OneTimeUploadDirs = []string{dir}
				}
				// A middleware-supplied reader can return a clean EOF after
				// supplying a different number of bytes than the request declares.
				r := httptest.NewRequest(http.MethodPost, "/report", nil)
				r.Body = io.NopCloser(strings.NewReader(tc.body))
				r.ContentLength = tc.size
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("upload returned %d: %s", w.Code, w.Body)
				}
				entries, err := os.ReadDir(dir)
				if err != nil {
					t.Fatal(err)
				}
				if tc.status == http.StatusCreated {
					if operation == "drop" {
						path = filepath.Join(dir, "report_"+sha256Hex(tc.body))
					}
					requireContent(t, path, tc.body)
				} else if operation == "overwrite" {
					requireContent(t, path, "previous bytes")
				} else if len(entries) == 0 {
					return
				} else {
					t.Fatalf("incomplete upload left entries %v", entries)
				}
				if len(entries) != 1 {
					t.Fatalf("unexpected directory contents %v", entries)
				}
			})
		}
	}
}

func TestUploadRejectsAmbiguousPreconditionsBeforeReading(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "existing bytes")
	for _, headers := range []http.Header{
		{"If-Unmodified-Since": {"Thu, 31 Dec 2099 00:00:00 GMT", "Sat, 01 Jan 2000 00:00:00 GMT"}},
		{"If-Match": {"\u00a0*"}},
	} {
		r := httptest.NewRequest(http.MethodPost, "/report", duringRead(func() { t.Fatal("read body despite invalid precondition") }))
		r.Header = headers
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid precondition returned %d: %s", w.Code, w.Body)
		}
		requireContent(t, path, "existing bytes")
	}
}

func TestRetirementDetectsPublicChangeWithRestoredModificationTime(t *testing.T) {
	dir := t.TempDir()
	parent := testTree(t, dir).Root
	stage, err := newPrivateDir(parent, dir, "stage")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(stage.close)
	const name = "report"
	public, recovery := filepath.Join(dir, name), stage.entryPath(name)
	reviewWrite(t, public, "draft A")
	reviewWrite(t, recovery, "previous draft")
	published, err := os.Stat(public)
	if err != nil {
		t.Fatal(err)
	}
	private, err := os.Stat(recovery)
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 0; ; attempt++ {
		reviewWrite(t, public, "draft B")
		if err := os.Chtimes(public, published.ModTime(), published.ModTime()); err != nil {
			t.Fatal(err)
		}
		now, err := os.Stat(public)
		if err != nil {
			t.Fatal(err)
		}
		if !sameVersion(published, now) {
			t.Fatal("test requires matching inode, size, mode and modification time")
		}
		if !sameChangeTime(published, now) {
			break
		}
		if attempt == 20 {
			t.Skip("filesystem change timestamp did not advance")
		}
		time.Sleep(time.Millisecond)
	}
	if err := stage.retirePublishedEntry(name, published, private); err == nil {
		t.Fatal("retired recovery copy with a changed public version")
	}
	requireContent(t, public, "draft B")
	requireContent(t, recovery, "previous draft")
}

func TestUploadParentValidationFollowsPinnedServingRoot(t *testing.T) {
	for _, move := range []string{"serving root", "upload directory"} {
		t.Run(move, func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "site")
			child := filepath.Join(root, "uploads")
			if err := os.MkdirAll(child, 0700); err != nil {
				t.Fatal(err)
			}
			h := newTestHandler(t, root)
			target, err := h.resolveUploadTarget("uploads/report")
			if err != nil {
				t.Fatal(err)
			}
			dir, _, err := h.openUploadDir(&target)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			stage, err := newPrivateDir(dir, child, "stage")
			if err != nil {
				t.Fatal(err)
			}
			defer stage.close()
			source := root
			if move == "upload directory" {
				source = child
			}
			if err := os.Rename(source, source+".moved"); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(source, 0700); err != nil {
				t.Fatal(err)
			}
			err = h.validateUploadParent(&target, stage)
			if (err != nil) != (move == "upload directory") {
				t.Fatalf("post-sync check after moving %s: %v", move, err)
			}
		})
	}
}
