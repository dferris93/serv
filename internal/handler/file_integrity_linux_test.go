package handler

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestOneTimeDownloadRenameRestrictions(t *testing.T) {
	attribute := func(flag uint64) unix.Statx_t {
		return unix.Statx_t{Attributes: flag, Attributes_mask: flag}
	}
	mount := func(id uint64) unix.Statx_t {
		return unix.Statx_t{Mask: unix.STATX_MNT_ID, Mnt_id: id}
	}
	ordinary := unix.Statx_t{}
	for _, tc := range []struct {
		name         string
		file, parent unix.Statx_t
		restricted   bool
	}{
		{"ordinary", ordinary, ordinary, false},
		{"immutable file", attribute(unix.STATX_ATTR_IMMUTABLE), ordinary, true},
		{"append-only file", attribute(unix.STATX_ATTR_APPEND), ordinary, true},
		{"immutable parent", ordinary, attribute(unix.STATX_ATTR_IMMUTABLE), true},
		{"append-only parent", ordinary, attribute(unix.STATX_ATTR_APPEND), true},
		{"file mount point", attribute(unix.STATX_ATTR_MOUNT_ROOT), ordinary, true},
		{"parent mount point", ordinary, attribute(unix.STATX_ATTR_MOUNT_ROOT), false},
		{"unsupported file attribute", unix.Statx_t{Attributes: unix.STATX_ATTR_IMMUTABLE}, ordinary, false},
		{"unsupported parent attribute", ordinary, unix.Statx_t{Attributes: unix.STATX_ATTR_APPEND}, false},
		{"different major device", unix.Statx_t{Dev_major: 1}, ordinary, true},
		{"different minor device", unix.Statx_t{Dev_minor: 1}, ordinary, true},
		{"same mount", mount(20), mount(20), false},
		{"same device on distinct mounts", mount(20), mount(21), true},
		{"file mount ID unavailable", ordinary, mount(21), false},
		{"parent mount ID unavailable", mount(20), ordinary, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := downloadRenameRestricted(tc.file, tc.parent); got != tc.restricted {
				t.Errorf("restricted = %t, want %t", got, tc.restricted)
			}
		})
	}
}

func TestConcurrentDropUploadBusyForEitherContent(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.OneTimeUploadDirs = []string{root}
	for _, user := range []string{"first", "second"} {
		reviewWrite(t, filepath.Join(root, user, ".htaccess"), "username: "+user+"\npassword: example\n")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	locked, resume := make(chan struct{}), make(chan struct{})
	paused := false
	requestCtx := notifyAfterContextCheck{ctx, func() {
		if paused {
			return
		}
		probe, err := os.Open(root)
		if err != nil {
			return
		}
		err = claimFile(probe)
		probe.Close()
		if errors.Is(err, unix.EWOULDBLOCK) {
			// The first request has successfully claimed this drop and is
			// still verifying its contents. Hold it while its peers arrive.
			paused = true
			close(locked)
			select {
			case <-resume:
			case <-ctx.Done():
			}
		}
	}}
	request := newRawUploadRequest("/first/file", "matching")
	request.SetBasicAuth("first", "example")
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, request.WithContext(requestCtx))
		done <- w
	}()
	select {
	case <-locked:
	case <-ctx.Done():
		t.Fatal("first request did not reach locked scope")
	}
	for _, body := range []string{"matching", "distinct"} {
		req := newRawUploadRequest("/second/file", body)
		req.SetBasicAuth("second", "example")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != "1" {
			t.Fatalf("contending upload returned %d, retry=%q", w.Code, w.Header().Get("Retry-After"))
		}
		if _, err := os.Lstat(filepath.Join(root, "second", oneTimeUploadFilename("file", sha256Hex(body)))); !os.IsNotExist(err) {
			t.Fatalf("contending destination exists: %v", err)
		}
	}
	close(resume)
	select {
	case w := <-done:
		if w.Code != http.StatusCreated {
			t.Fatalf("first upload returned %d: %s", w.Code, w.Body)
		}
	case <-ctx.Done():
		t.Fatal("first request did not finish")
	}
	requireContent(t, filepath.Join(root, "first", oneTimeUploadFilename("file", sha256Hex("matching"))), "matching")
}

func TestRestoreDisplacedDirectory(t *testing.T) {
	for _, competing := range []bool{false, true} {
		t.Run(fmt.Sprintf("competing=%t", competing), func(t *testing.T) {
			root := t.TempDir()
			dir := testTree(t, root).Root
			reviewWrite(t, filepath.Join(root, "report", "original"), "first")
			held, err := holdEntry(dir, root, "report")
			if err != nil {
				t.Fatal(err)
			}
			defer held.close()
			if competing {
				reviewWrite(t, filepath.Join(root, "report", "replacement"), "second")
			}
			err = restoreEntry(held, "report")
			if competing {
				recoveryPath := filepath.Join(root, held.name, "report")
				if !errors.Is(err, os.ErrExist) || !strings.Contains(err.Error(), recoveryPath) {
					t.Fatalf("occupied directory restore: %v", err)
				}
				requireContent(t, filepath.Join(root, "report", "replacement"), "second")
				requireContent(t, filepath.Join(recoveryPath, "original"), "first")
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			requireContent(t, filepath.Join(root, "report", "original"), "first")
			if _, err := held.Root.Stat("report"); !os.IsNotExist(err) {
				t.Fatalf("held directory after restore: %v", err)
			}
		})
	}
}

func TestOverwriteRetainsActiveWriterUntilClosed(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "original")
	writer, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer writer.Close()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	post := func() *httptest.ResponseRecorder {
		response := httptest.NewRecorder()
		h.ServeHTTP(response, newRawUploadRequest("/report", "new upload"))
		return response
	}
	busy := post()
	if busy.Code != http.StatusServiceUnavailable || busy.Header().Get("Retry-After") == "" {
		t.Fatalf("open writer: %d %s", busy.Code, busy.Body)
	}
	if _, err := writer.WriteString(" update"); err != nil {
		t.Fatal(err)
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	requireContent(t, path, "original update")
	if response := post(); response.Code != http.StatusCreated {
		t.Fatalf("after writer closed: %d %s", response.Code, response.Body)
	}
	requireContent(t, path, "new upload")
}

func TestOneTimeTransferClaimsAcrossIndependentHandlers(t *testing.T) {
	t.Run("full download", func(t *testing.T) {
		requireReadLease(t)
		root := t.TempDir()
		reviewWrite(t, filepath.Join(root, "report"), "report bytes")
		first, second := newTestHandler(t, root), newTestHandler(t, root)
		first.OneTimeDownloadDirs, second.OneTimeDownloadDirs = []string{root}, []string{root}
		out := httptest.NewRecorder()
		var competing *httptest.ResponseRecorder
		first.ServeHTTP(flushResultWriter{out, func() error {
			competing = reviewGet(second, "/report")
			return nil
		}}, httptest.NewRequest(http.MethodGet, "/report", nil))
		if competing == nil || competing.Code != http.StatusNotFound || out.Code != http.StatusOK || out.Body.String() != "report bytes" {
			t.Fatalf("first status %d, competing response %+v", out.Code, competing)
		}
		if _, err := os.Stat(filepath.Join(root, "report")); !os.IsNotExist(err) {
			t.Fatalf("file still present after full download, stat error %v", err)
		}
	})
	t.Run("drop scope", func(t *testing.T) {
		root := t.TempDir()
		h := newTestHandler(t, root)
		h.OneTimeUploadDirs = []string{root}
		other, err := os.Open(root)
		if err != nil {
			t.Fatal(err)
		}
		defer other.Close()
		if err := unix.Flock(int(other.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
			t.Fatal(err)
		}
		post := func(h *Handler, name string) *httptest.ResponseRecorder {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, newRawUploadRequest("/"+name, "report bytes"))
			return w
		}
		w := post(h, "report")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
			t.Fatalf("busy drop returned %d", w.Code)
		}
		if err := unix.Flock(int(other.Fd()), unix.LOCK_UN); err != nil {
			t.Fatal(err)
		}
		if w := post(h, "report"); w.Code != http.StatusCreated {
			t.Fatalf("retry returned %d", w.Code)
		}
		second := newTestHandler(t, root)
		second.OneTimeUploadDirs = []string{root}
		if w := post(second, "other-name"); w.Code != http.StatusBadRequest {
			t.Fatalf("second handler accepted duplicate: %d", w.Code)
		}
		items, err := os.ReadDir(root)
		if err != nil || len(items) != 1 {
			t.Fatalf("drop contains %v, read error %v", items, err)
		}
		requireContent(t, filepath.Join(root, items[0].Name()), "report bytes")
	})
}

func TestResumeBusyDropKeepsReservation(t *testing.T) {
	h := resumeHandler(t)
	h.OneTimeUploadDirs = []string{h.Root.Name()}
	for i := range uploaderSessionLimit {
		checkChunk(t, h, chunkRequest(fmt.Sprintf("/file-%d", i), "0-0/2", "a"), 204, "1")
	}
	lock, err := os.Open(h.Root.Name())
	if err != nil {
		t.Fatal(err)
	}
	defer lock.Close()
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	checkChunk(t, h, chunkRequest("/file-0", "1-1/2", "b"), 503, "")
	checkChunk(t, h, chunkRequest("/new", "0-1/2", "cd"), 503, "")
	if err := unix.Flock(int(lock.Fd()), unix.LOCK_UN); err != nil {
		t.Fatal(err)
	}
	checkChunk(t, h, chunkRequest("/file-0", "1-1/2", "b"), 201, "")
	checkChunk(t, h, chunkRequest("/new", "0-1/2", "cd"), 201, "")
	for i := 1; i < uploaderSessionLimit; i++ {
		// Terminal duplicate failures must release the remaining sessions.
		checkChunk(t, h, chunkRequest(fmt.Sprintf("/file-%d", i), "1-1/2", "b"), 400, "")
	}
	if len(h.sessions.entries) != 0 {
		t.Fatal("retained reservations after terminal failures")
	}
}

func TestOverwritePreservesPOSIXAccessACL(t *testing.T) {
	setfacl, err := exec.LookPath("setfacl")
	if err != nil {
		t.Skip("setfacl unavailable")
	}
	root := t.TempDir()
	path := filepath.Join(root, "report")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(setfacl, "-m", fmt.Sprintf("u:%d:r--", os.Geteuid()), path).CombinedOutput(); err != nil {
		t.Skipf("cannot set test ACL: %s", out)
	}
	readACL := func() []byte {
		t.Helper()
		b := make([]byte, 512)
		n, err := unix.Getxattr(path, "system.posix_acl_access", b)
		if err != nil {
			t.Fatal(err)
		}
		return b[:n]
	}
	before := readACL()
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	h.UploadOverwrite = true
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRawUploadRequest("/report", "new"))
	if w.Code != 201 || !bytes.Equal(before, readACL()) {
		t.Fatalf("ACL overwrite response %d %s", w.Code, w.Body)
	}
}

func TestOneTimeDownloadRetainsFileOpenForWriting(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "item")
	f, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString("unfinished"); err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/item", nil))
	if w.Code != 503 {
		t.Fatalf("writer still active: status %d", w.Code)
	}
	req := httptest.NewRequest("GET", "/item", nil)
	req.Header.Set("Range", "bytes=0-2")
	partial := httptest.NewRecorder()
	h.ServeHTTP(partial, req)
	if partial.Code != 206 || partial.Body.String() != "unf" {
		t.Fatalf("partial response %d %q", partial.Code, partial.Body.String())
	}
	requireContent(t, path, "unfinished")
}
