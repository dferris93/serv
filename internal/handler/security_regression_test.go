package handler

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"serv/internal/logging"
)

func reviewWrite(t *testing.T, name, value string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(name), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(name, []byte(value), 0600); err != nil {
		t.Fatal(err)
	}
}

func reviewLink(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Fatal(err)
	}
}

func reviewGet(h *Handler, target string) *httptest.ResponseRecorder {
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httptest.NewRequest(http.MethodGet, target, nil))
	return rr
}

func TestReviewUploadCannotEscapeThroughSymlinkParent(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	reviewLink(t, outside, filepath.Join(root, "escape"))
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, newRawUploadRequest("/escape/new.txt", "outside write"))
	b, err := os.ReadFile(filepath.Join(outside, "new.txt"))
	if !os.IsNotExist(err) || rr.Code < 400 {
		t.Fatalf("POST returned %d, outside file = %q, read error = %v", rr.Code, b, err)
	}
}

func TestReviewSymlinkTargetPolicies(t *testing.T) {
	t.Run("htaccess", func(t *testing.T) {
		root := t.TempDir()
		reviewWrite(t, filepath.Join(root, "private/.htaccess"), "username: test\npassword: test-password\n")
		reviewLink(t, "private/.htaccess", filepath.Join(root, "alias.txt"))
		h := newTestHandler(t, root)
		if rr := reviewGet(h, "/alias.txt"); rr.Code == 200 {
			t.Fatalf("unauthenticated symlink returned .htaccess: %d %q", rr.Code, rr.Body.String())
		}
	})
	t.Run("subtree_auth", func(t *testing.T) {
		root := t.TempDir()
		reviewWrite(t, filepath.Join(root, "private/.htaccess"), "username: test\npassword: test-password\n")
		reviewWrite(t, filepath.Join(root, "private/secret.txt"), "protected content")
		reviewLink(t, "private/secret.txt", filepath.Join(root, "alias.txt"))
		h := newTestHandler(t, root)
		if rr := reviewGet(h, "/private/secret.txt"); rr.Code != 401 {
			t.Fatalf("control failed: %d", rr.Code)
		}
		if rr := reviewGet(h, "/alias.txt"); rr.Code != http.StatusUnauthorized {
			t.Fatalf("expected 401 for alias, got %d", rr.Code)
		}
		req := httptest.NewRequest(http.MethodGet, "/alias.txt", nil)
		req.SetBasicAuth("test", "test-password")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusOK || rr.Body.String() != "protected content" {
			t.Fatalf("authenticated alias returned %d %q", rr.Code, rr.Body.String())
		}
	})
	t.Run("dotfile", func(t *testing.T) {
		root := t.TempDir()
		reviewWrite(t, filepath.Join(root, ".hidden"), "hidden content")
		reviewLink(t, ".hidden", filepath.Join(root, "alias.txt"))
		if rr := reviewGet(newTestHandler(t, root), "/alias.txt"); rr.Code == 200 {
			t.Fatalf("symlink exposed dotfile: %d %q", rr.Code, rr.Body.String())
		}
	})
	t.Run("hardlink", func(t *testing.T) {
		root, outside := t.TempDir(), t.TempDir()
		reviewWrite(t, filepath.Join(outside, "secret.txt"), "outside hardlink content")
		if err := os.Link(filepath.Join(outside, "secret.txt"), filepath.Join(root, "hard.txt")); err != nil {
			t.Fatal(err)
		}
		reviewLink(t, "hard.txt", filepath.Join(root, "alias.txt"))
		h := newTestHandler(t, root)
		if rr := reviewGet(h, "/hard.txt"); rr.Code != 403 {
			t.Fatalf("control failed: %d", rr.Code)
		}
		if rr := reviewGet(h, "/alias.txt"); rr.Code == 200 {
			t.Fatalf("symlink bypassed hardlink check: %d %q", rr.Code, rr.Body.String())
		}
	})
}

func TestReviewFilteredDirectoriesBlockDescendants(t *testing.T) {
	for _, pattern := range []string{"private", "private/*"} {
		t.Run(pattern, func(t *testing.T) {
			root := t.TempDir()
			reviewWrite(t, filepath.Join(root, "private/sub/secret.txt"), "filtered content")
			h := newTestHandler(t, root)
			h.FilterGlobs = []string{pattern}
			if rr := reviewGet(h, "/private/sub/secret.txt"); rr.Code == 200 {
				t.Fatalf("filter %q allowed descendant: %d %q", pattern, rr.Code, rr.Body.String())
			}
		})
	}
}

func TestReviewOneTimeIndexIsConsumed(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "once/index.html"), "one-time index")
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
	first := reviewGet(h, "/once/")
	if first.Code != http.StatusOK || first.Body.String() != "one-time index" {
		t.Fatalf("directory index returned %d %q", first.Code, first.Body.String())
	}
	if _, err := os.Stat(filepath.Join(root, "once/index.html")); !os.IsNotExist(err) {
		t.Fatalf("directory index still exists after GET: %v", err)
	}
}

func TestOneTimeDownloadRejectsStaleOpenFile(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	full := filepath.Join(root, "once/file.txt")
	reviewWrite(t, full, "one-time content")
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
	// Both handlers can open the file before either claims the path.
	first, err := h.openAuthorizedPath(t.Context(), "once/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer first.file.Close()
	second, err := h.openAuthorizedPath(t.Context(), "once/file.txt")
	if err != nil {
		t.Fatal(err)
	}
	defer second.file.Close()
	r1, r2 := httptest.NewRecorder(), httptest.NewRecorder()
	h.serveOneTimeDownload(logging.NewResponseWriter(r1), httptest.NewRequest("GET", "/once/file.txt", nil), first, true)
	if _, err := os.Stat(full); !os.IsNotExist(err) {
		t.Fatal("first request did not consume file")
	}
	// Request two resumes after request one has removed the path and released the claim.
	h.serveOneTimeDownload(logging.NewResponseWriter(r2), httptest.NewRequest("GET", "/once/file.txt", nil), second, true)
	if r1.Code != http.StatusOK || r2.Code != http.StatusNotFound {
		t.Fatalf("pre-opened requests returned %d, %d; want 200, 404", r1.Code, r2.Code)
	}
}

func TestReviewOneTimeDownloadConsumesSymlinkTarget(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "once/file.txt"), "one-time content")
	reviewLink(t, "once/file.txt", filepath.Join(root, "alias.txt"))
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
	first, second := reviewGet(h, "/alias.txt"), reviewGet(h, "/once/file.txt")
	if first.Code != http.StatusOK || second.Code != http.StatusNotFound {
		t.Fatalf("alias and target returned %d, %d; want 200, 404", first.Code, second.Code)
	}
}

func TestReviewPercentFilenameRoundTrip(t *testing.T) {
	for _, name := range []string{"100%.txt", "literal%41.txt"} {
		t.Run(name, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled = true
			rr := httptest.NewRecorder()
			h.ServeHTTP(rr, newUploadRequest(t, "/", []uploadFixture{{Name: name, Content: "content"}}))
			if rr.Code != 201 {
				t.Fatalf("upload control failed: %d %s", rr.Code, rr.Body.String())
			}
			encoded := strings.ReplaceAll(name, "%", "%25")
			if rr := reviewGet(h, "/"+encoded); rr.Code != 200 {
				t.Fatalf("server-created filename %q cannot be fetched through its escaped URL: %d", name, rr.Code)
			}
		})
	}
}

func TestReviewSymlinkedServeRoot(t *testing.T) {
	root, parent := t.TempDir(), t.TempDir()
	reviewWrite(t, filepath.Join(root, "file.txt"), "content")
	alias := filepath.Join(parent, "site")
	reviewLink(t, root, alias)
	if rr := reviewGet(newTestHandler(t, alias), "/file.txt"); rr.Code != 200 {
		t.Fatalf("serving a symlinked root rejects its own file: %d", rr.Code)
	}
}

type reviewReader struct {
	first  bool
	ready  chan struct{}
	resume chan struct{}
}

func (r *reviewReader) Read(p []byte) (int, error) {
	if !r.first {
		r.first = true
		return copy(p, "partial"), nil
	}
	close(r.ready)
	<-r.resume
	return 0, io.EOF
}

func TestReviewDownloadDuringNewUpload(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "once"), 0700); err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
	body := &reviewReader{ready: make(chan struct{}), resume: make(chan struct{})}
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, httptest.NewRequest("POST", "/once/file.txt", body))
		done <- rr
	}()
	select {
	case <-body.ready:
	case result := <-done:
		t.Fatalf("upload ended before reading the body: %d %s", result.Code, result.Body)
	case <-time.After(5 * time.Second):
		close(body.resume)
		t.Fatal("upload did not read the body")
	}
	download := reviewGet(h, "/once/file.txt")
	close(body.resume)
	upload := <-done
	if download.Code != http.StatusNotFound || upload.Code != http.StatusCreated {
		t.Fatalf("in-flight GET and POST returned %d, %d; want 404, 201", download.Code, upload.Code)
	}
	data, err := os.ReadFile(filepath.Join(root, "once/file.txt"))
	if err != nil || string(data) != "partial" {
		t.Fatalf("completed upload contains %q, error = %v", data, err)
	}
}
