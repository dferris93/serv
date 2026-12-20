package handler

import (
	"errors"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestAuthCooldownAcrossStreamsAndIndexAliases(t *testing.T) {
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "private/.htaccess"), "username: alice\npassword: fixture\n")
	reviewWrite(t, filepath.Join(root, "private/page"), "secret")
	reviewWrite(t, filepath.Join(root, "public"), "visible")
	reviewLink(t, "private/page", filepath.Join(root, "index.html"))
	h := newTestHandler(t, root)
	h.TrustProxyHeaders = true
	h.UploadEnabled = true
	synctest.Test(t, func(t *testing.T) {
		seq := 0
		check := func(method, path, peer, user string, status int, retry string) {
			t.Helper()
			seq++
			req := httptest.NewRequest(method, path, nil)
			req.ProtoMajor = 1 + seq%3
			req.RemoteAddr = fmt.Sprintf("%s:%d", peer, 12000+seq)
			req.Header.Set("X-Forwarded-For", fmt.Sprintf("198.51.100.%d", seq))
			req.Header.Set("X-Real-IP", fmt.Sprintf("203.0.113.%d", seq))
			if user != "" {
				req.SetBasicAuth(user, "fixture")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != status || w.Header().Get("Retry-After") != retry ||
				(w.Header().Get("WWW-Authenticate") != "") != (status == 401) {
				t.Fatalf("%s %s from %s as %q: %d %v, want %d retry=%q", method, path, peer, user, w.Code, w.Header(), status, retry)
			}
		}
		const peer = "192.0.2.1"
		for range 8 {
			check("GET", "/", peer, "", 401, "")
			check("GET", "/", peer, "unknown", 401, "")
		}
		check("GET", "/", peer, "alice", 429, "5")
		check("POST", "/private/new", "[::ffff:192.0.2.1]", "unknown", 429, "5")
		check("HEAD", "/private/page", peer, "", 401, "")
		check("GET", "/public", peer, "unknown", 200, "")
		check("GET", "/", "192.0.2.2", "alice", 200, "")
		time.Sleep(4900 * time.Millisecond)
		check("GET", "/", peer, "unknown", 429, "1")
		time.Sleep(100 * time.Millisecond)
		check("GET", "/", peer, "alice", 200, "")
	})
}

func TestDuplicateAuthProbesDoNotThrottleUploader(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.OneTimeUploadDirs = []string{h.Root.Name()}
	// The destination grants access below a parent with different credentials.
	reviewWrite(t, filepath.Join(root, ".htaccess"), "username: other\npassword: fixture\n")
	reviewWrite(t, filepath.Join(root, "drop/.htaccess"), "username: alice\npassword: fixture\n")
	for i := range 10 {
		reviewWrite(t, filepath.Join(root, fmt.Sprint(i), "hidden"), "first")
	}
	for _, tc := range []struct {
		name, data string
		status     int
	}{{"one", "first", 201}, {"two", "first", 400}, {"three", "second", 201}} {
		r := newRawUploadRequest("/drop/"+tc.name, tc.data)
		r.SetBasicAuth("alice", "fixture")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("upload %s: got %d %s, want %d", tc.name, w.Code, w.Body, tc.status)
		}
	}
}

func TestDuplicateScanAbortsOnBusyAuth(t *testing.T) {
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "existing"), "abc")
	drop := testTree(t, root).Root
	var idx duplicateIndex
	visible := func(name string, info os.FileInfo) (bool, error) {
		if !info.IsDir() {
			return false, errScanBusy
		}
		return true, nil
	}
	budget := scanBudget{limit: 3}
	if found, err := idx.contains(t.Context(), drop, ".", 3, strings.NewReader("abc"), &budget, visible); found || !errors.Is(err, errScanBusy) {
		t.Fatalf("inconclusive auth: found=%t err=%v", found, err)
	}
	if found, err := idx.contains(t.Context(), drop, ".", 3, strings.NewReader("abc"), &budget, nil); !found || err != nil {
		t.Fatalf("retry: found=%t err=%v", found, err)
	}
}
