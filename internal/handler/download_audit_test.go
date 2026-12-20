package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRetirementRechecksRequestedRouteAndPolicy(t *testing.T) {
	requireReadLease(t)
	for _, change := range []string{"unchanged", "rotate policy", "retarget alias"} {
		t.Run(change, func(t *testing.T) {
			root := t.TempDir()
			original := filepath.Join(root, "first", "index.html")
			other := filepath.Join(root, "next", "index.html")
			reviewWrite(t, original, "initial index")
			reviewWrite(t, other, "next index")
			policy := filepath.Join(root, ".htaccess")
			reviewWrite(t, policy, "username: reader\npassword: initial\n")
			alias := filepath.Join(root, "edition")
			reviewLink(t, "first", alias)
			h := newTestHandler(t, root)
			h.OneTimeDownloadDirs = []string{root}
			req := httptest.NewRequest(http.MethodGet, "/edition/", nil)
			req.SetBasicAuth("reader", "initial")
			w := httptest.NewRecorder()
			flushed := false
			h.ServeHTTP(flushResultWriter{w, func() error {
				flushed = true
				switch change {
				case "rotate policy":
					reviewWrite(t, policy, "username: reader\npassword: updated\n")
				case "retarget alias":
					reviewLink(t, "next", alias+".new")
					return os.Rename(alias+".new", alias)
				}
				return nil
			}}, req)
			if !flushed || w.Code != 200 || w.Body.String() != "initial index" {
				t.Fatalf("flush=%t, GET returned %d %q", flushed, w.Code, w.Body)
			}
			requireContent(t, other, "next index")
			if change == "unchanged" {
				if _, err := os.Stat(original); !os.IsNotExist(err) {
					t.Fatalf("authorized index did not retire: %v", err)
				}
			} else {
				requireContent(t, original, "initial index")
			}
		})
	}
}

func TestDownloadConditionsAcrossFieldLines(t *testing.T) {
	root := t.TempDir()
	doc := filepath.Join(root, "report")
	reviewWrite(t, doc, "sample")
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	metadata := httptest.NewRecorder()
	h.ServeHTTP(metadata, httptest.NewRequest(http.MethodHead, "/report", nil))
	tag := metadata.Header().Get("ETag")
	if metadata.Code != http.StatusOK || tag == "" {
		t.Fatal("expected metadata and strong ETag")
	}
	for _, tc := range []struct {
		name   string
		header http.Header
		code   int
	}{
		{"later ETag matches", http.Header{"If-None-Match": {`"earlier"`, tag}}, 304},
		{"later If-Match succeeds", http.Header{"If-Match": {`"earlier"`, tag}, "Range": {"bytes=0-0"}}, 206},
		{"duplicate date", http.Header{"If-Unmodified-Since": {metadata.Header().Get("Last-Modified"), metadata.Header().Get("Last-Modified")}}, 400},
		{"invalid ETag list", http.Header{"If-None-Match": {tag, "invalid"}}, 400},
		{"non-HTTP whitespace before ETag", http.Header{"If-None-Match": {"\u00a0" + tag}}, 400},
		{"duplicate If-Range", http.Header{"Range": {"bytes=0-0"}, "If-Range": {tag, tag}}, 416},
		{"malformed If-Range", http.Header{"Range": {"bytes=0-0"}, "If-Range": {"invalid"}}, 416},
		{"weak If-Range", http.Header{"Range": {"bytes=0-0"}, "If-Range": {"W/" + tag}}, 416},
		{"invalid range with stale If-Range", http.Header{"Range": {"bytes=invalid"}, "If-Range": {`"stale"`}}, 416},
		{"non-HTTP whitespace in conditional range", http.Header{"Range": {"bytes=\u00a00-1"}, "If-Range": {`"stale"`}}, 416},
		{"empty range", http.Header{"Range": {"bytes=, "}}, 416},
		{"unknown range unit", http.Header{"Range": {"items=0-0"}}, 416},
		{"conditional precedes bad range", http.Header{"If-None-Match": {tag}, "Range": {"items=0-0"}}, 304},
	} {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/report", nil)
			req.Header = tc.header
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.code {
				t.Fatalf("GET returned %d, want %d", w.Code, tc.code)
			}
			if tc.code == 416 && w.Header().Get("Content-Range") != "bytes */6" {
				t.Fatalf("invalid range response: %v", w.Header())
			}
			if tc.code == 206 && w.Body.String() != "s" {
				t.Fatalf("partial response: %q", w.Body)
			}
			requireContent(t, doc, "sample")
		})
	}
}

func TestStaleLargeFileMetadataFailsBeforeHeaders(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report")
	reviewWrite(t, path, strings.Repeat("x", maxSnapshotBytes+1))
	h := newTestHandler(t, root)
	opened, err := h.openAuthorizedPath(t.Context(), "report")
	if err != nil {
		t.Fatal(err)
	}
	defer opened.file.Close()
	if err := os.Truncate(path, 1); err != nil {
		t.Fatal(err)
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		w := httptest.NewRecorder()
		serveFileContent(w, httptest.NewRequest(method, "/report", nil), opened, "")
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Content-Length") != "" {
			t.Fatalf("%s published stale metadata: %d %v", method, w.Code, w.Header())
		}
	}
}
