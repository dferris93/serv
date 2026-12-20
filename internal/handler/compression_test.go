package handler

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/klauspost/compress/zstd"
)

func TestPreferredEncoding(t *testing.T) {
	for _, tc := range []struct {
		accept   []string
		want     string
		identity bool
	}{
		{nil, "", true},
		{[]string{""}, "", true},
		{[]string{"br"}, "", true},
		{[]string{"gzip, zstd"}, "zstd", true},
		{[]string{"GZip ; Q=0.6", "zstd;q=0.345"}, "gzip", true},
		{[]string{"gzip;q=0.7, identity;q=0.8"}, "", true},
		{[]string{"gzip;q=0.5, zstd;q=1.000"}, "zstd", true},
		{[]string{"*;q=1, zstd;q=0"}, "gzip", true},
		{[]string{"gzip;q=0.1, *;q=0"}, "gzip", false},
		{[]string{"br, identity;q=0"}, "", false},
		{[]string{"gzip;q=0, zstd;q=0.00, *;q=1"}, "", true},
		{[]string{"gzip;q=1.1, zstd;q=0.1234"}, "", true},
		{[]string{"gzip;q=1;q=0, zstd;level=5"}, "", true},
		{[]string{"*;q=0"}, "", false},
	} {
		coding, identity := preferredEncoding(tc.accept)
		if coding != tc.want || identity != tc.identity {
			t.Errorf("%v: got %q, identity %v; want %q, identity %v", tc.accept, coding, identity, tc.want, tc.identity)
		}
	}
}

func compressionRequest(h *Handler, method, path, coding string, headers ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, nil)
	r.Header.Set("Accept-Encoding", coding)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Add(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func decodeResponse(t *testing.T, coding string, body []byte) []byte {
	t.Helper()
	reader := bytes.NewReader(body)
	var decoded io.Reader
	switch coding {
	case "gzip":
		gz, err := gzip.NewReader(reader)
		if err != nil {
			t.Fatal(err)
		}
		defer gz.Close()
		decoded = gz
	case "zstd":
		zs, err := zstd.NewReader(reader)
		if err != nil {
			t.Fatal(err)
		}
		defer zs.Close()
		decoded = zs
	}
	data, err := io.ReadAll(decoded)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestEncodedFileRepresentations(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.Compress = true
	h.Headers = map[string]string{"Vary": "Origin", "Content-Length": "1234", "ETag": "bad"}
	for _, size := range []int{0, maxSnapshotBytes, maxSnapshotBytes + 1} {
		content := strings.Repeat("abcdefgh", size/8+1)[:size]
		reviewWrite(t, filepath.Join(root, "report"), content)
		for _, coding := range []string{"gzip", "zstd"} {
			t.Run(coding+"_"+strconv.Itoa(size), func(t *testing.T) {
				get := compressionRequest(h, "GET", "/report", coding)
				head := compressionRequest(h, "HEAD", "/report", coding)
				if head.Body.Len() != 0 || get.Body.Len() == 0 {
					t.Fatalf("expected empty HEAD and valid GET frame, got %d and %d bytes", head.Body.Len(), get.Body.Len())
				}
				for _, w := range []*httptest.ResponseRecorder{get, head} {
					fields := w.Result().Header
					if w.Code != 200 || fields.Get("Content-Encoding") != coding || fields.Get("Accept-Ranges") != "" || !strings.HasPrefix(fields.Get("Content-Type"), "text/plain") {
						t.Fatalf("status %d, headers %v", w.Code, fields)
					}
					vary := strings.Join(fields.Values("Vary"), ",")
					if !strings.Contains(vary, "Origin") || !strings.Contains(vary, "Accept-Encoding") {
						t.Fatalf("wrong Vary: %s", vary)
					}
					if size <= maxSnapshotBytes {
						tag := fmt.Sprintf(`"%x"`, sha256.Sum256(get.Body.Bytes()))
						if fields.Get("Content-Length") != strconv.Itoa(get.Body.Len()) || fields.Get("ETag") != tag {
							t.Fatalf("bad compressed snapshot headers %v, want %s", fields, tag)
						}
					} else if fields.Get("Content-Length") != "" || fields.Get("ETag") != "" {
						t.Fatalf("misleading stream headers %v", fields)
					}
				}
				if decoded := decodeResponse(t, coding, get.Body.Bytes()); string(decoded) != content {
					t.Fatalf("decoded %d bytes, want %d", len(decoded), size)
				}
			})
		}
	}
}

func TestEncodedValidatorsAndRanges(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.Compress = true
	content := "hello, hello"
	reviewWrite(t, filepath.Join(root, "index.html"), content)
	plain := compressionRequest(h, "GET", "/", "identity")
	encoded := compressionRequest(h, "GET", "/", "gzip")
	plainTag, encodedTag := plain.Header().Get("ETag"), encoded.Header().Get("ETag")
	if plainTag == encodedTag || plain.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatal("identical validator or missing Vary")
	}
	cached := compressionRequest(h, "GET", "/", "gzip", "If-None-Match", encodedTag)
	if cached.Code != 304 || cached.Body.Len() != 0 || cached.Header().Get("Vary") != "Accept-Encoding" || cached.Header().Get("ETag") != encodedTag {
		t.Fatalf("bad 304: %d %v", cached.Code, cached.Header())
	}
	failed := compressionRequest(h, "GET", "/", "gzip", "If-Match", plainTag)
	if failed.Code != 412 || failed.Header().Get("Content-Encoding") != "" {
		t.Fatalf("unexpected If-Match: %d %v", failed.Code, failed.Header())
	}
	partial := compressionRequest(h, "GET", "/", "gzip", "Range", "bytes=1-2", "If-Range", plainTag)
	if partial.Code != 206 || partial.Body.String() != "el" || partial.Header().Get("ETag") != plainTag || partial.Header().Get("Content-Encoding") != "" {
		t.Fatalf("bad 206: %d %v", partial.Code, partial.Header())
	}
	invalid := compressionRequest(h, "GET", "/", "gzip", "Range", "bytes=oops")
	if invalid.Code != 416 || invalid.Header().Get("Content-Encoding") != "" {
		t.Fatalf("invalid range: %d %v", invalid.Code, invalid.Header())
	}
}

func TestCompressionExclusions(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	name := filepath.Join(root, "report.txt")
	reviewWrite(t, name, "report")
	plain := func(extra ...string) {
		t.Helper()
		w := compressionRequest(h, "GET", "/report.txt", "gzip", extra...)
		if w.Code != 200 || w.Header().Get("Content-Encoding") != "" || w.Body.String() != "report" {
			t.Fatalf("expected plain report, got %d %v", w.Code, w.Header())
		}
	}
	plain()
	h.Compress = true
	plain("Authorization", "Basic ignored")
	plain("Cache-Control", "no-transform")
	h.Headers = map[string]string{"Cache-Control": "max-age=20, no-store"}
	plain()
	h.Headers = map[string]string{"Content-Encoding": "br"}
	if w := compressionRequest(h, "GET", "/report.txt", "gzip"); w.Header().Get("Content-Encoding") != "br" || w.Body.String() != "report" {
		t.Fatalf("pre-encoded bytes changed: %v", w.Header())
	}
	h.Headers = nil
	h.OneTimeDownloadDirs = []string{root}
	if w := compressionRequest(h, "GET", "/report.txt", "gzip, identity;q=0"); w.Code != http.StatusNotAcceptable {
		t.Fatalf("status for excluded identity %d", w.Code)
	}
	if w := compressionRequest(h, "GET", "/report.txt", "gzip", "Range", "bytes=1-3"); w.Code != 206 || w.Body.String() != "epo" || w.Header().Get("Content-Encoding") != "" {
		t.Fatalf("one-time partial %d %v", w.Code, w.Header())
	}
	requireContent(t, name, "report")
}

func TestCompressionKeepsExistingVary(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.Compress = true
	reviewWrite(t, filepath.Join(root, "report.txt"), "hello")
	for _, vary := range []string{"*", "Origin, accept-encoding"} {
		h.Headers = map[string]string{"Vary": vary}
		w := compressionRequest(h, "GET", "/report.txt", "zstd")
		if got := strings.Join(w.Header().Values("Vary"), ", "); got != vary {
			t.Errorf("Vary changed from %q to %q", vary, got)
		}
	}
}

func TestCompressedStreamAbortsOnSourceChange(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.Compress = true
	name := filepath.Join(root, "report.txt")
	for _, coding := range []string{"gzip", "zstd"} {
		reviewWrite(t, name, strings.Repeat("x", maxSnapshotBytes+1))
		w := &rewriteOnFirstWrite{httptest.NewRecorder(), func() { reviewWrite(t, name, "replacement") }}
		r := httptest.NewRequest("GET", "/report.txt", nil)
		r.Header.Set("Accept-Encoding", coding)
		if !responseAborted(t, h, w, r) {
			t.Errorf("%s stream finished after source changed", coding)
		}
	}
}
