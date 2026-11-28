package handler

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestMultipartDuplicateNamePreservesEntireBatch(t *testing.T) {
	files := []uploadFixture{{"earlier", "first part"}, {"report", "draft"}, {"report", "final"}}
	for _, overwrite := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("overwrite=%t/existing=%t", overwrite, existing), func(t *testing.T) {
				root := t.TempDir()
				report := filepath.Join(root, "report")
				if existing {
					reviewWrite(t, report, "original")
				}
				h := newTestHandler(t, root)
				h.UploadEnabled, h.UploadOverwrite = true, overwrite
				response := httptest.NewRecorder()
				h.ServeHTTP(response, newUploadRequest(t, "/", files))
				if response.Code != http.StatusBadRequest {
					t.Fatalf("ambiguous batch returned %d: %s", response.Code, response.Body)
				}
				if _, err := os.Lstat(filepath.Join(root, "earlier")); !os.IsNotExist(err) {
					t.Fatalf("first part published: stat error %v", err)
				}
				if existing {
					requireContent(t, report, "original")
				} else if _, err := os.Lstat(report); !os.IsNotExist(err) {
					t.Fatalf("ambiguous name published: stat error %v", err)
				}
			})
		}
	}

	t.Run("one-time uploads resolve to different names", func(t *testing.T) {
		root := t.TempDir()
		h := newTestHandler(t, root)
		h.OneTimeUploadDirs = []string{root}
		response := httptest.NewRecorder()
		h.ServeHTTP(response, newUploadRequest(t, "/", files[1:]))
		if response.Code != http.StatusCreated || parseUploadResponse(t, response).Uploaded != 2 {
			t.Fatalf("one-time batch returned %d: %s", response.Code, response.Body)
		}
		for _, file := range files[1:] {
			requireContent(t, filepath.Join(root, oneTimeUploadFilename(file.Name, sha256Hex(file.Content))), file.Content)
		}
	})
}

func TestMultipartAcceptsBothFileFieldNamesInOrder(t *testing.T) {
	for _, urlPath := range []string{"/", "/single"} {
		t.Run(urlPath, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled = true
			var wire bytes.Buffer
			form := multipart.NewWriter(&wire)
			fields := []string{"file", "files"}
			for _, field := range fields {
				part, err := form.CreateFormFile(field, field+".txt")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(part, field); err != nil {
					t.Fatal(err)
				}
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			req := httptest.NewRequest(http.MethodPost, urlPath, &wire)
			req.Header.Set("Content-Type", form.FormDataContentType())
			out := httptest.NewRecorder()
			h.ServeHTTP(out, req)
			if urlPath != "/" {
				if _, err := os.Stat(filepath.Join(root, "single")); out.Code != http.StatusBadRequest || !os.IsNotExist(err) {
					t.Fatalf("ambiguous URL upload returned %d, stat error %v", out.Code, err)
				}
				return
			}
			res := parseUploadResponse(t, out)
			if out.Code != http.StatusCreated || res.Uploaded != 2 || len(res.Files) != 2 {
				t.Fatalf("incomplete multipart response: %d %+v", out.Code, res)
			}
			for i, field := range fields {
				if res.Files[i].Name != field+".txt" {
					t.Fatalf("part %d name %q", i, res.Files[i].Name)
				}
				requireContent(t, filepath.Join(root, field+".txt"), field)
			}
		})
	}
}

func TestMultipartDestinationSpellingsFollowFilesystem(t *testing.T) {
	for _, spellings := range [][2]string{{"Report", "report"}, {"café", "cafe\u0301"}} {
		t.Run(spellings[0], func(t *testing.T) {
			probe, site := t.TempDir(), t.TempDir()
			reviewWrite(t, filepath.Join(probe, spellings[0]), "probe")
			_, err := os.Stat(filepath.Join(probe, spellings[1]))
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			sameName := err == nil
			t.Logf("filesystem resolves %q and %q to the same entry=%t", spellings[0], spellings[1], sameName)
			h := newTestHandler(t, site)
			h.UploadEnabled, h.UploadOverwrite = true, true
			files := []uploadFixture{{spellings[0], "first"}, {spellings[1], "second"}}
			response := httptest.NewRecorder()
			h.ServeHTTP(response, newUploadRequest(t, "/", files))
			if sameName {
				if response.Code != http.StatusMultiStatus {
					t.Fatalf("equivalent spellings returned %d", response.Code)
				}
				requireContent(t, filepath.Join(site, spellings[0]), "first")
			} else {
				if response.Code != http.StatusCreated {
					t.Fatalf("distinct names returned %d", response.Code)
				}
				for _, f := range files {
					requireContent(t, filepath.Join(site, f.Name), f.Content)
				}
			}
		})
	}
}

func TestMultipartKeepsDestinationChangedDuringUpload(t *testing.T) {
	for _, urlNamesFile := range []bool{false, true} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("urlNamesFile=%t/existing=%t", urlNamesFile, existing), func(t *testing.T) {
				root := t.TempDir()
				name := filepath.Join(root, "report")
				if existing {
					reviewWrite(t, name, "old")
				}
				h := newTestHandler(t, root)
				h.UploadEnabled, h.UploadOverwrite = true, true
				urlPath, formName := "/", "report"
				if urlNamesFile {
					urlPath, formName = "/report", "submitted-name"
				}
				reader, writer := io.Pipe()
				defer writer.Close()
				form := multipart.NewWriter(writer)
				request := httptest.NewRequest(http.MethodPost, urlPath, reader)
				request.Header.Set("Content-Type", form.FormDataContentType())
				result := make(chan int, 1)
				go func() {
					response := httptest.NewRecorder()
					h.ServeHTTP(response, request)
					reader.Close()
					result <- response.Code
				}()
				part, err := form.CreateFormFile("files", formName)
				if err != nil {
					t.Fatal(err)
				}
				// A write larger than the multipart reader's buffer completes only
				// after the handler has consumed part of this file.
				if _, err := io.WriteString(part, strings.Repeat("x", 64<<10)); err != nil {
					t.Fatal(err)
				}
				local := filepath.Join(root, "local-publication")
				reviewWrite(t, local, "concurrent local version")
				if err := os.Rename(local, name); err != nil {
					t.Fatal(err)
				}
				if err := form.Close(); err != nil {
					t.Fatal(err)
				}
				if err := writer.Close(); err != nil {
					t.Fatal(err)
				}
				if got := <-result; got < 400 {
					t.Fatalf("changed destination returned %d", got)
				}
				requireContent(t, name, "concurrent local version")
			})
		}
	}
}

type duringRead func()

func (f duringRead) Read([]byte) (int, error) {
	f()
	return 0, io.EOF
}

func TestMovedUploadStageKeepsOtherFilesIntact(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	public := filepath.Join(root, "report")
	reviewWrite(t, public, "original")
	moved := filepath.Join(root, "moved")
	var replaced string
	body := io.MultiReader(strings.NewReader("upload"), duringRead(func() {
		stages, err := filepath.Glob(filepath.Join(root, ".serv-upload-stage-*"))
		if err != nil || len(stages) != 1 {
			t.Fatalf("expected one upload stage, got %v (%v)", stages, err)
		}
		replaced = stages[0]
		if err := os.Rename(replaced, moved); err != nil {
			t.Fatal(err)
		}
		reviewWrite(t, filepath.Join(moved, "local"), "keep moved file")
		reviewWrite(t, filepath.Join(replaced, "report"), "keep replacement file")
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/report", body))
	if w.Code < 400 {
		t.Fatalf("moved upload stage returned %d", w.Code)
	}
	requireContent(t, public, "original")
	requireContent(t, filepath.Join(moved, "local"), "keep moved file")
	requireContent(t, filepath.Join(replaced, "report"), "keep replacement file")
}

func TestMovedUploadSubdirectoryPreservesBothVersions(t *testing.T) {
	root := t.TempDir()
	start := filepath.Join(root, "reports")
	moved := filepath.Join(root, "archived")
	reviewWrite(t, filepath.Join(start, "today"), "original")
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	r := httptest.NewRequest(http.MethodPost, "/reports/today", io.MultiReader(
		strings.NewReader("upload"), duringRead(func() {
			if err := os.Rename(start, moved); err != nil {
				t.Fatal(err)
			}
			reviewWrite(t, filepath.Join(start, "today"), "new directory")
		}),
	))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code < 400 {
		t.Fatalf("accepted a moved upload directory: %d", w.Code)
	}
	requireContent(t, filepath.Join(start, "today"), "new directory")
	requireContent(t, filepath.Join(moved, "today"), "original")
}

func TestCanceledUploadPreservesDestination(t *testing.T) {
	for _, kind := range []string{"already canceled", "raw EOF", "multipart boundary"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			reviewWrite(t, filepath.Join(root, "report"), "original")
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			var req *http.Request
			switch kind {
			case "already canceled":
				req = newRawUploadRequest("/new", "data")
				cancel()
			case "raw EOF":
				body := io.MultiReader(strings.NewReader("replacement"), duringRead(cancel))
				req = httptest.NewRequest(http.MethodPost, "/report", body)
			case "multipart boundary":
				req = newUploadRequest(t, "/", []uploadFixture{{"new", "new bytes"}, {"report", "replacement"}})
				body, err := io.ReadAll(req.Body)
				if err != nil {
					t.Fatal(err)
				}
				split := len(body) - 4
				req.Body = io.NopCloser(io.MultiReader(bytes.NewReader(body[:split]), duringRead(cancel), bytes.NewReader(body[split:])))
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req.WithContext(ctx))
			if ctx.Err() == nil || w.Code < 400 {
				t.Fatalf("cancellation returned HTTP %d with context error %v", w.Code, ctx.Err())
			}
			requireContent(t, filepath.Join(root, "report"), "original")
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 1 || entries[0].Name() != "report" {
				t.Fatalf("directory after cancellation: %v (%v)", entries, err)
			}
		})
	}
}

func TestMultipartCleanupPreservesReplacementDirectory(t *testing.T) {
	root, temp := t.TempDir(), t.TempDir()
	t.Setenv("TMPDIR", temp)
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	form := newUploadRequest(t, "/", []uploadFixture{{"report", "original form bytes"}})
	wire, err := io.ReadAll(form.Body)
	if err != nil {
		t.Fatal(err)
	}
	// Pause just before the closing boundary, while the form is still staged.
	var marker string
	form.Body = io.NopCloser(io.MultiReader(bytes.NewReader(wire[:len(wire)-4]), duringRead(func() {
		names, err := filepath.Glob(filepath.Join(temp, ".serv-upload-form-*"))
		if err != nil || len(names) != 1 {
			t.Fatalf("expected one form spool, got %v (%v)", names, err)
		}
		stage := names[0]
		if err := os.Rename(stage, filepath.Join(temp, "moved")); err != nil {
			t.Fatal(err)
		}
		marker = filepath.Join(stage, "unrelated")
		reviewWrite(t, marker, "keep")
	}), bytes.NewReader(wire[len(wire)-4:])))
	response := httptest.NewRecorder()
	h.ServeHTTP(response, form)
	requireContent(t, marker, "keep")
	path := filepath.Join(root, "report")
	if response.Code == http.StatusCreated {
		requireContent(t, path, "original form bytes")
	} else if _, err := os.Lstat(path); response.Code < 400 || !os.IsNotExist(err) {
		t.Fatalf("ambiguous publication: status %d stat error %v", response.Code, err)
	}
}

func requireContent(t *testing.T, path, text string) {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil || string(b) != text {
		t.Fatalf("%s: got %q (%v), want %q", path, b, err, text)
	}
}

func testFSHasReadLease(t *testing.T) bool {
	t.Helper()
	name := filepath.Join(t.TempDir(), "lease-probe")
	reviewWrite(t, name, "")
	f, err := os.Open(name)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	release, err := guardRemoval(f)
	if err != nil {
		return false
	}
	release()
	return true
}

func requireReadLease(t *testing.T) {
	t.Helper()
	if !testFSHasReadLease(t) {
		t.Skip("test filesystem does not support read leases for this account")
	}
}

type flushResultWriter struct {
	*httptest.ResponseRecorder
	flush func() error
}

type rewriteOnFirstWrite struct {
	*httptest.ResponseRecorder
	rewrite func()
}

func (w *rewriteOnFirstWrite) Write(p []byte) (int, error) {
	n, err := w.ResponseRecorder.Write(p)
	if w.rewrite != nil {
		w.rewrite()
		w.rewrite = nil
	}
	return n, err
}

func responseAborted(t *testing.T, h *Handler, w http.ResponseWriter, request *http.Request) bool {
	t.Helper()
	var stopped any
	func() {
		defer func() { stopped = recover() }()
		h.ServeHTTP(w, request)
	}()
	if stopped != nil && stopped != http.ErrAbortHandler {
		t.Fatalf("unexpected panic: %v", stopped)
	}
	return stopped == http.ErrAbortHandler
}

func TestDownloadsAbortIfFileChangesMidResponse(t *testing.T) {
	// Go 1.27 can ignore a multipart Range when its compatibility limit is
	// one. This test specifically exercises a committed multipart response.
	t.Setenv("GODEBUG", "httpservecontentmaxranges=200")
	// Exercise the streaming path above the bounded snapshot size.
	old := strings.Repeat("a", 2<<20)
	newVersion := strings.Repeat("b", len(old))
	for _, oneTime := range []bool{false, true} {
		for _, byteRange := range []string{"", "bytes=0-131071", "bytes=0-131071,196608-319487"} {
			t.Run(fmt.Sprintf("oneTime=%t/range=%s", oneTime, byteRange), func(t *testing.T) {
				if oneTime && byteRange == "" {
					requireReadLease(t)
				}
				root := t.TempDir()
				path := filepath.Join(root, "report")
				reviewWrite(t, path, old)
				h := newTestHandler(t, root)
				if oneTime {
					h.OneTimeDownloadDirs = []string{root}
				}
				w := &rewriteOnFirstWrite{httptest.NewRecorder(), func() { reviewWrite(t, path, newVersion) }}
				r := httptest.NewRequest(http.MethodGet, "/report", nil)
				if byteRange != "" {
					r.Header.Set("Range", byteRange)
				}
				if !responseAborted(t, h, w, r) {
					t.Fatal("handler completed after the file contents changed")
				}
				body := w.Body.String()
				if byteRange != "" && w.Code != http.StatusPartialContent {
					t.Fatalf("range was not served: %d", w.Code)
				}
				if len(body) == 0 || len(body) >= len(old) || strings.Contains(body, strings.Repeat("b", 32)) {
					t.Fatalf("partial response contains changed bytes or has wrong length %d", len(body))
				}
				if byteRange == "" && !strings.HasPrefix(old, body) {
					t.Fatal("full response did not start with the original contents")
				}
				requireContent(t, path, newVersion)
			})
		}
	}
}

func TestPartialUploadsLeaveFilesIntact(t *testing.T) {
	for _, kind := range []string{"raw", "multipart request", "multipart part"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			reviewWrite(t, filepath.Join(root, "report"), "original")
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			r := newRawUploadRequest("/report", "part")
			switch kind {
			case "multipart request":
				r = newUploadRequest(t, "/", []uploadFixture{{"new", "first"}, {"report", "part"}})
			case "multipart part":
				var body bytes.Buffer
				form := multipart.NewWriter(&body)
				part, err := form.CreateFormFile("file", "new")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(part, "first"); err != nil {
					t.Fatal(err)
				}
				part, err = form.CreatePart(textproto.MIMEHeader{
					"Content-Disposition": {`form-data; name="file"; filename="report"`},
					"Content-Range":       {"bytes 2-5/8"},
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(part, "part"); err != nil {
					t.Fatal(err)
				}
				if err := form.Close(); err != nil {
					t.Fatal(err)
				}
				r = httptest.NewRequest(http.MethodPost, "/", &body)
				r.Header.Set("Content-Type", form.FormDataContentType())
			}
			if kind != "multipart part" {
				r.Header.Set("Content-Range", "bytes 2-5/8")
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("partial upload returned HTTP %d: %s", w.Code, w.Body)
			}
			requireContent(t, filepath.Join(root, "report"), "original")
			if _, err := os.Lstat(filepath.Join(root, "new")); !os.IsNotExist(err) {
				t.Fatalf("earlier part was published: %v", err)
			}
		})
	}
}

func TestUploadRepresentationEncodings(t *testing.T) {
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := io.WriteString(gz, "data"); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, header, encoding, wire, decoded string
		raw, accepted                         bool
	}{
		{"raw identity", "Content-Encoding", "identity", "\x00\xffdata", "\x00\xffdata", true, true},
		{"raw gzip", "Content-Encoding", "gzip", compressed.String(), "", true, false},
		{"part gzip", "Content-Encoding", "gzip", compressed.String(), "", false, false},
		{"part base64", "Content-Transfer-Encoding", "base64", "ZGF0YQ==", "", false, false},
		{"part unknown", "Content-Transfer-Encoding", "example", "data", "", false, false},
		{"part binary", "Content-Transfer-Encoding", "binary", "\x00\xffdata", "\x00\xffdata", false, true},
		{"part 7bit", "Content-Transfer-Encoding", "7bit", "data", "data", false, true},
		{"part 8bit", "Content-Transfer-Encoding", "8bit", "café", "café", false, true},
		{"part quoted printable", "Content-Transfer-Encoding", "quoted-printable", "key=3Dvalue", "key=value", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			path := filepath.Join(root, "report")
			// Valid encodings should work for ordinary creation on every
			// supported platform. Rejections must also preserve an old file.
			if !tc.accepted {
				reviewWrite(t, path, "original")
			}
			req := newRawUploadRequest("/report", tc.wire)
			if tc.raw {
				req.Header.Set(tc.header, tc.encoding)
			} else {
				var body bytes.Buffer
				form := multipart.NewWriter(&body)
				first, err := form.CreateFormFile("files", "earlier")
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(first, "first"); err != nil {
					t.Fatal(err)
				}
				part, err := form.CreatePart(textproto.MIMEHeader{
					"Content-Disposition": {`form-data; name="files"; filename="report"`},
					tc.header:             {tc.encoding},
				})
				if err != nil {
					t.Fatal(err)
				}
				if _, err := io.WriteString(part, tc.wire); err != nil {
					t.Fatal(err)
				}
				if err := form.Close(); err != nil {
					t.Fatal(err)
				}
				req = httptest.NewRequest(http.MethodPost, "/", &body)
				req.Header.Set("Content-Type", form.FormDataContentType())
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if tc.accepted {
				if w.Code != http.StatusCreated {
					t.Fatalf("upload returned %d: %s", w.Code, w.Body)
				}
				requireContent(t, path, tc.decoded)
			} else {
				if w.Code != http.StatusUnsupportedMediaType {
					t.Fatalf("upload returned %d: %s", w.Code, w.Body)
				}
				requireContent(t, path, "original")
				if _, err := os.Stat(filepath.Join(root, "earlier")); !os.IsNotExist(err) {
					t.Fatalf("earlier part after rejection: %v", err)
				}
			}
		})
	}
}

func TestUploadRejectsAmbiguousMIMEHeaders(t *testing.T) {
	for _, kind := range []string{
		"request repeated type", "request malformed type", "part repeated type", "part malformed type",
		"part repeated disposition", "part malformed disposition", "part missing disposition", "valid extra field",
	} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			dest := filepath.Join(root, "report")
			reviewWrite(t, dest, "original")
			var buf bytes.Buffer
			form := multipart.NewWriter(&buf)
			part, err := form.CreateFormFile("file", "earlier")
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(part, "earlier bytes"); err != nil {
				t.Fatal(err)
			}
			headers := textproto.MIMEHeader{"Content-Disposition": {`form-data; name="file"; filename="report"`}}
			switch kind {
			case "part repeated type":
				headers["Content-Type"] = []string{"text/plain", "application/octet-stream"}
			case "part malformed type":
				headers.Set("Content-Type", "text/plain; charset=")
			case "part repeated disposition":
				headers.Add("Content-Disposition", `form-data; name="file"; filename="other"`)
			case "part malformed disposition":
				headers.Set("Content-Disposition", `form-data; name="file"; filename=`)
			case "part missing disposition":
				headers.Del("Content-Disposition")
			case "valid extra field":
				headers.Set("Content-Disposition", `form-data; name="comment"`)
			}
			part, err = form.CreatePart(headers)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := io.WriteString(part, "later bytes"); err != nil {
				t.Fatal(err)
			}
			if err := form.Close(); err != nil {
				t.Fatal(err)
			}
			target := "/"
			types := []string{form.FormDataContentType()}
			switch kind {
			case "request repeated type":
				target, types = "/report", []string{"application/octet-stream", form.FormDataContentType()}
			case "request malformed type":
				target, types = "/report", []string{"text/plain; charset="}
			}
			req := httptest.NewRequest(http.MethodPost, target, &buf)
			req.Header["Content-Type"] = types
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if kind == "valid extra field" {
				if w.Code != http.StatusCreated || parseUploadResponse(t, w).Uploaded != 1 {
					t.Fatalf("valid form returned %d: %s", w.Code, w.Body)
				}
				requireContent(t, filepath.Join(root, "earlier"), "earlier bytes")
			} else {
				if w.Code != http.StatusBadRequest {
					t.Fatalf("ambiguous input returned %d: %s", w.Code, w.Body)
				}
				entries, err := os.ReadDir(root)
				if err != nil || len(entries) != 1 || entries[0].Name() != "report" {
					t.Fatalf("unexpected entries after rejected form: %v (%v)", entries, err)
				}
			}
			requireContent(t, dest, "original")
		})
	}
}

func TestFilenameUploadPreconditions(t *testing.T) {
	const old, replacement = "old version", "replacement"
	for _, multipart := range []bool{false, true} {
		for _, tc := range []struct {
			header, value string
			exists        bool
			want          int
		}{
			{"If-Match", "current", true, 201},
			{"If-Match", "weak-current", true, 412},
			{"If-Match", `"stale"`, true, 412},
			{"If-Match", "*", true, 201},
			{"If-Match", "*", false, 412},
			{"If-None-Match", "*", true, 412},
			{"If-None-Match", "*", false, 201},
			{"If-None-Match", "weak-current", true, 412},
			{"If-Unmodified-Since", "stale-date", true, 412},
			{"If-Unmodified-Since", "current-date", true, 201},
		} {
			t.Run(fmt.Sprintf("form=%t/%s=%s/exists=%t", multipart, tc.header, tc.value, tc.exists), func(t *testing.T) {
				if tc.exists && tc.want == http.StatusCreated {
					requireReadLease(t)
				}
				root := t.TempDir()
				h := newTestHandler(t, root)
				h.UploadEnabled, h.UploadOverwrite = true, true
				path := filepath.Join(root, "report")
				if tc.exists {
					reviewWrite(t, path, old)
				}
				value := tc.value
				switch value {
				case "current", "weak-current":
					value = reviewGet(h, "/report").Header().Get("ETag")
					if !strings.HasPrefix(value, `"`) {
						t.Fatalf("expected a strong validator, got %q", value)
					}
					if tc.value == "weak-current" {
						value = "W/" + value
					}
				case "stale-date", "current-date":
					info, err := os.Stat(path)
					if err != nil {
						t.Fatal(err)
					}
					date := info.ModTime().UTC()
					if value == "stale-date" {
						date = date.Add(-2 * time.Second)
					}
					value = date.Format(http.TimeFormat)
				}
				r := newRawUploadRequest("/report", replacement)
				if multipart {
					r = newUploadRequest(t, "/report", []uploadFixture{{"submitted", replacement}})
				}
				r.Header.Set(tc.header, value)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.want {
					t.Fatalf("upload returned %d, want %d: %s", w.Code, tc.want, w.Body)
				}
				if tc.want == 201 {
					requireContent(t, path, replacement)
				} else if tc.exists {
					requireContent(t, path, old)
				} else if _, err := os.Lstat(path); !os.IsNotExist(err) {
					t.Fatalf("unexpected file after failed condition: %v", err)
				}
			})
		}
	}
}

func TestConditionalUploadDoesNotCommitAfterVersionChanges(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "old version")
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	tag := reviewGet(h, "/report").Header().Get("ETag")
	body := io.MultiReader(strings.NewReader("my update"), duringRead(func() {
		reviewWrite(t, path, "concurrent update")
	}))
	r := httptest.NewRequest(http.MethodPost, "/report", body)
	r.Header.Set("If-Match", tag)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusPreconditionFailed {
		t.Fatalf("changed destination returned %d: %s", w.Code, w.Body)
	}
	requireContent(t, path, "concurrent update")
}

func TestConditionalUploadRequiresOrdinaryFilename(t *testing.T) {
	for _, drop := range []bool{false, true} {
		t.Run(fmt.Sprintf("oneTimeUpload=%t", drop), func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled = true
			r := newUploadRequest(t, "/", []uploadFixture{{"report", "content"}})
			if drop {
				h.OneTimeUploadDirs = []string{root}
				r = newRawUploadRequest("/report", "content")
			}
			r.Header.Set("If-None-Match", "*")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("conditional upload returned %d: %s", w.Code, w.Body)
			}
			entries, err := os.ReadDir(root)
			if err != nil || len(entries) != 0 {
				t.Fatalf("unexpected files %v (%v)", entries, err)
			}
		})
	}
}

func (w flushResultWriter) FlushError() error { return w.flush() }

func TestOneTimeDownloadChecksParentAfterFlush(t *testing.T) {
	requireReadLease(t)
	for _, moveRoot := range []bool{false, true} {
		t.Run(fmt.Sprintf("moveServingRoot=%t", moveRoot), func(t *testing.T) {
			base := t.TempDir()
			root := filepath.Join(base, "served")
			subdir := filepath.Join(root, "once", "batch")
			reviewWrite(t, filepath.Join(subdir, "report"), "delivered")
			h := newTestHandler(t, root)
			h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
			source, moved, rel := subdir, filepath.Join(root, "archive"), "report"
			if moveRoot {
				source, moved, rel = root, filepath.Join(base, "moved-root"), filepath.Join("once", "batch", "report")
			}
			w := httptest.NewRecorder()
			flushed := false
			h.ServeHTTP(flushResultWriter{w, func() error {
				if err := os.Rename(source, moved); err != nil {
					t.Fatal(err)
				}
				reviewWrite(t, filepath.Join(source, rel), "replacement")
				flushed = true
				return nil
			}}, httptest.NewRequest(http.MethodGet, "/once/batch/report", nil))
			if !flushed || w.Code != http.StatusOK || w.Body.String() != "delivered" {
				t.Fatalf("flushed=%v response %d %q", flushed, w.Code, w.Body.String())
			}
			requireContent(t, filepath.Join(source, rel), "replacement")
			if moveRoot {
				if _, err := os.Lstat(filepath.Join(moved, rel)); !os.IsNotExist(err) {
					t.Fatalf("pinned root did not consume the delivered file: %v", err)
				}
			} else {
				requireContent(t, filepath.Join(moved, rel), "delivered")
			}
		})
	}
}

func TestOneTimeDownloadRetainsUnflushedOrEditedFile(t *testing.T) {
	requireReadLease(t)
	for _, tc := range []string{"flush error", "cancel at flush", "append", "same-size rewrite"} {
		t.Run(tc, func(t *testing.T) {
			root := t.TempDir()
			name := filepath.Join(root, "once.txt")
			if err := os.WriteFile(name, []byte("first"), 0600); err != nil {
				t.Fatal(err)
			}
			h := newTestHandler(t, root)
			h.OneTimeDownloadDirs = []string{root}
			w := httptest.NewRecorder()
			want := "first"
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			flush := func() error {
				switch tc {
				case "flush error":
					return io.ErrClosedPipe
				case "cancel at flush":
					cancel()
				case "append":
					f, err := os.OpenFile(name, os.O_APPEND|os.O_WRONLY, 0)
					if err != nil {
						t.Fatal(err)
					}
					if _, err = f.WriteString(" second"); err != nil {
						t.Fatal(err)
					}
					if err = f.Close(); err != nil {
						t.Fatal(err)
					}
					want = "first second"
				case "same-size rewrite":
					want = "other"
					if err := os.WriteFile(name, []byte(want), 0600); err != nil {
						t.Fatal(err)
					}
				}
				return nil
			}
			h.ServeHTTP(flushResultWriter{w, flush}, httptest.NewRequestWithContext(ctx, http.MethodGet, "/once.txt", nil))
			if w.Code != 200 || w.Body.String() != "first" {
				t.Fatalf("response %d %q", w.Code, w.Body.String())
			}
			requireContent(t, name, want)
		})
	}
}

func TestOneTimeRemovalRequiresDeliveredDigest(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	name := "report"
	// The delivered and current versions have the same length and differ
	// only at the end. The removal check sees the current file's metadata.
	prefix := strings.Repeat("a", 2<<20)
	delivered, current := prefix+"1", prefix+"2"
	reviewWrite(t, filepath.Join(root, name), current)
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	opened, err := h.openAuthorizedPath(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	defer opened.file.Close()
	sum := sha256.Sum256([]byte(delivered))
	if err := h.consumeDownload(t.Context(), h.Root, name, opened, sum[:]); err == nil {
		t.Fatal("accepted a digest for different content")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("after digest mismatch: %v, %v", entries, err)
	}
	requireContent(t, filepath.Join(root, name), current)
	// Cancellation at the start of the leased verification must also retain
	// a file whose bytes otherwise match what the client received.
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	sum = sha256.Sum256([]byte(current))
	if err := h.consumeDownload(canceled, h.Root, name, opened, sum[:]); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled verification: %v", err)
	}
	requireContent(t, filepath.Join(root, name), current)
}

func TestOneTimeDownloadVerifiesAndConsumesCompleteFile(t *testing.T) {
	requireReadLease(t)
	for _, contents := range []string{"", strings.Repeat("readable data", 100000)} {
		t.Run(fmt.Sprintf("length=%d", len(contents)), func(t *testing.T) {
			root := t.TempDir()
			reviewWrite(t, filepath.Join(root, "report"), contents)
			h := newTestHandler(t, root)
			h.OneTimeDownloadDirs = []string{root}
			w := reviewGet(h, "/report")
			if w.Code != http.StatusOK || w.Body.String() != contents {
				t.Fatalf("full GET: %d, %d bytes, want %d", w.Code, w.Body.Len(), len(contents))
			}
			if entries, err := os.ReadDir(root); err != nil || len(entries) != 0 {
				t.Fatalf("after complete GET: %v, %v", entries, err)
			}
		})
	}
}

type notifyAfterFlush struct {
	http.ResponseWriter
	flushed func()
}

func (w notifyAfterFlush) FlushError() error {
	err := http.NewResponseController(w.ResponseWriter).Flush()
	if err == nil {
		w.flushed()
	}
	return err
}

type notifyAfterContextCheck struct {
	context.Context
	checked func()
}

func (ctx notifyAfterContextCheck) Err() error {
	err := ctx.Context.Err()
	ctx.checked()
	return err
}

func TestOneTimeDownloadConsumesAfterClientClosesCompletedResponse(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	path := filepath.Join(root, "report")
	payload := strings.Repeat("report", 200000)
	reviewWrite(t, path, payload)
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	limit, stop := context.WithTimeout(t.Context(), 10*time.Second)
	checked, completed := make(chan struct{}), make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(completed)
		flushed := false
		out := notifyAfterFlush{w, func() { flushed = true }}
		ctx := notifyAfterContextCheck{r.Context(), func() {
			if !flushed {
				return
			}
			flushed = false
			// The handler has observed a live connection immediately after
			// flushing. Delay its local verification until the client has
			// closed the TCP connection and net/http has observed the close.
			close(checked)
			select {
			case <-r.Context().Done():
			case <-limit.Done():
			}
		}}
		h.ServeHTTP(out, r.WithContext(ctx))
	}))
	defer server.Close()
	defer stop()
	req, err := http.NewRequestWithContext(limit, http.MethodGet, server.URL+"/report", nil)
	if err != nil {
		t.Fatal(err)
	}
	client := server.Client()
	response, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(response.Body)
	response.Body.Close()
	if err != nil || response.StatusCode != http.StatusOK || string(got) != payload {
		t.Fatalf("completed GET: %d, %d bytes, %v", response.StatusCode, len(got), err)
	}
	select {
	case <-checked:
	case <-limit.Done():
		t.Fatal("handler did not check the connection after flushing")
	}
	client.CloseIdleConnections()
	select {
	case <-completed:
	case <-limit.Done():
		t.Fatal("handler did not finish after the client closed the connection")
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("delivered file remained after the client closed: %v", err)
	}
}

func TestUploadPreservesNamesAndExistingObjects(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	h.UploadOverwrite = true
	original := filepath.Join(root, "report")
	if err := os.WriteFile(original, []byte("original"), 0755); err != nil {
		t.Fatal(err)
	}
	post := func(r *http.Request, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want {
			t.Fatalf("POST %s: %d %s", r.URL, w.Code, w.Body.String())
		}
	}
	post(newUploadRequest(t, "/", []uploadFixture{{Name: " report ", Content: "spaced"}}), 201)
	requireContent(t, original, "original")
	requireContent(t, filepath.Join(root, " report "), "spaced")
	post(newUploadRequest(t, "/", []uploadFixture{{Name: "dir/report", Content: "wrong"}}), 400)
	post(newUploadRequest(t, "/missing/", []uploadFixture{{Name: "report", Content: "wrong"}}), 404)
	post(newRawUploadRequest("/report/", "wrong"), 404)
	if _, err := os.Stat(filepath.Join(root, "missing")); !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	requireContent(t, original, "original")
	expectedContent := "original"
	if testFSHasReadLease(t) {
		post(newRawUploadRequest("/report", "new"), http.StatusCreated)
		expectedContent = "new"
	} else {
		post(newRawUploadRequest("/report", "new"), http.StatusServiceUnavailable)
	}
	info, err := os.Stat(original)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0755 {
		t.Fatalf("mode after overwrite %v", info.Mode())
	}
	requireContent(t, original, expectedContent)

	fifo := filepath.Join(root, "queue")
	if err := syscall.Mkfifo(fifo, 0600); err != nil {
		t.Fatal(err)
	}
	post(newRawUploadRequest("/queue", "wrong"), 400)
	info, err = os.Lstat(fifo)
	if err != nil || info.Mode()&os.ModeNamedPipe == 0 {
		t.Fatalf("FIFO replaced: %v %v", info, err)
	}
}

func TestOneTimeUploadWithTempDirInDrop(t *testing.T) {
	root := t.TempDir()
	t.Setenv("TMPDIR", root)
	h := newTestHandler(t, root)
	h.OneTimeUploadDirs = []string{root}
	for _, multipart := range []bool{false, true} {
		content := "raw"
		r := newRawUploadRequest("/item", content)
		if multipart {
			content = strings.Repeat("a", 17<<20)
			r = newUploadRequest(t, "/", []uploadFixture{{Name: "item", Content: content}})
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != 201 {
			t.Fatalf("multipart=%v: %d %s", multipart, w.Code, w.Body.String())
		}
		name := "item_" + sha256Hex(content)
		requireContent(t, filepath.Join(root, name), content)
		w = httptest.NewRecorder()
		h.ServeHTTP(w, newRawUploadRequest("/other", content))
		if w.Code != 400 {
			t.Fatalf("duplicate response %d", w.Code)
		}
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 2 {
		t.Fatalf("unexpected drop contents %v, %v", entries, err)
	}
}

func TestOneTimeUploadPublishesOnlyInScannedScope(t *testing.T) {
	for _, rotate := range []bool{false, true} {
		t.Run(fmt.Sprintf("rotated=%t", rotate), func(t *testing.T) {
			root := t.TempDir()
			drop := filepath.Join(root, "drop")
			subdir := filepath.Join(drop, "incoming")
			if err := os.MkdirAll(subdir, 0700); err != nil {
				t.Fatal(err)
			}
			h := newTestHandler(t, root)
			h.OneTimeUploadDirs = []string{drop}
			target, err := h.resolveUploadTarget("drop/incoming/new")
			if err != nil {
				t.Fatal(err)
			}
			target.scanRoot, err = os.Stat(drop)
			if err != nil {
				t.Fatal(err)
			}
			dir, _, err := h.openUploadDir(&target)
			if err != nil {
				t.Fatal(err)
			}
			defer dir.Close()
			var src io.Reader = strings.NewReader("contents")
			if rotate {
				src = io.MultiReader(src, duringRead(func() {
					old := filepath.Join(root, "retired")
					if err := os.Rename(drop, old); err != nil {
						t.Fatal(err)
					}
					reviewWrite(t, filepath.Join(drop, "existing"), "contents")
					// Its authorized destination subdirectory is still the same
					// inode, but the enclosing drop now has different contents.
					if err := os.Rename(filepath.Join(old, "incoming"), subdir); err != nil {
						t.Fatal(err)
					}
				}))
			}
			err = h.writeUploadedFile(t.Context(), dir, "new", src, false, &target)
			name := filepath.Join(subdir, "new")
			if rotate {
				if err == nil {
					t.Fatal("published into a different drop after scanning")
				}
				if _, err := os.Stat(name); !os.IsNotExist(err) {
					t.Fatalf("destination after rejection: %v", err)
				}
				requireContent(t, filepath.Join(drop, "existing"), "contents")
			} else {
				if err != nil {
					t.Fatal(err)
				}
				requireContent(t, name, "contents")
			}
		})
	}
}

func TestRecoveryPreservesBothPublishers(t *testing.T) {
	root := t.TempDir()
	dir, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	if err := dir.WriteFile("file", []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	held, err := holdEntry(dir, root, "file")
	if err != nil {
		t.Fatal(err)
	}
	defer held.close()
	if err := dir.WriteFile("file", []byte("second"), 0600); err != nil {
		t.Fatal(err)
	}
	expectedPath := filepath.Join(root, held.name, "file")
	if err := restoreEntry(held, "file"); !errors.Is(err, os.ErrExist) || !strings.Contains(err.Error(), expectedPath) {
		t.Fatalf("restore error %v", err)
	}
	requireContent(t, expectedPath, "first")
	requireContent(t, filepath.Join(root, "file"), "second")
	h := newTestHandler(t, root)
	h.AllowDotFiles = true
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/"+held.name+"/file", nil))
	if w.Code != 404 {
		t.Fatalf("recovery file visible: %d", w.Code)
	}
}

func TestUploadRetainsDestinationChangedWhileCopying(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	h.UploadOverwrite = true
	path := filepath.Join(root, "report")
	if err := os.WriteFile(path, []byte("old"), 0600); err != nil {
		t.Fatal(err)
	}
	body, send := io.Pipe()
	defer send.Close()
	done := make(chan int, 1)
	go func() {
		defer body.Close()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("POST", "/report", body))
		done <- w.Code
	}()
	if _, err := send.Write([]byte("upload")); err != nil {
		t.Fatal(err)
	}
	replacement := filepath.Join(root, "next")
	if err := os.WriteFile(replacement, []byte("published locally"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, path); err != nil {
		t.Fatal(err)
	}
	if err := send.Close(); err != nil {
		t.Fatal(err)
	}
	if code := <-done; code == 201 {
		t.Fatal("reported success replacing a changed destination")
	}
	requireContent(t, path, "published locally")
}

func TestOverwriteRequiresOriginalDigest(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	name := "report"
	reviewWrite(t, filepath.Join(root, name), "edited report")
	target, err := h.resolveUploadTarget(name)
	if err != nil {
		t.Fatal(err)
	}
	info, err := h.Root.Lstat(name)
	if err != nil {
		t.Fatal(err)
	}
	// An indistinguishable metadata snapshot must still reject a different
	// original of the same size before the replacement becomes public.
	stale := sha256.Sum256([]byte("prior report!"))
	target.original = &destinationVersion{info: info, digest: stale[:]}
	err = h.writeUploadedFile(t.Context(), h.Root, name, strings.NewReader("replacement"), true, &target)
	if err == nil {
		t.Fatal("accepted a different original digest")
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || entries[0].Name() != name {
		t.Fatalf("after rejected overwrite: %v, %v", entries, err)
	}
	requireContent(t, filepath.Join(root, name), "edited report")
}

func TestOverwriteLimitsOriginalBytesPerRequest(t *testing.T) {
	requireReadLease(t)
	const limit = 4 << 20
	for _, tc := range []struct {
		name          string
		first, second int
		multipart     bool
		status        int
	}{
		{"large to small at limit", limit, 0, false, 201},
		{"single over limit", limit + 1, 0, false, 413},
		{"multipart total at limit", limit / 2, limit / 2, true, 201},
		{"multipart total over limit", limit / 2, limit/2 + 1, true, 413},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite, h.UploadMaxBytes = true, true, limit
			first := strings.Repeat("a", tc.first)
			second := strings.Repeat("b", tc.second)
			reviewWrite(t, filepath.Join(root, "first"), first)
			req := newRawUploadRequest("/first", "small")
			if tc.multipart {
				reviewWrite(t, filepath.Join(root, "second"), second)
				req = newUploadRequest(t, "/", []uploadFixture{{"first", "small"}, {"second", "next"}})
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, req)
			if w.Code != tc.status {
				t.Fatalf("status %d, want %d: %s", w.Code, tc.status, w.Body)
			}
			if tc.status == http.StatusCreated {
				first, second = "small", "next"
			}
			requireContent(t, filepath.Join(root, "first"), first)
			if tc.multipart {
				requireContent(t, filepath.Join(root, "second"), second)
			}
		})
	}
}

func TestMultipartDeniedOriginalKeepsSiblingAllowance(t *testing.T) {
	requireReadLease(t)
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite, h.UploadMaxBytes = true, true, 4096
	h.FilterGlobs = []string{"private*"}
	// Even inspecting the denied file's size as an overwrite candidate
	// would exceed the entire request allowance.
	blocked := strings.Repeat("x", 8192)
	reviewWrite(t, filepath.Join(root, "private"), blocked)
	reviewWrite(t, filepath.Join(root, "valid"), "old")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newUploadRequest(t, "/", []uploadFixture{{"private", "denied"}, {"valid", "updated"}}))
	res := parseUploadResponse(t, w)
	if w.Code != http.StatusMultiStatus || res.Failed != 1 || res.Uploaded != 1 {
		t.Fatalf("mixed permission request: %d %+v", w.Code, res)
	}
	requireContent(t, filepath.Join(root, "private"), blocked)
	requireContent(t, filepath.Join(root, "valid"), "updated")
}

func TestUnlimitedUploadStillBoundsOriginalVerification(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "existing")
	const size = (100 << 20) + 1
	if err := os.Truncate(path, size); err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite, h.UploadMaxBytes = true, true, 0
	w := httptest.NewRecorder()
	h.ServeHTTP(w, newRawUploadRequest("/report", "small"))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("unlimited input with oversized original: %d", w.Code)
	}
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || info.Size() != size {
		t.Fatalf("original file size changed: %v, %v", info, err)
	}
	prefix := make([]byte, len("existing"))
	if _, err := io.ReadFull(file, prefix); err != nil || string(prefix) != "existing" {
		t.Fatalf("original prefix: %q, %v", prefix, err)
	}
}
