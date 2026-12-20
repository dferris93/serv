package handler

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"serv/internal/security"
)

func TestSignedLinkAccess(t *testing.T) {
	h := resumeHandler(t)
	var logs bytes.Buffer
	h.Logger = log.New(&logs, "", 0)
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	h.LinkKey, err = security.ReadLinkKey(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	h.Headers = map[string]string{"Referrer-Policy": "unsafe-url", "Cache-Control": "public"}
	issue := func(purpose security.LinkPurpose, path string) string {
		t.Helper()
		raw, err := h.LinkKey.Issue("http://example.com"+path, purpose, time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	check := func(r *http.Request, code int) *httptest.ResponseRecorder {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != code || w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("Referrer-Policy") != "no-referrer" {
			t.Fatalf("%s %s: got %d, expected %d with private headers", r.Method, r.URL.Path, w.Code, code)
		}
		return w
	}
	upload := issue(security.UploadLink, "/data")
	other := issue(security.UploadLink, "/data")
	download := issue(security.DownloadLink, "/data")
	check(httptest.NewRequest("GET", "/data", nil), 403)
	check(httptest.NewRequest("GET", upload, nil), 403)
	check(httptest.NewRequest("HEAD", upload, nil), 403)
	check(newRawUploadRequest(download, "xyz"), 403)
	check(newRawUploadRequest(upload+"&invalid", "xyz"), 403)
	check(chunkRequest(upload, "0-2/6", "abc"), 204)
	for uri, code := range map[string]int{upload: 204, other: 404, download: 403} {
		head := httptest.NewRequest("HEAD", uri, nil)
		head.Header.Set(progressIDHeader, resumeID)
		check(head, code)
	}
	check(chunkRequest(other, "3-5/6", "xyz"), 409)
	check(chunkRequest(upload, "3-5/6", "def"), 201)
	form := httptest.NewRequest("GET", upload, nil)
	form.Header.Set("Accept", "text/html")
	page := check(form, 200).Body.String()
	if !strings.Contains(page, "Upload as data") || strings.Contains(page, "abcdef") || strings.Contains(page, "serv-link=") {
		t.Fatal("upload form not scoped to filename or showed file contents or token")
	}
	t.Run("browser", func(t *testing.T) {
		node, err := exec.LookPath("node")
		if err != nil {
			t.Skip("node is required to test the signed upload form")
		}
		cmd := exec.Command(node, "testdata/upload_form.cjs", "signed", "local-name")
		cmd.Stdin = strings.NewReader(page)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("signed upload: %s: %v", out, err)
		}
	})
	w := check(httptest.NewRequest("GET", download, nil), 200)
	if w.Body.String() != "abcdef" || w.Header().Get("Content-Disposition") != "attachment" {
		t.Fatal("signed download missing bytes or attachment header")
	}
	if err := os.Mkdir(filepath.Join(h.Root.Name(), "folder"), 0700); err != nil {
		t.Fatal(err)
	}
	h.Redirects = map[string]string{"/redir": "/x"}
	for _, path := range []string{"/folder", "/redir"} {
		check(httptest.NewRequest("GET", issue(security.DownloadLink, path), nil), 404)
	}
	h.Username, h.Password = "admin", "example"
	check(httptest.NewRequest("GET", download, nil), 401)
	if strings.Contains(logs.String(), "?") || strings.Contains(logs.String(), "serv-link=") {
		t.Fatal("signed query in access logs")
	}
}
