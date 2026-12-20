package handler

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"serv/internal/security"
)

func TestRequestPathLimitBeforeChecks(t *testing.T) {
	h := newTestHandler(t, t.TempDir())
	h.RequestChecks = []security.RequestCheck{func(*security.RequestContext) *security.CheckResult {
		t.Fatal("ran policy checks on an oversized request path")
		return nil
	}}
	for _, method := range []string{"GET", "HEAD", "POST"} {
		req := httptest.NewRequest(method, "/"+strings.Repeat("a%2F", 128)+"file", nil)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusRequestURITooLong || rr.Header().Get("Cache-Control") != "no-store" {
			t.Errorf("%s: got %d %v", method, rr.Code, rr.Header())
		}
	}
}

func TestInheritedAuthForMissingAliasTargets(t *testing.T) {
	root := t.TempDir()
	aliasPolicy := filepath.Join(root, "department/.htaccess")
	reviewWrite(t, aliasPolicy, "username: alias\npassword: fixture\n")
	reviewWrite(t, filepath.Join(root, "private/.htaccess"), "username: target\npassword: fixture\n")
	reviewWrite(t, filepath.Join(root, "private/sub/file"), "contents")
	reviewLink(t, "../private/sub", filepath.Join(root, "department/link"))
	h := newTestHandler(t, root)
	h.UploadEnabled = true
	const base = "/department/link/"
	h.Redirects = map[string]string{base + "missing/deep": "/destination"}
	check := func(method, suffix, username string, want int) {
		t.Helper()
		req := httptest.NewRequest(method, base+suffix, strings.NewReader("upload"))
		req.SetBasicAuth(username, "fixture")
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != want {
			t.Fatalf("%s %s as %s: got %d, want %d", method, suffix, username, rr.Code, want)
		}
	}
	for _, user := range []string{"alias", "target"} {
		check("GET", "missing/deep", user, 401)
		check("POST", "file/child", user, 401)
		check("POST", "new", user, 401)
	}
	if _, err := os.Stat(filepath.Join(root, "private/sub/new")); !os.IsNotExist(err) {
		t.Fatalf("unexpected upload before both checks passed: %v", err)
	}
	reviewWrite(t, aliasPolicy, "username: target\npassword: fixture\n")
	check("GET", "missing/deep", "target", 302)
	check("POST", "missing/new", "target", 404)
	check("POST", "new", "target", 201)
	requireContent(t, filepath.Join(root, "private/sub/new"), "upload")
}
