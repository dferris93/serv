package handler

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"serv/internal/security"
)

func TestTransferDirectoryKeepsConfiguredSpelling(t *testing.T) {
	for _, mode := range []string{"download", "upload"} {
		t.Run(mode, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			reviewWrite(t, filepath.Join(root, "once", "document"), "ordinary")
			reviewWrite(t, filepath.Join(root, "once ", "document"), "selected")
			var err error
			if mode == "download" {
				h.OneTimeDownloadDirs, err = ResolveOneTimeDownloadDirs(h.Tree, []string{"once "})
			} else {
				h.OneTimeUploadDirs, err = ResolveOneTimeUploadDirs(h.Tree, []string{"once "})
			}
			if err != nil {
				t.Fatal(err)
			}
			w := reviewGet(h, "/once/document")
			if w.Code != http.StatusOK || w.Body.String() != "ordinary" {
				t.Fatalf("ordinary sibling returned %d %q", w.Code, w.Body)
			}
			requireContent(t, filepath.Join(root, "once", "document"), "ordinary")
			w = reviewGet(h, "/once%20/document")
			path := filepath.Join(root, "once ", "document")
			if mode == "upload" {
				if w.Code != http.StatusNotFound {
					t.Fatalf("upload-only document returned %d", w.Code)
				}
				requireContent(t, path, "selected")
			} else if testFSHasReadLease(t) {
				if _, err := os.Stat(path); w.Code != http.StatusOK || w.Body.String() != "selected" || !os.IsNotExist(err) {
					t.Fatalf("one-time download returned %d %q; remaining file stat: %v", w.Code, w.Body, err)
				}
			} else {
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("one-time download without lease support returned %d", w.Code)
				}
				requireContent(t, path, "selected")
			}
		})
	}
}

func TestTransferDirectoryFollowsFilesystemParent(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	for _, dir := range []string{"selected", "shelf/selected", "shelf/child"} {
		if err := os.MkdirAll(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("shelf/child", filepath.Join(root, "bridge")); err != nil {
		t.Fatal(err)
	}
	for _, resolve := range []func(security.Tree, []string) ([]string, error){ResolveOneTimeUploadDirs, ResolveOneTimeDownloadDirs} {
		for _, input := range []string{"bridge/../selected", root + "/bridge/../selected", "bridge/../../selected", root + "/bridge/../../selected"} {
			dirs, err := resolve(h.Tree, []string{input})
			if err != nil {
				t.Fatal(err)
			}
			want := filepath.Join(h.Root.Name(), "shelf", "selected")
			if strings.Contains(input, "/../../") {
				want = filepath.Join(h.Root.Name(), "selected")
			}
			if len(dirs) != 1 || dirs[0] != want {
				t.Fatalf("configured %q resolved to %q", input, dirs)
			}
		}
		if dirs, err := resolve(h.Tree, []string{".."}); err == nil {
			t.Fatalf("configured parent outside root resolved to %q", dirs)
		}
	}
}

func TestTransferDirsUnderConfiguredRootAlias(t *testing.T) {
	location := t.TempDir()
	site, other := filepath.Join(location, "site"), filepath.Join(location, "other")
	for _, root := range []string{site, other} {
		reviewWrite(t, filepath.Join(root, "drop", "document"), filepath.Base(root))
	}
	alias := filepath.Join(location, "shared")
	if err := os.Symlink(site, alias); err != nil {
		t.Fatal(err)
	}
	h := newTestHandler(t, alias)
	h.ConfiguredRoot = alias
	via := filepath.Join(site, "alias-document")
	if err := os.Symlink(filepath.Join(alias, "drop", "document"), via); err != nil {
		t.Fatal(err)
	}
	resolvers := []func(security.Tree, []string) ([]string, error){ResolveOneTimeUploadDirs, ResolveOneTimeDownloadDirs}
	for _, resolve := range resolvers {
		dirs, err := resolve(h.Tree, []string{filepath.Join(alias, "drop")})
		if err != nil || len(dirs) != 1 || dirs[0] != filepath.Join(h.Root.Name(), "drop") {
			t.Fatalf("intended drop through original -dir spelling: %q, %v", dirs, err)
		}
		if dirs, err := resolve(h.Tree, []string{filepath.Join(other, "drop")}); err == nil {
			t.Fatalf("accepted an unrelated absolute directory: %q", dirs)
		}
	}
	if w := reviewGet(h, "/alias-document"); w.Code != http.StatusOK || w.Body.String() != "site" {
		t.Fatalf("link into configured tree returned %d %q", w.Code, w.Body)
	}
	replacement := filepath.Join(location, "replacement-link")
	if err := os.Symlink(other, replacement); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(replacement, alias); err != nil {
		t.Fatal(err)
	}
	for _, resolve := range resolvers {
		if dirs, err := resolve(h.Tree, []string{filepath.Join(alias, "drop")}); err == nil {
			t.Fatalf("accepted retargeted -dir alias: %q", dirs)
		}
	}
	if w := reviewGet(h, "/alias-document"); w.Code < 400 {
		t.Fatalf("link through retargeted root returned %d", w.Code)
	}
	requireContent(t, filepath.Join(site, "drop", "document"), "site")
	requireContent(t, filepath.Join(other, "drop", "document"), "other")
}

func TestFileWithTrailingSlashIsPreserved(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	h.OneTimeDownloadDirs = []string{filepath.Join(root, "once")}
	for _, name := range []string{"report", "once/report"} {
		path := filepath.Join(root, name)
		reviewWrite(t, path, "keep")
		if err := os.Symlink("report/", path+"-alias"); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path + "-alias"); !errors.Is(err, syscall.ENOTDIR) {
			t.Fatalf("fixture symlink stat: %v", err)
		}
		for _, suffix := range []string{"/", "/.", "-alias"} {
			for _, method := range []string{http.MethodHead, http.MethodGet, http.MethodPost} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, httptest.NewRequest(method, "/"+name+suffix, strings.NewReader("replacement")))
				if w.Code != http.StatusNotFound && !(suffix == "-alias" && w.Code == http.StatusForbidden) {
					t.Fatalf("%s /%s%s returned %d", method, name, suffix, w.Code)
				}
				requireContent(t, path, "keep")
			}
		}
	}
}

func TestOneTimeRejectsAmbiguousOrExcessiveRanges(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	path := filepath.Join(root, "report")
	contents := strings.Repeat("sample ", 512)
	reviewWrite(t, path, contents)
	var ranges []string
	for i := 0; i < 201; i++ {
		ranges = append(ranges, fmt.Sprintf("%d-%d", i*2, i*2))
	}
	for _, tc := range []struct {
		name   string
		values []string
		want   int
	}{
		{"one range", []string{"bytes=0-0"}, http.StatusPartialContent},
		{"ignored overlapping range", []string{"bytes=0-3000,0-3000"}, http.StatusRequestedRangeNotSatisfiable},
		{"repeated field", []string{"bytes=0-0", "bytes=2-2"}, http.StatusRequestedRangeNotSatisfiable},
		{"over limit", []string{"bytes=" + strings.Join(ranges, ",")}, http.StatusRequestedRangeNotSatisfiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/report", nil)
			for _, v := range tc.values {
				r.Header.Add("Range", v)
			}
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != tc.want {
				t.Fatalf("status %d, want %d", w.Code, tc.want)
			}
			requireContent(t, path, contents)
		})
	}
}

func TestRangeLimitPreservesPreconditionOrder(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{root}
	doc := filepath.Join(root, "report")
	reviewWrite(t, doc, "report contents")
	initial := httptest.NewRecorder()
	h.ServeHTTP(initial, httptest.NewRequest(http.MethodHead, "/report", nil))
	etag := initial.Header().Get("ETag")
	if initial.Code != http.StatusOK || etag == "" {
		t.Fatal("missing initial validator")
	}
	for _, method := range []string{http.MethodGet, http.MethodHead} {
		for _, ranges := range [][]string{{"bytes=1-1", "bytes=3-3"}, {"bytes=" + strings.Repeat("1-1,", 200) + "1-1"}} {
			for _, tc := range []struct {
				header, value string
				status        int
			}{
				{"If-None-Match", etag, http.StatusNotModified},
				{"If-Match", `"another-version"`, http.StatusPreconditionFailed},
				{"", "", http.StatusRequestedRangeNotSatisfiable},
			} {
				req := httptest.NewRequest(method, "/report", nil)
				req.Header["Range"] = ranges
				if tc.header != "" {
					req.Header.Set(tc.header, tc.value)
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, req)
				if w.Code != tc.status {
					t.Fatalf("%s with %s (%d Range fields): got %d, want %d", method, tc.header, len(ranges), w.Code, tc.status)
				}
				if w.Code == http.StatusRequestedRangeNotSatisfiable && w.Header().Get("Content-Range") != "bytes */15" {
					t.Fatalf("unsatisfied Content-Range %q", w.Header().Get("Content-Range"))
				}
				requireContent(t, doc, "report contents")
			}
		}
	}
}

func TestFilterLiteralAndLegacySpellings(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.UploadEnabled, h.UploadOverwrite = true, true
	h.FilterGlobs = []string{" report ", `hidden\*`, "  "}
	// The escaped glob selects the literal '*' and its legacy interpretation
	// covers children of the 'hidden' directory.
	for _, name := range []string{" report ", "report", "hidden*", "hidden/data", "  ", "neighbor"} {
		reviewWrite(t, filepath.Join(root, name), "original")
	}
	for _, name := range []string{" report ", "report", "hidden*", "hidden/data", "  "} {
		reqPath := (&url.URL{Path: "/" + name}).EscapedPath()
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest(method, reqPath, strings.NewReader("replacement")))
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s %q returned %d", method, name, w.Code)
			}
		}
		requireContent(t, filepath.Join(root, name), "original")
		listing := reviewGet(h, reqPath[:strings.LastIndex(reqPath, "/")+1])
		if listing.Code != http.StatusOK || strings.Contains(listing.Body.String(), `href="`+reqPath+`"`) {
			t.Fatalf("filtered entry %q listed or listing unavailable (HTTP %d)", name, listing.Code)
		}
	}
	if w := reviewGet(h, "/neighbor"); w.Code != http.StatusOK || w.Body.String() != "original" {
		t.Fatalf("unfiltered neighbor returned %d %q", w.Code, w.Body)
	}
}

func TestExternalAliasRequiresInheritedTargetCredentials(t *testing.T) {
	site, outside := t.TempDir(), t.TempDir()
	h := newTestHandler(t, site)
	h.AllowInsecure = true
	reviewWrite(t, filepath.Join(outside, ".htaccess"), "username: target\npassword: example\n")
	reviewWrite(t, filepath.Join(outside, "folder", "report"), "authorized content")
	if err := os.Symlink(filepath.Join(outside, "folder", "report"), filepath.Join(site, "alias")); err != nil {
		t.Fatal(err)
	}
	check := func(user string, expected int) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/alias", nil)
		if user != "" {
			r.SetBasicAuth(user, "example")
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != expected || (w.Body.String() == "authorized content") != (expected == http.StatusOK) {
			t.Fatalf("GET as %q returned %d %q", user, w.Code, w.Body)
		}
	}
	check("", http.StatusUnauthorized)
	check("target", http.StatusOK)
	reviewWrite(t, filepath.Join(site, ".htaccess"), "username: alias\npassword: example\n")
	check("alias", http.StatusUnauthorized)
	check("target", http.StatusUnauthorized)
}

func TestResumeOnlyMatchesCurrentFileVersion(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.Headers = map[string]string{"ETag": `"configured"`}
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "before")
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	first := reviewGet(h, "/report")
	etag := first.Header().Get("ETag")
	if first.Code != 200 || !strings.HasPrefix(etag, `"`) || etag == `"configured"` {
		t.Fatalf("first GET returned %d with ETag %q", first.Code, etag)
	}
	check := func(condition, validator string, want int, body string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/report", nil)
		if condition == "If-Range" {
			r.Header.Set("Range", "bytes=3-")
		}
		r.Header.Set(condition, validator)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != want || w.Body.String() != body {
			t.Fatalf("%s=%s: %d %q, want %d %q", condition, validator, w.Code, w.Body.String(), want, body)
		}
	}
	check("If-Range", etag, 206, "ore")
	check("If-None-Match", etag, 304, "")
	next := filepath.Join(root, "next")
	reviewWrite(t, next, "change")
	if err := os.Chtimes(next, info.ModTime(), info.ModTime()); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
	check("If-Range", etag, 200, "change")
	check("If-Range", first.Header().Get("Last-Modified"), 200, "change")
	check("If-None-Match", etag, 200, "change")
	current := reviewGet(h, "/report").Header().Get("ETag")
	if current == "" || current == etag {
		t.Fatalf("replacement validator %q, old %q", current, etag)
	}
	check("If-Range", current, 206, "nge")

	large := strings.Repeat("z", (1<<20)+1)
	reviewWrite(t, path, large)
	r := httptest.NewRequest(http.MethodGet, "/report", nil)
	r.Header.Set("If-Range", current)
	r.Header.Set("Range", "bytes=3-")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != 200 || w.Header().Get("ETag") != "" || w.Body.String() != large {
		t.Fatalf("large file resume returned status=%d etag=%q bytes=%d", w.Code, w.Header().Get("ETag"), w.Body.Len())
	}
}

func TestSmallDownloadServesTheTaggedSnapshot(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "report")
	reviewWrite(t, path, "first version")
	h := newTestHandler(t, root)
	first := reviewGet(h, "/report")
	w := &swapOnHeaderRecorder{ResponseRecorder: httptest.NewRecorder(), swap: func() {
		reviewWrite(t, path, "later version")
	}}
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/report", nil))
	if w.Code != 200 || w.Body.String() != "first version" || w.Result().Header.Get("ETag") != first.Result().Header.Get("ETag") {
		t.Fatalf("changed-at-commit response %d %q %v", w.Code, w.Body, w.Header())
	}
	later := reviewGet(h, "/report")
	if later.Body.String() != "later version" || later.Header().Get("ETag") == first.Header().Get("ETag") {
		t.Fatalf("subsequent response %q %v", later.Body, later.Header())
	}
}

func TestDirectoryRedirectPreservesOneTimeIndex(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, "once")
	index := filepath.Join(dir, "index.html")
	reviewWrite(t, index, "directory index")
	h := newTestHandler(t, root)
	h.OneTimeDownloadDirs = []string{dir}
	for _, method := range []string{http.MethodHead, http.MethodGet} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest(method, "/once?view=1", nil))
		if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/once/?view=1" {
			t.Fatalf("%s without slash: %d location %q", method, w.Code, w.Header().Get("Location"))
		}
		requireContent(t, index, "directory index")
	}
	requireReadLease(t)
	w := reviewGet(h, "/once/?view=1")
	if w.Code != 200 || w.Body.String() != "directory index" {
		t.Fatalf("canonical GET returned %d %q", w.Code, w.Body)
	}
	if _, err := os.Stat(index); !os.IsNotExist(err) {
		t.Fatalf("index after full download: %v", err)
	}
}

func TestListingHeadAndIPDenial(t *testing.T) {
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "entry"), "report")
	h := newTestHandler(t, root)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodHead, "/", nil))
	if w.Code != 200 || w.Body.Len() != 0 {
		t.Fatalf("HEAD on listing: %d with %d bytes", w.Code, w.Body.Len())
	}
	checker, err := security.ParseAllowedIPs([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	h.AllowedIPs = checker
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.RemoteAddr = "192.0.2.1:1234"
	denied := httptest.NewRecorder()
	h.ServeHTTP(denied, r)
	if denied.Code != 403 || denied.Header().Get("WWW-Authenticate") != "" {
		t.Fatalf("IP denial: %d %v", denied.Code, denied.Header())
	}
}

func TestCachePolicyTracksAccessChecks(t *testing.T) {
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "public"), "public")
	reviewWrite(t, filepath.Join(root, "private/report"), "secret")
	reviewWrite(t, filepath.Join(root, "private/.htaccess"), "username: reader\npassword: example\n")
	h := newTestHandler(t, root)
	if got := reviewGet(h, "/public").Header().Get("Cache-Control"); got != "no-cache" {
		t.Fatalf("default public cache directive %q", got)
	}
	const explicit = "public, max-age=3600"
	h.Headers = map[string]string{"Cache-Control": explicit}
	for _, tc := range []struct {
		path, rangeHeader string
		auth              bool
		status            int
		want              string
	}{
		{"/public", "", false, 200, explicit},
		{"/private/report", "", false, 401, "no-store"},
		{"/private/report", "", true, 200, "no-store"},
		{"/private/", "", true, 200, "no-store"},
		{"/missing", "", false, 404, "no-store"},
		{"/public", "bytes=1000-", false, 416, "no-store"},
	} {
		r := httptest.NewRequest(http.MethodGet, tc.path, nil)
		if tc.auth {
			r.SetBasicAuth("reader", "example")
		}
		if tc.rangeHeader != "" {
			r.Header.Set("Range", tc.rangeHeader)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		got := w.Result().Header.Get("Cache-Control")
		if w.Code != tc.status || got != tc.want {
			t.Fatalf("GET %s auth=%t range=%q: %d cache directive %q, want %d %q", tc.path, tc.auth, tc.rangeHeader, w.Code, got, tc.status, tc.want)
		}
	}
	for _, restriction := range []string{"allowed IP", "client certificate"} {
		t.Run(restriction, func(t *testing.T) {
			guarded := newTestHandler(t, root)
			guarded.Headers = h.Headers
			r := httptest.NewRequest(http.MethodGet, "/public", nil)
			switch restriction {
			case "allowed IP":
				checker, err := security.ParseAllowedIPs([]string{"127.0.0.1"})
				if err != nil {
					t.Fatal(err)
				}
				guarded.AllowedIPs = checker
				r.RemoteAddr = "127.0.0.1:8888"
			case "client certificate":
				r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{}}}}
			}
			w := httptest.NewRecorder()
			guarded.ServeHTTP(w, r)
			if w.Code != 200 || w.Result().Header.Get("Cache-Control") != "no-store" {
				t.Fatalf("protected public-path response: %d %v", w.Code, w.Header())
			}
		})
	}
}

func TestFiltersFollowStoredNamesAndKeepDistinctSpellings(t *testing.T) {
	for _, pair := range [][2]string{{"Report", "report"}, {"café", "cafe\u0301"}} {
		for _, directory := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/directory=%t", pair[0], directory), func(t *testing.T) {
				root := t.TempDir()
				stored, other := pair[0], pair[1]
				suffix := ""
				if directory {
					suffix = "/item"
				}
				original := filepath.Join(root, stored+suffix)
				reviewWrite(t, original, "protected")
				names, err := os.ReadDir(root)
				if err != nil || len(names) != 1 {
					t.Fatalf("reading stored spelling: %v, %v", names, err)
				}
				stored = names[0].Name()
				if stored == other {
					// Some filesystems return a normalized name on readdir.
					other = pair[0]
				}
				alternate := filepath.Join(root, other+suffix)
				_, err = os.Stat(alternate)
				if err != nil && !os.IsNotExist(err) {
					t.Fatal(err)
				}
				alias := err == nil
				t.Logf("stored %q, alternate %q, same filesystem entry=%t", stored, other, alias)
				if !alias {
					reviewWrite(t, alternate, "public")
				}
				h := newTestHandler(t, root)
				h.UploadEnabled, h.UploadOverwrite = true, true
				h.FilterGlobs = []string{stored + "*"}
				if w := reviewGet(h, "/"+url.PathEscape(stored)+suffix); w.Code != http.StatusNotFound {
					t.Fatalf("stored name returned %d", w.Code)
				}
				w := reviewGet(h, "/"+url.PathEscape(other)+suffix)
				if alias && w.Code != http.StatusNotFound || !alias && (w.Code != http.StatusOK || w.Body.String() != "public") {
					t.Fatalf("alternate GET (alias=%t): %d %q", alias, w.Code, w.Body)
				}
				listing := reviewGet(h, "/")
				hasHref := func(name string) bool {
					return strings.Contains(listing.Body.String(), `href="/`+url.PathEscape(name))
				}
				if listing.Code != http.StatusOK || hasHref(stored) || hasHref(other) == alias {
					t.Fatalf("directory listing disagrees with stored names (alias=%t)", alias)
				}
				parent, name := "/", other
				if directory {
					parent, name = "/"+url.PathEscape(other)+"/", "new"
				}
				request := newUploadRequest(t, parent, []uploadFixture{{name, "uploaded"}})
				out := httptest.NewRecorder()
				h.ServeHTTP(out, request)
				if alias {
					if out.Code < 400 {
						t.Fatalf("published to filtered name, status %d", out.Code)
					}
				} else if !directory && !testFSHasReadLease(t) {
					if out.Code != http.StatusServiceUnavailable {
						t.Fatalf("overwrite without lease: %d", out.Code)
					}
				} else if out.Code != http.StatusCreated {
					t.Fatalf("independent name failed: %d %s", out.Code, out.Body)
				}
				requireContent(t, original, "protected")
				if directory && alias {
					if _, err := os.Lstat(filepath.Join(root, stored, "new")); !os.IsNotExist(err) {
						t.Fatalf("created file under filtered directory: stat error %v", err)
					}
				}
			})
		}
	}
}

func TestUnreadableSubtreePolicyDeniesReadAndWrite(t *testing.T) {
	for _, kind := range []string{"dangling link", "directory", "fifo", "public target", "valid link", "missing"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			path := filepath.Join(root, "area", "report")
			reviewWrite(t, path, "original")
			cfg := filepath.Join(filepath.Dir(path), ".htaccess")
			switch kind {
			case "dangling link":
				reviewLink(t, "missing-policy", cfg)
			case "directory":
				if err := os.Mkdir(cfg, 0700); err != nil {
					t.Fatal(err)
				}
			case "fifo":
				if err := syscall.Mkfifo(cfg, 0600); err != nil {
					t.Fatal(err)
				}
			case "valid link":
				reviewWrite(t, filepath.Join(root, ".htaccess"), "username: guest\npassword: example\n")
				reviewLink(t, "../.htaccess", cfg)
			case "public target":
				reviewWrite(t, filepath.Join(root, "ordinary.txt"), "username: guest\npassword: example\n")
				reviewLink(t, "../ordinary.txt", cfg)
			}
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			h.Username, h.Password = "guest", "example"
			permitted := kind == "valid link" || kind == "missing"
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				urlPath := "/area/report"
				if method == http.MethodPost {
					urlPath = "/area/created"
				}
				r := httptest.NewRequest(method, urlPath, strings.NewReader("updated"))
				r.SetBasicAuth("guest", "example")
				response := httptest.NewRecorder()
				h.ServeHTTP(response, r)
				want := http.StatusNotFound
				if permitted && method == http.MethodGet {
					want = http.StatusOK
				} else if permitted {
					want = http.StatusCreated
				}
				if response.Code != want {
					t.Fatalf("%s returned %d, want %d", method, response.Code, want)
				}
			}
			requireContent(t, path, "original")
			created := filepath.Join(root, "area", "created")
			if permitted {
				requireContent(t, created, "updated")
			} else if _, err := os.Lstat(created); !os.IsNotExist(err) {
				t.Fatalf("write passed invalid policy: stat error %v", err)
			}
		})
	}
}

func TestCaseVariantsOfReservedNamesStayPrivate(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.AllowDotFiles, h.AllowInsecure = true, true
	h.UploadEnabled, h.UploadOverwrite = true, true
	for _, name := range []string{".HTACCESS", ".Serv-Upload-Example"} {
		path := filepath.Join(root, "test", name)
		reviewWrite(t, path, "username: guest\npassword: example\n")
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			r := httptest.NewRequest(method, "/test/"+name, strings.NewReader("update"))
			r.SetBasicAuth("guest", "example")
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("%s %s: status %d", method, name, w.Code)
			}
		}
		requireContent(t, path, "username: guest\npassword: example\n")
	}
}

func TestMissingOrReplacedTransferRootCannotBeUploadedAsFile(t *testing.T) {
	for _, policy := range []string{"drop", "once"} {
		for _, existing := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/existing=%t", policy, existing), func(t *testing.T) {
				root := t.TempDir()
				configured := filepath.Join(root, policy)
				if err := os.Mkdir(configured, 0700); err != nil {
					t.Fatal(err)
				}
				h := newTestHandler(t, root)
				h.UploadEnabled, h.UploadOverwrite = true, true
				if policy == "drop" {
					h.OneTimeUploadDirs = []string{configured}
				} else {
					h.OneTimeDownloadDirs = []string{configured}
				}
				if err := os.Remove(configured); err != nil {
					t.Fatal(err)
				}
				if existing {
					reviewWrite(t, configured, "local replacement")
				}
				for _, request := range []*http.Request{
					newRawUploadRequest("/"+policy, "raw data"),
					newUploadRequest(t, "/", []uploadFixture{{policy, "form data"}}),
				} {
					w := httptest.NewRecorder()
					h.ServeHTTP(w, request)
					if w.Code < 400 {
						t.Fatalf("upload to configured directory name returned %d", w.Code)
					}
					if existing {
						requireContent(t, configured, "local replacement")
					} else if _, err := os.Lstat(configured); !os.IsNotExist(err) {
						t.Fatalf("upload created policy pathname: stat error %v", err)
					}
				}
			})
		}
	}
}

func TestRoutesRespectIntermediateDirectoryPolicies(t *testing.T) {
	for _, kind := range []string{"filtered", "dotfile", "reserved", "one-time upload", "one-time download"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.UploadEnabled, h.UploadOverwrite = true, true
			via := "via"
			switch kind {
			case "filtered":
				h.FilterGlobs = []string{via}
			case "dotfile":
				via = ".via"
			case "reserved":
				via = ".serv-upload-recovery"
				h.AllowDotFiles = true
			case "one-time upload":
				h.OneTimeUploadDirs = []string{filepath.Join(root, via)}
			case "one-time download":
				h.OneTimeDownloadDirs = []string{filepath.Join(root, via)}
			}
			dst := filepath.Join(root, "public", "report")
			reviewWrite(t, dst, "ordinary report")
			if err := os.Mkdir(filepath.Join(root, via), 0700); err != nil {
				t.Fatal(err)
			}
			reviewLink(t, "../public", filepath.Join(root, via, "link"))
			reviewLink(t, via+"/link", filepath.Join(root, "shortcut"))
			for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
				response := httptest.NewRecorder()
				h.ServeHTTP(response, httptest.NewRequest(method, "/shortcut/report", strings.NewReader("changed")))
				if response.Code != http.StatusNotFound {
					t.Fatalf("%s returned %d", method, response.Code)
				}
				requireContent(t, dst, "ordinary report")
			}
			listing := reviewGet(h, "/")
			if listing.Code != http.StatusOK || strings.Contains(listing.Body.String(), `href="/shortcut`) {
				t.Fatalf("listing includes restricted route or returned %d", listing.Code)
			}
		})
	}
}

func TestHardlinkPolicyInInsecureMode(t *testing.T) {
	for _, kind := range []string{"ordinary", "filtered", "dotfile", "policy file", "other directory", "one-time download"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.AllowInsecure = true
			source := "original"
			value := "report"
			switch kind {
			case "filtered":
				h.FilterGlobs = []string{source}
			case "dotfile":
				source = ".original"
			case "policy file":
				source = ".htaccess"
				value = "username: sample\npassword: local\n"
			case "other directory":
				source = "nested/original"
			case "one-time download":
				h.OneTimeDownloadDirs = []string{root}
			}
			reviewWrite(t, filepath.Join(root, source), value)
			alias := filepath.Join(root, "copy")
			if err := os.Link(filepath.Join(root, source), alias); err != nil {
				t.Fatal(err)
			}
			for _, urlPath := range []string{"/copy", "/"} {
				r := httptest.NewRequest(http.MethodGet, urlPath, nil)
				r.SetBasicAuth("sample", "local")
				response := httptest.NewRecorder()
				h.ServeHTTP(response, r)
				visible := response.Code == http.StatusOK && response.Body.String() == value
				if urlPath == "/" {
					if response.Code != http.StatusOK {
						t.Fatalf("listing returned %d", response.Code)
					}
					visible = strings.Contains(response.Body.String(), `href="/copy"`)
				} else if kind != "ordinary" && response.Code < 400 {
					t.Fatalf("restricted file returned %d", response.Code)
				}
				if visible != (kind == "ordinary") {
					t.Fatalf("GET %s: visible=%t", urlPath, visible)
				}
			}
			requireContent(t, alias, value)
		})
	}
}

func TestOneTimeDownloadsRequireIntentionalGET(t *testing.T) {
	for _, tc := range []struct {
		name, method string
		headers      map[string]string
		status       int
		consumed     bool
	}{
		{"prefetch", "GET", map[string]string{"Sec-Purpose": "prefetch"}, 403, false},
		{"legacy prefetch", "GET", map[string]string{"Purpose": "prefetch"}, 403, false},
		{"same-site image", "GET", map[string]string{"Sec-Fetch-Site": "same-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, 403, false},
		{"cross-site image", "GET", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "no-cors", "Sec-Fetch-Dest": "image"}, 403, false},
		{"top-level navigation", "GET", map[string]string{"Sec-Fetch-Site": "cross-site", "Sec-Fetch-Mode": "navigate", "Sec-Fetch-Dest": "document"}, 200, true},
		{"command line", "GET", nil, 200, true},
		{"metadata", "HEAD", nil, 200, false},
		{"partial", "GET", map[string]string{"Range": "bytes=0-2"}, 206, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.OneTimeDownloadDirs = []string{root}
			if tc.consumed && !testFSHasReadLease(t) {
				tc.consumed, tc.status = false, http.StatusServiceUnavailable
			}
			path := filepath.Join(root, "report")
			const content = "one-time contents"
			reviewWrite(t, path, content)
			r := httptest.NewRequest(tc.method, "/report", nil)
			for key, value := range tc.headers {
				r.Header.Set(key, value)
			}
			response := httptest.NewRecorder()
			h.ServeHTTP(response, r)
			if response.Code != tc.status || !strings.Contains(response.Header().Get("Cache-Control"), "no-store") {
				t.Fatalf("status %d cache control %q", response.Code, response.Header().Get("Cache-Control"))
			}
			if tc.consumed {
				if _, err := os.Lstat(path); !os.IsNotExist(err) || response.Body.String() != content {
					t.Fatalf("body %q, stat error %v", response.Body, err)
				}
			} else {
				requireContent(t, path, content)
				if tc.status == http.StatusForbidden && strings.Contains(response.Body.String(), content) {
					t.Fatal("blocked request received file data")
				}
			}
		})
	}
}

func TestAliasAndTargetRequireIndependentCredentials(t *testing.T) {
	root := t.TempDir()
	reviewWrite(t, filepath.Join(root, "restricted/.htaccess"), "username: group\npassword: group-test\n")
	reviewWrite(t, filepath.Join(root, "restricted/document"), "group")
	reviewWrite(t, filepath.Join(root, "ordinary/document"), "global")
	reviewLink(t, "../ordinary/document", filepath.Join(root, "restricted/file-link"))
	reviewLink(t, "../ordinary", filepath.Join(root, "restricted/dir-link"))
	reviewLink(t, "restricted", filepath.Join(root, "group-link"))
	reviewLink(t, "ordinary", filepath.Join(root, "ordinary-link"))
	h := newTestHandler(t, root)
	h.Username, h.Password = "global", "global-test"
	h.UploadEnabled, h.UploadOverwrite = true, true
	for _, tc := range []struct {
		method, path, user string
		status             int
	}{
		{"GET", "/restricted/document", "group", 200},
		{"GET", "/ordinary/document", "global", 200},
		{"GET", "/ordinary-link/document", "global", 200},
		{"GET", "/restricted/file-link", "group", 401},
		{"HEAD", "/restricted/file-link", "global", 401},
		{"GET", "/restricted/dir-link/document", "group", 401},
		{"GET", "/group-link/document", "group", 401},
		{"GET", "/group-link/dir-link/document", "global", 401},
		{"POST", "/restricted/dir-link/document", "group", 401},
	} {
		r := httptest.NewRequest(tc.method, tc.path, strings.NewReader("upload"))
		r.SetBasicAuth(tc.user, tc.user+"-test")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != tc.status {
			t.Fatalf("%s %s as %s: %d, want %d", tc.method, tc.path, tc.user, w.Code, tc.status)
		}
	}
	requireContent(t, filepath.Join(root, "ordinary/document"), "global")
}

func TestUploadOriginPolicy(t *testing.T) {
	for _, tc := range []struct {
		name, site, origin string
		status             int
	}{
		{"same origin", "same-origin", "http://example.com", 201},
		{"older same origin", "", "http://example.com", 201},
		{"command line", "", "", 201},
		{"different site", "cross-site", "http://other.example", 403},
		{"older different origin", "", "http://other.example", 403},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			h := newTestHandler(t, dir)
			h.UploadEnabled = true
			for _, multipart := range []bool{false, true} {
				name := fmt.Sprintf("file-%t", multipart)
				r := newRawUploadRequest("/"+name, "body")
				if multipart {
					r = newUploadRequest(t, "/", []uploadFixture{{Name: name, Content: "body"}})
				}
				r.Header.Set("Sec-Fetch-Site", tc.site)
				r.Header.Set("Origin", tc.origin)
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				if w.Code != tc.status {
					t.Fatalf("multipart=%v status=%d want %d", multipart, w.Code, tc.status)
				}
				p := filepath.Join(dir, name)
				if tc.status == 201 {
					requireContent(t, p, "body")
				} else if _, err := os.Stat(p); !os.IsNotExist(err) {
					t.Fatalf("unexpected upload: %v", err)
				}
			}
		})
	}
}

func TestMovedRootKeepsFilesPoliciesAndTransfersTogether(t *testing.T) {
	for _, insecure := range []bool{false, true} {
		t.Run(fmt.Sprintf("insecure=%t", insecure), func(t *testing.T) {
			parent := t.TempDir()
			site := filepath.Join(parent, "site")
			old := filepath.Join(parent, "moved")
			replacement := t.TempDir()
			for _, root := range []string{site, replacement} {
				reviewWrite(t, filepath.Join(root, "doc"), filepath.Base(root))
				reviewWrite(t, filepath.Join(root, "private/doc"), "private")
				reviewWrite(t, filepath.Join(root, "once/item"), "once")
				reviewWrite(t, filepath.Join(root, "drop/preexisting"), "other")
			}
			reviewWrite(t, filepath.Join(site, "private/.htaccess"), "username: original\npassword: test\n")
			reviewWrite(t, filepath.Join(site, "drop/preexisting"), "original")
			reviewLink(t, filepath.Join(site, "doc"), filepath.Join(site, "absolute"))
			h := newTestHandler(t, site)
			h.AllowInsecure = insecure
			h.UploadEnabled = true
			h.OneTimeDownloadDirs = []string{filepath.Join(site, "once")}
			h.OneTimeUploadDirs = []string{filepath.Join(site, "drop")}
			if err := os.Rename(site, old); err != nil {
				t.Fatal(err)
			}
			reviewLink(t, replacement, site)

			for _, path := range []string{"/doc", "/absolute"} {
				w := reviewGet(h, path)
				if w.Code != 200 || w.Body.String() != "site" {
					t.Fatalf("%s: %d %q", path, w.Code, w.Body.String())
				}
			}
			if w := reviewGet(h, "/private/doc"); w.Code != 401 {
				t.Fatalf("original auth: %d", w.Code)
			}
			if w := reviewGet(h, "/"); w.Code != 200 || !strings.Contains(w.Body.String(), "absolute") {
				t.Fatal("original listing missing")
			}
			for _, tc := range []struct {
				path, data string
				want       int
			}{
				{"/new", "data", 201}, {"/drop/same", "original", 400}, {"/drop/new", "fresh", 201},
			} {
				w := httptest.NewRecorder()
				h.ServeHTTP(w, newRawUploadRequest(tc.path, tc.data))
				if w.Code != tc.want {
					t.Fatalf("%s: %d %s", tc.path, w.Code, w.Body.String())
				}
			}
			requireContent(t, filepath.Join(old, "new"), "data")
			requireContent(t, filepath.Join(old, "drop", "new_"+sha256Hex("fresh")), "fresh")
			w := reviewGet(h, "/once/item")
			if testFSHasReadLease(t) {
				if _, err := os.Stat(filepath.Join(old, "once/item")); w.Code != http.StatusOK || !os.IsNotExist(err) {
					t.Fatalf("original once file after GET: status %d stat error %v", w.Code, err)
				}
			} else {
				if w.Code != http.StatusServiceUnavailable {
					t.Fatalf("one-time response without a lease: %d", w.Code)
				}
				requireContent(t, filepath.Join(old, "once/item"), "once")
			}
			requireContent(t, filepath.Join(replacement, "once/item"), "once")
			if _, err := os.Stat(filepath.Join(replacement, "new")); !os.IsNotExist(err) {
				t.Fatal("upload touched replacement root")
			}
		})
	}
}

func TestDuplicateScanCapsContentReadsAndResumes(t *testing.T) {
	dir := t.TempDir()
	root := testTree(t, dir).Root
	for i := 0; i < 25; i++ {
		reviewWrite(t, filepath.Join(dir, fmt.Sprintf("large-%02d", i)), strings.Repeat("z", 1024))
	}
	reviewWrite(t, filepath.Join(dir, "a"), "aaa")
	reviewWrite(t, filepath.Join(dir, "native-\xff", "b"), "bbb")
	var idx duplicateIndex
	scan := func(payload string, limit int64, want bool, wantBytes int64, wantErr error) {
		t.Helper()
		budget := scanBudget{limit: limit}
		got, err := idx.contains(t.Context(), root, ".", 3, strings.NewReader(payload), &budget, nil)
		if got != want || !errors.Is(err, wantErr) || budget.used != wantBytes {
			t.Fatalf("found=%t err=%v read=%d; want %t %v %d", got, err, budget.used, want, wantErr, wantBytes)
		}
	}
	absent := "ccc"
	scan(absent, 3, false, 3, errScanBusy)
	scan(absent, 3, false, 3, nil)
	scan(absent, 0, false, 0, nil)
	scan("bbb", 0, false, 0, errScanBusy)
	scan("bbb", 3, true, 3, nil)
	st, err := os.Stat(filepath.Join(dir, "a"))
	if err != nil {
		t.Fatal(err)
	}
	reviewWrite(t, filepath.Join(dir, "a"), "ccc")
	if err := os.Chtimes(filepath.Join(dir, "a"), time.Now(), st.ModTime()); err != nil {
		t.Fatal(err)
	}
	scan(absent, 3, true, 3, nil)
	if err := os.Remove(filepath.Join(dir, "a")); err != nil {
		t.Fatal(err)
	}
	scan(absent, 3, false, 3, nil)
	scan(absent, 0, false, 0, nil)
	w := httptest.NewRecorder()
	h := newTestHandler(t, dir)
	h.OneTimeUploadDirs = []string{dir}
	h.duplicates.mu.Lock()
	h.ServeHTTP(w, newRawUploadRequest("/new", "test"))
	h.duplicates.mu.Unlock()
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" {
		t.Fatalf("busy scan response %d", w.Code)
	}
	if _, err := os.Stat(filepath.Join(dir, "new_"+sha256Hex("test"))); !os.IsNotExist(err) {
		t.Fatal("busy scan published upload")
	}
}

func TestDuplicateScanUsesCurrentContents(t *testing.T) {
	root := t.TempDir()
	dir := testTree(t, root).Root
	name := filepath.Join(root, "report")
	var idx duplicateIndex
	scan := func(stored, incoming string, want bool) {
		t.Helper()
		reviewWrite(t, name, stored)
		budget := scanBudget{limit: int64(len(incoming))}
		got, err := idx.contains(t.Context(), dir, ".", budget.limit, strings.NewReader(incoming), &budget, nil)
		if err != nil || got != want {
			t.Fatalf("stored %q, incoming %q: duplicate=%t, %v", stored, incoming, got, err)
		}
	}
	scan("version-a", "version-b", false)
	scan("version-b", "version-b", true)
	scan("version-c", "version-b", false)
}

func TestDuplicateScanRespectsAccessPolicy(t *testing.T) {
	for _, kind := range []string{"policy file", "configured input", "external hardlink", "protected subdirectory", "filtered file"} {
		t.Run(kind, func(t *testing.T) {
			root := t.TempDir()
			h := newTestHandler(t, root)
			h.OneTimeUploadDirs = []string{h.Root.Name()}
			h.AllowDotFiles = true
			name, data := filepath.Join(root, "input"), "fixture content"
			switch kind {
			case "policy file":
				name = filepath.Join(root, ".htaccess")
				data = "username: owner\npassword: fixture\n"
			case "protected subdirectory":
				name = filepath.Join(root, "private", "input")
				reviewWrite(t, filepath.Join(root, "private", ".htaccess"), "username: owner\npassword: fixture\n")
			case "filtered file":
				h.FilterGlobs = []string{"input"}
			}
			reviewWrite(t, name, data)
			switch kind {
			case "configured input":
				var err error
				h.Sensitive, err = security.ResolveSensitiveFiles([]string{name})
				if err != nil {
					t.Fatal(err)
				}
			case "external hardlink":
				if err := os.Link(name, filepath.Join(t.TempDir(), "other")); err != nil {
					t.Fatal(err)
				}
			}
			upload := func(dest string) *httptest.ResponseRecorder {
				t.Helper()
				r := newRawUploadRequest("/"+dest, data)
				if kind == "policy file" {
					r.SetBasicAuth("owner", "fixture")
				}
				w := httptest.NewRecorder()
				h.ServeHTTP(w, r)
				return w
			}
			w := upload("submission")
			if w.Code != http.StatusCreated {
				t.Fatalf("permitted submission returned %d: %s", w.Code, w.Body)
			}
			w = upload("again")
			if w.Code < 400 {
				t.Fatalf("second submission returned %d", w.Code)
			}
			requireContent(t, name, data)
			requireContent(t, filepath.Join(root, oneTimeUploadFilename("submission", sha256Hex(data))), data)
		})
	}
}

func TestMultipartDuplicateScanSharesRequestBudget(t *testing.T) {
	dir := t.TempDir()
	h := newTestHandler(t, dir)
	h.OneTimeUploadDirs = []string{dir}
	const size = 3 << 20
	reviewWrite(t, filepath.Join(dir, "existing-a"), strings.Repeat("a", size))
	reviewWrite(t, filepath.Join(dir, "existing-b"), strings.Repeat("b", size-1))
	files := []uploadFixture{{"first", strings.Repeat("x", size)}, {"second", strings.Repeat("y", size-1)}}
	response := httptest.NewRecorder()
	h.ServeHTTP(response, newUploadRequest(t, "/", files))
	result := parseUploadResponse(t, response)
	if response.Code != http.StatusMultiStatus || response.Header().Get("Retry-After") == "" ||
		result.Uploaded != 1 || result.Failed != 1 || len(result.Files) != 2 || result.Files[1].Message != errScanBusy.Error() {
		t.Fatalf("batch response %d: %+v", response.Code, result)
	}
	first := filepath.Join(dir, oneTimeUploadFilename("first", sha256Hex(files[0].Content)))
	second := filepath.Join(dir, oneTimeUploadFilename("second", sha256Hex(files[1].Content)))
	requireContent(t, first, files[0].Content)
	if _, err := os.Stat(second); !os.IsNotExist(err) {
		t.Fatal("published second file before completing its duplicate check")
	}
	retry := httptest.NewRecorder()
	h.ServeHTTP(retry, newRawUploadRequest("/second", files[1].Content))
	if retry.Code != http.StatusCreated {
		t.Fatalf("retry response %d: %s", retry.Code, retry.Body.String())
	}
	requireContent(t, second, files[1].Content)
}
