package security

import (
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestReadConfigInputChecksRegisteredFile(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "config")
	alias := filepath.Join(root, "configured-link")
	if err := os.WriteFile(path, []byte("approved bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path, alias); err != nil {
		t.Fatal(err)
	}
	protected, err := ResolveSensitiveFiles([]string{alias})
	if err != nil {
		t.Fatal(err)
	}
	data, err := ReadConfigInput(alias, protected)
	if err != nil || string(data) != "approved bytes" {
		t.Fatalf("regular symlink input: %q, %v", data, err)
	}
	// Keep the registered inode intact as if the file had been rotated.
	if err := os.Rename(path, path+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("replacement bytes"), 0600); err != nil {
		t.Fatal(err)
	}
	if data, err := ReadConfigInput(alias, protected); err == nil || len(data) != 0 {
		t.Fatalf("replacement input: %q, %v", data, err)
	}
}

func TestReadConfigInputRejectsFIFO(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config")
	if err := syscall.Mkfifo(path, 0600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	protected := []SensitiveFile{{ConfiguredPath: path, Path: path, Info: info}}
	done := make(chan error, 1)
	go func() {
		_, err := ReadConfigInput(path, protected)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("configuration reader accepted a FIFO")
		}
	case <-time.After(2 * time.Second):
		if writer, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NONBLOCK, 0); err == nil {
			writer.Close()
		}
		t.Fatal("configuration reader blocked opening a FIFO")
	}
}

func TestProtectedInputFollowsFilesystemParent(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	if err := os.MkdirAll("shelf/child", 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("shelf/child", "bridge"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"input", "shelf/input"} {
		if err := os.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"bridge/../input", root + "/bridge/../input"} {
		want, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		protected, err := ResolveSensitiveFiles([]string{name})
		if err != nil || len(protected) != 1 || !os.SameFile(want, protected[0].Info) {
			t.Fatalf("registered input %q disagrees with file identity: %v", name, err)
		}
		content, err := ReadConfigInput(name, protected)
		if err != nil || string(content) != "shelf/input" {
			t.Fatalf("read registered %q: %q, %v", name, content, err)
		}
		if data, err := ReadConfigInput("input", protected); err == nil || len(data) != 0 {
			t.Fatalf("incorrect sibling accepted for %q", name)
		}
	}
}

func testTree(t *testing.T, dir string, insecure ...bool) Tree {
	t.Helper()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { root.Close() })
	return Tree{Root: root, AllowInsecure: len(insecure) > 0 && insecure[0]}
}

func TestParseAllowedIPs(t *testing.T) {
	checker, err := ParseAllowedIPs([]string{"10.0.0.1", "192.168.0.0/24", ""})
	if err != nil {
		t.Fatalf("parse allowed IPs: %v", err)
	}
	if !checker.Enabled() {
		t.Fatalf("expected checker to be enabled")
	}
	if !checker.Allowed("10.0.0.1:8080") {
		t.Fatalf("expected explicit IP to be allowed")
	}
	if !checker.Allowed("192.168.0.42") {
		t.Fatalf("expected subnet IP to be allowed")
	}
	if checker.Allowed("8.8.8.8") {
		t.Fatalf("expected unrelated IP to be denied")
	}
	if _, err := ParseAllowedIPs([]string{"invalid"}); err == nil {
		t.Fatalf("expected error for invalid IP")
	}
	if _, err := ParseAllowedIPs([]string{"10.0.0.0/999"}); err == nil {
		t.Fatalf("expected error for invalid CIDR")
	}
}

func TestCleanRequestPath(t *testing.T) {
	rel, err := CleanRequestPath("/")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel != "" {
		t.Fatalf("expected empty rel path, got %q", rel)
	}
	rel, err = CleanRequestPath("/foo/../bar")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if rel != "bar" {
		t.Fatalf("expected rel path bar, got %q", rel)
	}
	if _, err := CleanRequestPath("/../secret"); err == nil {
		t.Fatalf("expected traversal error")
	}
	if _, err := CleanRequestPath("/../../etc"); err == nil {
		t.Fatalf("expected traversal error")
	}
	// URL.Path is already decoded by net/http; literal escapes are filenames.
	for _, name := range []string{"%2e%2e/secret", "%252e%252e/secret", "100%.txt", "literal%41.txt"} {
		if got, err := CleanRequestPath("/" + name); err != nil || got != name {
			t.Fatalf("literal path %q changed to %q: %v", name, got, err)
		}
	}
	rel, err = CleanRequestPath("/..well-known/security.txt")
	if err != nil {
		t.Fatalf("expected non-traversal dot-prefixed name to clean: %v", err)
	}
	if rel != "..well-known/security.txt" {
		t.Fatalf("expected ..well-known/security.txt, got %q", rel)
	}
	if _, err := CleanRequestPath("/bad\x00name"); err == nil {
		t.Fatalf("expected NUL in path to fail")
	}
}

func TestIsRequestAuthorizedDotFiles(t *testing.T) {
	dir := t.TempDir()
	rel := ".hidden"
	if err := os.WriteFile(filepath.Join(dir, rel), []byte("secret"), 0o600); err != nil {
		t.Fatalf("write dotfile: %v", err)
	}
	if testTree(t, dir, false).IsRequestAuthorized(rel, false) {
		t.Fatalf("expected dotfile to be unauthorized when allowDotFiles=false")
	}
	if !testTree(t, dir, false).IsRequestAuthorized(rel, true) {
		t.Fatalf("expected dotfile to be authorized when allowDotFiles=true")
	}
}

func TestIsRequestAuthorizedIgnoresDotSegmentsInServeDir(t *testing.T) {
	parent := t.TempDir()
	root := filepath.Join(parent, ".served")
	if err := os.Mkdir(root, 0o700); err != nil {
		t.Fatalf("mkdir hidden root: %v", err)
	}
	if err := os.WriteFile(filepath.Join(root, "public.txt"), []byte("ok"), 0o600); err != nil {
		t.Fatalf("write file: %v", err)
	}

	if !testTree(t, root, false).IsRequestAuthorized("public.txt", false) {
		t.Fatalf("expected non-dot request path to be authorized")
	}
	if testTree(t, root, false).IsRequestAuthorized(".hidden", false) {
		t.Fatalf("expected dotfile request path to be unauthorized")
	}
}

func TestIsRequestAuthorizedSymlinkEscape(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test is unreliable on Windows")
	}
	root := t.TempDir()
	outside := t.TempDir()
	target := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(target, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write target: %v", err)
	}
	link := filepath.Join(root, "escape.txt")
	if err := os.Symlink(target, link); err != nil {
		t.Skipf("symlink not supported: %v", err)
	}
	if testTree(t, root, false).IsRequestAuthorized("escape.txt", true) {
		t.Fatalf("expected symlink escape to be unauthorized")
	}
	if !testTree(t, root, true).IsRequestAuthorized("escape.txt", true) {
		t.Fatalf("expected allowInsecure to bypass symlink checks")
	}
}

func TestIsRequestAuthorizedHardlink(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("hardlink test is unreliable on Windows")
	}
	root := t.TempDir()
	orig := filepath.Join(root, "orig.txt")
	if err := os.WriteFile(orig, []byte("data"), 0o600); err != nil {
		t.Fatalf("write original: %v", err)
	}
	link := filepath.Join(root, "link.txt")
	if err := os.Link(orig, link); err != nil {
		t.Skipf("hardlink not supported: %v", err)
	}
	if testTree(t, root, false).IsRequestAuthorized("link.txt", true) {
		t.Fatalf("expected hardlink to be unauthorized when allowInsecure=false")
	}
	if !testTree(t, root, true).IsRequestAuthorized("link.txt", true) {
		t.Fatalf("expected allowInsecure to bypass hardlink checks")
	}
}

func TestIsRequestAuthorizedDirectory(t *testing.T) {
	root := t.TempDir()
	subdir := filepath.Join(root, "dir")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if !testTree(t, root, false).IsRequestAuthorized("dir", true) {
		t.Fatalf("expected directory to be authorized")
	}
}

func TestIsSensitivePath(t *testing.T) {
	root := t.TempDir()
	secret := filepath.Join(root, "secret.txt")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write sensitive file: %v", err)
	}
	sensitive, err := ResolveSensitiveFiles([]string{secret})
	if err != nil {
		t.Fatalf("resolve sensitive files: %v", err)
	}
	if !testTree(t, root).IsSensitivePath("secret.txt", sensitive) {
		t.Fatalf("expected sensitive path to be detected")
	}
	if testTree(t, root).IsSensitivePath("public.txt", sensitive) {
		t.Fatalf("expected non-sensitive path to be allowed")
	}
}

func TestLoadHtaccessCredentials(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "sub"), 0o700); err != nil {
		t.Fatalf("mkdir subdir: %v", err)
	}
	htaccess := filepath.Join(root, ".htaccess")
	content := "username: admin\npassword: secret\n"
	if err := os.WriteFile(htaccess, []byte(content), 0o600); err != nil {
		t.Fatalf("write htaccess: %v", err)
	}
	creds, found, err := testTree(t, root).LoadHtaccessCredentials("sub/file.txt")
	if err != nil {
		t.Fatalf("load htaccess: %v", err)
	}
	if !found {
		t.Fatalf("expected htaccess to be found")
	}
	if creds.Username != "admin" || creds.Password != "secret" {
		t.Fatalf("unexpected credentials: %+v", creds)
	}
}

func TestAuthCheckUsesBasicAuth(t *testing.T) {
	req := httptestRequest(t, "user", "pass")
	if !AuthCheck(req, "user", "pass") {
		t.Fatalf("expected auth to succeed")
	}
	if AuthCheck(req, "user", "wrong") {
		t.Fatalf("expected auth to fail")
	}
	if AuthCheck(req, "user", "") || AuthCheck(req, "", "pass") {
		t.Fatal("incomplete configured credentials authorized the request")
	}
}

func TestConstantTimeStringEqual(t *testing.T) {
	if !constantTimeStringEqual("secret", "secret") {
		t.Fatalf("expected equal strings to match")
	}
	if constantTimeStringEqual("secret", "SECRET") {
		t.Fatalf("expected different strings to fail")
	}
	if constantTimeStringEqual("secret", "secret-longer") {
		t.Fatalf("expected different lengths to fail")
	}
}

func httptestRequest(t *testing.T, user, pass string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, "/file.txt", nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	if user != "" || pass != "" {
		req.SetBasicAuth(user, pass)
	}
	return req
}

func TestSplitKeyValue(t *testing.T) {
	for _, line := range []string{"password: sample:part=value", "password=sample:part=value", "password sample:part=value"} {
		key, value := splitKeyValue(line)
		if key != "password" || value != "sample:part=value" {
			t.Fatalf("incorrect key or truncated credential for separator in %q", line)
		}
	}
	key, value := splitKeyValue("username: admin")
	if key != "username" || value != "admin" {
		t.Fatalf("unexpected result: %q %q", key, value)
	}
	key, value = splitKeyValue("password=secret")
	if key != "password" || value != "secret" {
		t.Fatalf("unexpected result: %q %q", key, value)
	}
	key, value = splitKeyValue("user admin")
	if key != "user" || value != "admin" {
		t.Fatalf("unexpected result: %q %q", key, value)
	}
	key, value = splitKeyValue(strings.Repeat(" ", 3))
	if key != "" || value != "" {
		t.Fatalf("expected empty result for blank input")
	}
}
