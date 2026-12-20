package security

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestDecodedRequestPathLimits(t *testing.T) {
	// 128 components of 31 bytes plus their leading slashes.
	atLimit := strings.Repeat("/"+strings.Repeat("%61", 31), 128)
	for _, tc := range []struct {
		path string
		long bool
	}{
		{atLimit, false},
		{atLimit + "b", true},
		{"/" + strings.Repeat("%C3%A9", 2048), true},
		{"/" + strings.Repeat("a%2F", 127) + "b", false},
		{"/" + strings.Repeat("a%2F", 128) + "b", true},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		_, cleanErr := CleanRequestPath(req.URL.Path)
		key := &LinkKey{secret: make([]byte, 32)}
		_, issueErr := key.Issue("https://site"+tc.path, UploadLink, time.Now().Add(time.Minute))
		for _, err := range []error{cleanErr, issueErr} {
			if (tc.long && !errors.Is(err, errRequestPathTooLong)) || (!tc.long && err != nil) {
				t.Errorf("%d decoded bytes, long=%t: %v", len(req.URL.Path), tc.long, err)
			}
		}
	}
	// The nil tree ensures rejection happens before the first file lookup.
	for _, target := range []string{atLimit + "/", "/" + strings.Repeat("./", 128) + "file"} {
		req := httptest.NewRequest(http.MethodPost, target, nil)
		result := runDefaultChecks(t, &RequestContext{Req: req})
		if result == nil || result.Status != http.StatusRequestURITooLong {
			t.Errorf("path over limit: got %+v", result)
		}
	}
}

func TestMissingPathPolicyProbes(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "site/dir"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "site/dir/file"), nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "site/.htaccess"), []byte("username: user\npassword: pass\n"), 0600); err != nil {
		t.Fatal(err)
	}
	tree := testTree(t, root)
	for _, depth := range []int{0, 4, 8, 16, 125} {
		for _, prefix := range []string{"site/dir/", "site/dir/file/"} {
			name := prefix + strings.Repeat("absent/", depth) + "new"
			walk, err := tree.resolve(t.Context(), name, nil, false)
			if err != nil && !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
				t.Fatal(err)
			}
			var probes []string
			creds, found, err := tree.loadHtaccess(t.Context(), walk.policyDir, func(name string) (os.FileInfo, error) {
				probes = append(probes, name)
				return tree.LstatResolved(name)
			})
			if err != nil || !found || creds.Username != "user" || !slices.Equal(probes, []string{"site/dir/.htaccess", "site/.htaccess"}) {
				t.Fatalf("prefix=%s depth=%d: probes %q, found=%t, err=%v", prefix, depth, probes, found, err)
			}
		}
	}
}

func TestCancelInheritedPolicyLookup(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	tree := testTree(t, t.TempDir())
	probes := 0
	_, _, err := tree.loadHtaccess(ctx, "child", func(name string) (os.FileInfo, error) {
		probes++
		cancel()
		return nil, os.ErrNotExist
	})
	if !errors.Is(err, context.Canceled) || probes != 1 {
		t.Fatalf("canceled lookup made %d probes: %v", probes, err)
	}
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, "/child/new", nil)
	// Any attempt to resolve the canceled request with this nil tree panics.
	if result := CheckAuth(&RequestContext{Req: req, RelPath: "child/new"}); result == nil {
		t.Fatal("canceled request was authorized")
	}
}

type policyReadCancel struct {
	cancel context.CancelFunc
	reads  int
}

func (r *policyReadCancel) Read(p []byte) (int, error) {
	r.reads++
	r.cancel()
	if r.reads > 1 {
		return 0, errors.New("read after cancellation")
	}
	return copy(p, "# first line\n"), nil
}

func TestCancelPolicyRead(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	reader := &policyReadCancel{cancel: cancel}
	_, err := parseHtaccess(ctx, reader)
	if !errors.Is(err, context.Canceled) || reader.reads != 1 {
		t.Fatalf("canceled policy made %d reads: %v", reader.reads, err)
	}
}
