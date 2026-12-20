package handler

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"serv/internal/security"
)

func TestSignedDropIsolation(t *testing.T) {
	root := t.TempDir()
	h := newTestHandler(t, root)
	h.OneTimeUploadDirs = []string{h.Root.Name()}
	h.UploadOverwrite = true
	key := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(key, make([]byte, 32), 0600); err != nil {
		t.Fatal(err)
	}
	var err error
	h.LinkKey, err = security.ReadLinkKey(key, nil)
	if err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(time.Minute)
	issue := func(t *testing.T) string {
		t.Helper()
		link, err := h.LinkKey.Issue("http://example.com/report", security.UploadLink, deadline)
		if err != nil {
			t.Fatal(err)
		}
		return link
	}
	filename := func(link, data string) string {
		_, query, _ := strings.Cut(link, "?")
		return "report_" + sha256Hex(query)[:32] + "_" + sha256Hex(data)
	}
	post := func(t *testing.T, link, data string, want int) {
		t.Helper()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, newRawUploadRequest(link, data))
		if w.Code != want || strings.Contains(w.Body.String(), "serv-link=") {
			t.Fatalf("got HTTP %d, expected %d and no link token", w.Code, want)
		}
		if want == 201 {
			name := filename(link, data)
			if got := parseUploadResponse(t, w).Files[0].Name; got != name {
				t.Fatal("wrong signed drop filename")
			}
			requireContent(t, filepath.Join(root, name), data)
		}
	}

	// Independently issued links can submit the same bytes to the same path
	// even if an unrelated comparison is using the in-memory scan index.
	first, second := issue(t), issue(t)
	reviewWrite(t, filepath.Join(root, "existing"), "same")
	h.duplicates.mu.Lock()
	post(t, first, "same", 201)
	post(t, second, "same", 201)
	post(t, first, "same", 400)
	post(t, first, "different", 201)
	h.duplicates.mu.Unlock()

	t.Run("cooperating listeners", func(t *testing.T) {
		f, err := h.Root.Open(".")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		if err := claimDrop(f, true); err != nil {
			t.Fatal(err)
		}
		post(t, issue(t), "same", 201)
		if err := claimFile(f); err != nil {
			t.Fatal(err)
		}
		post(t, issue(t), "fresh", 503)
	})

	t.Run("simultaneous retry on two listeners", func(t *testing.T) {
		other := newTestHandler(t, root)
		other.OneTimeUploadDirs = h.OneTimeUploadDirs
		other.LinkKey = h.LinkKey
		link := issue(t)
		start := make(chan struct{})
		result := make(chan int, 2)
		for _, listener := range []*Handler{h, other} {
			go func() {
				w := httptest.NewRecorder()
				r := newRawUploadRequest(link, "retry")
				<-start
				listener.ServeHTTP(w, r)
				result <- w.Code
			}()
		}
		close(start)
		a, b := <-result, <-result
		if !(a == 201 && b == 400 || b == 201 && a == 400) {
			t.Fatalf("expected one success and one rejection, got %d and %d", a, b)
		}
		requireContent(t, filepath.Join(root, filename(link, "retry")), "retry")
	})

	t.Run("generated name protections", func(t *testing.T) {
		link := issue(t)
		filtered := filename(link, "filtered")
		h.FilterGlobs = []string{filtered}
		defer func() { h.FilterGlobs = nil }()
		post(t, link, "filtered", 400)
		if _, err := h.Root.Lstat(filtered); !os.IsNotExist(err) {
			t.Fatalf("filtered destination: %v", err)
		}
		for name, create := range map[string]func(string, string) error{"symlink": os.Symlink, "hardlink": os.Link} {
			dest := filepath.Join(root, filename(link, name))
			if err := create(filepath.Join(root, "existing"), dest); err != nil {
				t.Fatal(err)
			}
			post(t, link, name, 400)
			requireContent(t, dest, "same")
		}
	})

	// A query on an unsigned listener must never opt out of its shared scan.
	h.LinkKey = nil
	post(t, "/other?serv-link=fake", "different", 400)
}
