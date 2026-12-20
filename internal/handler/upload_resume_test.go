package handler

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"
)

const resumeID = "0123456789abcdeffedcba9876543210"

func chunkRequest(path, spec, data string) *http.Request {
	r := newRawUploadRequest(path, data)
	r.Header.Set(progressIDHeader, resumeID)
	r.Header.Set("Content-Range", "bytes "+spec)
	return r
}

func checkChunk(t *testing.T, h *Handler, r *http.Request, code int, offset string) {
	t.Helper()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != code || w.Header().Get(offsetHeader) != offset {
		t.Fatalf("%s %s %s: got HTTP %d offset %q body %q, want %d offset %q", r.Method, r.URL.Path, r.Header.Get("Content-Range"), w.Code, w.Header().Get(offsetHeader), w.Body.String(), code, offset)
	}
}

func resumeHandler(t *testing.T) *Handler {
	h := newTestHandler(t, t.TempDir())
	h.Resume, h.UploadEnabled = true, true
	h.UploadMaxBytes = 6
	return h
}

func TestResumeInterruptedChunk(t *testing.T) {
	h := resumeHandler(t)
	first := chunkRequest("/data", "0-2/6", "abc")
	key, _ := progressKey(first, resumeID)
	checkChunk(t, h, first, 204, "3")
	path := filepath.Join(h.Root.Name(), "data")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("published before completion: %v", err)
	}
	head := httptest.NewRequest("HEAD", "/data", nil)
	head.Header.Set(progressIDHeader, resumeID)
	for _, data := range []string{"d", "defg"} {
		r := chunkRequest("/data", "3-5/6", data)
		r.ContentLength = -1
		checkChunk(t, h, r, 400, "")
		checkChunk(t, h, head, 204, "3")
	}
	for _, spec := range []string{"0-2/6", "1-3/6", "4-4/6", "3-4/5"} {
		r := chunkRequest("/data", spec, "xyz")
		r.ContentLength = -1
		checkChunk(t, h, r, 409, "")
	}
	wrong := chunkRequest("/data", "3-5/6", "def")
	wrong.SetBasicAuth("different", "user")
	checkChunk(t, h, wrong, 409, "")
	wrong.Header.Del("Authorization")
	wrong.Header.Set("If-None-Match", "*")
	checkChunk(t, h, wrong, 409, "")
	other := chunkRequest("/other", "3-5/6", "def")
	checkChunk(t, h, other, 409, "")
	full := newRawUploadRequest("/data", "xyz")
	full.Header.Set(progressIDHeader, resumeID)
	checkChunk(t, h, full, 409, "")
	f := h.sessions.entries[key].file
	checkChunk(t, h, chunkRequest("/data", "3-5/6", "def"), 201, "")
	if _, err := f.Stat(); err == nil {
		t.Fatal("spool still open")
	}
	checkChunk(t, h, head, 404, "")
	if data, err := os.ReadFile(path); err != nil || string(data) != "abcdef" {
		t.Fatalf("resumed: %q, %v", data, err)
	}
}

func TestResumeMalformedRanges(t *testing.T) {
	h := resumeHandler(t)
	for _, spec := range []string{"", "1-0/1", "0-1/1", "0-0/*", "0-0/0", "0-1/2", "-1-1/3", "0-0/9223372036854775808", "0-0/3,1-1/3"} {
		checkChunk(t, h, chunkRequest("/data", spec, "a"), 400, "")
	}
	checkChunk(t, h, chunkRequest("/data", "0-0/7", "a"), 413, "")
	r := chunkRequest("/data", "0-0/2", "a")
	r.Header.Add("Content-Range", "bytes 0-0/2")
	checkChunk(t, h, r, 400, "")
	r = chunkRequest("/data", "0-0/2", "a")
	r.Header.Del(progressIDHeader)
	checkChunk(t, h, r, 400, "")
	if len(h.sessions.entries) != 0 {
		t.Fatal("invalid request allocated session")
	}
}

func TestResumeRacingUpload(t *testing.T) {
	h := resumeHandler(t)
	h.UploadMaxBytes = 256 << 20
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	r := chunkRequest("/data", "0-2/268435456", "abc").WithContext(ctx)
	reader, writer := io.Pipe()
	r.Body = reader
	done := make(chan int)
	go func() {
		defer reader.Close()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		done <- w.Code
	}()
	if _, err := io.WriteString(writer, "a"); err != nil {
		t.Fatal(err)
	}
	checkChunk(t, h, chunkRequest("/data", "0-2/6", "abc"), 409, "")
	checkChunk(t, h, chunkRequest("/other", "0-0/2", "a"), 503, "")
	cancel()
	writer.CloseWithError(ctx.Err())
	if code := <-done; code != 400 || len(h.sessions.entries) != 0 {
		t.Fatalf("interrupted first upload: status %d sessions %d", code, len(h.sessions.entries))
	}
	checkChunk(t, h, chunkRequest("/other", "0-1/2", "ab"), 201, "")
}

func TestResumeExpiryAndSessionLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := resumeHandler(t)
		for i := range sessionLimit {
			r := chunkRequest(fmt.Sprintf("/file-%d", i), "0-1/6", "ab")
			r.RemoteAddr = fmt.Sprintf("192.0.2.%d:%d", i/uploaderSessionLimit+1, i+1000)
			checkChunk(t, h, r, 204, "2")
			if i == uploaderSessionLimit-1 {
				// Neither a mapped form of the same socket IP nor unverified
				// metadata may create a separate quota on a public path.
				spoof := chunkRequest("/spoof?serv-link=fake", "0-1/6", "ab")
				spoof.RemoteAddr = "[::ffff:192.0.2.1]:9000"
				spoof.Host = "alias.example"
				spoof.SetBasicAuth("arbitrary", "ignored")
				spoof.Header.Set("X-Forwarded-For", "192.0.2.20")
				spoof.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{Raw: []byte("unverified")}}}
				checkChunk(t, h, spoof, 503, "")
			}
		}
		overflow := chunkRequest("/overflow", "0-1/6", "ab")
		overflow.RemoteAddr = "192.0.2.99:1000"
		checkChunk(t, h, overflow, 503, "")
		key, _ := progressKey(chunkRequest("/file-1", "0-1/6", "ab"), resumeID)
		expired := h.sessions.entries[key]
		time.Sleep(sessionIdle / 2)
		checkChunk(t, h, chunkRequest("/file-0", "2-3/6", "cd"), 204, "4")
		time.Sleep(sessionIdle/2 + time.Second)
		synctest.Wait()
		if len(h.sessions.entries) != 1 {
			t.Fatalf("%d sessions after idle timeout", len(h.sessions.entries))
		}
		if _, err := expired.file.Stat(); err == nil {
			t.Fatal("expired spool still open")
		}
		if _, err := expired.parent.Stat("."); err == nil {
			t.Fatal("expired destination handle still open")
		}
		checkChunk(t, h, chunkRequest("/file-1", "2-3/6", "cd"), 409, "")
		checkChunk(t, h, chunkRequest("/file-0", "4-5/6", "ef"), 201, "")
		checkChunk(t, h, chunkRequest("/overflow", "0-1/2", "ab"), 201, "")
	})
}

func TestResumeByteReservations(t *testing.T) {
	for _, tc := range []struct {
		name             string
		maxBytes, budget int64
	}{
		{"default", 100 << 20, 256 << 20},
		{"unlimited POST", 0, 1 << 30},
		{"large file", 2 << 30, 2 << 30},
		{"largest total", math.MaxInt64, math.MaxInt64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				h := resumeHandler(t)
				h.UploadMaxBytes = tc.maxBytes
				start := func(peer, file int, total int64) *http.Request {
					r := chunkRequest(fmt.Sprintf("/f-%d-%d", peer, file), fmt.Sprintf("0-0/%d", total), "a")
					r.RemoteAddr = fmt.Sprintf("192.0.2.%d:1000", peer)
					return r
				}
				if tc.maxBytes == 0 {
					checkChunk(t, h, start(1, 0, tc.budget+1), 413, "")
				}
				// Fill eight independent byte budgets with only a byte on disk
				// per session, well below the global session count limit.
				for peer := 1; peer <= 8; peer++ {
					left := tc.budget
					for i := 0; left > 0; i++ {
						size := min(left, h.resumeMaxBytes())
						checkChunk(t, h, start(peer, i, size), 204, "1")
						left -= size
					}
					checkChunk(t, h, start(peer, 9, 2), 503, "")
				}
				checkChunk(t, h, start(9, 0, 2), 503, "")
				time.Sleep(sessionIdle + time.Second)
				synctest.Wait()
				checkChunk(t, h, start(1, 0, 2), 204, "1")
				checkChunk(t, h, start(9, 0, 2), 204, "1")
			})
		})
	}
}

func TestResumeVerifiedOwner(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := resumeHandler(t)
		h.UploadMaxBytes = 256 << 20
		start := func(path string) *http.Request {
			return chunkRequest(path, "0-0/268435456", "a")
		}
		cert := func(path, id string) *http.Request {
			r := start(path)
			r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte(id)}}}}
			return r
		}
		checkChunk(t, h, cert("/one", "A"), 204, "1")
		r := cert("/two", "A")
		r.RemoteAddr = "192.0.2.99:1234"
		checkChunk(t, h, r, 503, "")
		checkChunk(t, h, cert("/two", "B"), 204, "1")

		// A password required by an alias's target is a verified identity.
		dir := filepath.Join(h.Root.Name(), "private")
		if err := os.Mkdir(dir, 0700); err != nil {
			t.Fatal(err)
		}
		reviewWrite(t, filepath.Join(dir, ".htaccess"), "username: alice\npassword: fixture\n")
		if err := os.Symlink("private", filepath.Join(h.Root.Name(), "alias")); err != nil {
			t.Fatal(err)
		}
		r = start("/alias/data")
		r.SetBasicAuth("alice", "fixture")
		checkChunk(t, h, r, 204, "1")
		r = start("/private/more")
		r.RemoteAddr = "192.0.2.99:1234"
		r.SetBasicAuth("alice", "fixture")
		checkChunk(t, h, r, 503, "")
		checkChunk(t, h, start("/public"), 204, "1")
	})
}

func TestResumeDirectoryIdentityAndAuth(t *testing.T) {
	h := resumeHandler(t)
	dir := filepath.Join(h.Root.Name(), "sub")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	first := chunkRequest("/sub/data", "0-2/6", "abc")
	checkChunk(t, h, first, 204, "3")
	if err := os.Rename(dir, dir+"-old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	checkChunk(t, h, chunkRequest("/sub/data", "3-5/6", "def"), 409, "")
	if err := os.Remove(dir); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(dir+"-old", dir); err != nil {
		t.Fatal(err)
	}
	policy := filepath.Join(dir, ".htaccess")
	reviewWrite(t, policy, "username: u\npassword: p\n")
	checkChunk(t, h, chunkRequest("/sub/data", "3-5/6", "def"), 401, "")
	if err := os.Remove(policy); err != nil {
		t.Fatal(err)
	}
	checkChunk(t, h, chunkRequest("/sub/data", "3-5/6", "def"), 201, "")
}

func TestResumeRetainsOriginalSnapshot(t *testing.T) {
	h := resumeHandler(t)
	h.UploadOverwrite = true
	path := filepath.Join(h.Root.Name(), "data")
	checkChunk(t, h, chunkRequest("/data", "0-2/6", "abc"), 204, "3")
	reviewWrite(t, path, "new")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, chunkRequest("/data", "3-5/6", "def"))
	if w.Code < 400 {
		t.Fatalf("late file overwritten: %v", w.Code)
	}
	if data, err := os.ReadFile(path); err != nil || string(data) != "new" {
		t.Fatalf("new destination: %q, %v", data, err)
	}
}
