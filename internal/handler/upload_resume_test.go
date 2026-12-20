package handler

import (
	"fmt"
	"io"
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
	r := chunkRequest("/data", "0-2/6", "abc")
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
	writer.Close()
	if code := <-done; code != 400 || len(h.sessions.entries) != 0 {
		t.Fatalf("interrupted first upload: status %d sessions %d", code, len(h.sessions.entries))
	}
}

func TestResumeExpiryAndSessionLimit(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		h := resumeHandler(t)
		for i := range sessionLimit {
			r := chunkRequest(fmt.Sprintf("/file-%d", i), "0-1/6", "ab")
			checkChunk(t, h, r, 204, "2")
		}
		checkChunk(t, h, chunkRequest("/overflow", "0-1/6", "ab"), 503, "")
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
