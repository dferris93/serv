package main

import (
	"bytes"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTransferTimeoutHTTP2(t *testing.T) {
	// Each phase exceeds the configured limit while making progress. Verify
	// that reads do not start the write timer and flushes extend it too.
	const idle = 500 * time.Millisecond
	const chunks = 8
	const pause = 100 * time.Millisecond
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var first [1]byte
		if _, err := io.ReadFull(r.Body, first[:]); err != nil {
			t.Error(err)
			return
		}
		// Disk or rate-limiter delays between body reads must not cause
		// a client read timeout.
		time.Sleep(idle + pause)
		rest, err := io.ReadAll(r.Body)
		data := append(first[:], rest...)
		if err != nil || len(data) != chunks {
			t.Errorf("read upload: %q, %v", data, err)
			return
		}
		rc := http.NewResponseController(w)
		for _, b := range data {
			if _, err := w.Write([]byte{b}); err != nil {
				t.Error(err)
				return
			}
			if err := rc.Flush(); err != nil {
				t.Error(err)
				return
			}
			time.Sleep(pause)
		}
	})
	srv := httptest.NewUnstartedServer(withTransferTimeout(handler, idle))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()
	in, out := io.Pipe()
	defer in.Close()
	payload := bytes.Repeat([]byte{'x'}, chunks)
	go func() {
		defer out.Close()
		for _, b := range payload {
			if _, err := out.Write([]byte{b}); err != nil {
				return
			}
			time.Sleep(pause)
		}
	}()
	client := srv.Client()
	client.Timeout = 10 * time.Second
	resp, err := client.Post(srv.URL, "application/octet-stream", in)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	got, err := io.ReadAll(resp.Body)
	if err != nil || resp.ProtoMajor != 2 || !bytes.Equal(got, payload) {
		t.Fatalf("response: protocol=%q data=%q err=%v", resp.Proto, got, err)
	}
}

func TestTransferTimeoutDisabled(t *testing.T) {
	handler := http.NewServeMux()
	if withTransferTimeout(handler, 0) != handler {
		t.Fatal("zero timeout should leave the handler alone")
	}
}

type deadlineRecorder struct {
	*httptest.ResponseRecorder
	active         bool
	writeDeadlines int
}

func (w *deadlineRecorder) SetWriteDeadline(d time.Time) error {
	w.active = !d.IsZero()
	if w.active {
		w.writeDeadlines++
	}
	return nil
}

func (w *deadlineRecorder) FlushError() error {
	if !w.active {
		return io.ErrNoProgress
	}
	return io.ErrClosedPipe
}

func TestTransferTimeoutBoundedWriteAndFlushError(t *testing.T) {
	raw := &deadlineRecorder{ResponseRecorder: httptest.NewRecorder()}
	data := bytes.Repeat([]byte("large response"), 8192)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, err := w.Write(data)
		if err != nil || n != len(data) || !bytes.Equal(data, raw.Body.Bytes()) || raw.writeDeadlines < 2 || raw.active {
			t.Fatalf("bounded write: n=%d deadlines=%d active=%v err=%v", n, raw.writeDeadlines, raw.active, err)
		}
		// One-time downloads rely on seeing the underlying flush failure.
		if err := http.NewResponseController(w).Flush(); err != io.ErrClosedPipe || raw.active {
			t.Fatalf("flush: active=%v err=%v", raw.active, err)
		}
	})
	withTransferTimeout(handler, time.Second).ServeHTTP(raw, httptest.NewRequest("GET", "/", nil))
	if !raw.active {
		t.Fatal("missing deadline for the final net/http write")
	}
}
