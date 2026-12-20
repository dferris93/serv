package main

import (
	"io"
	"net/http"
	"time"
)

// Apply deadlines to individual reads and writes. Server.ReadTimeout and
// Server.WriteTimeout would include the entire upload, including time spent
// waiting for the body before sending the first response byte.
func withTransferTimeout(next http.Handler, idle time.Duration) http.Handler {
	if idle == 0 {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		if r.Body != nil && r.Body != http.NoBody {
			// HTTP/1 may drain an unread body when sending an early response
			// (e.g. failed authentication), bypassing the handler's Read.
			if r.ProtoMajor == 1 {
				rc.SetReadDeadline(time.Now().Add(idle))
			}
			r.Body = &idleBody{ReadCloser: r.Body, rc: rc, idle: idle, autoDrain: r.ProtoMajor == 1}
		}
		next.ServeHTTP(&idleResponse{ResponseWriter: w, rc: rc, idle: idle}, r)
		// net/http flushes its final buffered bytes after ServeHTTP returns.
		rc.SetWriteDeadline(time.Now().Add(idle))
	})
}

type idleBody struct {
	io.ReadCloser
	rc        *http.ResponseController
	idle      time.Duration
	autoDrain bool
}

func (b *idleBody) Read(p []byte) (int, error) {
	if err := b.rc.SetReadDeadline(time.Now().Add(b.idle)); err != nil {
		return 0, err
	}
	n, err := b.ReadCloser.Read(p)
	// HTTP/2 stream timeouts are permanent. Do not count disk I/O or
	// server-side throttling between reads against the client's timeout.
	if !b.autoDrain || err == io.EOF {
		b.rc.SetReadDeadline(time.Time{})
	}
	return n, err
}

type idleResponse struct {
	http.ResponseWriter
	rc   *http.ResponseController
	idle time.Duration
}

func (w *idleResponse) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *idleResponse) WriteHeader(status int) {
	w.rc.SetWriteDeadline(time.Now().Add(w.idle))
	w.ResponseWriter.WriteHeader(status)
	w.rc.SetWriteDeadline(time.Time{})
}

func (w *idleResponse) Write(p []byte) (int, error) {
	// Bound each blocking write even if the caller supplies a whole file.
	defer w.rc.SetWriteDeadline(time.Time{})
	total := 0
	for {
		if err := w.rc.SetWriteDeadline(time.Now().Add(w.idle)); err != nil {
			return total, err
		}
		size := min(len(p), 16<<10)
		n, err := w.ResponseWriter.Write(p[:size])
		total += n
		if err != nil || n == len(p) {
			return total, err
		}
		if n != size {
			return total, io.ErrShortWrite
		}
		p = p[n:]
	}
}

func (w *idleResponse) FlushError() error {
	if err := w.rc.SetWriteDeadline(time.Now().Add(w.idle)); err != nil {
		return err
	}
	defer w.rc.SetWriteDeadline(time.Time{})
	return w.rc.Flush()
}
