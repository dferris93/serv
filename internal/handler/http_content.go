package handler

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// Small representations can be validated by content without turning a HEAD or
// one-byte range into an unbounded disk read.
const maxSnapshotBytes = 1 << 20

func readFileVersion(file *os.File, info os.FileInfo) ([]byte, string, error) {
	if info.Size() > maxSnapshotBytes {
		return nil, "", nil
	}
	data := make([]byte, info.Size())
	if len(data) > 0 {
		if _, err := file.ReadAt(data, 0); err != nil {
			return nil, "", err
		}
	}
	if !fileVersionMatches(file, info) {
		return nil, "", fmt.Errorf("file changed during snapshot")
	}
	return data, fmt.Sprintf(`"%x"`, sha256.Sum256(data)), nil
}

func fileVersionMatches(file *os.File, expected os.FileInfo) bool {
	info, err := file.Stat()
	return err == nil && sameVersion(expected, info) && sameChangeTime(expected, info)
}

func serveFileContent(w http.ResponseWriter, r *http.Request, opened *openedPath) {
	data, tag, err := readFileVersion(opened.file, opened.info)
	if err != nil {
		http.Error(w, "file changed before delivery", http.StatusServiceUnavailable)
		return
	}
	var source io.ReadSeeker = opened.file
	if tag != "" {
		w.Header().Set("ETag", tag)
		source = bytes.NewReader(data)
	} else {
		w.Header().Del("ETag")
	}
	const maxRanges = 200
	ranges := r.Header.Values("Range")
	if len(ranges) > 1 || (len(ranges) == 1 && strings.Count(ranges[0], ",") >= maxRanges) {
		// Let ServeContent evaluate all normal HTTP preconditions first.
		// A single invalid specifier then produces 416 without parsing an
		// unbounded multipart request on older supported Go releases.
		r = r.Clone(r.Context())
		r.Header.Set("Range", "bytes=invalid")
		r.Header.Del("If-Range")
		w = rejectedRangeResponse{ResponseWriter: w, size: opened.info.Size()}
	} else if condition := r.Header.Get("If-Range"); condition != "" && (tag == "" || condition != tag) {
		// An HTTP date cannot distinguish replacements in the same second.
		// Resume a conditional range only when its strong content tag matches.
		r = r.Clone(r.Context())
		r.Header.Del("Range")
		r.Header.Del("If-Range")
	}
	if delivery, ok := w.(*oneTimeResponse); ok {
		delivery.rangeRequested = len(r.Header.Values("Range")) != 0
	}
	http.ServeContent(w, r, opened.info.Name(), opened.info.ModTime(), source)
}

type rejectedRangeResponse struct {
	http.ResponseWriter
	size int64
}

func (w rejectedRangeResponse) WriteHeader(status int) {
	if status == http.StatusRequestedRangeNotSatisfiable {
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", w.size))
	}
	w.ResponseWriter.WriteHeader(status)
}

// Large files stream directly. Check the version after each source read,
// before its bytes reach the client, including multipart range responses.
type streamingResponse struct {
	http.ResponseWriter
	file      *openedPath
	expected  int64
	written   int64
	committed bool
	changed   bool
}

func (w *streamingResponse) WriteHeader(status int) {
	if status == http.StatusOK || status == http.StatusPartialContent {
		if !fileVersionMatches(w.file.file, w.file.info) {
			w.changed = true
			http.Error(w.ResponseWriter, "file changed before delivery", http.StatusServiceUnavailable)
			return
		}
		w.committed = true
		w.expected = w.file.info.Size()
		if status == http.StatusPartialContent {
			w.expected, _ = strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64)
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *streamingResponse) Write(p []byte) (int, error) {
	if w.changed || (w.committed && !fileVersionMatches(w.file.file, w.file.info)) {
		w.changed = true
		return 0, fmt.Errorf("file changed during delivery")
	}
	n, err := w.ResponseWriter.Write(p)
	w.written += int64(n)
	return n, err
}

// Apply success-only headers and cache decisions at commitment, including
// errors and conditional responses generated inside http.ServeContent.
type responsePolicy struct {
	http.ResponseWriter
	configured map[string]string
	private    bool
	committed  bool
}

func (w *responsePolicy) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responsePolicy) WriteHeader(status int) {
	if w.committed {
		return
	}
	w.committed = true
	header := w.Header()
	if status >= 200 && status < 300 || status == http.StatusNotModified {
		for k, v := range w.configured {
			switch http.CanonicalHeaderKey(k) {
			case "Content-Length", "Content-Range", "Accept-Ranges", "Transfer-Encoding", "Trailer", "Connection", "Etag", "Last-Modified":
				// Framing and validators describe this specific response.
			case "Content-Type", "Content-Encoding":
				// Applied before ServeContent so it can select framing.
			case "Cache-Control":
				if header.Get("Cache-Control") == "" {
					header.Set(k, v)
				}
			default:
				header.Set(k, v)
			}
		}
	}
	if status >= 400 {
		header.Del("Content-Encoding")
		header.Del("Etag")
		header.Del("Last-Modified")
		header.Del("Accept-Ranges")
		if status != http.StatusRequestedRangeNotSatisfiable {
			header.Del("Content-Range")
		}
	}
	if status >= 400 || w.private {
		header.Set("Cache-Control", "no-store")
	} else if header.Get("Cache-Control") == "" {
		// A later request can see different .htaccess or filesystem policy.
		header.Set("Cache-Control", "no-cache")
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responsePolicy) Write(p []byte) (int, error) {
	if !w.committed {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}
