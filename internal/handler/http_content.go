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
		if !fileVersionMatches(file, info) {
			return nil, "", fmt.Errorf("file changed before delivery")
		}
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

func serveFileContent(w http.ResponseWriter, r *http.Request, opened *openedPath, snapshotEncoding string) {
	// ServeContent uses the first field line for each condition. Entity-tag
	// lists can span lines, and overlooking a match can consume a one-time file.
	for _, field := range []string{"If-Match", "If-None-Match"} {
		values := r.Header.Values(field)
		if _, err := parseTagList(values); err != nil {
			http.Error(w, "invalid download precondition", http.StatusBadRequest)
			return
		}
		if len(values) > 1 {
			r = r.Clone(r.Context())
			r.Header.Set(field, strings.Join(values, ","))
		}
	}
	if len(r.Header.Values("If-Modified-Since")) > 1 || len(r.Header.Values("If-Unmodified-Since")) > 1 {
		http.Error(w, "ambiguous download precondition", http.StatusBadRequest)
		return
	}
	data, tag, err := readFileVersion(opened.file, opened.info)
	if err != nil {
		http.Error(w, "file changed before delivery", http.StatusServiceUnavailable)
		return
	}
	// HEAD, Range and conditional responses must describe the same size as
	// the verified metadata, even if a local writer is changing a large file.
	var source io.ReadSeeker = io.NewSectionReader(opened.file, 0, opened.info.Size())
	if tag != "" {
		if snapshotEncoding != "" {
			var buf bytes.Buffer
			encoder := newEncoder(&buf, snapshotEncoding)
			if _, err := encoder.Write(data); err != nil || encoder.Close() != nil {
				http.Error(w, "compression failed", http.StatusInternalServerError)
				return
			}
			data = buf.Bytes()
			tag = fmt.Sprintf(`"%x"`, sha256.Sum256(data))
		}
		w.Header().Set("ETag", tag)
		source = bytes.NewReader(data)
	} else {
		w.Header().Del("ETag")
	}
	ranges := r.Header.Values("Range")
	if len(ranges) > 0 && !validRangeRequest(ranges, r.Header.Values("If-Range")) {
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

func validRangeRequest(ranges, condition []string) bool {
	const maxRanges = 200
	if len(ranges) != 1 || strings.Count(ranges[0], ",") >= maxRanges {
		return false
	}
	spec, ok := strings.CutPrefix(ranges[0], "bytes=")
	if !ok || strings.Trim(spec, ", \t") == "" {
		return false
	}
	if len(condition) == 0 {
		return true
	}
	if len(condition) != 1 {
		return false
	}
	// A stale If-Range discards the Range before ServeContent sees it.
	// Only a syntactically valid conditional range can request a full file.
	for piece := range strings.SplitSeq(spec, ",") {
		piece = strings.Trim(piece, " \t")
		if piece == "" {
			continue
		}
		first, last, ok := strings.Cut(piece, "-")
		if !ok || first == "" && last == "" {
			return false
		}
		start, startErr := strconv.ParseUint(first, 10, 63)
		end, endErr := strconv.ParseUint(last, 10, 63)
		if first != "" && startErr != nil || last != "" && endErr != nil || first != "" && last != "" && start > end {
			return false
		}
	}
	if _, err := http.ParseTime(condition[0]); err == nil {
		return true
	}
	tags, err := parseTagList(condition)
	return err == nil && len(tags) == 1 && strings.HasPrefix(tags[0], `"`) && tags[0] == condition[0]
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
	encoder   io.WriteCloser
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
	var dst io.Writer = w.ResponseWriter
	if w.committed && w.encoder != nil {
		dst = w.encoder
	}
	n, err := dst.Write(p)
	w.written += int64(n)
	return n, err
}

// Apply success-only headers and cache decisions at commitment, including
// errors and conditional responses generated inside http.ServeContent.
type responsePolicy struct {
	http.ResponseWriter
	quicHead      bool
	varyEncoding  bool
	encoding      string
	streamEncoded bool
	configured    map[string]string
	generatedHTML bool
	private       bool
	signed        bool
	attachment    bool
	committed     bool
}

func (w *responsePolicy) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *responsePolicy) configurePage(headers map[string]string) {
	w.configured = headers
	w.generatedHTML = true
}

// A CSP field can contain multiple comma-separated policies. Only an
// enforced frame-ancestors directive replaces the default framing policy.
func hasFrameAncestors(csp string) bool {
	for _, directive := range strings.FieldsFunc(csp, func(r rune) bool { return r == ';' || r == ',' }) {
		fields := strings.Fields(directive)
		if len(fields) > 0 && strings.EqualFold(fields[0], "frame-ancestors") {
			return true
		}
	}
	return false
}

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
		if w.generatedHTML && header.Get("X-Frame-Options") == "" && !hasFrameAncestors(header.Get("Content-Security-Policy")) {
			header.Set("X-Frame-Options", "SAMEORIGIN")
		}
	}
	if w.varyEncoding && !hasDirective(strings.Join(header.Values("Vary"), ","), "*", "Accept-Encoding") {
		header.Add("Vary", "Accept-Encoding")
	}
	if status == http.StatusOK && w.encoding != "" {
		header.Set("Content-Encoding", w.encoding)
		header.Del("Accept-Ranges")
		if w.streamEncoded {
			header.Del("Content-Length")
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
	if w.signed {
		header.Set("Referrer-Policy", "no-referrer")
		if w.attachment && status < 400 {
			header.Set("Content-Disposition", "attachment")
		}
	}
	if status >= 400 || w.private {
		header.Set("Cache-Control", "no-store")
	} else if header.Get("Cache-Control") == "" {
		// A later request can see different .htaccess or filesystem policy.
		header.Set("Cache-Control", "no-cache")
	}
	// quic-go otherwise infers a zero length from HEAD's empty body.
	// A nil value suppresses this inference without sending a length.
	if w.quicHead && header.Get("Content-Length") == "" {
		header["Content-Length"] = nil
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *responsePolicy) Write(p []byte) (int, error) {
	if !w.committed {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(p)
}
