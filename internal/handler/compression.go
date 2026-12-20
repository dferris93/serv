package handler

import (
	"compress/gzip"
	"io"
	"mime"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/klauspost/compress/zstd"
)

// The server can compress only whole, ordinary public files. Decide before
// checking preconditions so the validators describe the chosen representation.
func (p *responsePolicy) negotiateEncoding(r *http.Request, opened *openedPath, once bool) bool {
	p.varyEncoding = true
	allowed := !once && !p.private && len(r.Header.Values("Range")) == 0 &&
		!hasDirective(p.configured["Cache-Control"], "no-store", "private", "no-transform") &&
		!hasDirective(strings.Join(r.Header.Values("Cache-Control"), ","), "no-transform")
	encoding, identityOK := preferredEncoding(r.Header.Values("Accept-Encoding"))
	if !allowed || encoding == "" {
		return identityOK
	}
	// Sniff the original bytes if the filename has no known media type.
	// ServeContent would otherwise sniff a compressed snapshot.
	header := p.Header()
	media := header.Get("Content-Type")
	if media == "" {
		media = mime.TypeByExtension(filepath.Ext(opened.info.Name()))
		if media == "" {
			var buf [512]byte
			n, err := opened.file.ReadAt(buf[:], 0)
			if err != nil && err != io.EOF {
				return identityOK
			}
			media = http.DetectContentType(buf[:n])
		}
	}
	kind, _, _ := mime.ParseMediaType(media)
	if !strings.HasPrefix(kind, "text/") && !strings.HasSuffix(kind, "+xml") && !strings.HasSuffix(kind, "+json") {
		switch kind {
		case "application/javascript", "application/json", "application/xml", "application/wasm":
		default:
			return identityOK
		}
	}
	header.Set("Content-Type", media)
	p.encoding = encoding
	p.streamEncoded = opened.info.Size() > maxSnapshotBytes
	return true
}

func hasDirective(value string, names ...string) bool {
	for item := range strings.SplitSeq(value, ",") {
		key, _, _ := strings.Cut(item, "=")
		for _, name := range names {
			if strings.EqualFold(strings.TrimSpace(key), name) {
				return true
			}
		}
	}
	return false
}

// An explicit preference supersedes a wildcard. Identity is the default
// fallback unless excluded, and wins only when given a higher weight.
func preferredEncoding(values []string) (coding string, identityOK bool) {
	gzipQ, zstdQ, identity, wildcard := -1, -1, -1, -1
	for _, line := range values {
		for item := range strings.SplitSeq(line, ",") {
			name, weight, weighted := strings.Cut(item, ";")
			q := 1000
			if weighted {
				q = parseQuality(weight)
			}
			switch strings.ToLower(strings.TrimSpace(name)) {
			case "gzip":
				gzipQ = q
			case "zstd":
				zstdQ = q
			case "identity":
				identity = q
			case "*":
				wildcard = q
			}
		}
	}
	if gzipQ < 0 {
		gzipQ = wildcard
	}
	if zstdQ < 0 {
		zstdQ = wildcard
	}
	identityOK = identity > 0 || (identity < 0 && wildcard != 0)
	switch {
	case zstdQ > 0 && zstdQ >= gzipQ && zstdQ >= identity:
		return "zstd", identityOK
	case gzipQ > 0 && gzipQ >= identity:
		return "gzip", identityOK
	default:
		return "", identityOK
	}
}

// RFC quality values are 0 or 1 with at most three fractional digits.
func parseQuality(weight string) int {
	key, value, _ := strings.Cut(strings.TrimSpace(weight), "=")
	whole, frac, _ := strings.Cut(strings.TrimSpace(value), ".")
	if !strings.EqualFold(strings.TrimSpace(key), "q") || len(frac) > 3 || strings.Trim(frac, "0123456789") != "" {
		return 0
	}
	if whole == "1" && strings.Trim(frac, "0") == "" {
		return 1000
	}
	if whole != "0" {
		return 0
	}
	q, _ := strconv.Atoi(frac + "000"[len(frac):])
	return q
}

func newEncoder(w io.Writer, encoding string) io.WriteCloser {
	if encoding == "zstd" {
		// Avoid one group of background workers per concurrent download.
		encoder, err := zstd.NewWriter(w, zstd.WithEncoderConcurrency(1), zstd.WithEncoderLevel(zstd.SpeedFastest))
		if err != nil {
			panic(err) // Only invalid constant options can fail.
		}
		return encoder
	}
	return gzip.NewWriter(w)
}
