package handler

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strconv"
	"strings"
	"sync/atomic"
)

const progressIDHeader = "Serv-Upload-ID"

type uploadProgressKey struct {
	host, path         string
	id                 [16]byte
	auth, client, link [sha256.Size]byte
}

func progressKey(r *http.Request, id string) (uploadProgressKey, bool) {
	var token [16]byte
	if len(id) != hex.EncodedLen(len(token)) || len(r.Header.Values(progressIDHeader)) != 1 {
		return uploadProgressKey{}, false
	}
	_, err := hex.Decode(token[:], []byte(id))
	key := uploadProgressKey{host: r.Host, path: r.URL.Path, id: token, auth: sha256.Sum256([]byte(r.Header.Get("Authorization")))}
	if strings.HasPrefix(r.URL.RawQuery, "serv-link=") {
		key.link = sha256.Sum256([]byte(r.URL.RawQuery))
	}
	if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 {
		key.client = sha256.Sum256(r.TLS.VerifiedChains[0][0].Raw)
	}
	return key, err == nil
}

type receivedBytes struct{ atomic.Int64 }

func (c *receivedBytes) Write(p []byte) (int, error) {
	c.Add(int64(len(p)))
	return len(p), nil
}

// The uploader supplies a random token in a header so it stays out of URLs
// and access logs. A progress HEAD never opens or serves the destination.
func (h *Handler) serveUploadProgress(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	key, valid := progressKey(r, r.Header.Get(progressIDHeader))
	if valid {
		count, active := h.uploadProgress.Load(key)
		// Test for an in-flight POST first. Publication clears the saved
		// offset before clearing that marker, so a HEAD racing completion
		// cannot report the old offset as safe to retry.
		offset, partial := h.sessions.offset(key)
		if partial || active {
			received := offset
			if active {
				received = max(received, count.(*receivedBytes).Load())
				w.Header().Set("Serv-Upload-Active", "1")
			}
			if partial {
				w.Header().Set(offsetHeader, strconv.FormatInt(offset, 10))
			}
			w.Header().Set("Serv-Upload-Received", strconv.FormatInt(received, 10))
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}
