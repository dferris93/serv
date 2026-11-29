package handler

import (
	"encoding/hex"
	"net/http"
	"strconv"
	"sync/atomic"
)

const progressIDHeader = "Serv-Upload-ID"

type uploadProgressKey struct {
	host, path string
	id         [16]byte
}

func progressKey(r *http.Request, id string) (uploadProgressKey, bool) {
	var token [16]byte
	if len(id) != hex.EncodedLen(len(token)) || len(r.Header.Values(progressIDHeader)) != 1 {
		return uploadProgressKey{}, false
	}
	_, err := hex.Decode(token[:], []byte(id))
	return uploadProgressKey{host: r.Host, path: r.URL.Path, id: token}, err == nil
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
		if count, ok := h.uploadProgress.Load(key); ok {
			w.Header().Set("Serv-Upload-Received", strconv.FormatInt(count.(*receivedBytes).Load(), 10))
			w.WriteHeader(http.StatusNoContent)
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}
