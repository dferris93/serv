package handler

import (
	"net/http"
	"strings"
	"time"

	"serv/internal/security"
)

// An upload URL can display a form but must never fall through to the read
// path, including for HEAD. A download URL cannot inspect upload progress.
func (h *Handler) linkPurpose(r *http.Request) security.LinkPurpose {
	purpose := h.LinkKey.Verify(r.Host, r.URL, time.Now())
	switch purpose {
	case security.DownloadLink:
		if (r.Method == http.MethodGet || r.Method == http.MethodHead) && r.Header.Get(progressIDHeader) == "" {
			return purpose
		}
	case security.UploadLink:
		if r.Method == http.MethodPost || (r.Method == http.MethodHead && r.Header.Get(progressIDHeader) != "") ||
			(r.Method == http.MethodGet && strings.Contains(r.Header.Get("Accept"), "text/html")) {
			return purpose
		}
	}
	return ""
}
