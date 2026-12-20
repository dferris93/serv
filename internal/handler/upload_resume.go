package handler

import (
	"crypto/sha256"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"serv/internal/logging"
	"serv/internal/security"
)

const (
	offsetHeader         = "Serv-Upload-Offset"
	sessionLimit         = 64
	uploaderSessionLimit = 8
	minUploaderMiB       = 256
	sessionIdle          = 15 * time.Minute
)

// A zero file limit leaves ordinary POSTs unlimited. Resumption still needs
// a finite reservation, even for a single file.
func (h *Handler) resumeMaxBytes() int64 {
	if !h.Resume {
		return 0
	}
	if h.UploadMaxBytes == 0 {
		return 1 << 30
	}
	return h.UploadMaxBytes
}

type uploadOwner struct {
	user         string
	link, client [sha256.Size]byte
	peer         netip.Addr
}

// Use only identities authenticated by the destination checks, the signed
// listener or TLS. A progress key alone can contain arbitrary client input.
func (h *Handler) uploadOwner(ctx *security.RequestContext, key uploadProgressKey) uploadOwner {
	switch {
	case ctx.BasicAuthenticated:
		name, _, _ := ctx.Req.BasicAuth()
		return uploadOwner{user: strings.Clone(name)} // Don't retain the password in the same backing string.
	case h.LinkKey != nil:
		return uploadOwner{link: key.link}
	case key.client != [sha256.Size]byte{}:
		return uploadOwner{client: key.client}
	default:
		return uploadOwner{peer: security.SocketPeer(ctx.Req.RemoteAddr)}
	}
}

type uploadChunk struct {
	start, end, total int64 // end is exclusive
}

func parseUploadChunk(r *http.Request) (uploadChunk, bool) {
	values := r.Header.Values("Content-Range")
	if len(values) != 1 {
		return uploadChunk{}, false
	}
	spec, ok := strings.CutPrefix(values[0], "bytes ")
	first, rest, _ := strings.Cut(spec, "-")
	last, size, _ := strings.Cut(rest, "/")
	start, a := strconv.ParseUint(first, 10, 63)
	stop, b := strconv.ParseUint(last, 10, 63)
	total, c := strconv.ParseUint(size, 10, 63)
	if !ok || a != nil || b != nil || c != nil || start > stop || stop >= total {
		return uploadChunk{}, false
	}
	chunk := uploadChunk{int64(start), int64(stop + 1), int64(total)}
	return chunk, r.ContentLength < 0 || r.ContentLength == chunk.end-chunk.start
}

// uploadProgress serializes POSTs for a key. The mutex protects session lookup,
// expiry and the last acknowledged offset, never body I/O or publication.
type uploadSessions struct {
	mu      sync.Mutex
	entries map[uploadProgressKey]*uploadSession
}

type uploadSession struct {
	owner         uploadOwner
	file          *os.File
	parent        *os.Root // Pin the destination directory against inode reuse.
	offset, total int64
	dir           string
	dirInfo       os.FileInfo
	drop          bool
	original      *destinationVersion
	conditions    *uploadConditions
	timer         *time.Timer
}

func (entry *uploadSession) close() {
	if entry.file != nil {
		entry.file.Close()
	}
	if entry.parent != nil {
		entry.parent.Close()
	}
}

func (s *uploadSessions) offset(key uploadProgressKey) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		return 0, false
	}
	return entry.offset, true
}

func sameConditions(a, b *uploadConditions) bool {
	if a == nil || b == nil {
		return a == b
	}
	return slices.Equal(a.match, b.match) && slices.Equal(a.none, b.none) && a.unmodified.Equal(b.unmodified)
}

// Round each declared total up to MiB. Summing all 64 reservations then
// fits in int64 even with the largest supported file limit.
func reservationMiB(total int64) int64 {
	return 1 + (total-1)/(1<<20)
}

// Under s.mu the bounded session table is the sole accounting record.
// Completion, abort and expiry all release their reservations on deletion.
func (s *uploadSessions) hasCapacity(owner uploadOwner, total, budgetMiB int64) bool {
	if len(s.entries) >= sessionLimit {
		return false
	}
	count := 1
	all := reservationMiB(total)
	own := all
	for _, entry := range s.entries {
		size := reservationMiB(entry.total)
		all += size
		if entry.owner == owner {
			own += size
			count++
		}
	}
	return count <= uploaderSessionLimit && own <= budgetMiB && all <= budgetMiB*(sessionLimit/uploaderSessionLimit)
}

func (s *uploadSessions) acquire(key uploadProgressKey, chunk uploadChunk, target *uploadTarget, owner uploadOwner, budgetMiB int64) (*uploadSession, int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry := s.entries[key]
	if entry != nil {
		if entry.offset != chunk.start || entry.total != chunk.total ||
			entry.dir != target.TargetDir || !os.SameFile(entry.dirInfo, target.dirInfo) ||
			entry.drop != target.OneTimeUpload || !sameConditions(entry.conditions, target.conditions) {
			return nil, http.StatusConflict
		}
		entry.timer.Stop()
		entry.timer = nil
		return entry, 0
	}
	if chunk.start != 0 {
		return nil, http.StatusConflict
	}
	if !s.hasCapacity(owner, chunk.total, budgetMiB) {
		return nil, http.StatusServiceUnavailable
	}
	if s.entries == nil {
		s.entries = make(map[uploadProgressKey]*uploadSession)
	}
	entry = &uploadSession{owner: owner, total: chunk.total, dir: target.TargetDir, dirInfo: target.dirInfo,
		drop: target.OneTimeUpload, original: target.original, conditions: target.conditions}
	s.entries[key] = entry
	return entry, 0
}

// An expired timer callback may be pending when a new POST arrives. Check
// timer identity before closing the anonymous spool, even for the same key.
func (s *uploadSessions) release(key uploadProgressKey, offset int64) {
	s.mu.Lock()
	entry := s.entries[key]
	if offset == 0 {
		delete(s.entries, key)
		s.mu.Unlock()
		entry.close()
		return
	}
	entry.offset = offset
	var timer *time.Timer
	timer = time.AfterFunc(sessionIdle, func() {
		s.mu.Lock()
		if entry.timer != timer {
			s.mu.Unlock()
			return
		}
		delete(s.entries, key)
		s.mu.Unlock()
		entry.close()
	})
	entry.timer = timer
	s.mu.Unlock()
}

func (h *Handler) receiveChunk(w *logging.ResponseWriter, r *http.Request, target *uploadTarget, key uploadProgressKey, chunk uploadChunk, received *receivedBytes) {
	owner := h.uploadOwner(target.request, key)
	budgetMiB := max(minUploaderMiB, reservationMiB(h.resumeMaxBytes()))
	entry, status := h.sessions.acquire(key, chunk, target, owner, budgetMiB)
	if status == http.StatusServiceUnavailable {
		h.writeSingleUploadResult(w, uploadFileResult{Name: target.FileName, Status: "error",
			Message: "resumable upload capacity reached", HTTPStatus: status})
		return
	}
	if status != 0 {
		http.Error(w, http.StatusText(status), status)
		return
	}
	var keep int64
	defer func() { h.sessions.release(key, keep) }()
	if entry.file == nil {
		parent, _, err := h.openUploadDir(target)
		if err != nil {
			http.Error(w, "upload destination unavailable", http.StatusConflict)
			return
		}
		entry.parent = parent
		file, err := newUploadSpool()
		if err != nil {
			http.Error(w, "cannot stage upload", http.StatusServiceUnavailable)
			return
		}
		entry.file = file
	}
	received.Store(chunk.start)
	size := chunk.end - chunk.start
	body := http.MaxBytesReader(w, r.Body, size)
	n, err := io.Copy(io.NewOffsetWriter(entry.file, chunk.start), io.TeeReader(body, received))
	if err != nil || n != size {
		// No bytes of an incomplete chunk count toward the next offset.
		if entry.file.Truncate(chunk.start) == nil {
			keep = chunk.start
		}
		http.Error(w, "incomplete or oversized upload chunk", http.StatusBadRequest)
		return
	}
	if chunk.end < chunk.total {
		keep = chunk.end
		w.Header().Set(offsetHeader, strconv.FormatInt(keep, 10))
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Publish the entire file under the first request's destination snapshot
	// and the final request's live access checks. Never replay publication.
	target.original = entry.original
	target.assembledSize = chunk.total
	src := io.NewSectionReader(entry.file, 0, chunk.total)
	result := h.storeUploadedContent(r.Context(), target, target.FileName, src)
	if result.HTTPStatus == http.StatusServiceUnavailable {
		keep = chunk.start
	}
	h.writeSingleUploadResult(w, result)
}
