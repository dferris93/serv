package handler

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"

	"serv/internal/logging"
	"serv/internal/security"
)

func ResolveOneTimeDownloadDirs(tree security.Tree, dirs []string) ([]string, error) {
	return resolveConfiguredDirs(tree, dirs, "one-time download")
}

func ResolveOneTimeUploadDirs(tree security.Tree, dirs []string) ([]string, error) {
	return resolveConfiguredDirs(tree, dirs, "one-time upload")
}

func ValidateOneTimeDirSeparation(downloadDirs []string, uploadDirs []string) error {
	for _, downloadDir := range downloadDirs {
		for _, uploadDir := range uploadDirs {
			if pathsOverlap(downloadDir, uploadDir) {
				return fmt.Errorf("one-time download directory %q overlaps one-time upload directory %q", downloadDir, uploadDir)
			}
		}
	}
	return nil
}

func pathsOverlap(left string, right string) bool {
	left = filepath.Clean(left)
	right = filepath.Clean(right)
	return pathWithinDir(left, right, true) || pathWithinDir(right, left, true)
}

func resolveConfiguredDirs(tree security.Tree, dirs []string, label string) ([]string, error) {
	if len(dirs) == 0 {
		return nil, nil
	}

	// Policy directories must be in the serving tree even in insecure mode.
	tree.AllowInsecure = false
	seen := make(map[string]struct{})
	out := make([]string, 0, len(dirs))
	for _, dir := range dirs {
		if strings.TrimSpace(dir) == "" {
			return nil, fmt.Errorf("%s directory is empty", label)
		}

		rel := dir
		if filepath.IsAbs(dir) {
			var err error
			rel, err = tree.RootRelative(dir)
			if err != nil {
				return nil, fmt.Errorf("%s directory %q: %w", label, dir, err)
			}
		}
		fullPath, resolved, err := tree.Resolve(rel)
		if err != nil {
			return nil, fmt.Errorf("%s directory %q: %w", label, dir, err)
		}
		info, err := tree.Root.Stat(resolved)
		if err != nil {
			return nil, err
		}
		if !info.IsDir() {
			return nil, fmt.Errorf("%s path %q is not a directory", label, dir)
		}

		if _, ok := seen[fullPath]; ok {
			continue
		}
		seen[fullPath] = struct{}{}
		out = append(out, fullPath)
	}

	return out, nil
}

func (h *Handler) isOneTimeUploadDir(fullPath string) bool {
	return h.pathInDirs(fullPath, h.OneTimeUploadDirs, true)
}

func (h *Handler) isOneTimeUploadPath(fullPath string) bool {
	return h.pathInDirs(fullPath, h.OneTimeUploadDirs, false)
}

func (h *Handler) pathInDirs(fullPath string, dirs []string, allowSame bool) bool {
	if len(dirs) == 0 {
		return false
	}

	fullAbs, err := filepath.Abs(fullPath)
	if err != nil {
		return false
	}
	fullAbs = filepath.Clean(fullAbs)
	for _, dir := range dirs {
		dirAbs, err := filepath.Abs(dir)
		if err != nil {
			continue
		}
		dirAbs = filepath.Clean(dirAbs)
		if pathWithinDir(dirAbs, fullAbs, allowSame) {
			return true
		}
	}

	return false
}

func pathWithinDir(dir string, path string, allowSame bool) bool {
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return false
	}
	if rel == "." {
		return allowSame
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (h *Handler) serveOneTimeDownload(rw *logging.ResponseWriter, r *http.Request, opened *openedPath, authed bool) {
	key := opened.fullPath
	if !h.claimTransfer(key) {
		h.logAndReturnError(rw, r, authed, "404 not found", http.StatusNotFound)
		return
	}
	defer h.releaseTransfer(key)
	// A concurrent request may have opened this inode before another request
	// consumed it. Validate it after acquiring the claim, before sending bytes.
	rel := filepath.FromSlash(opened.resolvedRel)
	dir, err := h.Root.OpenRoot(filepath.Dir(rel))
	if err != nil {
		h.logAndReturnError(rw, r, authed, "404 not found", http.StatusNotFound)
		return
	}
	defer dir.Close()
	name := filepath.Base(rel)
	pathInfo, err := dir.Lstat(name)
	if err != nil || !os.SameFile(opened.info, pathInfo) {
		h.logAndReturnError(rw, r, authed, "404 not found", http.StatusNotFound)
		return
	}

	delivery := &oneTimeResponse{ResponseWriter: rw, file: opened.file, expected: opened.info, dir: dir, parentPath: filepath.Dir(opened.fullPath), name: name}
	defer func() {
		if delivery.held != nil {
			delivery.held.close()
		}
	}()
	serveFileContent(delivery, r, opened)
	if delivery.err != nil {
		h.Logger.Printf("One-time download %q unavailable: %v", key, delivery.err)
	}
	h.logRequest(r, rw)
	if delivery.transferring && (delivery.err != nil || rw.WriteErr != nil || rw.Size != delivery.length) {
		// The headers are committed. Closing the stream tells the client that
		// it received an incomplete file, including with chunked responses.
		panic(http.ErrAbortHandler)
	}

	if delivery.acceptedHash == nil || rw.StatusCode != http.StatusOK || rw.WriteErr != nil || rw.Size != opened.info.Size() {
		return
	}
	if err := http.NewResponseController(rw.ResponseWriter).Flush(); err != nil {
		h.Logger.Printf("Retaining one-time download %q after flush error: %v", key, err)
		return
	}
	requestCtx := r.Context()
	if requestCtx.Err() != nil {
		return
	}
	// A client may close the connection as soon as it receives the final
	// byte. After confirming the flush, finish the local handoff inside this
	// handler even if the connection closes. Honor any caller-set deadline.
	commitCtx := context.WithoutCancel(requestCtx)
	if deadline, ok := requestCtx.Deadline(); ok {
		var cancel context.CancelFunc
		commitCtx, cancel = context.WithDeadline(commitCtx, deadline)
		defer cancel()
	}
	if err := h.consumeDownload(r.WithContext(commitCtx), delivery.held, name, opened, delivery.acceptedHash.Sum(nil)); err != nil {
		h.Logger.Printf("One-time download %q: %v", key, err)
	}
}

// ServeContent decides whether a conditional or range request needs a full
// response. Probe lease support only for responses eligible for deletion.
type oneTimeResponse struct {
	*logging.ResponseWriter
	file           *os.File
	expected       os.FileInfo
	dir            *os.Root
	parentPath     string
	held           *privateDir
	name           string
	transferring   bool
	rangeRequested bool
	length         int64
	acceptedHash   hash.Hash
	err            error
}

func (w *oneTimeResponse) WriteHeader(status int) {
	if status == http.StatusOK && w.rangeRequested {
		// ServeContent can ignore a range, for example on an empty file or
		// when overlapping ranges add up to more than the file size. The
		// request did not authorize consuming the entire one-time file.
		w.err = fmt.Errorf("requested byte range was not served")
		w.Header().Del("Content-Type")
		w.Header().Set("Content-Range", fmt.Sprintf("bytes */%d", w.expected.Size()))
		http.Error(w.ResponseWriter, w.err.Error(), http.StatusRequestedRangeNotSatisfiable)
		return
	}
	if status == http.StatusOK {
		// Other handlers and processes can open the same inode under different
		// names. Hold this nonblocking claim until the open file is closed.
		if w.err = claimFile(w.file); w.err == nil {
			info, err := w.dir.Lstat(w.name)
			if err != nil || !os.SameFile(info, w.expected) {
				w.err = os.ErrNotExist
			}
		}
		if w.err != nil {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Last-Modified")
			if errors.Is(w.err, syscall.EWOULDBLOCK) || errors.Is(w.err, os.ErrNotExist) {
				http.Error(w.ResponseWriter, "404 not found", http.StatusNotFound)
			} else {
				http.Error(w.ResponseWriter, "one-time file is unavailable", http.StatusServiceUnavailable)
			}
			return
		}
		var release func()
		release, w.err = guardRemoval(w.file)
		if w.err == nil {
			w.err = w.checkVersion()
			release()
		}
		if w.err == nil {
			w.err = checkDownloadRemoval(w.file, w.dir)
		}
		if w.err == nil {
			w.held, w.err = prepareDownloadHold(w.dir, w.parentPath)
		}
		if w.err != nil {
			w.Header().Del("Content-Encoding")
			w.Header().Del("Last-Modified")
			http.Error(w.ResponseWriter, "one-time file is busy or cannot be safely removed", http.StatusServiceUnavailable)
			return
		}
		w.transferring = true
		w.length = w.expected.Size()
		w.acceptedHash = sha256.New()
	} else if status == http.StatusPartialContent {
		// ServeContent supplies a length for both single and multipart ranges.
		w.length, w.err = strconv.ParseInt(w.Header().Get("Content-Length"), 10, 64)
		if w.err == nil {
			w.err = w.checkVersion()
		}
		if w.err != nil {
			w.Header().Del("Content-Range")
			w.Header().Del("Content-Encoding")
			w.Header().Del("Last-Modified")
			http.Error(w.ResponseWriter, "one-time file changed during download", http.StatusServiceUnavailable)
			return
		}
		w.transferring = true
	}
	w.ResponseWriter.WriteHeader(status)
}

// Reserve the holding directory and exercise no-replace rename on this
// filesystem before offering the client a full, consumable response.
func prepareDownloadHold(dir *os.Root, parentPath string) (*privateDir, error) {
	held, err := newPrivateDir(dir, parentPath, "hold")
	if err != nil {
		return nil, err
	}
	if err := held.Root.Mkdir("check", 0700); err != nil {
		held.close()
		return nil, err
	}
	probe := "check"
	if err = renameNoReplace(held.fd, probe, held.fd, "ready"); err == nil {
		probe = "ready"
	}
	if err = errors.Join(err, unix.Unlinkat(int(held.fd.Fd()), probe, unix.AT_REMOVEDIR)); err != nil {
		held.close()
		return nil, err
	}
	return held, nil
}

func (w *oneTimeResponse) Write(p []byte) (int, error) {
	// ServeContent has already read these bytes. Check their source before
	// passing them to the transport, without holding a lease over network I/O.
	if w.transferring && w.err == nil {
		w.err = w.checkVersion()
	}
	if w.err != nil {
		return 0, w.err
	}
	n, err := w.ResponseWriter.Write(p)
	if w.acceptedHash != nil {
		w.acceptedHash.Write(p[:n])
	}
	return n, err
}

func (w *oneTimeResponse) checkVersion() error {
	info, err := w.file.Stat()
	if err != nil {
		return err
	}
	if !sameVersion(w.expected, info) || !sameChangeTime(w.expected, info) {
		return fmt.Errorf("file changed during one-time download")
	}
	return nil
}

// A download can outlive the name of its parent directory. Pinning the handle
// prevents redirection, but consuming a file moved into an ordinary directory
// would still remove the publisher's data.
func (h *Handler) downloadParentMatches(dir *os.Root, opened *openedPath) bool {
	full, rel, _, err := h.resolveTransferPath(filepath.Dir(opened.resolvedRel))
	if err != nil || full != filepath.Dir(opened.fullPath) {
		return false
	}
	expected, err := dir.Stat(".")
	if err != nil {
		return false
	}
	current, err := h.LstatResolved(rel)
	return err == nil && os.SameFile(expected, current)
}

// The download may outlive the alias or credentials that authorized it.
// Check that route again before removing the file and retiring its recovery copy.
func (h *Handler) checkConsumptionPolicy(r *http.Request, opened *openedPath) error {
	full, rel, aliases, err := h.resolveTransferPath(opened.requestedRel)
	if err != nil || full != opened.fullPath {
		return fmt.Errorf("retained file because the requested route changed")
	}
	if err := h.checkReadACLs(r.Context(), opened.requestedRel, rel, aliases, opened.info); err != nil {
		return err
	}
	policy := security.RequestContext{Req: r, Tree: h.Tree, RelPath: opened.requestedRel, Username: h.Username, Password: h.Password}
	if security.CheckResolvedAuth(&policy, rel) != nil {
		return fmt.Errorf("retained file because download authorization changed")
	}
	return nil
}

func (h *Handler) consumeDownload(r *http.Request, held *privateDir, name string, opened *openedPath, deliveredDigest []byte) error {
	ctx := r.Context()
	dir := held.parent
	if !h.downloadParentMatches(dir, opened) {
		return fmt.Errorf("retained file because its parent directory moved")
	}
	release, err := guardRemoval(opened.file)
	if err != nil {
		return fmt.Errorf("retained file because exclusive access to its contents could not be verified: %w", err)
	}
	defer release()
	info, err := dir.Lstat(name)
	if err != nil {
		return err
	}
	if !sameVersion(opened.info, info) || !sameChangeTime(opened.info, info) {
		return fmt.Errorf("retained file changed during transfer")
	}
	// On filesystems with coarse timestamps a same-length rewrite can leave
	// the observed version unchanged. Compare the actual delivered bytes
	// while new writers are excluded, before moving the public entry.
	actual, err := guardedDigest(ctx, opened.file, opened.info)
	if err != nil {
		return err
	}
	if !bytes.Equal(actual, deliveredDigest) {
		return fmt.Errorf("retained file with content changed during delivery")
	}
	if err := h.checkConsumptionPolicy(r, opened); err != nil {
		return err
	}
	if !h.downloadParentMatches(dir, opened) || ctx.Err() != nil || !removalGuardIntact(opened.file) {
		return fmt.Errorf("retained file because removal conditions changed")
	}
	if err := held.hold(name); err != nil {
		return err
	}
	info, err = held.Root.Lstat(name)
	if err != nil || !sameVersion(opened.info, info) || !removalGuardIntact(opened.file) {
		return errors.Join(fmt.Errorf("retaining file because its identity or lease changed during removal"), err, restoreEntry(held, name))
	}
	if err := errors.Join(held.fd.Sync(), held.public.Sync()); err != nil {
		return errors.Join(err, restoreEntry(held, name))
	}
	if err := h.checkConsumptionPolicy(r, opened); err != nil {
		return errors.Join(err, restoreEntry(held, name))
	}
	if !h.downloadParentMatches(dir, opened) || ctx.Err() != nil || !removalGuardIntact(opened.file) {
		return errors.Join(fmt.Errorf("retaining file because removal conditions changed after the move"), ctx.Err(), restoreEntry(held, name))
	}
	if err := held.retireEntry(name, opened.info); err != nil {
		return fmt.Errorf("could not confirm retirement of %q: %w", held.entryPath(name), err)
	}
	return nil
}

// The caller holds a read lease. Stop promptly when a writer requests it.
func guardedDigest(ctx context.Context, file *os.File, info os.FileInfo) ([]byte, error) {
	digest := sha256.New()
	remaining := info.Size()
	src := io.NewSectionReader(file, 0, remaining)
	buf := make([]byte, min(remaining, 256<<10))
	for remaining > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if !removalGuardIntact(file) {
			return nil, errDestinationBusy
		}
		n, err := io.ReadFull(src, buf[:min(int64(len(buf)), remaining)])
		if err != nil {
			return nil, err
		}
		digest.Write(buf[:n])
		remaining -= int64(n)
	}
	if !fileVersionMatches(file, info) || !removalGuardIntact(file) {
		return nil, fmt.Errorf("file changed during content verification")
	}
	return digest.Sum(nil), ctx.Err()
}
