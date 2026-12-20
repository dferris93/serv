package handler

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"

	"serv/internal/logging"
	"serv/internal/security"
)

type uploadFileResult struct {
	Name       string `json:"name"`
	Status     string `json:"status"`
	Message    string `json:"message,omitempty"`
	HTTPStatus int    `json:"-"`
}

type uploadResponse struct {
	Uploaded int                `json:"uploaded"`
	Failed   int                `json:"failed"`
	Files    []uploadFileResult `json:"files"`
}

func (h *Handler) handleUpload(rw *logging.ResponseWriter, r *http.Request, ctx *security.RequestContext) {
	target, err := h.resolveUploadTarget(ctx.RelPath)
	target.request = ctx
	if err != nil || (target.FileName != "" && requestNeedsDirectory(r.URL.Path)) {
		http.Error(rw, "404 not found", http.StatusNotFound)
		return
	}

	if !h.UploadEnabled && !target.OneTimeUpload {
		http.Error(rw, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Bind authorization to the actual destination selected for publication.
	rel, err := filepath.Rel(h.Root.Name(), filepath.Join(target.TargetDir, target.FileName))
	if err != nil {
		http.NotFound(rw, r)
		return
	}
	if result := security.CheckResolvedAuth(ctx, filepath.ToSlash(rel)); result != nil {
		writeCheckError(rw, result)
		return
	}
	// Later publication checks and comparisons with other drop entries are
	// internal policy probes, not new attempts to sign in.
	ctx.AuthFailures = nil
	if r.Method == http.MethodGet {
		if target.FileName == "" {
			http.NotFound(rw, r)
			return
		}
		h.serveLinkForm(rw, r, target)
		return
	}
	partial := r.Header.Values("Content-Range") != nil
	if partial && !h.Resume {
		http.Error(rw, "partial uploads are not supported", http.StatusBadRequest)
		return
	}
	if !identityContentEncoding(r.Header.Values("Content-Encoding")) || !plainTransferEncoding(r.Header.Values("Content-Transfer-Encoding")) {
		http.Error(rw, "unsupported upload encoding", http.StatusUnsupportedMediaType)
		return
	}
	mediaType, err := uploadMediaType(r.Header.Values("Content-Type"))
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	if strings.HasPrefix(mediaType, "multipart/") {
		http.Error(rw, "multipart uploads are not supported; POST raw file bytes to a filename URL", http.StatusUnsupportedMediaType)
		return
	}
	if target.FileName == "" {
		http.Error(rw, "upload URL must include a filename", http.StatusBadRequest)
		return
	}
	target.conditions, err = parseUploadConditions(r.Header)
	if err != nil || (target.conditions != nil && target.OneTimeUpload) {
		http.Error(rw, "invalid precondition for this upload", http.StatusBadRequest)
		return
	}
	if h.UploadMaxBytes > 0 {
		if r.ContentLength > h.UploadMaxBytes {
			h.writeSingleUploadResult(rw, uploadWriteFailure(target.FileName, &http.MaxBytesError{Limit: h.UploadMaxBytes}))
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, h.UploadMaxBytes)
	}
	if _, err := sanitizeUploadFilename(target.FileName); err != nil {
		h.writeSingleUploadResult(rw, uploadFileResult{Name: target.FileName, Status: "error", Message: err.Error()})
		return
	}
	var chunk uploadChunk
	if partial {
		var valid bool
		chunk, valid = parseUploadChunk(r)
		if !valid {
			http.Error(rw, "invalid upload range", http.StatusBadRequest)
			return
		}
		if limit := h.resumeMaxBytes(); chunk.total > limit {
			h.writeSingleUploadResult(rw, uploadWriteFailure(target.FileName, &http.MaxBytesError{Limit: limit}))
			return
		}
	}
	if chunk.start == 0 && !target.OneTimeUpload && (target.conditions != nil || h.UploadOverwrite) {
		dir, _, err := h.openUploadDir(&target)
		if err == nil {
			target.original, err = h.snapshotUpload(r.Context(), dir, &target, target.FileName)
			dir.Close()
		}
		if err != nil {
			h.writeSingleUploadResult(rw, uploadWriteFailure(target.FileName, err))
			return
		}
	}

	var src io.Reader = r.Body
	if id := r.Header.Get(progressIDHeader); partial || id != "" {
		key, valid := progressKey(r, id)
		if !valid {
			http.Error(rw, "invalid upload progress ID", http.StatusBadRequest)
			return
		}
		counter := new(receivedBytes)
		if _, active := h.uploadProgress.LoadOrStore(key, counter); active {
			http.Error(rw, "upload progress ID already in use", http.StatusConflict)
			return
		}
		defer h.uploadProgress.Delete(key)
		if partial {
			h.receiveChunk(rw, r, &target, key, chunk, counter)
			return
		}
		if _, exists := h.sessions.offset(key); exists {
			http.Error(rw, "upload ID already in use", http.StatusConflict)
			return
		}
		src = io.TeeReader(src, counter)
	}
	h.writeSingleUploadResult(rw, h.storeUploadedContent(r.Context(), &target, target.FileName, src))
}

type uploadTarget struct {
	TargetDir     string
	RelDir        string
	FileName      string
	OneTimeUpload bool
	dirInfo       os.FileInfo
	request       *security.RequestContext
	original      *destinationVersion
	conditions    *uploadConditions
	scanRoot      os.FileInfo
	assembledSize int64
}

var errUploadLength = errors.New("upload length differs from Content-Length")

func (target *uploadTarget) copyBody(dst io.Writer, src io.Reader) (int64, error) {
	size, err := io.Copy(dst, src)
	if err == nil && target.request != nil && target.request.Req != nil {
		expected := target.request.Req.ContentLength
		if target.assembledSize > 0 {
			expected = target.assembledSize
		}
		if expected >= 0 && size != expected {
			return size, errUploadLength
		}
	}
	return size, err
}

var errSnapshotBudget = errors.New("existing file exceeds the upload verification limit")

func (h *Handler) snapshotUpload(ctx context.Context, dir *os.Root, target *uploadTarget, name string) (*destinationVersion, error) {
	rel := path.Join(target.RelDir, name)
	if err := h.checkUploadACLs(ctx, rel); err != nil {
		return nil, err
	}
	version, err := inspectDestination(dir, name)
	if err != nil {
		return nil, err
	}
	if version.info == nil {
		return version, target.conditions.check(nil, "")
	}
	if !version.info.Mode().IsRegular() {
		return nil, fmt.Errorf("destination is not a regular file")
	}
	needsTag := target.conditions.needsTag() && version.info.Size() <= maxSnapshotBytes
	if !needsTag {
		if err := target.conditions.check(version.info, ""); err != nil {
			return nil, err
		}
	}
	if !h.UploadOverwrite && !needsTag {
		return version, nil
	}
	opened, err := h.openAuthorizedPath(ctx, rel)
	if err != nil {
		return nil, err
	}
	defer opened.file.Close()
	if !sameVersion(version.info, opened.info) || !sameChangeTime(version.info, opened.info) {
		return nil, target.destinationChanged()
	}
	if err := target.recheckAuth(opened.resolvedRel); err != nil {
		return nil, err
	}
	limit := h.UploadMaxBytes
	if limit <= 0 {
		limit = 100 << 20
	}
	if h.UploadOverwrite && version.info.Size() > limit {
		return nil, errSnapshotBudget
	}
	// A successful overwrite requires two stable reads of the old inode, one
	// before receiving this file and another immediately before publication.
	if h.UploadOverwrite {
		release, err := guardRemoval(opened.file)
		if err == nil {
			defer release()
			version.digest, err = guardedDigest(ctx, opened.file, version.info)
			if err != nil {
				return nil, err
			}
			if needsTag {
				err = target.conditions.check(version.info, fmt.Sprintf(`"%x"`, version.digest))
			}
			return version, err
		}
		if !needsTag {
			return nil, errors.Join(errDestinationBusy, err)
		}
	}
	// A failed precondition can still be reported on a file that cannot be
	// leased. This snapshot never authorizes a destructive operation.
	_, tag, err := readFileVersion(opened.file, version.info)
	if err != nil {
		return nil, err
	}
	if err := target.conditions.check(version.info, tag); err != nil {
		return nil, err
	}
	if h.UploadOverwrite {
		return nil, errDestinationBusy
	}
	return version, nil
}

func (h *Handler) resolveUploadTarget(relPath string) (uploadTarget, error) {
	if info, err := h.Stat(relPath); err == nil {
		if info.IsDir() {
			return h.withUploadPolicy(uploadTarget{
				RelDir: relPath,
			})
		}
		relDir := path.Dir(relPath)
		if relDir == "." {
			relDir = ""
		}
		return h.withUploadPolicy(uploadTarget{
			RelDir:   relDir,
			FileName: path.Base(relPath),
		})
	} else if !os.IsNotExist(err) {
		return uploadTarget{}, err
	}

	if relPath == "" {
		return uploadTarget{}, os.ErrNotExist
	}

	relDir := path.Dir(relPath)
	if relDir == "." {
		relDir = ""
	}
	parentInfo, err := h.Stat(relDir)
	if err != nil {
		return uploadTarget{}, err
	}
	if !parentInfo.IsDir() {
		return uploadTarget{}, os.ErrNotExist
	}

	return h.withUploadPolicy(uploadTarget{
		RelDir:   relDir,
		FileName: path.Base(relPath),
	})
}

func (h *Handler) withUploadPolicy(target uploadTarget) (uploadTarget, error) {
	canonical, rel, _, err := h.resolveTransferPath(target.RelDir)
	if err != nil {
		return uploadTarget{}, err
	}
	if !h.AllowInsecure && !filepath.IsLocal(rel) {
		return uploadTarget{}, os.ErrPermission
	}
	target.TargetDir = canonical
	target.dirInfo, err = h.LstatResolved(rel)
	if err != nil {
		return uploadTarget{}, err
	}
	target.OneTimeUpload = h.isOneTimeUploadDir(target.TargetDir)
	return target, nil
}

func uploadMediaType(values []string) (string, error) {
	if len(values) == 0 {
		return "", nil
	}
	if len(values) != 1 {
		return "", fmt.Errorf("expected a single upload content type")
	}
	mediaType, _, err := mime.ParseMediaType(values[0])
	if err != nil || !strings.Contains(mediaType, "/") {
		return "", fmt.Errorf("invalid upload content type")
	}
	return mediaType, nil
}

func identityContentEncoding(values []string) bool {
	for _, value := range values {
		for _, coding := range strings.Split(value, ",") {
			if !strings.EqualFold(strings.TrimSpace(coding), "identity") {
				return false
			}
		}
	}
	return true
}

func plainTransferEncoding(values []string) bool {
	if len(values) == 0 {
		return true
	}
	if len(values) == 1 {
		switch strings.ToLower(strings.TrimSpace(values[0])) {
		case "binary", "7bit", "8bit":
			return true
		}
	}
	return false
}

func (h *Handler) writeSingleUploadResult(rw *logging.ResponseWriter, result uploadFileResult) {
	resp := uploadResponse{Files: []uploadFileResult{result}}
	status := http.StatusCreated
	if result.Status == "uploaded" {
		resp.Uploaded = 1
	} else {
		resp.Failed = 1
		status = uploadFailureStatus(result)
	}
	if status == http.StatusServiceUnavailable {
		rw.Header().Set("Retry-After", "1")
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(resp)
}

func (h *Handler) storeUploadedContent(ctx context.Context, target *uploadTarget, name string, src io.Reader) uploadFileResult {
	relPath := name
	if target.RelDir != "" {
		relPath = path.Join(target.RelDir, name)
	}

	if err := h.checkUploadACLs(ctx, relPath); err != nil {
		return uploadFileResult{Name: name, Status: "error", Message: err.Error()}
	}

	if target.OneTimeUpload {
		return h.storeOneTimeUploadedContent(ctx, target, name, src)
	}

	dir, canonicalDir, err := h.openUploadDir(target)
	if err != nil {
		return uploadFileResult{Name: name, Status: "error", Message: "upload failed"}
	}
	defer dir.Close()
	key := filepath.Join(canonicalDir, name)
	if !h.claimTransfer(key) {
		return uploadFileResult{Name: name, Status: "error", Message: "upload failed"}
	}
	defer h.releaseTransfer(key)

	overwrite := h.UploadOverwrite && !target.OneTimeUpload
	if err := h.writeUploadedFile(ctx, dir, name, src, overwrite, target); err != nil {
		// Replacement can also be detected while copying the old access ACL or
		// opening the destination for the commit. Preserve conditional semantics
		// for these failures, unless publication itself is already uncertain.
		if target.conditions != nil && target.original != nil && !errors.Is(err, errUploadPublished) {
			if now, statErr := inspectDestination(dir, name); statErr == nil && !target.original.matches(now) {
				err = errPreconditionFailed
			}
		}
		return uploadWriteFailure(name, err)
	}

	return uploadFileResult{Name: name, Status: "uploaded"}
}

func (h *Handler) storeOneTimeUploadedContent(ctx context.Context, target *uploadTarget, originalName string, src io.Reader) uploadFileResult {
	temp, err := newUploadSpool()
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	defer temp.Close()
	hasher := sha256.New()
	size, err := target.copyBody(io.MultiWriter(temp, hasher), src)
	if err != nil {
		return uploadWriteFailure(originalName, err)
	}

	hash := hex.EncodeToString(hasher.Sum(nil))
	scopeDir := h.oneTimeUploadScopeDir(target.TargetDir)
	scope, err := filepath.Rel(h.Root.Name(), scopeDir)
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	// Pin and claim the outermost drop through publication, including when
	// another serv instance shares the directory.
	drop, err := h.Root.OpenRoot(scope)
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	defer drop.Close()
	claim, err := drop.Open(".")
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	defer claim.Close()
	if err := claimDrop(claim, h.LinkKey != nil); err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: errScanBusy.Error(), HTTPStatus: http.StatusServiceUnavailable}
	}
	target.scanRoot, err = claim.Stat()
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	if h.LinkKey != nil {
		// ServeHTTP verified the exact query and destination. The same link
		// and content always produce the same name, so no-clobber publication
		// rejects retries without inspecting another submitter's files.
		link := sha256.Sum256([]byte(target.request.Req.URL.RawQuery))
		return h.publishDrop(ctx, target, originalName, hex.EncodeToString(link[:16])+"_"+hash, temp)
	}
	budget := scanBudget{limit: max(coldScanBytes, size)}
	visible := func(name string, info os.FileInfo) (bool, error) {
		rel := path.Join(filepath.ToSlash(scope), name)
		if rel == "." {
			rel = ""
		}
		// An upload into a write-only directory must not expose the presence
		// of protected content through the outcome of a duplicate check.
		if info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return false, nil
		}
		full, resolved, aliases, err := h.resolveTransferPath(rel)
		if err != nil || !h.isOneTimeUploadDir(full) || h.checkReadACLs(ctx, rel, resolved, aliases, info) != nil {
			return false, nil
		}
		current, err := h.LstatResolved(resolved)
		if err != nil || !os.SameFile(info, current) {
			return false, nil
		}
		if target.request != nil {
			auth := *target.request
			auth.RelPath = rel
			if result := security.CheckResolvedAuth(&auth, resolved); result != nil {
				// A busy verifier cannot establish invisibility. Retry the
				// entire scan instead of silently missing a duplicate.
				if result.RetryAfter > 0 {
					return false, errScanBusy
				}
				// A nested .htaccess may grant the uploader access to the
				// destination under a parent with different credentials.
				return info.IsDir() && pathWithinDir(full, target.TargetDir, true), nil
			}
		}
		return true, nil
	}
	if exists, err := h.duplicates.contains(ctx, drop, scope, size, temp, &budget, visible); err != nil {
		if errors.Is(err, errScanBusy) {
			return uploadFileResult{Name: originalName, Status: "error", Message: errScanBusy.Error(), HTTPStatus: http.StatusServiceUnavailable}
		}
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	} else if exists {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}

	return h.publishDrop(ctx, target, originalName, hash, temp)
}

func (h *Handler) publishDrop(ctx context.Context, target *uploadTarget, originalName, suffix string, temp *os.File) uploadFileResult {
	finalName := oneTimeUploadFilename(originalName, suffix)
	finalRelPath := finalName
	if target.RelDir != "" {
		finalRelPath = path.Join(target.RelDir, finalName)
	}
	if err := h.checkUploadACLs(ctx, finalRelPath); err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: err.Error()}
	}

	dir, canonicalDir, err := h.openUploadDir(target)
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	defer dir.Close()
	key := filepath.Join(canonicalDir, finalName)
	if !h.claimTransfer(key) {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	defer h.releaseTransfer(key)

	if _, err := temp.Seek(0, io.SeekStart); err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}

	if err := h.writeUploadedFile(ctx, dir, finalName, temp, false, target); err != nil {
		return uploadWriteFailure(originalName, err)
	}

	return uploadFileResult{Name: finalName, Status: "uploaded"}
}

func (h *Handler) oneTimeUploadScopeDir(targetDir string) string {
	scope := targetDir
	for _, dir := range h.OneTimeUploadDirs {
		if pathWithinDir(dir, targetDir, true) && len(dir) < len(scope) {
			scope = dir
		}
	}
	return scope
}

func oneTimeUploadFilename(name string, suffix string) string {
	ext := path.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base = name
		ext = ""
	}
	return base + "_" + suffix + ext
}

var errUploadPublished = errors.New("file published but completion could not be confirmed")
var errDestinationBusy = errors.New("destination is busy or cannot be safely replaced")

func uploadWriteFailure(name string, err error) uploadFileResult {
	result := uploadFileResult{Name: name, Status: "error", Message: "failed to write file"}
	var maxErr *http.MaxBytesError
	switch {
	case errors.Is(err, errUploadLength):
		result.Message = errUploadLength.Error()
	case errors.Is(err, errSnapshotBudget):
		result.Message = errSnapshotBudget.Error()
		result.HTTPStatus = http.StatusRequestEntityTooLarge
	case errors.As(err, &maxErr):
		result.Message = "request entity too large"
		result.HTTPStatus = http.StatusRequestEntityTooLarge
	case errors.Is(err, errUploadPublished):
		result.Message = errUploadPublished.Error()
		result.HTTPStatus = http.StatusInternalServerError
	case errors.Is(err, errDestinationBusy):
		result.Message = errDestinationBusy.Error()
		result.HTTPStatus = http.StatusServiceUnavailable
	case errors.Is(err, security.ErrAuthBusy):
		result.Message = security.ErrAuthBusy.Error()
		result.HTTPStatus = http.StatusServiceUnavailable
	case errors.Is(err, errPreconditionFailed):
		result.Message = errPreconditionFailed.Error()
		result.HTTPStatus = http.StatusPreconditionFailed
	case errors.Is(err, os.ErrExist):
		result.Message = "upload failed"
	}
	return result
}

func uploadFailureStatus(result uploadFileResult) int {
	if result.HTTPStatus != 0 {
		return result.HTTPStatus
	}
	return http.StatusBadRequest
}

func (h *Handler) checkUploadACLs(ctx context.Context, relPath string) error {
	_, resolved, aliases, err := h.resolveTransferPath(relPath)
	if err != nil {
		return fmt.Errorf("path is not allowed")
	}
	reason := security.EvaluateResolvedPathACL(security.PathACLContext{
		Tree:          h.Tree,
		RelPath:       relPath,
		Name:          path.Base(relPath),
		AllowDotFiles: h.AllowDotFiles,
		Sensitive:     h.Sensitive,
		FilterGlobs:   h.FilterGlobs,
		Spellings:     &security.SpellingChecks{Context: ctx},
	}, resolved, aliases)
	switch reason {
	case security.PathACLHtaccess:
		return fmt.Errorf(".htaccess uploads are blocked")
	case security.PathACLFiltered:
		return fmt.Errorf("blocked by filter rules")
	case security.PathACLDotfile:
		return fmt.Errorf("dotfiles are disabled")
	case security.PathACLSensitive, security.PathACLHardlink:
		return fmt.Errorf("path is protected")
	case security.PathACLTemporary:
		return fmt.Errorf("reserved filename")
	case security.PathACLSpelling:
		return fmt.Errorf("cannot verify filename spelling")
	}

	if !h.IsRequestAuthorized(relPath, h.AllowDotFiles) {
		return fmt.Errorf("path is not allowed")
	}

	return nil
}

func sanitizeUploadFilename(name string) (string, error) {
	if strings.TrimSpace(name) == "" || name == "." || name == ".." {
		return "", fmt.Errorf("invalid filename")
	}
	if strings.ContainsAny(name, `/\`) || strings.ContainsRune(name, 0) {
		return "", fmt.Errorf("invalid filename")
	}
	return name, nil
}

func (h *Handler) openUploadDir(target *uploadTarget) (*os.Root, string, error) {
	canonical, rel, _, err := h.resolveTransferPath(target.RelDir)
	if err != nil {
		return nil, "", err
	}
	if canonical != target.TargetDir {
		return nil, "", fmt.Errorf("upload directory changed during authorization")
	}
	expected, err := h.LstatResolved(rel)
	if err != nil {
		return nil, "", err
	}
	if !expected.IsDir() || (target.dirInfo != nil && !os.SameFile(target.dirInfo, expected)) {
		return nil, "", fmt.Errorf("upload target is not a directory")
	}
	dir, err := h.OpenDir(rel)
	if err != nil {
		return nil, "", err
	}
	info, err := dir.Stat(".")
	if err != nil || !os.SameFile(info, expected) {
		dir.Close()
		return nil, "", fmt.Errorf("upload directory changed during authorization")
	}
	return dir, canonical, nil
}
