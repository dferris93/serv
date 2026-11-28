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
	"mime/quotedprintable"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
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
		writeRequestError(rw, result.Auth, result.Public, result.Status)
		return
	}
	if r.Header.Values("Content-Range") != nil {
		http.Error(rw, "partial uploads are not supported", http.StatusBadRequest)
		return
	}
	if !identityContentEncoding(r.Header.Values("Content-Encoding")) || !plainTransferEncoding(r.Header.Values("Content-Transfer-Encoding")) {
		http.Error(rw, errUploadEncoding.Error(), http.StatusUnsupportedMediaType)
		return
	}
	target.conditions, err = parseUploadConditions(r.Header)
	if err != nil || (target.conditions != nil && (target.FileName == "" || target.OneTimeUpload)) {
		http.Error(rw, "invalid precondition for this upload", http.StatusBadRequest)
		return
	}
	target.snapshotBytes = h.UploadMaxBytes
	if target.snapshotBytes <= 0 {
		target.snapshotBytes = 100 << 20
	}
	mediaType, err := uploadMediaType(r.Header.Values("Content-Type"))
	if err != nil {
		http.Error(rw, err.Error(), http.StatusBadRequest)
		return
	}
	rawFile := target.FileName != "" && mediaType != "multipart/form-data"
	if h.UploadMaxBytes > 0 {
		if r.ContentLength > h.UploadMaxBytes {
			if rawFile {
				h.writeSingleUploadResult(rw, uploadWriteFailure(target.FileName, &http.MaxBytesError{Limit: h.UploadMaxBytes}))
			} else {
				http.Error(rw, "413 request entity too large", http.StatusRequestEntityTooLarge)
			}
			return
		}
		r.Body = http.MaxBytesReader(rw, r.Body, h.UploadMaxBytes)
	}
	if target.FileName != "" {
		if _, err := sanitizeUploadFilename(target.FileName); err != nil {
			h.writeSingleUploadResult(rw, uploadFileResult{Name: target.FileName, Status: "error", Message: err.Error()})
			return
		}
	}
	// A filename in the URL is known before reading even the multipart headers.
	if target.FileName != "" && !target.OneTimeUpload && (target.conditions != nil || h.UploadOverwrite) {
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

	if rawFile {
		h.writeSingleUploadResult(rw, h.storeUploadedContent(r.Context(), &target, target.FileName, r.Body))
		return
	}
	h.handleMultipartUpload(rw, r, target)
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
	snapshotBytes int64
	// All parts of a multipart request share one duplicate-scan allowance.
	scan     scanBudget
	scanRoot os.FileInfo
}

var errSnapshotBudget = errors.New("existing files exceed the upload verification limit")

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
	if target.request != nil && security.CheckResolvedAuth(target.request, opened.resolvedRel) != nil {
		return nil, os.ErrPermission
	}
	if h.UploadOverwrite && version.info.Size() > target.snapshotBytes {
		return nil, errSnapshotBudget
	}
	// A successful overwrite requires two stable reads of the old inode, one
	// before receiving this file and another immediately before publication.
	if h.UploadOverwrite {
		target.snapshotBytes -= version.info.Size()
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

type formUpload struct {
	name       string
	spool      string
	info       os.FileInfo
	original   *destinationVersion
	versionErr error
}

type duplicateUploadName string

func (duplicateUploadName) Error() string { return "duplicate destination in upload" }

func (h *Handler) handleMultipartUpload(rw *logging.ResponseWriter, r *http.Request, target uploadTarget) {
	// Keep parser spools private even when TMPDIR is inside the served tree.
	// Stage the complete form before publishing any part of an oversized or
	// interrupted request.
	dir, err := newTempPrivateDir("form")
	if err != nil {
		http.Error(rw, "cannot stage upload", http.StatusInternalServerError)
		return
	}
	defer dir.close()
	staged := make(map[string]os.FileInfo)
	defer func() {
		for name, expected := range staged {
			current, err := dir.Root.Lstat(name)
			if err == nil && sameVersion(expected, current) && sameChangeTime(expected, current) {
				_ = dir.Root.Remove(name)
			}
		}
	}()
	var snapshot func(string) (*destinationVersion, error)
	if h.UploadOverwrite && !target.OneTimeUpload {
		dest, _, err := h.openUploadDir(&target)
		if err != nil {
			http.NotFound(rw, r)
			return
		}
		defer dest.Close()
		snapshot = func(name string) (*destinationVersion, error) {
			if target.FileName != "" {
				return target.original, nil
			}
			if _, err := sanitizeUploadFilename(name); err != nil {
				return nil, nil // Report this part through the usual per-file validation.
			}
			return h.snapshotUpload(r.Context(), dest, &target, name)
		}
	}
	files, err := readUploadForm(r, dir.Root, staged, !target.OneTimeUpload, snapshot)
	if err != nil {
		var maxErr *http.MaxBytesError
		var duplicate duplicateUploadName
		switch {
		case errors.As(err, &duplicate):
			h.writeSingleUploadResult(rw, uploadFileResult{Name: string(duplicate), Status: "error", Message: err.Error()})
		case errors.Is(err, errSnapshotBudget):
			h.writeSingleUploadResult(rw, uploadWriteFailure(target.FileName, err))
		case errors.Is(err, errUploadEncoding):
			http.Error(rw, err.Error(), http.StatusUnsupportedMediaType)
		case errors.As(err, &maxErr):
			http.Error(rw, "413 request entity too large", http.StatusRequestEntityTooLarge)
		default:
			http.Error(rw, "400 bad request", http.StatusBadRequest)
		}
		return
	}
	if len(files) == 0 || (target.FileName != "" && len(files) != 1) {
		message := "no files selected"
		if target.FileName != "" {
			message = "exactly one file is required for filename-in-URL uploads"
		}
		h.writeSingleUploadResult(rw, uploadFileResult{Name: target.FileName, Status: "error", Message: message})
		return
	}
	resp := uploadResponse{}
	status := http.StatusBadRequest
	for _, file := range files {
		if target.FileName == "" {
			target.original = file.original
		}
		name := file.name
		if target.FileName != "" {
			name = target.FileName
		}
		result := h.storeFormFile(r.Context(), &target, name, dir.Root, file)
		resp.Files = append(resp.Files, result)
		if result.Status == "uploaded" {
			resp.Uploaded++
		} else {
			resp.Failed++
			if status != http.StatusServiceUnavailable {
				status = uploadFailureStatus(result)
			}
		}
	}
	if resp.Failed == 0 {
		status = http.StatusCreated
	} else if resp.Uploaded > 0 {
		status = http.StatusMultiStatus
	}
	h.writeUploadResponse(rw, status, resp)
}

func readUploadForm(r *http.Request, dir *os.Root, staged map[string]os.FileInfo, distinctNames bool, snapshot func(string) (*destinationVersion, error)) ([]formUpload, error) {
	reader, err := r.MultipartReader()
	if err != nil {
		return nil, err
	}
	var files []formUpload
	seen := make(map[string]bool)
	for parts := 0; ; parts++ {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, err
		}
		if parts >= 1000 {
			return nil, fmt.Errorf("too many multipart fields")
		}
		if part.Header.Values("Content-Range") != nil {
			return nil, fmt.Errorf("partial multipart uploads are not supported")
		}
		if !identityContentEncoding(part.Header.Values("Content-Encoding")) {
			return nil, errUploadEncoding
		}
		var body io.Reader = part
		encoding := part.Header.Values("Content-Transfer-Encoding")
		if len(encoding) == 1 && strings.EqualFold(strings.TrimSpace(encoding[0]), "quoted-printable") {
			body = quotedprintable.NewReader(part)
		} else if !plainTransferEncoding(encoding) {
			return nil, errUploadEncoding
		}
		if _, err := uploadMediaType(part.Header.Values("Content-Type")); err != nil {
			return nil, err
		}
		// Parse the entire disposition before selecting or skipping a field.
		// FormName suppresses parse errors and Header.Get picks the first
		// of multiple values, which can silently discard part of a batch.
		dispositions := part.Header.Values("Content-Disposition")
		if len(dispositions) != 1 {
			return nil, fmt.Errorf("expected a single multipart disposition")
		}
		disposition, params, err := mime.ParseMediaType(dispositions[0])
		if err != nil || disposition != "form-data" || params["name"] == "" {
			return nil, fmt.Errorf("invalid multipart disposition")
		}
		field := params["name"]
		if field != "file" && field != "files" {
			continue
		}
		// Part.FileName strips path components. Validate the actual submitted
		// filename so a malformed name cannot silently select another file.
		if params["filename"] == "" {
			continue
		}
		file := formUpload{name: params["filename"]}
		if distinctNames {
			if seen[file.name] {
				return nil, duplicateUploadName(file.name)
			}
			seen[file.name] = true
		}
		if snapshot != nil {
			file.original, file.versionErr = snapshot(file.name)
			if errors.Is(file.versionErr, errSnapshotBudget) {
				return nil, file.versionErr
			}
		}
		spool := strconv.Itoa(parts)
		f, err := dir.OpenFile(spool, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			return nil, err
		}
		_, copyErr := io.Copy(f, body)
		file.info, err = f.Stat()
		if err == nil {
			staged[spool] = file.info
		}
		err = errors.Join(copyErr, err, f.Close())
		if err != nil {
			return nil, err
		}
		file.spool = spool
		files = append(files, file)
	}
	// Count any MIME epilogue against the configured request size as well.
	if _, err := io.Copy(io.Discard, r.Body); err != nil {
		return nil, err
	}
	return files, nil
}

var errUploadEncoding = errors.New("unsupported upload encoding")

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

func (h *Handler) storeFormFile(ctx context.Context, target *uploadTarget, name string, dir *os.Root, file formUpload) uploadFileResult {
	if file.versionErr != nil {
		return uploadWriteFailure(name, file.versionErr)
	}
	if _, err := sanitizeUploadFilename(name); err != nil {
		return uploadFileResult{Name: name, Status: "error", Message: err.Error()}
	}
	src, err := dir.OpenFile(file.spool, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return uploadFileResult{Name: name, Status: "error", Message: "failed to read uploaded file"}
	}
	defer src.Close()
	info, err := src.Stat()
	if err != nil || !sameVersion(file.info, info) || !sameChangeTime(file.info, info) {
		return uploadFileResult{Name: name, Status: "error", Message: "staged upload changed"}
	}
	return h.storeUploadedContent(ctx, target, name, src)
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
	h.writeUploadResponse(rw, status, resp)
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
	size, err := io.Copy(io.MultiWriter(temp, hasher), src)
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			return uploadFileResult{Name: originalName, Status: "error", Message: "request entity too large", HTTPStatus: http.StatusRequestEntityTooLarge}
		}
		return uploadFileResult{Name: originalName, Status: "error", Message: "failed to write file"}
	}

	hash := hex.EncodeToString(hasher.Sum(nil))
	scopeDir := h.oneTimeUploadScopeDir(target.TargetDir)
	scope, err := filepath.Rel(h.Root.Name(), scopeDir)
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	// The directory inode is shared by every serv instance using this drop.
	// Hold its claim through publication so a second instance sees the new digest.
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
	if err := claimFile(claim); err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: errScanBusy.Error(), HTTPStatus: http.StatusServiceUnavailable}
	}
	target.scanRoot, err = claim.Stat()
	if err != nil {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}
	target.scan.limit = max(target.scan.limit, coldScanBytes, size)
	visible := func(name string, info os.FileInfo) bool {
		rel := path.Join(filepath.ToSlash(scope), name)
		if rel == "." {
			rel = ""
		}
		// An upload into a write-only directory must not expose the presence
		// of protected content through the outcome of a duplicate check.
		if info.Mode().IsRegular() && info.Sys().(*syscall.Stat_t).Nlink != 1 {
			return false
		}
		full, resolved, aliases, err := h.resolveTransferPath(rel)
		if err != nil || !h.isOneTimeUploadDir(full) || h.checkReadACLs(ctx, rel, resolved, aliases) != nil {
			return false
		}
		current, err := h.LstatResolved(resolved)
		if err != nil || !os.SameFile(info, current) {
			return false
		}
		if target.request != nil {
			auth := *target.request
			auth.RelPath = rel
			if security.CheckResolvedAuth(&auth, resolved) != nil {
				// A nested .htaccess may grant the uploader access to the
				// destination under a parent with different credentials.
				return info.IsDir() && pathWithinDir(full, target.TargetDir, true)
			}
		}
		return true
	}
	if exists, err := h.duplicates.contains(ctx, drop, scope, size, temp, &target.scan, visible); err != nil {
		if errors.Is(err, errScanBusy) {
			return uploadFileResult{Name: originalName, Status: "error", Message: errScanBusy.Error(), HTTPStatus: http.StatusServiceUnavailable}
		}
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	} else if exists {
		return uploadFileResult{Name: originalName, Status: "error", Message: "upload failed"}
	}

	finalName := oneTimeUploadFilename(originalName, hash)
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

func oneTimeUploadFilename(name string, hash string) string {
	ext := path.Ext(name)
	base := strings.TrimSuffix(name, ext)
	if base == "" {
		base = name
		ext = ""
	}
	return base + "_" + hash + ext
}

var errUploadPublished = errors.New("file published but completion could not be confirmed")
var errDestinationBusy = errors.New("destination is busy or cannot be safely replaced")

func uploadWriteFailure(name string, err error) uploadFileResult {
	result := uploadFileResult{Name: name, Status: "error", Message: "failed to write file"}
	var maxErr *http.MaxBytesError
	switch {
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

func (h *Handler) writeUploadResponse(rw *logging.ResponseWriter, status int, resp uploadResponse) {
	for _, file := range resp.Files {
		if file.HTTPStatus == http.StatusServiceUnavailable {
			rw.Header().Set("Retry-After", "1")
			break
		}
	}
	rw.Header().Set("Content-Type", "application/json")
	rw.WriteHeader(status)
	_ = json.NewEncoder(rw).Encode(resp)
}
