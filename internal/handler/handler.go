package handler

import (
	"context"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"serv/internal/logging"
	"serv/internal/security"
)

type Handler struct {
	security.Tree
	uploadOrigin        http.CrossOriginProtection
	AllowDotFiles       bool
	Compress            bool
	AllowedHosts        security.HostChecker
	AllowedIPs          security.IPChecker
	Sensitive           []security.SensitiveFile
	Username            string
	Password            string
	PasswordHash        string
	Users               *security.Users
	LinkKey             *security.LinkKey
	Headers             map[string]string
	Redirects           map[string]string
	FilterGlobs         []string
	RequestChecks       []security.RequestCheck
	EntryFilters        []security.EntryFilter
	UploadEnabled       bool
	Resume              bool
	UploadMaxBytes      int64
	UploadOverwrite     bool
	OneTimeDownloadDirs []string
	OneTimeUploadDirs   []string
	TrustProxyHeaders   bool
	Logger              *log.Logger

	authFailures   security.AuthFailures
	uploadProgress sync.Map // uploadProgressKey to *receivedBytes, only while the POST is active
	sessions       uploadSessions
	duplicates     duplicateIndex
	protectLogOnce sync.Once
	transferMu     sync.Mutex
	transferActive map[string]struct{}
}

func (h *Handler) claimTransfer(key string) bool {
	h.transferMu.Lock()
	defer h.transferMu.Unlock()
	if _, ok := h.transferActive[key]; ok {
		return false
	}
	if h.transferActive == nil {
		h.transferActive = make(map[string]struct{})
	}
	h.transferActive[key] = struct{}{}
	return true
}

func (h *Handler) releaseTransfer(key string) {
	h.transferMu.Lock()
	defer h.transferMu.Unlock()
	delete(h.transferActive, key)
}

// Protect the open log inode even if the log was rotated after opening or
// stdout was redirected into the served tree.
func (h *Handler) protectLogFile() {
	if h.Logger == nil {
		return
	}
	f := logging.LogFile(h.Logger.Writer())
	if f == nil {
		return
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return
	}
	for _, protected := range h.Sensitive {
		if os.SameFile(protected.Info, info) {
			return
		}
	}
	h.Sensitive = append(slices.Clip(h.Sensitive), security.SensitiveFile{Info: info})
}

func (h *Handler) authContext(r *http.Request, rel string) security.RequestContext {
	return security.RequestContext{Req: r, Tree: h.Tree, RelPath: rel,
		Username: h.Username, Password: h.Password, PasswordHash: h.PasswordHash, Users: h.Users}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	policy := &responsePolicy{
		ResponseWriter: w,
		signed:         h.LinkKey != nil,
		quicHead:       r.ProtoMajor == 3 && r.Method == http.MethodHead,
		private: r.Header.Get("Authorization") != "" || h.AllowedIPs.Enabled() ||
			(r.TLS != nil && len(r.TLS.VerifiedChains) > 0) ||
			(r.Method != http.MethodGet && r.Method != http.MethodHead),
	}
	rw := logging.NewResponseWriter(policy)
	if security.RequestPathTooLong(r.URL.Path) {
		h.logAndReturnError(rw, r, true, "414 URI too long", http.StatusRequestURITooLong)
		return
	}
	var uploadForm bool
	if h.LinkKey != nil {
		// The signature already authenticates the public Host, including
		// the non-default port, even behind a TLS-terminating proxy.
		policy.private = true
		purpose := h.linkPurpose(r)
		if purpose == "" {
			h.logAndReturnError(rw, r, true, "403 invalid or expired link", http.StatusForbidden)
			return
		}
		uploadForm = purpose == security.UploadLink && r.Method == http.MethodGet
		policy.attachment = purpose == security.DownloadLink
	} else if !h.AllowedHosts.Allowed(r) {
		h.logAndReturnError(rw, r, true, "421 misdirected request", http.StatusMisdirectedRequest)
		return
	}

	if r.Method == http.MethodPost && h.uploadOrigin.Check(r) != nil {
		h.logAndReturnError(rw, r, true, "cross-origin upload forbidden", http.StatusForbidden)
		return
	}

	r = security.WithAuthCache(r)
	h.protectLogOnce.Do(h.protectLogFile)
	ctx := h.authContext(r, "")
	ctx.AuthFailures = &h.authFailures
	ctx.AllowDotFiles = h.AllowDotFiles
	ctx.AllowedIPs = h.AllowedIPs
	ctx.Sensitive = h.Sensitive
	ctx.FilterGlobs = h.FilterGlobs
	checks := h.RequestChecks
	if len(checks) == 0 {
		checks = security.DefaultRequestChecks()
	}
	if result := security.RunRequestChecks(checks, &ctx); result != nil {
		writeCheckError(rw, result)
		h.logRequest(r, rw)
		return
	}
	if (r.Method == http.MethodPost || uploadForm) && (len(h.OneTimeUploadDirs) != 0 || len(h.OneTimeDownloadDirs) != 0) {
		if _, _, _, err := h.resolveTransferPath(ctx.RelPath); err != nil {
			h.logAndReturnError(rw, r, ctx.Authed, "404 not found", http.StatusNotFound)
			return
		}
	}

	if url, ok := h.Redirects[r.URL.Path]; ok {
		if h.LinkKey != nil {
			h.logAndReturnError(rw, r, ctx.Authed, "404 not found", http.StatusNotFound)
			return
		}
		http.Redirect(rw, r, url, http.StatusFound)
		h.logRequest(r, rw)
		return
	}

	if !methodAllowed(r.Method) {
		rw.Header().Set("Allow", "GET, HEAD, POST")
		h.logAndReturnError(rw, r, ctx.Authed, "405 method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if r.Method == http.MethodPost || uploadForm {
		if uploadForm {
			policy.configurePage(h.Headers)
		}
		h.handleUpload(rw, r, &ctx)
		h.logRequest(r, rw)
		return
	}

	if r.Method == http.MethodHead && r.Header.Get(progressIDHeader) != "" {
		h.serveUploadProgress(rw, r)
		h.logRequest(r, rw)
		return
	}

	opened, err := h.openAuthorizedPath(r.Context(), ctx.RelPath)
	if err != nil {
		h.logAndReturnError(rw, r, ctx.Authed, "404 not found", http.StatusNotFound)
		return
	}
	defer opened.file.Close()

	if requestNeedsDirectory(r.URL.Path) && !opened.info.IsDir() {
		h.logAndReturnError(rw, r, ctx.Authed, "404 not found", http.StatusNotFound)
		return
	}
	if !h.checkOpenedAuth(rw, r, ctx.RelPath, opened.resolvedRel) {
		return
	}

	if opened.info.IsDir() {
		if h.LinkKey != nil {
			h.logAndReturnError(rw, r, ctx.Authed, "404 not found", http.StatusNotFound)
			return
		}
		if h.isOneTimeUploadDir(opened.fullPath) || h.pathInDirs(opened.fullPath, h.OneTimeDownloadDirs, true) {
			policy.private = true
		}
		if !strings.HasSuffix(r.URL.Path, "/") {
			h.serveDir(rw, r, opened, ctx.RelPath, ctx.Authed)
			return
		}
		if !h.isOneTimeUploadDir(opened.fullPath) {
			indexRel := filepath.ToSlash(filepath.Join(ctx.RelPath, "index.html"))
			index, err := h.openAuthorizedPath(r.Context(), indexRel)
			if err == nil {
				defer index.file.Close()
				if !index.info.IsDir() && !h.isOneTimeUploadPath(index.fullPath) {
					if h.checkOpenedAuth(rw, r, indexRel, index.resolvedRel) {
						policy.configured = h.Headers
						h.serveOpenedFile(rw, r, index, ctx.Authed, policy)
					}
					return
				}
			}
		}
		policy.configurePage(h.Headers)
		h.serveDir(rw, r, opened, ctx.RelPath, ctx.Authed)
		return
	}
	policy.configured = h.Headers
	h.serveOpenedFile(rw, r, opened, ctx.Authed, policy)
}

func (h *Handler) checkOpenedAuth(rw *logging.ResponseWriter, r *http.Request, relPath, resolvedRel string) bool {
	ctx := h.authContext(r, relPath)
	ctx.AuthFailures = &h.authFailures
	result := security.CheckResolvedAuth(&ctx, resolvedRel)
	if result != nil {
		writeCheckError(rw, result)
		h.logRequest(r, rw)
		return false
	}
	return true
}

func (h *Handler) serveOpenedFile(rw *logging.ResponseWriter, r *http.Request, opened *openedPath, authed bool, policy *responsePolicy) {
	if h.isOneTimeUploadPath(opened.fullPath) {
		h.logAndReturnError(rw, r, authed, "404 not found", http.StatusNotFound)
		return
	}
	for key, value := range h.Headers {
		switch http.CanonicalHeaderKey(key) {
		case "Content-Type", "Content-Encoding":
			rw.Header().Set(key, value)
		}
	}
	once := h.pathInDirs(opened.fullPath, h.OneTimeDownloadDirs, false)
	if h.Compress && rw.Header().Get("Content-Encoding") == "" {
		if !policy.negotiateEncoding(r, opened, once) {
			h.logAndReturnError(rw, r, authed, "406 no acceptable content encoding", http.StatusNotAcceptable)
			return
		}
	}
	if once {
		rw.Header().Set("Cache-Control", "no-store")
		if r.Method == http.MethodGet {
			if speculativeDownload(r) {
				h.logAndReturnError(rw, r, authed, "403 forbidden", http.StatusForbidden)
				return
			}
			h.serveOneTimeDownload(rw, r, opened, authed)
			return
		}
	}
	if opened.info.Size() > maxSnapshotBytes && r.Method == http.MethodGet {
		delivery := &streamingResponse{ResponseWriter: rw, file: opened}
		if policy.encoding != "" {
			delivery.encoder = newEncoder(rw, policy.encoding)
		}
		serveFileContent(delivery, r, opened, "")
		if delivery.committed && (delivery.changed || delivery.written != delivery.expected ||
			(delivery.encoder != nil && delivery.encoder.Close() != nil)) {
			h.logRequest(r, rw)
			panic(http.ErrAbortHandler)
		}
	} else {
		serveFileContent(rw, r, opened, policy.encoding)
	}
	h.logRequest(r, rw)
}

func speculativeDownload(r *http.Request) bool {
	for _, header := range []string{"Sec-Purpose", "Purpose", "X-Moz"} {
		for _, value := range r.Header.Values(header) {
			for _, purpose := range strings.FieldsFunc(value, func(c rune) bool { return c == ';' || c == ',' }) {
				switch strings.ToLower(strings.TrimSpace(purpose)) {
				case "prefetch", "prerender":
					return true
				}
			}
		}
	}
	site, mode := r.Header.Get("Sec-Fetch-Site"), r.Header.Get("Sec-Fetch-Mode")
	if (site == "cross-site" || site == "same-site") && mode != "" {
		dest := r.Header.Get("Sec-Fetch-Dest")
		return mode != "navigate" || (dest != "" && dest != "document")
	}
	return false
}

func methodAllowed(method string) bool {
	return method == http.MethodGet || method == http.MethodHead || method == http.MethodPost
}

func requestNeedsDirectory(path string) bool {
	return strings.HasSuffix(path, "/") || strings.HasSuffix(path, "/.") || strings.HasSuffix(path, "/..")
}

type openedPath struct {
	file         *os.File
	info         os.FileInfo
	fullPath     string
	requestedRel string
	resolvedRel  string
}

func (h *Handler) openAuthorizedPath(ctx context.Context, relPath string) (*openedPath, error) {
	fullPath, resolvedRel, aliases, err := h.resolveTransferPath(relPath)
	if err != nil {
		return nil, err
	}
	expected, err := h.LstatResolved(resolvedRel)
	if err != nil {
		return nil, err
	}
	if !expected.Mode().IsRegular() && !expected.IsDir() {
		return nil, fmt.Errorf("path is not a regular file or directory")
	}
	file, err := h.OpenResolved(resolvedRel)
	if err != nil {
		return nil, err
	}

	closeOnError := true
	defer func() {
		if closeOnError {
			_ = file.Close()
		}
	}()

	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(expected, info) || expected.Mode().Type() != info.Mode().Type() {
		return nil, fmt.Errorf("path changed before opening")
	}
	if info.Mode().IsRegular() {
		if stat := info.Sys().(*syscall.Stat_t); stat.Nlink > 1 && (!h.AllowInsecure ||
			h.isOneTimeUploadDir(fullPath) || h.pathInDirs(fullPath, h.OneTimeDownloadDirs, true)) {
			return nil, fmt.Errorf("hardlink detected")
		}
	}
	// Check the actual descriptor before using it. In insecure mode its inode
	// and link count select the permitted same-directory hardlink inventory.
	if err := h.checkReadACLs(ctx, relPath, resolvedRel, aliases, info); err != nil {
		return nil, err
	}

	currentPath, _, currentAliases, err := h.resolveTransferPath(relPath)
	if err != nil || currentPath != fullPath || !slices.Equal(currentAliases, aliases) {
		return nil, fmt.Errorf("path changed during authorization")
	}
	pathInfo, err := h.StatResolved(resolvedRel)
	if err != nil {
		return nil, err
	}
	if !os.SameFile(info, pathInfo) || (info.Mode().IsRegular() &&
		(!sameVersion(info, pathInfo) || !sameChangeTime(info, pathInfo) ||
			info.Sys().(*syscall.Stat_t).Nlink != pathInfo.Sys().(*syscall.Stat_t).Nlink)) {
		return nil, fmt.Errorf("path changed during authorization")
	}

	closeOnError = false
	return &openedPath{file: file, info: info, fullPath: fullPath, requestedRel: relPath, resolvedRel: resolvedRel}, nil
}

func (h *Handler) resolveTransferPath(relPath string) (string, string, []string, error) {
	full, rel, aliases, err := h.ResolveLinks(relPath)
	if err != nil {
		return "", "", nil, err
	}
	// Once a path enters a transfer directory, its aliases must stay inside
	// that same directory. Otherwise the target would get a different policy.
	for _, dirs := range [][]string{h.OneTimeUploadDirs, h.OneTimeDownloadDirs} {
		for _, dir := range dirs {
			if dir == full {
				info, err := h.LstatResolved(rel)
				if err != nil || !info.IsDir() {
					return "", "", nil, fmt.Errorf("configured transfer directory is no longer a directory")
				}
				continue
			}
			if pathWithinDir(dir, full, true) {
				continue
			}
			if h.transferAlias(dir, full) || h.transferAlias(dir, filepath.Join(h.Root.Name(), relPath)) {
				return "", "", nil, fmt.Errorf("alias leaves transfer directory")
			}
			for _, alias := range aliases {
				if h.transferAlias(dir, filepath.Join(h.Root.Name(), alias)) {
					return "", "", nil, fmt.Errorf("alias leaves transfer directory")
				}
			}
		}
	}
	return full, rel, aliases, nil
}

// Recognize alternate filesystem spellings of a configured directory. When
// policy names disagree, reject the route before either downloading or writing.
func (h *Handler) transferAlias(dir, name string) bool {
	if pathWithinDir(dir, name, true) {
		return true
	}
	base := h.Root.Name()
	scope, err := filepath.Rel(base, dir)
	if err != nil || !filepath.IsLocal(scope) {
		return false
	}
	relative, err := filepath.Rel(base, name)
	if err != nil || !filepath.IsLocal(relative) || relative == "." {
		return false
	}
	// Compare the directory at the same depth. Its inode distinguishes an
	// alternate spelling from two legitimately case-distinct directories.
	depth := strings.Count(scope, string(filepath.Separator)) + 1
	parts := strings.SplitN(relative, string(filepath.Separator), depth+1)
	if len(parts) < depth {
		return false
	}
	candidate := strings.Join(parts[:depth], string(filepath.Separator))
	expected, err := h.Root.Stat(scope)
	if err != nil {
		return false
	}
	actual, err := h.Root.Stat(candidate)
	return err == nil && os.SameFile(expected, actual)
}

func (h *Handler) checkReadACLs(ctx context.Context, relPath, resolvedRel string, aliases []string, info os.FileInfo) error {
	reason := security.EvaluateResolvedPathACL(security.PathACLContext{
		TargetInfo:    info,
		Tree:          h.Tree,
		RelPath:       relPath,
		AllowDotFiles: h.AllowDotFiles,
		Sensitive:     h.Sensitive,
		FilterGlobs:   h.FilterGlobs,
		Spellings:     &security.SpellingChecks{Context: ctx},
	}, resolvedRel, aliases)
	if reason != security.PathACLAllowed {
		return fmt.Errorf("path is not allowed")
	}
	return nil
}

func (h *Handler) logAndReturnError(rw *logging.ResponseWriter, r *http.Request, ac bool, errorMsg string, errorCode int) {
	writeRequestError(rw, ac, errorMsg, errorCode)
	h.logRequest(r, rw)
}

func writeCheckError(rw *logging.ResponseWriter, result *security.CheckResult) {
	if result.RetryAfter > 0 {
		rw.Header().Set("Retry-After", strconv.Itoa(result.RetryAfter))
	}
	writeRequestError(rw, result.Auth, result.Public, result.Status)
}

func writeRequestError(rw *logging.ResponseWriter, ac bool, errorMsg string, errorCode int) {
	if !ac && errorCode == http.StatusUnauthorized {
		rw.Header().Set("WWW-Authenticate", `Basic realm="Enter username and password"`)
	}
	http.Error(rw, errorMsg, errorCode)
}

func (h *Handler) logRequest(r *http.Request, rw *logging.ResponseWriter) {
	// Omit the entire query even for malformed or denied links.
	if h.LinkKey != nil {
		safe := *r.URL
		safe.RawQuery, safe.ForceQuery = "", false
		r = r.WithContext(r.Context())
		r.URL = &safe
	}
	logging.LogRequestWithProxyHeaders(h.Logger, r, rw.Size, rw.StatusCode, h.TrustProxyHeaders)
}
