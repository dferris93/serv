package security

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"syscall"
)

type RequestContext struct {
	Req *http.Request
	Tree
	RelPath       string
	AllowDotFiles bool
	AllowedIPs    IPChecker
	Sensitive     []SensitiveFile
	FilterGlobs   []string
	Username      string
	Password      string
	PasswordHash  string
	Users         *Users
	Authed        bool
}

type CheckResult struct {
	Status int
	Public string
	Auth   bool
}

type RequestCheck func(*RequestContext) *CheckResult

type EntryContext struct {
	Tree
	RelPath       string
	Name          string
	AllowDotFiles bool
	Sensitive     []SensitiveFile
	FilterGlobs   []string
	Hardlinks     *HardlinkDirectory
	Spellings     *SpellingChecks
}

type EntryFilter func(*EntryContext) bool

func DefaultRequestChecks() []RequestCheck {
	return []RequestCheck{
		CheckAllowedIPs,
		CheckCleanPath,
		CheckPathACL,
		CheckAuth,
		CheckRequestAuthorized,
	}
}

func DefaultEntryFilters() []EntryFilter {
	return []EntryFilter{
		FilterPathACL,
		FilterRequestAuthorized,
	}
}

func RunRequestChecks(checks []RequestCheck, ctx *RequestContext) *CheckResult {
	for _, check := range checks {
		if check == nil {
			continue
		}
		if result := check(ctx); result != nil {
			return result
		}
	}
	return nil
}

func ApplyEntryFilters(filters []EntryFilter, ctx *EntryContext) bool {
	for _, filter := range filters {
		if filter == nil {
			continue
		}
		if !filter(ctx) {
			return false
		}
	}
	return true
}

func CheckAllowedIPs(ctx *RequestContext) *CheckResult {
	if ctx.Req == nil {
		return &CheckResult{Status: http.StatusInternalServerError, Public: "500 internal server error", Auth: true}
	}
	if ctx.AllowedIPs.Enabled() && !ctx.AllowedIPs.Allowed(ctx.Req.RemoteAddr) {
		return &CheckResult{Status: http.StatusForbidden, Public: "403 forbidden", Auth: false}
	}
	return nil
}

func CheckCleanPath(ctx *RequestContext) *CheckResult {
	if ctx.Req == nil {
		return &CheckResult{Status: http.StatusInternalServerError, Public: "500 internal server error", Auth: true}
	}
	relPath, err := CleanRequestPath(ctx.Req.URL.Path)
	if err != nil {
		return &CheckResult{Status: http.StatusForbidden, Public: "403 forbidden", Auth: true}
	}
	ctx.RelPath = relPath
	return nil
}

func CheckPathACL(ctx *RequestContext) *CheckResult {
	var spellings SpellingChecks
	if ctx.Req != nil {
		spellings.Context = ctx.Req.Context()
	}
	reason := EvaluatePathACL(PathACLContext{
		Tree:          ctx.Tree,
		RelPath:       ctx.RelPath,
		AllowDotFiles: ctx.AllowDotFiles,
		Sensitive:     ctx.Sensitive,
		FilterGlobs:   ctx.FilterGlobs,
		Spellings:     &spellings,
	})
	if reason != PathACLAllowed {
		return &CheckResult{Status: http.StatusNotFound, Public: "404 not found", Auth: true}
	}
	return nil
}

func CheckAuth(ctx *RequestContext) *CheckResult {
	return CheckResolvedAuth(ctx, "")
}

// Check every alias-side policy and the final target independently. Each
// inherits the server defaults when its own ancestor chain has no override.
func CheckResolvedAuth(ctx *RequestContext, openedRel string) *CheckResult {
	if ctx.Req == nil {
		return &CheckResult{Status: http.StatusInternalServerError, Public: "500 internal server error", Auth: true}
	}
	var scopes []string
	_, resolved, aliases, err := ctx.ResolveLinks(ctx.RelPath)
	if errors.Is(err, ErrOutsideRoot) {
		return &CheckResult{Status: http.StatusForbidden, Public: "403 forbidden", Auth: true}
	}
	if err != nil && !os.IsNotExist(err) && !errors.Is(err, syscall.ENOTDIR) {
		return &CheckResult{Status: http.StatusNotFound, Public: "404 not found", Auth: true}
	}
	for _, alias := range aliases {
		parent := filepath.Dir(alias)
		if !slices.Contains(scopes, parent) {
			scopes = append(scopes, parent)
		}
	}
	// For missing paths apply their requested inherited policy. Existing
	// external targets in insecure mode also require their own credentials.
	if err != nil {
		scopes = append(scopes, ctx.RelPath)
	} else {
		scopes = append(scopes, resolved)
	}
	if openedRel != "" && openedRel != resolved {
		scopes = append(scopes, openedRel)
	}
	for _, scope := range scopes {
		creds, found, err := ctx.LoadHtaccessCredentials(scope)
		if err != nil {
			return &CheckResult{Status: http.StatusNotFound, Public: "404 not found", Auth: true}
		}
		if !found {
			creds = HtaccessCredentials{Username: ctx.Username, Password: ctx.Password, PasswordHash: ctx.PasswordHash, Users: ctx.Users}
		}
		if !creds.matches(ctx.Req) {
			ctx.Authed = false
			return &CheckResult{Status: http.StatusUnauthorized, Public: "401 unauthorized", Auth: false}
		}
	}
	ctx.Authed = true
	return nil
}

func CheckRequestAuthorized(ctx *RequestContext) *CheckResult {
	if !ctx.IsRequestAuthorized(ctx.RelPath, ctx.AllowDotFiles) {
		return &CheckResult{Status: http.StatusForbidden, Public: "403 forbidden", Auth: ctx.Authed}
	}
	return nil
}

func FilterPathACL(ctx *EntryContext) bool {
	return EvaluatePathACL(PathACLContext{
		Tree:          ctx.Tree,
		RelPath:       ctx.RelPath,
		Name:          ctx.Name,
		AllowDotFiles: ctx.AllowDotFiles,
		Sensitive:     ctx.Sensitive,
		FilterGlobs:   ctx.FilterGlobs,
		Hardlinks:     ctx.Hardlinks,
		Spellings:     ctx.Spellings,
	}) == PathACLAllowed
}

func FilterRequestAuthorized(ctx *EntryContext) bool {
	return ctx.IsRequestAuthorized(ctx.RelPath, ctx.AllowDotFiles)
}
