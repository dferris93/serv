package security

import (
	"context"
	"errors"
	"io"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"unicode/utf8"
)

type PathACLReason string

const UploadTempPrefix = ".serv-upload-"

func IsUploadTempName(name string) bool {
	if len(name) < len(UploadTempPrefix) || name[0] != '.' {
		return false
	}
	if strings.HasPrefix(name, UploadTempPrefix) {
		return true
	}
	// A case-equivalent spelling can use more bytes than the ASCII prefix.
	// Leave the suffix untouched, including arbitrary Unix filename bytes.
	end := 0
	for range UploadTempPrefix {
		_, width := utf8.DecodeRuneInString(name[end:])
		if width == 0 {
			return false
		}
		end += width
	}
	return strings.EqualFold(name[:end], UploadTempPrefix)
}

const (
	PathACLAllowed   PathACLReason = ""
	PathACLHtaccess  PathACLReason = "htaccess"
	PathACLSensitive PathACLReason = "sensitive"
	PathACLFiltered  PathACLReason = "filtered"
	PathACLDotfile   PathACLReason = "dotfile"
	PathACLTemporary PathACLReason = "temporary"
	PathACLHardlink  PathACLReason = "ambiguous hardlink"
	PathACLSpelling  PathACLReason = "unverified filename"
)

// NeedsStoredSpelling identifies paths for which ordinary case folding of
// a protected ASCII name may disagree with the filesystem's lookup.
func NeedsStoredSpelling(name string) bool {
	for i := range len(name) {
		if name[i] >= utf8.RuneSelf {
			return true
		}
	}
	if strings.ContainsAny(name, "~ ") || strings.HasSuffix(name, ".") || strings.Contains(name, "./") {
		for part := range strings.SplitSeq(name, "/") {
			if part != "." && part != ".." && (strings.HasSuffix(part, ".") || strings.HasSuffix(part, " ")) {
				return true
			}
			base, ext, _ := strings.Cut(part, ".")
			tilde := strings.LastIndexByte(base, '~')
			if len(base) <= 8 && len(ext) <= 3 && tilde >= 0 && tilde+1 < len(base) &&
				strings.Trim(base[tilde+1:], "0123456789") == "" {
				return true // Filesystem-generated DOS short-name spelling.
			}
		}
	}
	return false
}

// MatchesPolicyEntry detects a file whose stored name is also accessible
// as .htaccess under its parent's filesystem comparison rules.
func MatchesPolicyEntry(name string, info os.FileInfo, lstat func(string) (os.FileInfo, error)) (bool, error) {
	policy, err := lstat(filepath.Join(filepath.Dir(name), ".htaccess"))
	if os.IsNotExist(err) {
		return false, nil
	}
	return os.SameFile(info, policy), err
}

type PathACLContext struct {
	Tree
	RelPath       string
	Name          string
	AllowDotFiles bool
	Sensitive     []SensitiveFile
	FilterGlobs   []string
	Hardlinks     *HardlinkDirectory
	TargetInfo    os.FileInfo // Actual target identity when the caller has already opened or inspected it.
	Spellings     *SpellingChecks
}

func (ctx PathACLContext) requestContext() context.Context {
	if ctx.Spellings != nil && ctx.Spellings.Context != nil {
		return ctx.Spellings.Context
	}
	return context.Background()
}

func EvaluatePathACL(ctx PathACLContext) PathACLReason {
	walk, _ := ctx.resolve(ctx.requestContext(), ctx.RelPath, nil, false)
	return EvaluateResolvedPathACL(ctx, walk.rel, walk.aliases)
}

func EvaluateResolvedPathACL(ctx PathACLContext, resolvedRel string, aliases []string) PathACLReason {
	if ctx.requestContext().Err() != nil {
		return PathACLSpelling
	}
	if ctx.IsSensitiveFile(ctx.TargetInfo, ctx.Sensitive) {
		return PathACLSensitive
	}
	withFilters := len(ctx.FilterGlobs) != 0
	if withFilters || NeedsStoredSpelling(ctx.RelPath) || NeedsStoredSpelling(resolvedRel) || slices.ContainsFunc(aliases, NeedsStoredSpelling) {
		checks := ctx.Spellings
		if checks == nil {
			checks = &SpellingChecks{}
		}
		// On filesystems with equivalent names, the spelling in the URL or
		// symlink may differ from the name against which the glob was written.
		// Resolve every existing component, including the parent of new uploads.
		verified, err := ctx.resolve(ctx.requestContext(), ctx.RelPath, checks, withFilters)
		if errors.Is(err, errPolicyAlias) {
			return PathACLHtaccess
		}
		if ctx.requestContext().Err() != nil || errors.Is(err, errUnverifiedSpelling) || (resolvedRel != "" &&
			(err != nil || verified.rel != resolvedRel || !slices.Equal(aliases, verified.aliases))) {
			if !withFilters {
				return PathACLSpelling
			}
			return PathACLFiltered
		}
	}
	if reason := evaluatePathName(ctx); reason != PathACLAllowed {
		return reason
	}
	requested := ctx.RelPath
	ctx.Name = ""
	for _, alias := range aliases {
		if alias == requested {
			continue
		}
		ctx.RelPath = alias
		if reason := evaluatePathName(ctx); reason != PathACLAllowed {
			return reason
		}
	}
	if resolvedRel != "" && resolvedRel != "." && resolvedRel != requested {
		ctx.RelPath = resolvedRel
		if reason := evaluatePathName(ctx); reason != PathACLAllowed {
			return reason
		}
	}
	if ctx.AllowInsecure && resolvedRel != "" && resolvedRel != "." {
		return ctx.checkHardlinkAliases(resolvedRel)
	}
	return PathACLAllowed
}

// A directory listing shares one bounded hardlink inventory across entries.
// Cross-directory hardlinks may have a different auth or one-time policy.
type HardlinkDirectory struct {
	Dir     string
	loaded  bool
	names   map[[2]uint64][]string
	reasons map[[2]uint64]PathACLReason
}

func (ctx PathACLContext) checkHardlinkAliases(rel string) PathACLReason {
	info := ctx.TargetInfo
	if info == nil {
		var err error
		info, err = ctx.StatResolved(rel)
		if err != nil {
			return PathACLAllowed
		}
	}
	if !info.Mode().IsRegular() {
		return PathACLAllowed
	}
	stat := info.Sys().(*syscall.Stat_t)
	if stat.Nlink <= 1 {
		return PathACLAllowed
	}
	parent := path.Dir(rel)
	index := ctx.Hardlinks
	if index == nil {
		index = &HardlinkDirectory{Dir: parent}
	} else if index.Dir != parent {
		// A listing must not scan another directory for each symlink entry.
		return PathACLHardlink
	}
	if !index.loaded {
		index.load(ctx.Tree)
	}
	key := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
	names := index.names[key]
	if uint64(len(names)) != uint64(stat.Nlink) {
		return PathACLHardlink
	}
	if reason, ok := index.reasons[key]; ok {
		return reason
	}
	// Sensitive inodes were already checked. Check each sibling's name too.
	ctx.Sensitive = nil
	ctx.Name = ""
	reason := PathACLAllowed
	if slices.ContainsFunc(names, NeedsStoredSpelling) {
		// The requested hardlink may have an ordinary ASCII name even if
		// one of its siblings is the filesystem's effective policy entry.
		matches, err := MatchesPolicyEntry(rel, info, ctx.LstatResolved)
		if err != nil {
			reason = PathACLHardlink
		} else if matches {
			reason = PathACLHtaccess
		}
	}
	if reason == PathACLAllowed {
		for _, name := range names {
			ctx.RelPath = path.Join(parent, name)
			if reason = evaluatePathName(ctx); reason != PathACLAllowed {
				break
			}
		}
	}
	index.reasons[key] = reason
	return reason
}

func (index *HardlinkDirectory) load(tree Tree) {
	index.loaded = true
	dir, err := tree.OpenDir(index.Dir)
	if err != nil {
		return
	}
	defer dir.Close()
	f, err := dir.Open(".")
	if err != nil {
		return
	}
	defer f.Close()
	const maxEntries = 4096
	names, err := f.Readdirnames(maxEntries + 1)
	if (err != nil && err != io.EOF) || len(names) > maxEntries {
		return
	}
	index.names = make(map[[2]uint64][]string)
	index.reasons = make(map[[2]uint64]PathACLReason)
	for _, name := range names {
		info, err := dir.Lstat(name)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		stat := info.Sys().(*syscall.Stat_t)
		if stat.Nlink > 1 {
			key := [2]uint64{uint64(stat.Dev), uint64(stat.Ino)}
			index.names[key] = append(index.names[key], name)
		}
	}
}

func evaluatePathName(ctx PathACLContext) PathACLReason {
	// Root requests map to an empty relative path and should not be treated as
	// dotfile access based on the server's filesystem location.
	if ctx.RelPath == "" {
		return PathACLAllowed
	}

	for _, component := range strings.Split(ctx.RelPath, "/") {
		if IsHtaccessPath(component) {
			return PathACLHtaccess
		}
		if IsUploadTempName(component) {
			return PathACLTemporary
		}
	}

	if ctx.IsSensitivePath(ctx.RelPath, ctx.Sensitive) {
		return PathACLSensitive
	}

	if ctx.Name != "" {
		if IsFilteredEntry(ctx.RelPath, ctx.Name, ctx.FilterGlobs) {
			return PathACLFiltered
		}
	} else if IsFilteredPath(ctx.RelPath, ctx.FilterGlobs) {
		return PathACLFiltered
	}

	if !ctx.AllowDotFiles && IsDotFile(ctx.RelPath) != nil {
		return PathACLDotfile
	}

	return PathACLAllowed
}
