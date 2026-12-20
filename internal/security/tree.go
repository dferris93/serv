package security

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

// Tree uses a single, pinned directory for policy lookups and file operations.
// Its canonical Name is a namespace for configuration and comparisons. Local
// filesystem access always goes through Root, even in insecure mode.
type Tree struct {
	Root           *os.Root
	ConfiguredRoot string // Original absolute -dir spelling, which can be a symlink.
	AllowInsecure  bool
	RotatedInputs  *InputHistory
}

var ErrOutsideRoot = errors.New("path escapes serving root")
var errPolicyAlias = errors.New("entry is the directory's policy file")

// RootRelative strips a recognized absolute root prefix without cleaning any
// symlink/.. in its suffix. The configured alias must still name the open root.
func (t Tree) RootRelative(name string) (string, error) {
	base := t.Root.Name()
	if t.ConfiguredRoot != "" && t.ConfiguredRoot != base {
		if suffix, ok := rootSuffix(t.ConfiguredRoot, name); ok {
			if rest, canonical := rootSuffix(t.ConfiguredRoot, base); canonical && rest == "" {
				// Spelling differences such as a trailing /. still name the
				// canonical namespace, which stays pinned across root renames.
				return suffix, nil
			}
			named, err := os.Stat(t.ConfiguredRoot)
			if err != nil {
				return "", err
			}
			pinned, err := t.Root.Stat(".")
			if err != nil {
				return "", err
			}
			if !os.SameFile(named, pinned) {
				return "", errors.New("configured serving directory changed")
			}
			return suffix, nil
		}
	}
	if suffix, ok := rootSuffix(base, name); ok {
		return suffix, nil
	}
	return "", ErrOutsideRoot
}

func rootSuffix(root, name string) (string, bool) {
	if !filepath.IsAbs(root) || !filepath.IsAbs(name) {
		return "", false
	}
	for _, part := range strings.Split(root, "/") {
		if part == "" || part == "." {
			continue
		}
		var next string
		for {
			next, name, _ = strings.Cut(strings.TrimLeft(name, "/"), "/")
			if next != "." {
				break
			}
		}
		if next != part {
			return "", false
		}
	}
	return strings.TrimLeft(name, "/"), true
}

// Resolve returns the canonical policy name and the path used with the pinned
// root. Resolve links component by component so absolute in-tree links work
// without reopening the serving directory by its original name.
func (t Tree) Resolve(name string) (string, string, error) {
	full, rel, _, err := t.ResolveLinks(name)
	return full, rel, err
}

// ResolveLinks also returns each symlink encountered, in traversal order.
// Intermediate aliases can have different policies from the final target.
func (t Tree) ResolveLinks(name string) (string, string, []string, error) {
	walk, err := t.resolve(context.Background(), name, nil, false)
	if err != nil {
		return "", "", walk.aliases, err
	}
	return filepath.Join(t.Root.Name(), walk.rel), walk.rel, walk.aliases, nil
}

type resolution struct {
	rel     string // Only valid on success. A missing final filename is allowed.
	aliases []string
	// Deepest existing directory for inherited policy, even when the
	// requested suffix is missing or a non-directory blocks the walk.
	policyDir string
}

func (t Tree) resolve(ctx context.Context, name string, spellings *SpellingChecks, verifyASCII bool) (resolution, error) {
	var walk resolution
	if err := ctx.Err(); err != nil {
		return walk, err
	}
	base := t.Root.Name()
	current := "."
	pending := filepath.ToSlash(name)
	if strings.HasSuffix(pending, "/") {
		pending += "."
	}
	links := 0
	for pending != "" {
		if err := ctx.Err(); err != nil {
			return walk, err
		}
		var part string
		part, pending, _ = strings.Cut(pending, "/")
		if part == "" || part == "." {
			continue
		}
		// Re-enter the pinned namespace if an insecure external link points back.
		next, err := filepath.Rel(base, filepath.Join(base, current, part))
		if err != nil {
			return walk, err
		}
		if part == ".." {
			if !t.AllowInsecure && !filepath.IsLocal(next) {
				return walk, ErrOutsideRoot
			}
			current = next
			continue
		}
		info, err := t.LstatResolved(next)
		if os.IsNotExist(err) {
			walk.policyDir = filepath.ToSlash(current)
			if pending != "" {
				return walk, err
			}
			walk.rel = filepath.ToSlash(next)
			return walk, nil
		}
		if err != nil {
			return walk, err
		}
		if spellings != nil {
			verifyPolicy := NeedsStoredSpelling(part)
			if (verifyASCII || verifyPolicy) && !spellings.permits(t, current, part) {
				return walk, errUnverifiedSpelling
			}
			if verifyPolicy {
				matches, err := MatchesPolicyEntry(next, info, t.LstatResolved)
				if err != nil {
					return walk, errUnverifiedSpelling
				}
				if matches {
					return walk, errPolicyAlias
				}
			}
		}
		if info.Mode()&os.ModeSymlink == 0 {
			if !info.IsDir() {
				walk.policyDir = filepath.ToSlash(current)
				if pending != "" {
					return walk, syscall.ENOTDIR
				}
				walk.rel = filepath.ToSlash(next)
				return walk, nil
			}
			current = next
			continue
		}
		walk.aliases = append(walk.aliases, filepath.ToSlash(next))
		links++
		if links > 40 {
			return walk, syscall.ELOOP
		}
		var target string
		if filepath.IsLocal(next) {
			target, err = t.Root.Readlink(next)
		} else {
			target, err = os.Readlink(filepath.Join(base, next))
		}
		if err != nil {
			return walk, err
		}
		// Mark a trailing directory separator explicitly so the ordinary
		// component check rejects a symlink targeting a regular file plus "/".
		if strings.HasSuffix(target, "/") {
			target += "."
		}
		if filepath.IsAbs(target) {
			suffix, prefixErr := t.RootRelative(target)
			switch {
			case prefixErr == nil:
				current, target = ".", suffix
			case !errors.Is(prefixErr, ErrOutsideRoot):
				return walk, prefixErr
			case t.AllowInsecure:
				current, err = filepath.Rel(base, "/")
				if err != nil {
					return walk, err
				}
				target = strings.TrimLeft(target, "/")
			default:
				return walk, ErrOutsideRoot
			}
		}
		if pending != "" && target != "" {
			target += "/"
		}
		pending = target + pending
	}
	walk.rel = filepath.ToSlash(current)
	walk.policyDir = walk.rel
	return walk, nil
}

func (t Tree) Stat(name string) (os.FileInfo, error) {
	_, rel, err := t.Resolve(name)
	if err != nil {
		return nil, err
	}
	return t.StatResolved(rel)
}

func (t Tree) LstatResolved(rel string) (os.FileInfo, error) {
	if filepath.IsLocal(rel) {
		return t.Root.Lstat(rel)
	}
	if !t.AllowInsecure {
		return nil, ErrOutsideRoot
	}
	return os.Lstat(filepath.Join(t.Root.Name(), rel))
}

func (t Tree) StatResolved(rel string) (os.FileInfo, error) {
	if filepath.IsLocal(rel) {
		return t.Root.Stat(rel)
	}
	if !t.AllowInsecure {
		return nil, ErrOutsideRoot
	}
	return os.Stat(filepath.Join(t.Root.Name(), rel))
}

func (t Tree) OpenResolved(rel string) (*os.File, error) {
	const flags = os.O_RDONLY | syscall.O_NONBLOCK | syscall.O_NOFOLLOW | syscall.O_NOCTTY
	if filepath.IsLocal(rel) {
		return t.Root.OpenFile(rel, flags, 0)
	}
	if !t.AllowInsecure {
		return nil, ErrOutsideRoot
	}
	return os.OpenFile(filepath.Join(t.Root.Name(), rel), flags, 0)
}

func (t Tree) OpenDir(rel string) (*os.Root, error) {
	if filepath.IsLocal(rel) {
		return t.Root.OpenRoot(rel)
	}
	if !t.AllowInsecure {
		return nil, ErrOutsideRoot
	}
	return os.OpenRoot(filepath.Join(t.Root.Name(), rel))
}
