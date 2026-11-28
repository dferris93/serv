package security

import (
	"context"
	"errors"
	"io"
	"os"
	"slices"
)

var errUnverifiedSpelling = errors.New("cannot verify stored filename spelling")

type directoryEntry struct {
	parent string
	name   string
}

// SpellingChecks is private to one request policy check or listing.
type SpellingChecks struct {
	Context context.Context

	listingDir   string
	listingNames []string
	exactDirs    map[string]bool
	seen         map[directoryEntry]bool
}

// UseListing reuses names already read from the open directory. Sorting the
// caller-owned slice gives every entry a lookup without copying the listing.
func (checks *SpellingChecks) UseListing(parent string, names []string) {
	slices.Sort(names)
	checks.listingDir = parent
	checks.listingNames = names
}

func (checks *SpellingChecks) permits(tree Tree, parent, name string) bool {
	if checks.Context != nil && checks.Context.Err() != nil {
		return false
	}
	if parent == checks.listingDir {
		_, found := slices.BinarySearch(checks.listingNames, name)
		return found
	}
	if known, ok := checks.seen[directoryEntry{parent, name}]; ok {
		return known
	}
	exact, checked := checks.exactDirs[parent]
	if exact {
		return true
	}
	dir, err := tree.OpenResolved(parent)
	if err != nil {
		return false
	}
	defer dir.Close()
	if !checked {
		exact = requiresExactNames(dir)
		if checks.exactDirs == nil {
			checks.exactDirs = make(map[string]bool)
		}
		if len(checks.exactDirs) < 128 {
			checks.exactDirs[parent] = exact
		}
		if exact {
			return true
		}
	}
	return checks.containsName(dir, parent, name)
}

func (checks *SpellingChecks) containsName(dir *os.File, parent, name string) bool {
	if checks.seen == nil {
		checks.seen = make(map[directoryEntry]bool)
	}
	key := directoryEntry{parent, name}
	for checks.Context == nil || checks.Context.Err() == nil {
		entries, err := dir.Readdirnames(128)
		if err != nil && err != io.EOF {
			return false
		}
		for _, entry := range entries {
			if entry == name {
				if len(checks.seen) < 2048 {
					checks.seen[key] = true
				}
				return true
			}
			// Reserve part of the cache for names explicitly requested later.
			if len(checks.seen) < 1024 {
				checks.seen[directoryEntry{parent, entry}] = true
			}
		}
		if err == io.EOF {
			if len(checks.seen) < 2048 {
				checks.seen[key] = false
			}
			return false
		}
	}
	return false
}
