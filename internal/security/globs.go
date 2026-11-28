package security

import (
	"fmt"
	"path"
	"strings"
)

func ValidateGlob(pattern string) error {
	if pattern == "" {
		return fmt.Errorf("empty filter pattern")
	}
	if _, err := path.Match(pattern, ""); err == nil {
		return nil
	}
	normalized := normalizeGlobPattern(pattern)
	_, err := path.Match(normalized, "")
	return err
}

func IsFilteredPath(relPath string, patterns []string) bool {
	if relPath == "" {
		return false
	}
	name := path.Base(relPath)
	if name == "." || name == "/" {
		name = ""
	}
	return IsFilteredEntry(relPath, name, patterns)
}

func IsFilteredEntry(relPath string, name string, patterns []string) bool {
	if len(patterns) == 0 {
		return false
	}
	for _, pattern := range patterns {
		if pattern == "" {
			continue
		}
		if matchesEntry(pattern, relPath, name) {
			return true
		}
		// Keep existing filters covering their former paths, including
		// configurations that used backslashes as directory separators.
		legacy := normalizeGlobPattern(pattern)
		if legacy != "" && legacy != pattern && matchesEntry(legacy, relPath, name) {
			return true
		}
	}
	return false
}

func matchesEntry(pattern, relPath, name string) bool {
	if globMatch(pattern, relPath) || globMatch(pattern, name) {
		return true
	}
	// A hidden directory also hides its descendants, including direct URLs.
	for parent := path.Dir(relPath); parent != "." && parent != "/"; parent = path.Dir(parent) {
		if globMatch(pattern, parent) || globMatch(pattern, path.Base(parent)) {
			return true
		}
	}
	return false
}

func normalizeGlobPattern(pattern string) string {
	trimmed := strings.TrimSpace(pattern)
	if trimmed == "" {
		return ""
	}
	trimmed = strings.ReplaceAll(trimmed, "\\", "/")
	if strings.HasSuffix(trimmed, "/") && trimmed != "/" {
		trimmed = strings.TrimSuffix(trimmed, "/")
	}
	return trimmed
}

func globMatch(pattern string, target string) bool {
	matched, err := path.Match(pattern, target)
	if err != nil {
		return false
	}
	return matched
}
