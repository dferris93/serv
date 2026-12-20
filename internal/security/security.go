package security

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"syscall"
	"unicode"
)

type IPChecker struct {
	subnets []*net.IPNet
	ips     map[string]struct{}
}

// SocketPeer normalizes a request's RemoteAddr for resource limits. Unknown
// addresses share the zero address. Never pass forwarded headers here.
func SocketPeer(remote string) netip.Addr {
	addr, _ := netip.ParseAddrPort(remote)
	return addr.Addr().Unmap().WithZone("")
}

type HtaccessCredentials struct {
	Users        *Users
	Username     string
	Password     string
	PasswordHash string
}

func ParseAllowedIPs(allowed []string) (IPChecker, error) {
	checker := IPChecker{ips: make(map[string]struct{})}
	for _, entry := range allowed {
		trimmed := strings.TrimSpace(entry)
		if trimmed == "" {
			continue
		}
		if strings.Contains(trimmed, "/") {
			_, ipnet, err := net.ParseCIDR(trimmed)
			if err != nil {
				return checker, fmt.Errorf("invalid allowed subnet %q: %w", trimmed, err)
			}
			checker.subnets = append(checker.subnets, ipnet)
			continue
		}
		ip := net.ParseIP(trimmed)
		if ip == nil {
			return checker, fmt.Errorf("invalid allowed IP %q", trimmed)
		}
		checker.ips[ip.String()] = struct{}{}
	}
	return checker, nil
}

func (c IPChecker) Enabled() bool {
	return len(c.subnets) > 0 || len(c.ips) > 0
}

func (c IPChecker) Allowed(remoteAddr string) bool {
	if !c.Enabled() {
		return true
	}

	host := remoteAddr
	if parsed, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = parsed
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	if _, ok := c.ips[ip.String()]; ok {
		return true
	}
	for _, subnet := range c.subnets {
		if subnet.Contains(ip) {
			return true
		}
	}
	return false
}

func CheckBasicAuth(r *http.Request, expectedUsername string, expectedPassword string) bool {
	username, password, ok := r.BasicAuth()
	if !ok {
		return false
	}
	userMatch := constantTimeStringEqual(username, expectedUsername)
	passMatch := constantTimeStringEqual(password, expectedPassword)
	return userMatch && passMatch
}

func constantTimeStringEqual(left string, right string) bool {
	leftHash := sha256.Sum256([]byte(left))
	rightHash := sha256.Sum256([]byte(right))
	hashesMatch := subtle.ConstantTimeCompare(leftHash[:], rightHash[:])
	lengthsMatch := subtle.ConstantTimeEq(int32(len(left)), int32(len(right)))
	return hashesMatch&lengthsMatch == 1
}

func AuthCheck(r *http.Request, username, password string) bool {
	if username == "" || password == "" {
		return username == "" && password == ""
	}
	return CheckBasicAuth(r, username, password)
}

const (
	maxPathBytes      = 4096
	maxPathComponents = 128
)

var errRequestPathTooLong = fmt.Errorf("decoded URL path exceeds %d bytes or %d components", maxPathBytes, maxPathComponents)

// RequestPathTooLong checks URL.Path before cleaning, including any dot
// components. Repeated slashes count toward the byte limit only.
func RequestPathTooLong(urlPath string) bool {
	if len(urlPath) > maxPathBytes {
		return true
	}
	// A nonempty component and its separator need at least two bytes.
	if len(urlPath) <= 2*maxPathComponents {
		return false
	}
	depth := 0
	for part := range strings.SplitSeq(urlPath, "/") {
		if part != "" {
			depth++
			if depth > maxPathComponents {
				return true
			}
		}
	}
	return false
}

func CleanRequestPath(urlPath string) (string, error) {
	if RequestPathTooLong(urlPath) {
		return "", errRequestPathTooLong
	}
	// net/http has already unescaped URL.Path. Decoding again changes literal
	// percent characters in filenames and can address a different file.
	cleaned := path.Clean(strings.TrimLeft(urlPath, "/"))
	if cleaned == "." {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.ContainsRune(cleaned, 0) {
		return "", fmt.Errorf("path traversal detected")
	}
	return cleaned, nil
}

func IsHtaccessPath(relPath string) bool {
	if relPath == "" {
		return false
	}
	return strings.EqualFold(path.Base(relPath), ".htaccess")
}

func (t Tree) checkHardLink(relPath string) error {
	if relPath == "" {
		return nil
	}

	fileInfo, err := t.Stat(relPath)
	if err != nil {
		if os.IsNotExist(err) || errors.Is(err, syscall.ENOTDIR) {
			return nil
		}
		return err
	}

	if !fileInfo.Mode().IsRegular() {
		return nil
	}

	if stat, ok := fileInfo.Sys().(*syscall.Stat_t); ok {
		if stat.Nlink > 1 {
			return fmt.Errorf("hardlink detected: %s", relPath)
		}
	}

	return nil
}

func IsDotFile(file string) error {
	if file == "" {
		return nil
	}

	normalized := strings.ReplaceAll(file, "\\", "/")
	for _, part := range strings.Split(normalized, "/") {
		if part == "" || part == "." || part == ".." {
			continue
		}
		if strings.HasPrefix(part, ".") {
			return fmt.Errorf("dot file detected: %s", file)
		}
	}
	return nil
}

func (t Tree) IsRequestAuthorized(relPath string, allowDotFiles bool) bool {
	if relPath == "" {
		return true
	}

	if IsHtaccessPath(relPath) {
		return false
	}

	if !allowDotFiles {
		if IsDotFile(relPath) != nil {
			return false
		}
	}

	if !t.AllowInsecure {
		if t.checkHardLink(relPath) != nil {
			return false
		}
	}

	return true
}

type SensitiveFile struct {
	ConfiguredPath string
	Path           string
	Info           os.FileInfo
}

func ResolveSensitiveFiles(files []string) ([]SensitiveFile, error) {
	seen := make(map[string]struct{})
	out := make([]SensitiveFile, 0, len(files))

	for _, file := range files {
		if file == "" {
			continue
		}
		abs, err := AbsoluteConfigPath(file)
		if err != nil {
			return nil, err
		}
		resolved, err := filepath.EvalSymlinks(abs)
		if err != nil {
			return nil, err
		}
		info, err := os.Stat(abs)
		if err != nil {
			return nil, err
		}
		if _, ok := seen[abs]; ok {
			continue
		}
		seen[abs] = struct{}{}
		out = append(out, SensitiveFile{ConfiguredPath: abs, Path: resolved, Info: info})
	}

	return out, nil
}

func (t Tree) IsSensitivePath(relPath string, sensitive []SensitiveFile) bool {
	if relPath == "" || (len(sensitive) == 0 && t.RotatedInputs == nil) {
		return false
	}

	fullPath := filepath.Join(t.Root.Name(), filepath.FromSlash(relPath))
	resolved, rel, err := t.Resolve(relPath)
	var info os.FileInfo
	if err == nil {
		info, _ = t.StatResolved(rel)
	}
	for _, file := range sensitive {
		if fullPath == file.ConfiguredPath || (resolved != "" && (resolved == file.Path || resolved == file.ConfiguredPath)) {
			return true
		}
		if info == nil && resolved != "" {
			// A missing credential symlink is still a reserved upload name
			// even when -dir used a different spelling of the pinned root.
			if rel, ok := t.pinnedInputRelative(file.ConfiguredPath); ok {
				configured, _, err := t.Resolve(rel)
				if err == nil && configured == resolved {
					return true
				}
			}
		}
	}
	return t.IsSensitiveFile(info, sensitive)
}

// IsSensitiveFile checks the supplied inode, including the current target of
// each configured path after rotation or a rename of the serving root.
func (t Tree) IsSensitiveFile(info os.FileInfo, sensitive []SensitiveFile) bool {
	if info == nil {
		return false
	}
	if t.RotatedInputs != nil && t.RotatedInputs.contains(info) {
		return true
	}
	for _, file := range sensitive {
		if os.SameFile(info, file.Info) {
			return true
		}
		if file.ConfiguredPath == "" {
			continue
		}
		current, _ := os.Stat(file.ConfiguredPath)
		if os.SameFile(info, current) {
			return true
		}
		paths := [2]string{file.ConfiguredPath, file.Path}
		for i, name := range paths {
			if i == 1 && name == paths[0] {
				continue
			}
			if rel, ok := t.pinnedInputRelative(name); ok {
				pinned, _ := t.Stat(rel)
				if os.SameFile(info, pinned) {
					return true
				}
			}
		}
	}
	return false
}

// Input spellings below either startup root name continue to refer to the
// pinned tree for access control, even after the configured root alias moves.
func (t Tree) pinnedInputRelative(name string) (string, bool) {
	if rel, ok := rootSuffix(t.ConfiguredRoot, name); ok {
		return rel, true
	}
	return rootSuffix(t.Root.Name(), name)
}

func (t Tree) LoadHtaccessCredentials(relPath string) (HtaccessCredentials, bool, error) {
	ctx := context.Background()
	walk, err := t.resolve(ctx, relPath, nil, false)
	if err != nil && walk.policyDir == "" {
		return HtaccessCredentials{}, true, err
	}
	return t.loadHtaccess(ctx, walk.policyDir, t.LstatResolved)
}

// Start at a directory already reached by the component walk. Probe each
// canonical ancestor once. Resolve and revalidate the policy itself on a hit.
func (t Tree) loadHtaccess(ctx context.Context, dir string, lstat func(string) (os.FileInfo, error)) (HtaccessCredentials, bool, error) {
	external := !filepath.IsLocal(dir)
	for {
		if err := ctx.Err(); err != nil {
			return HtaccessCredentials{}, true, err
		}
		htRel := path.Join(dir, ".htaccess")
		entry, err := lstat(htRel)
		if canceled := ctx.Err(); canceled != nil {
			return HtaccessCredentials{}, true, canceled
		}
		if err == nil {
			if entry.Mode()&os.ModeSymlink != 0 {
				// The policy entry exists. A broken target must fail closed
				// instead of inheriting more permissive credentials.
				target, resolveErr := t.resolve(ctx, htRel, nil, false)
				if resolveErr != nil {
					return HtaccessCredentials{}, true, resolveErr
				}
				entry, err = t.StatResolved(target.rel)
				if err != nil {
					return HtaccessCredentials{}, true, err
				}
			}
			creds, err := t.readHtaccess(ctx, htRel, entry)
			if err != nil {
				return HtaccessCredentials{}, true, err
			}
			if creds.Users == nil && (creds.Username == "" || (creds.Password == "" && creds.PasswordHash == "")) {
				return creds, true, fmt.Errorf(".htaccess missing username or password")
			}
			return creds, true, nil
		}
		if !os.IsNotExist(err) {
			return HtaccessCredentials{}, true, err
		}

		if dir == "." {
			break
		}
		if external {
			// Walk the canonical target's actual ancestors, including a
			// policy at the filesystem root. path.Dir("..") would incorrectly
			// jump back into the serving directory.
			full := filepath.Join(t.Root.Name(), dir)
			parent := filepath.Dir(full)
			if parent == full {
				break
			}
			dir, err = filepath.Rel(t.Root.Name(), parent)
			if err != nil {
				return HtaccessCredentials{}, true, err
			}
			continue
		}
		dir = path.Dir(dir)
	}

	return HtaccessCredentials{}, false, nil
}

func (t Tree) readHtaccess(ctx context.Context, relPath string, expected os.FileInfo) (HtaccessCredentials, error) {
	if !expected.Mode().IsRegular() {
		return HtaccessCredentials{}, fmt.Errorf(".htaccess is not a regular file")
	}
	target, err := t.resolve(ctx, relPath, nil, false)
	if err != nil {
		return HtaccessCredentials{}, err
	}
	if !IsHtaccessPath(target.rel) {
		return HtaccessCredentials{}, fmt.Errorf("credential source must be named .htaccess")
	}
	file, err := t.OpenResolved(target.rel)
	if err != nil {
		return HtaccessCredentials{}, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return HtaccessCredentials{}, err
	}
	if !info.Mode().IsRegular() || !sameInputVersion(info, expected) {
		return HtaccessCredentials{}, fmt.Errorf(".htaccess changed during authorization")
	}
	source := &io.LimitedReader{R: file, N: info.Size()}
	creds, err := parseHtaccess(ctx, source)
	if err != nil {
		return HtaccessCredentials{}, err
	}
	if source.N != 0 {
		return HtaccessCredentials{}, fmt.Errorf(".htaccess changed during authorization")
	}
	if err := t.verifyHtaccessVersion(ctx, relPath, target.rel, info); err != nil {
		return HtaccessCredentials{}, err
	}
	return creds, nil
}

// Re-resolve the policy name, including any symlink, before accepting
// credentials. Rotation or an in-place edit invalidates the snapshot.
func (t Tree) verifyHtaccessVersion(ctx context.Context, relPath, resolvedRel string, info os.FileInfo) error {
	target, err := t.resolve(ctx, relPath, nil, false)
	if err != nil {
		return err
	}
	if target.rel != resolvedRel {
		return fmt.Errorf(".htaccess target changed during authorization")
	}
	current, err := t.LstatResolved(target.rel)
	if err != nil {
		return err
	}
	if !sameInputVersion(info, current) {
		return fmt.Errorf(".htaccess changed during authorization")
	}
	return nil
}

func parseHtaccess(ctx context.Context, file io.Reader) (HtaccessCredentials, error) {
	var creds HtaccessCredentials
	var hasUser, hasPassword bool
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return HtaccessCredentials{}, err
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}

		key, value := splitKeyValue(line)
		if key == "" {
			switch strings.ToLower(line) {
			case "user", "username", "password", "pass", "passwordhash", "users":
				return HtaccessCredentials{}, fmt.Errorf("missing .htaccess credential value")
			}
			continue
		}

		switch strings.ToLower(key) {
		case "users":
			if creds.Users != nil {
				return HtaccessCredentials{}, fmt.Errorf("duplicate .htaccess users")
			}
			users, err := ParseUsers([]byte(value))
			if err != nil {
				return HtaccessCredentials{}, err
			}
			creds.Users = users
		case "username", "user":
			if hasUser {
				return HtaccessCredentials{}, fmt.Errorf("duplicate .htaccess username")
			}
			hasUser = true
			creds.Username = value
		case "password", "pass", "passwordhash":
			if hasPassword {
				return HtaccessCredentials{}, fmt.Errorf("multiple .htaccess passwords")
			}
			hasPassword = true
			if strings.EqualFold(key, "passwordhash") {
				if err := ValidatePasswordHash(value); err != nil {
					return HtaccessCredentials{}, err
				}
				creds.PasswordHash = value
			} else {
				creds.Password = value
			}
		}
	}

	if err := scanner.Err(); err != nil {
		return HtaccessCredentials{}, err
	}
	if creds.Users != nil && (hasUser || hasPassword) {
		return HtaccessCredentials{}, fmt.Errorf("mixed .htaccess users and single credentials")
	}

	return creds, nil
}

func splitKeyValue(line string) (string, string) {
	line = strings.TrimSpace(line)
	end := strings.IndexFunc(line, func(r rune) bool { return r == ':' || r == '=' || unicode.IsSpace(r) })
	if end < 1 {
		return "", ""
	}
	value := strings.TrimSpace(line[end:])
	if len(value) > 0 && (value[0] == ':' || value[0] == '=') {
		value = strings.TrimSpace(value[1:])
	}
	return line[:end], value
}
