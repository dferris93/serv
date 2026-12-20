package security

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strconv"
	"strings"
	"time"
)

// LinkKey is shared only by the offline issuer and its matching listener.
type LinkKey struct {
	secret []byte
}

func ReadLinkKey(name string, protected []SensitiveFile) (*LinkKey, error) {
	secret, err := ReadConfigInput(name, protected)
	if err != nil {
		return nil, err
	}
	if len(secret) != 32 {
		return nil, errors.New("-linkkey must contain exactly 32 random bytes")
	}
	return &LinkKey{secret: secret}, nil
}

type LinkPurpose string

const (
	DownloadLink LinkPurpose = "download"
	UploadLink   LinkPurpose = "upload"
	linkPrefix               = "serv-link="
)

// Host and escaped path cannot contain literal NULs. Only the public Host is
// needed at a TLS-terminating proxy, never a client-supplied forwarded header.
func (k *LinkKey) sign(host, escapedPath, scope string) string {
	mac := hmac.New(sha256.New, k.secret)
	fmt.Fprintf(mac, "serv-link-v1\x00%s\x00%s\x00%s", strings.ToLower(host), escapedPath, scope)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (k *LinkKey) Issue(raw string, purpose LinkPurpose, until time.Time) (string, error) {
	u, err := url.Parse(raw)
	if len(k.secret) != 32 || (purpose != DownloadLink && purpose != UploadLink) {
		return "", errors.New("invalid signing key or link purpose")
	}
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" ||
		u.User != nil || strings.ContainsAny(raw, "?#") || u.Path == "/" ||
		u.Path != path.Clean(u.Path) || !strings.HasPrefix(u.Path, "/") || strings.IndexByte(u.Path, 0) >= 0 {
		return "", errors.New("expected an absolute HTTP(S) file URL without credentials, query or fragment")
	}
	if RequestPathTooLong(u.Path) {
		return "", errRequestPathTooLong
	}
	// Browsers omit the default port from Host, even for explicit URLs.
	if u.Scheme == "http" && u.Port() == "80" || u.Scheme == "https" && u.Port() == "443" {
		u.Host = strings.TrimSuffix(u.Host, ":"+u.Port())
	}
	// Distinct links with the same expiration must not share upload sessions.
	scope := fmt.Sprintf("%s.%d.%s", purpose, until.UnixMilli(), rand.Text())
	u.RawQuery = linkPrefix + scope + "." + k.sign(u.Host, u.EscapedPath(), scope)
	return u.String(), nil
}

// Verify authenticates the entire query in its original spelling. Extra
// parameters, ambiguous separators and alternate spellings are rejected.
func (k *LinkKey) Verify(host string, u *url.URL, now time.Time) LinkPurpose {
	token, ok := strings.CutPrefix(u.RawQuery, linkPrefix)
	if len(k.secret) != 32 || !ok || len(token) > 128 {
		return ""
	}
	kind, rest, _ := strings.Cut(token, ".")
	expires, rest, _ := strings.Cut(rest, ".")
	nonce, sig, _ := strings.Cut(rest, ".")
	purpose := LinkPurpose(kind)
	deadline, err := strconv.ParseInt(expires, 10, 64)
	if err != nil || deadline <= now.UnixMilli() || nonce == "" || (purpose != DownloadLink && purpose != UploadLink) {
		return ""
	}
	want := k.sign(host, u.EscapedPath(), kind+"."+expires+"."+nonce)
	if !hmac.Equal([]byte(sig), []byte(want)) {
		return ""
	}
	return purpose
}
