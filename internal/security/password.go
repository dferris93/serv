package security

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"unicode"

	"golang.org/x/crypto/bcrypt"
)

var bcryptEncoding = base64.NewEncoding("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789").WithPadding(base64.NoPadding).Strict()

// Cost alone accepts truncated hashes, unknown minor versions and arbitrary
// tail bytes. Validate the entire record before accepting a credential source.
func ValidatePasswordHash(hash string) error {
	invalid := errors.New("invalid bcrypt hash (expected $2a$, $2b$ or $2y$ and cost 04 through 16)")
	if len(hash) != 60 || hash[:2] != "$2" || !strings.ContainsRune("aby", rune(hash[2])) ||
		hash[3] != '$' || hash[4] < '0' || hash[4] > '9' || hash[6] != '$' {
		return invalid
	}
	// A very large cost can tie up a request for hours, including when
	// inherited from a directory policy outside the serving tree.
	if cost, err := bcrypt.Cost([]byte(hash)); err != nil || cost > 16 {
		return invalid
	}
	if salt, err := bcryptEncoding.DecodeString(hash[7:29]); err != nil || len(salt) != 16 {
		return invalid
	}
	if digest, err := bcryptEncoding.DecodeString(hash[29:]); err != nil || len(digest) != 23 {
		return invalid
	}
	return nil
}

type authCacheKey struct{}
type passwordCheck struct {
	hash     string
	password [32]byte
}

// Users holds a read-only set of bcrypt credentials shared by requests.
type Users struct {
	hashes   map[string]string
	fallback string
}

func ParseUsers(data []byte) (*Users, error) {
	var hashes map[string]string
	// JSON v2 rejects duplicate names and invalid UTF-8. Its errors may
	// include credential data, so only report the expected format.
	if err := json.Unmarshal(data, &hashes); err != nil || len(hashes) == 0 {
		return nil, errors.New("expected a nonempty JSON object mapping unique usernames to bcrypt hashes")
	}
	users := &Users{hashes: hashes}
	for name, hash := range hashes {
		if name == "" || name != strings.TrimSpace(name) || strings.Contains(name, ":") || strings.IndexFunc(name, unicode.IsControl) >= 0 {
			return nil, errors.New("invalid Basic auth username")
		}
		if err := ValidatePasswordHash(hash); err != nil {
			return nil, err
		}
		// Pick a stable comparison for an unknown name, even if the
		// same .htaccess is parsed more than once during a request.
		if users.fallback == "" || hash < users.fallback {
			users.fallback = hash
		}
	}
	return users, nil
}

// WithAuthCache shares only bcrypt comparisons within a request. Every policy
// check still resolves the current .htaccess and matches the username again.
func WithAuthCache(r *http.Request) *http.Request {
	if r.Header.Get("Authorization") == "" {
		return r
	}
	return r.WithContext(context.WithValue(r.Context(), authCacheKey{}, new(sync.Map)))
}

func (creds HtaccessCredentials) matches(r *http.Request) (bool, error) {
	if creds.Users == nil && creds.PasswordHash == "" {
		return AuthCheck(r, creds.Username, creds.Password), nil
	}
	username, password, ok := r.BasicAuth()
	if !ok || creds.Password != "" || len(password) == 0 || len(password) > 72 {
		return false, nil
	}
	hash := creds.PasswordHash
	var userMatch bool
	if creds.Users != nil {
		if creds.Username != "" || hash != "" {
			return false, nil
		}
		hash, userMatch = creds.Users.hashes[username]
		if !userMatch {
			hash = creds.Users.fallback
		}
	} else {
		if creds.Username == "" || ValidatePasswordHash(hash) != nil {
			return false, nil
		}
		userMatch = constantTimeStringEqual(username, creds.Username)
	}
	// Do the bcrypt work even for unknown users. Only a known account
	// may authenticate, regardless of the fallback comparison result.
	passwordMatch, err := checkPasswordHash(r, hash, password)
	return userMatch && passwordMatch, err
}

// Share capacity across handlers and transports. Allow an upload and a
// progress query to authenticate together even on a single CPU.
var bcryptSlots = make(chan struct{}, min(8, max(2, runtime.GOMAXPROCS(0))))

var ErrAuthBusy = errors.New("authentication busy")

func checkPasswordHash(r *http.Request, hash, password string) (bool, error) {
	ctx := r.Context()
	if err := ctx.Err(); err != nil {
		return false, err
	}
	key := passwordCheck{hash: hash, password: sha256.Sum256([]byte(password))}
	cache, _ := ctx.Value(authCacheKey{}).(*sync.Map)
	if cache != nil {
		if match, found := cache.Load(key); found {
			return match.(bool), nil
		}
	}
	// Do not queue streams. Once started, bcrypt cannot be interrupted, so
	// keep the slot until it returns even if the client disconnects.
	select {
	case bcryptSlots <- struct{}{}:
		defer func() { <-bcryptSlots }()
	default:
		return false, ErrAuthBusy
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	match := bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
	if cache != nil {
		cache.Store(key, match)
	}
	return match, nil
}
