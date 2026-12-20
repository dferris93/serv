package security

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"
)

func fixtureHash(t *testing.T, value string) string {
	t.Helper()
	hash, err := bcrypt.GenerateFromPassword([]byte(value), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	return string(hash)
}

func TestPasswordHashSyntax(t *testing.T) {
	hash := fixtureHash(t, "test password")
	for _, version := range []string{"$2a$", "$2b$", "$2y$"} {
		if err := ValidatePasswordHash(version + hash[4:]); err != nil {
			t.Fatal(err)
		}
	}
	for _, invalid := range []string{"", hash[:59], hash + "a", "$2x$" + hash[4:], "$2a$+4$" + hash[7:],
		"$2a$31$" + hash[7:], "$2a$04@" + hash[7:], hash[:28] + "!" + hash[29:], hash[:59] + "!"} {
		if ValidatePasswordHash(invalid) == nil {
			t.Error("malformed hash was accepted")
		}
	}
}

func TestHashComparisonRechecksCredentials(t *testing.T) {
	password := strings.Repeat("p", 72)
	hash := fixtureHash(t, password)
	creds := HtaccessCredentials{Username: "user", PasswordHash: hash}
	req := WithAuthCache(httptestRequest(t, "user", password))
	for _, r := range []*http.Request{req, req.Clone(req.Context())} {
		if match, err := creds.matches(r); err != nil || !match {
			t.Fatalf("valid password rejected: %v", err)
		}
	}
	creds.PasswordHash = fixtureHash(t, "replacement")
	if match, err := creds.matches(req); err != nil || match {
		t.Fatal("old comparison reused after policy change")
	}
	creds.PasswordHash = hash
	for _, pair := range [][2]string{{"wrong", password}, {"user", "wrong"}, {"user", ""}, {"user", hash}, {"user", password + "X"}} {
		req.SetBasicAuth(pair[0], pair[1])
		if match, err := creds.matches(req); err != nil || match {
			t.Fatal("invalid credentials accepted")
		}
	}
	req.SetBasicAuth("user", hash)
	if match, err := (HtaccessCredentials{Username: "user", Password: hash}).matches(req); err != nil || !match {
		t.Fatal("plaintext passwords must stay literal")
	}
}

func TestHtaccessPasswordHashOverride(t *testing.T) {
	root := t.TempDir()
	tree := testTree(t, root)
	policy := filepath.Join(root, ".htaccess")
	hash := fixtureHash(t, "password")
	req := WithAuthCache(httptestRequest(t, "reader", "password"))
	ctx := &RequestContext{Tree: tree, Req: req, RelPath: "report", Username: "global", Password: "password"}
	check := func(contents string, status int) {
		t.Helper()
		if err := os.WriteFile(policy, []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
		result := CheckAuth(ctx)
		if status == 0 && result != nil || status != 0 && (result == nil || result.Status != status) {
			t.Fatalf("got %+v, want status %d", result, status)
		}
	}
	const prefix = "user: reader\n"
	check(prefix+"passwordhash="+hash, 0)
	check(prefix+"passwordhash="+fixtureHash(t, "changed"), http.StatusUnauthorized)
	for _, invalid := range []string{"", prefix, "passwordhash=" + hash, prefix + "passwordhash: bad",
		prefix + "pass: password\npasswordhash:" + hash, prefix + "passwordhash: " + hash + "\npass: password",
		prefix + "username=reader\npasswordhash=" + hash, prefix + "passwordhash=" + hash + "\npasswordhash=" + hash} {
		check(invalid, http.StatusNotFound)
	}
}
