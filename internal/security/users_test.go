package security

import (
	"crypto/sha256"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestUnknownUserChecksPasswordAndDeniesAccess(t *testing.T) {
	hash := fixtureHash(t, "fixture")
	users, err := ParseUsers([]byte(`{"alice":"` + hash + `"}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, policy := range []HtaccessCredentials{{Username: "alice", PasswordHash: hash}, {Users: users}} {
		req := WithAuthCache(httptestRequest(t, "unknown", "fixture"))
		if match, err := policy.matches(req); err != nil || match {
			t.Fatal("unrecognized account accepted")
		}
		checks := req.Context().Value(authCacheKey{}).(*sync.Map)
		key := passwordCheck{hash: hash, password: sha256.Sum256([]byte("fixture"))}
		if match, ok := checks.Load(key); !ok || match != true {
			t.Fatal("expected bcrypt comparison for unrecognized account")
		}
	}
}

func TestUsersRejectInvalidInput(t *testing.T) {
	hash := fixtureHash(t, "first")
	row := `"alice":"` + hash + `"`
	for i, input := range []string{
		"", "{}", "null", "[]", `{"alice":null}`, `{"alice":"plain"}`,
		"{" + row + "}{}", "{" + row + "," + row + "}",
		"{" + row + "," + strings.Replace(row, "alice", `\u0061lice`, 1) + "}",
		"{" + row + `,"extra":{"passwordhash":"` + hash + `"}}`,
		`{"":"` + hash + `"}`, `{"alice ":"` + hash + `"}`, `{"a:b":"` + hash + `"}`,
		`{"a\nb":"` + hash + `"}`, `{"` + "\xff" + `":"` + hash + `"}`,
	} {
		if users, err := ParseUsers([]byte(input)); users != nil || err == nil || strings.Contains(err.Error(), hash) {
			t.Errorf("invalid users case %d was accepted or leaked input", i)
		}
	}
}

func TestUsersRecheckEachPolicy(t *testing.T) {
	first, second := fixtureHash(t, "first"), fixtureHash(t, "second")
	global := `{"alice":"` + first + `","bob":"` + second + `"}`
	users, err := ParseUsers([]byte(global))
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	ctx := &RequestContext{Tree: testTree(t, dir), Users: users, RelPath: "report",
		Req: WithAuthCache(httptestRequest(t, "alice", "first"))}
	check := func(name, password string, want int) {
		t.Helper()
		ctx.Req.SetBasicAuth(name, password)
		got := CheckAuth(ctx)
		if want == 0 && got != nil || want != 0 && (got == nil || got.Status != want) {
			t.Fatalf("user %q got %+v, want status %d", name, got, want)
		}
	}
	check("alice", "first", 0)
	check("bob", "second", 0)
	check("Alice", "first", http.StatusUnauthorized)
	check("bob", "first", http.StatusUnauthorized)
	check("alice", first, http.StatusUnauthorized)
	check("other", "first", http.StatusUnauthorized)
	write := func(contents string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, ".htaccess"), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("users: " + global)
	check("alice", "first", 0)
	// Removing Alice must take effect even if her password was just verified.
	write(`users={"bob":"` + second + `"}`)
	check("alice", "first", http.StatusUnauthorized)
	check("bob", "second", 0)
	for _, invalid := range []string{"users: {}", "users: " + global + "\nusers", "users: " + global + "\nusername: bob", "user: bob\nusers: " + global,
		"users: " + global + "\npass:", "users: " + global + "\nusers: " + global} {
		write(invalid)
		check("bob", "second", http.StatusNotFound)
	}
}
