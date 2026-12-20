package security

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestInPlaceInputUpdateRequiresFreshCredentials(t *testing.T) {
	const first = "username: reader\npassword: first\n"
	const next = "username: reader\npassword: later\n"
	root := t.TempDir()
	path := filepath.Join(root, ".htaccess")
	if err := os.WriteFile(path, []byte(first), 0600); err != nil {
		t.Fatal(err)
	}
	// Give the two observations distinct mtimes even on coarse filesystems.
	initialTime := time.Unix(1_000_000_000, 0)
	if err := os.Chtimes(path, initialTime, initialTime); err != nil {
		t.Fatal(err)
	}
	registered, err := ResolveSensitiveFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	tree := testTree(t, root)
	if err := os.WriteFile(path, []byte(next), 0600); err != nil {
		t.Fatal(err)
	}
	current, err := os.Stat(path)
	if err != nil || !os.SameFile(registered[0].Info, current) {
		t.Fatalf("in-place edit did not retain the registered inode: %v", err)
	}
	if data, err := ReadConfigInput(path, registered); err == nil || len(data) != 0 {
		t.Fatal("accepted an edited configuration using its stale registration")
	}
	if creds, err := tree.readHtaccess(t.Context(), ".htaccess", registered[0].Info); err == nil || creds != (HtaccessCredentials{}) {
		t.Fatal("returned credentials using a stale policy observation")
	}
	refreshed, err := ResolveSensitiveFiles([]string{path})
	if err != nil {
		t.Fatal(err)
	}
	if data, err := ReadConfigInput(path, refreshed); err != nil || string(data) != next {
		t.Fatalf("fresh configuration read failed: %v", err)
	}
	creds, found, err := tree.LoadHtaccessCredentials("report")
	if err != nil || !found || creds != (HtaccessCredentials{Username: "reader", Password: "later"}) {
		t.Fatalf("fresh policy lookup failed: found=%t, error=%v", found, err)
	}
}

func TestPolicyObservationTracksResolvedPathAcrossRotation(t *testing.T) {
	root := t.TempDir()
	for _, sub := range []string{"first", "next", "active"} {
		if err := os.Mkdir(filepath.Join(root, sub), 0700); err != nil {
			t.Fatal(err)
		}
	}
	first := filepath.Join(root, "first", ".htaccess")
	next := filepath.Join(root, "next", ".htaccess")
	if err := os.WriteFile(first, []byte("username: reader\npassword: fixture\n"), 0600); err != nil {
		t.Fatal(err)
	}
	// The policy versions share identical metadata. Only the selected path
	// changes when the operator rotates the active link.
	if err := os.Link(first, next); err != nil {
		t.Fatal(err)
	}
	const policy = "active/.htaccess"
	if err := os.Symlink("../first/.htaccess", filepath.Join(root, policy)); err != nil {
		t.Fatal(err)
	}
	tree := testTree(t, root)
	_, initial, err := tree.Resolve(policy)
	if err != nil {
		t.Fatal(err)
	}
	info, err := tree.LstatResolved(initial)
	if err != nil {
		t.Fatal(err)
	}
	if err := tree.verifyHtaccessVersion(t.Context(), policy, initial, info); err != nil {
		t.Fatalf("stable link failed validation: %v", err)
	}
	pending := filepath.Join(root, "active", "pending")
	if err := os.Symlink("../next/.htaccess", pending); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(pending, filepath.Join(root, policy)); err != nil {
		t.Fatal(err)
	}
	if err := tree.verifyHtaccessVersion(t.Context(), policy, initial, info); err == nil {
		t.Fatal("accepted a different resolved policy path")
	}
	creds, found, err := tree.LoadHtaccessCredentials("active/report")
	if err != nil || !found || creds != (HtaccessCredentials{Username: "reader", Password: "fixture"}) {
		t.Fatalf("fresh lookup after rotation: found=%t, error=%v", found, err)
	}
}
