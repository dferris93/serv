package security

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestReservedUploadNames(t *testing.T) {
	for _, tc := range []struct {
		name string
		want bool
	}{
		{".serv-upload-", true},
		{".SeRv-UpLoAd-stage", true},
		{".\u017ferv-upload-", true}, // long s folds to s
		{".\u017fERV-UPLOAD-\xff", true},
		{".serv-upload-\xff", true},
		{".serv-upload", false},
		{"document.serv-upload-stage", false},
		{".serv-uploads-stage", false},
		{".\u017ferv-upload", false},
		{".\u017ferv-uploaded", false},
		{".s\xffrv-upload-stage", false},
	} {
		if got := IsUploadTempName(tc.name); got != tc.want {
			t.Errorf("IsUploadTempName(%q) = %t, want %t", tc.name, got, tc.want)
		}
	}
	ctx := PathACLContext{
		Tree: testTree(t, t.TempDir()), AllowDotFiles: true,
		RelPath: "saved/.\u017ferv-upload-hold-example/report",
	}
	if got := EvaluatePathACL(ctx); got != PathACLTemporary {
		t.Errorf("reserved ancestor classified as %q", got)
	}
}

func TestEvaluatePathACL(t *testing.T) {
	dir := t.TempDir()

	secret := filepath.Join(dir, "secret.pem")
	if err := os.WriteFile(secret, []byte("secret"), 0o600); err != nil {
		t.Fatalf("write sensitive file: %v", err)
	}
	sensitive, err := ResolveSensitiveFiles([]string{secret})
	if err != nil {
		t.Fatalf("resolve sensitive files: %v", err)
	}

	if err := os.Mkdir(filepath.Join(dir, ".served"), 0700); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		ctx  PathACLContext
		want PathACLReason
	}{
		{
			name: "htaccess blocked",
			ctx: PathACLContext{
				Tree:          testTree(t, dir),
				RelPath:       ".htaccess",
				Name:          ".htaccess",
				AllowDotFiles: true,
			},
			want: PathACLHtaccess,
		},
		{
			name: "sensitive blocked",
			ctx: PathACLContext{
				Tree:          testTree(t, dir),
				RelPath:       "secret.pem",
				Name:          "secret.pem",
				AllowDotFiles: true,
				Sensitive:     sensitive,
			},
			want: PathACLSensitive,
		},
		{
			name: "filtered blocked",
			ctx: PathACLContext{
				Tree:          testTree(t, dir),
				RelPath:       "logs/app.log",
				Name:          "app.log",
				AllowDotFiles: true,
				FilterGlobs:   []string{"*.log"},
			},
			want: PathACLFiltered,
		},
		{
			name: "dotfile blocked",
			ctx: PathACLContext{
				Tree:          testTree(t, dir),
				RelPath:       ".env",
				Name:          ".env",
				AllowDotFiles: false,
			},
			want: PathACLDotfile,
		},
		{
			name: "allowed path",
			ctx: PathACLContext{
				Tree:          testTree(t, dir),
				RelPath:       "public.txt",
				Name:          "public.txt",
				AllowDotFiles: false,
			},
			want: PathACLAllowed,
		},
		{
			name: "root path allowed even when serve dir has dot segment",
			ctx: PathACLContext{
				Tree:          testTree(t, filepath.Join(dir, ".served")),
				RelPath:       "",
				Name:          "",
				AllowDotFiles: false,
			},
			want: PathACLAllowed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := EvaluatePathACL(tt.ctx); got != tt.want {
				t.Fatalf("EvaluatePathACL() = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestFilterUsesRecordedSpellingForExistingParents(t *testing.T) {
	root := t.TempDir()
	tree := testTree(t, root)
	for _, name := range []string{"report", "cafe\u0301"} {
		if err := os.Mkdir(filepath.Join(root, name), 0700); err != nil {
			t.Fatal(err)
		}
	}
	// Model a casefolding lookup. The filesystem accepts these request names,
	// while readdir returned the stored names in this per-request inventory.
	checks := &SpellingChecks{}
	checks.UseListing(".", []string{"Report", "café"})
	for _, parent := range []string{"report", "cafe\u0301"} {
		ctx := PathACLContext{Tree: tree, RelPath: parent + "/new.txt", FilterGlobs: []string{"*.private"}, Spellings: checks}
		if got := EvaluatePathACL(ctx); got != PathACLFiltered {
			t.Fatalf("unverified parent %q returned %q", parent, got)
		}
		ctx.FilterGlobs = nil
		if got := EvaluatePathACL(ctx); (got == PathACLAllowed) != (parent == "report") {
			t.Fatalf("unfiltered parent %q spelling decision: %q", parent, got)
		}
	}
	// If the filesystem stores both names, each keeps its own filter policy.
	checks.UseListing(".", []string{"Report", "café", "report"})
	ctx := PathACLContext{Tree: tree, RelPath: "report/new.txt", FilterGlobs: []string{"Report"}, Spellings: checks}
	if got := EvaluatePathACL(ctx); got != PathACLAllowed {
		t.Fatalf("distinct stored parent returned %q", got)
	}
}

func TestSpellingOfUnfilteredNamesAndSymlinkTargets(t *testing.T) {
	tree := testTree(t, t.TempDir())
	const folder = "cafe\u0301"
	if err := tree.Root.Mkdir(folder, 0700); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.WriteFile(folder+"/note", []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.Symlink(folder, "edition"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"report", "REPORT~1.TXT", "note.", "note "} {
		if err := tree.Root.WriteFile(name, []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name        string
		request     string
		listed      []string
		filters     []string
		wantAllowed bool
	}{
		{"stored Unicode", folder + "/note", []string{folder}, nil, true},
		{"unverified Unicode parent", folder + "/note", []string{"café"}, nil, false},
		{"missing leaf below unverified parent", folder + "/draft", []string{"café"}, nil, false},
		{"symlink to stored Unicode", "edition/note", []string{"edition", folder}, nil, true},
		{"symlink to unverified Unicode", "edition/note", []string{"edition", "café"}, nil, false},
		{"unfiltered ASCII skips inventory", "report", []string{"Report"}, nil, true},
		{"filtered ASCII uses inventory", "report", []string{"Report"}, []string{"*.private"}, false},
		{"exact short-style filename", "REPORT~1.TXT", []string{"REPORT~1.TXT"}, nil, true},
		{"unverified short-style filename", "REPORT~1.TXT", []string{"Report draft.txt"}, nil, false},
		{"exact trailing dot", "note.", []string{"note."}, nil, true},
		{"unverified trailing dot", "note.", []string{"note"}, nil, false},
		{"exact trailing space", "note ", []string{"note "}, nil, true},
		{"unverified trailing space", "note ", []string{"note"}, nil, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checks := &SpellingChecks{}
			checks.UseListing(".", tc.listed)
			ctx := PathACLContext{Tree: tree, RelPath: tc.request, Spellings: checks, FilterGlobs: tc.filters}
			if got := EvaluatePathACL(ctx); (got == PathACLAllowed) != tc.wantAllowed {
				t.Fatalf("policy for %q: %q, want allowed=%t", tc.request, got, tc.wantAllowed)
			}
		})
	}
}

func TestStoredNonASCIIEntriesRespectPolicyIdentity(t *testing.T) {
	tree := testTree(t, t.TempDir())
	const policy = ".htaccess"
	const alternate = "política"
	if err := tree.Root.WriteFile(policy, []byte("policy fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.Link(policy, alternate); err != nil {
		t.Fatal(err)
	}
	checks := &SpellingChecks{}
	checks.UseListing(".", []string{alternate, policy})
	ctx := PathACLContext{Tree: tree, RelPath: alternate, Spellings: checks, AllowDotFiles: true}
	if got := EvaluatePathACL(ctx); got != PathACLHtaccess {
		t.Fatalf("policy inode classified as %q", got)
	}
	t.Run("ordinary raw filename", func(t *testing.T) {
		const raw = "report-\xff"
		if err := tree.Root.WriteFile(raw, []byte("ordinary"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx.RelPath = raw
		checks.UseListing(".", []string{raw, alternate, policy})
		if got := EvaluatePathACL(ctx); got != PathACLAllowed {
			t.Fatalf("ordinary stored filename classified as %q", got)
		}
	})
}

func TestHardlinkGroupWithUnusualPolicySpelling(t *testing.T) {
	for _, tc := range []struct {
		source string
		want   PathACLReason
	}{{".htaccess", PathACLHtaccess}, {"política", PathACLAllowed}} {
		t.Run(tc.source, func(t *testing.T) {
			tree := testTree(t, t.TempDir(), true)
			if err := tree.Root.WriteFile(".htaccess", []byte("policy fixture"), 0600); err != nil {
				t.Fatal(err)
			}
			if tc.source != ".htaccess" {
				if err := tree.Root.WriteFile(tc.source, []byte("ordinary fixture"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if err := tree.Root.Link(tc.source, "report"); err != nil {
				t.Fatal(err)
			}
			index := &HardlinkDirectory{Dir: "."}
			index.load(tree)
			// Model a filesystem listing that returns a nonliteral spelling
			// of its effective policy file. Keep the real hardlink identities.
			for _, names := range index.names {
				for i, name := range names {
					if name == ".htaccess" {
						names[i] = "política"
					}
				}
			}
			ctx := PathACLContext{Tree: tree, RelPath: "report", AllowDotFiles: true, Hardlinks: index}
			if got := EvaluatePathACL(ctx); got != tc.want {
				t.Fatalf("hardlink group policy = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestPathACLProtectsOpenedIdentitiesAcrossRotation(t *testing.T) {
	root := t.TempDir()
	tree := testTree(t, root)
	for _, name := range []string{"configured", "next", "ordinary"} {
		if err := tree.Root.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	sensitive, err := ResolveSensitiveFiles([]string{filepath.Join(root, "configured")})
	if err != nil {
		t.Fatal(err)
	}
	original := sensitive[0].Info
	if err := tree.Root.Rename("next", "configured"); err != nil {
		t.Fatal(err)
	}
	current, err := tree.Root.Stat("configured")
	if err != nil {
		t.Fatal(err)
	}
	ordinary, err := tree.Root.Stat("ordinary")
	if err != nil {
		t.Fatal(err)
	}
	ctx := PathACLContext{Tree: tree, RelPath: "ordinary", Sensitive: sensitive}
	for _, tc := range []struct {
		target os.FileInfo
		want   PathACLReason
	}{{original, PathACLSensitive}, {current, PathACLSensitive}, {ordinary, PathACLAllowed}} {
		ctx.TargetInfo = tc.target
		if got := EvaluatePathACL(ctx); got != tc.want {
			t.Errorf("ACL for supplied identity %v: got %q, want %q", tc.target, got, tc.want)
		}
	}
}

func TestPathACLChecksSiblingsOfSuppliedHardlinkIdentity(t *testing.T) {
	root := t.TempDir()
	tree := testTree(t, root, true)
	for _, name := range []string{"report", "ordinary"} {
		if err := tree.Root.WriteFile(name, []byte(name), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err := tree.Root.Link("report", "copy"); err != nil {
		t.Fatal(err)
	}
	report, err := tree.Root.Stat("report")
	if err != nil {
		t.Fatal(err)
	}
	ctx := PathACLContext{Tree: tree, RelPath: "ordinary", TargetInfo: report}
	if got := EvaluatePathACL(ctx); got != PathACLAllowed {
		t.Fatalf("ordinary same-directory hardlinks rejected: %q", got)
	}
	ctx.FilterGlobs = []string{"copy"}
	if got := EvaluatePathACL(ctx); got != PathACLFiltered {
		t.Fatalf("filtered sibling of supplied inode: got %q, want %q", got, PathACLFiltered)
	}
}

func TestSensitiveDescriptorAfterConfiguredRootAliasMoves(t *testing.T) {
	base := t.TempDir()
	root := filepath.Join(base, "served")
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	alias := filepath.Join(base, "current")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	tree := testTree(t, root)
	tree.ConfiguredRoot = alias
	if err := tree.Root.WriteFile("first.pem", []byte("first"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.Symlink("first.pem", "key"); err != nil {
		t.Fatal(err)
	}
	protected, err := ResolveSensitiveFiles([]string{filepath.Join(alias, "key")})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(root, filepath.Join(base, "previous")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "key"), []byte("new serving tree"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.WriteFile("next.pem", []byte("new key for pinned tree"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.Symlink("next.pem", "next"); err != nil {
		t.Fatal(err)
	}
	if err := tree.Root.Rename("next", "key"); err != nil {
		t.Fatal(err)
	}
	pinned, err := tree.Root.Open("key")
	if err != nil {
		t.Fatal(err)
	}
	defer pinned.Close()
	replacement, err := os.Open(filepath.Join(alias, "key"))
	if err != nil {
		t.Fatal(err)
	}
	defer replacement.Close()
	for _, f := range []*os.File{pinned, replacement} {
		info, err := f.Stat()
		if err != nil {
			t.Fatal(err)
		}
		if !tree.IsSensitiveFile(info, protected) {
			t.Errorf("rotated configured input %q was not recognized by descriptor", f.Name())
		}
	}
	if err := tree.Root.Remove("key"); err != nil {
		t.Fatal(err)
	}
	if !tree.IsSensitivePath("key", protected) {
		t.Error("temporarily vacant configured name in the pinned tree lost its protection")
	}
}

func TestSpellingLookupContinuesAfterCacheFills(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 130; i++ {
		if err := os.WriteFile(filepath.Join(root, strconv.Itoa(i)), nil, 0600); err != nil {
			t.Fatal(err)
		}
	}
	dir, err := os.Open(root)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	names, err := dir.Readdirnames(-1)
	if err != nil || len(names) != 130 {
		t.Fatalf("directory inventory: %d names, %v", len(names), err)
	}
	late := names[len(names)-1]
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	// Model a filesystem requiring an exact name scan. Fill the request's
	// lookup cache without creating thousands of extra filesystem entries.
	checks := SpellingChecks{Context: ctx, exactDirs: map[string]bool{".": false}, seen: make(map[directoryEntry]bool)}
	for i := 0; i < 2048; i++ {
		checks.seen[directoryEntry{"previous-dir", strconv.Itoa(i)}] = true
	}
	tree := testTree(t, root)
	if !checks.permits(tree, ".", late) || checks.permits(tree, ".", "missing") {
		t.Fatal("a full cache changed the result of an exact name lookup")
	}
	if len(checks.seen) != 2048 {
		t.Fatalf("full cache grew to %d entries", len(checks.seen))
	}
	cancel()
	if checks.permits(tree, ".", late) {
		t.Fatal("cancelled request continued a filename lookup")
	}
}
