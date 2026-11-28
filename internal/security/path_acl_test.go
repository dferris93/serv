package security

import (
	"context"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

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
		if got := EvaluatePathACL(ctx); got != PathACLAllowed {
			t.Fatalf("unfiltered parent %q returned %q", parent, got)
		}
	}
	// If the filesystem stores both names, each keeps its own filter policy.
	checks.UseListing(".", []string{"Report", "café", "report"})
	ctx := PathACLContext{Tree: tree, RelPath: "report/new.txt", FilterGlobs: []string{"Report"}, Spellings: checks}
	if got := EvaluatePathACL(ctx); got != PathACLAllowed {
		t.Fatalf("distinct stored parent returned %q", got)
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
