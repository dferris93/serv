package config

import (
	"flag"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func TestParseRejectsAmbiguousSecurityFlags(t *testing.T) {
	commandLine, args := flag.CommandLine, os.Args
	t.Cleanup(func() { flag.CommandLine, os.Args = commandLine, args })
	for _, tc := range []struct {
		name  string
		flags []string
		valid bool
	}{
		{"defaults", nil, true},
		{"configured", []string{"-filter", "*.bak", "-allowedips", "127.0.0.1", "-username", "reader", "-password", "example", "-otu", "in", "-otd", "out"}, true},
		{"empty filter", []string{"-filter="}, false},
		{"invalid pattern", []string{"-filter", "[unfinished"}, false},
		{"empty allowlist", []string{"-allowedips="}, false},
		{"allowlist separators", []string{"-allowedips", ", ,"}, false},
		{"empty credentials", []string{"-username=", "-password="}, false},
		{"empty username", []string{"-username="}, false},
		{"empty password", []string{"-password="}, false},
		{"empty TLS certificate", []string{"-cert="}, false},
		{"empty TLS key", []string{"-key="}, false},
		{"empty TLS CA", []string{"-cacert="}, false},
		{"empty listen address", []string{"-ip="}, false},
		{"empty served directory", []string{"-dir="}, false},
		{"empty drop", []string{"-otu", "  "}, false},
		{"empty download directory", []string{"-otd="}, false},
		{"unexpected positional", []string{"directory", "-allowedips", "127.0.0.1"}, false},
		{"header missing separator", []string{"-header", "X-Policy"}, false},
		{"invalid header name", []string{"-header", "Bad Header: value"}, false},
		{"empty header name", []string{"-header", ": value"}, false},
		{"invalid header value", []string{"-header", "X-Test: value\nmore"}, false},
		{"redirect missing delimiter", []string{"-redirect", "/from"}, false},
		{"redirect missing destination", []string{"-redirect", "/from:   "}, false},
		{"redirect missing source", []string{"-redirect", ":/to"}, false},
		{"redirect relative source", []string{"-redirect", "from:/to"}, false},
		{"redirect control in source", []string{"-redirect", "/from\t:/to"}, false},
		{"redirect control in destination", []string{"-redirect", "/from:/to\r"}, false},
		{"redirect bad escape", []string{"-redirect", "/from:/bad%2"}, false},
		{"redirect malformed authority", []string{"-redirect", "/from:https://[::1/"}, false},
		{"redirect empty http host", []string{"-redirect", "/from:http://:8080/path"}, false},
		{"redirect empty https host", []string{"-redirect", "/from:https:///path"}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flag.CommandLine = flag.NewFlagSet("serv", flag.ContinueOnError)
			os.Args = append([]string{"serv"}, tc.flags...)
			_, err := Parse()
			if (err == nil) != tc.valid {
				t.Fatalf("Parse(%q) returned %v", tc.flags, err)
			}
		})
	}
}

func TestRedirectsKeepRelativeAndAbsoluteDestinations(t *testing.T) {
	redirects, err := parseRedirects(multiValueFlag{
		"/manual: /obsolete", " /manual : ../index.html?tab=a:b#part",
		"/site: https://example.test:8443/docs", "/root:/docs/",
		"/query:?view=full", "/fragment:#top",
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(redirects) != 5 || redirects["/manual"] != "../index.html?tab=a:b#part" ||
		redirects["/site"] != "https://example.test:8443/docs" || redirects["/root"] != "/docs/" ||
		redirects["/query"] != "?view=full" || redirects["/fragment"] != "#top" {
		t.Fatalf("redirect destinations changed: %v", redirects)
	}
}

func TestRepeatedHeaderUsesLastCaseInsensitiveValue(t *testing.T) {
	commandLine, args := flag.CommandLine, os.Args
	t.Cleanup(func() { flag.CommandLine, os.Args = commandLine, args })
	flag.CommandLine = flag.NewFlagSet("serv", flag.ContinueOnError)
	os.Args = []string{"serv", "-header", "X-Policy: first", "-header", "x-policy: sample: second"}
	cfg, err := Parse()
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Headers) != 1 || cfg.Headers["X-Policy"] != "sample: second" {
		t.Fatalf("effective headers %v", cfg.Headers)
	}
}

func TestResolveDirFollowsFilesystemParent(t *testing.T) {
	root := t.TempDir()
	t.Chdir(root)
	for _, dir := range []string{"site", "shelf/site", "shelf/child"} {
		if err := os.MkdirAll(dir, 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink("shelf/child", "bridge"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"bridge/../site", root + "/bridge/../site"} {
		want, err := os.Stat(name)
		if err != nil {
			t.Fatal(err)
		}
		resolved, err := ResolveDir(name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.Stat(resolved)
		if err != nil || !os.SameFile(want, got) {
			t.Fatalf("serving directory %q resolved to %q (%v)", name, resolved, err)
		}
	}
}

func TestParsePreservesListenAndDirectoryChoices(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "shared files")
	if err := os.Mkdir(dir, 0700); err != nil {
		t.Fatal(err)
	}
	commandLine, args := flag.CommandLine, os.Args
	t.Cleanup(func() { flag.CommandLine, os.Args = commandLine, args })
	for _, tc := range []struct {
		name, host, dir string
		flags           []string
	}{
		{"defaults", "127.0.0.1", ".", nil},
		{"explicit wildcard and directory", "0.0.0.0", dir, []string{"-ip", "0.0.0.0", "-dir", dir}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			flag.CommandLine = flag.NewFlagSet("serv", flag.ContinueOnError)
			os.Args = append([]string{"serv"}, tc.flags...)
			cfg, err := Parse()
			if err != nil || cfg.ListenIP != tc.host || cfg.Directory != tc.dir {
				t.Fatalf("parsed listen=%q directory=%q, error %v", cfg.ListenIP, cfg.Directory, err)
			}
		})
	}
}

func TestValidateUploadLimitFitsByteCounter(t *testing.T) {
	if strconv.IntSize < 64 {
		t.Skip("all 32-bit MB limits fit in the byte counter")
	}
	maxMB := int64(math.MaxInt64 >> 20)
	if err := Validate(Config{UploadMaxMB: int(maxMB)}); err != nil {
		t.Fatalf("maximum representable limit: %v", err)
	}
	if err := Validate(Config{UploadMaxMB: int(maxMB + 1)}); err == nil {
		t.Fatal("accepted a limit that overflows the byte counter")
	}
}

func TestValidateListenHostBrackets(t *testing.T) {
	for _, host := range []string{"[]", "[localhost]", "[::1", "::1]"} {
		if err := Validate(Config{ListenIP: host}); err == nil {
			t.Fatalf("accepted malformed listen host %q", host)
		}
	}
	for _, host := range []string{"::1", "[::1]", "127.0.0.1", "localhost"} {
		if err := Validate(Config{ListenIP: host}); err != nil {
			t.Fatalf("valid listen host %q: %v", host, err)
		}
	}
}

func TestTLSConfigurationFailsClosed(t *testing.T) {
	for _, tc := range []struct {
		name  string
		cfg   Config
		valid bool
	}{
		{"http", Config{}, true},
		{"tls", Config{CertFile: "cert", KeyFile: "key"}, true},
		{"http3", Config{CertFile: "cert", KeyFile: "key", HTTP3: true}, true},
		{"http3-without-tls", Config{HTTP3: true}, false},
		{"mtls", Config{CertFile: "cert", KeyFile: "key", CACertFile: "ca", ClientCertAuth: true}, true},
		{"cert-only", Config{CertFile: "cert"}, false},
		{"key-only", Config{KeyFile: "key"}, false},
		{"ca-only", Config{CACertFile: "ca"}, false},
		{"mtls-without-tls", Config{ClientCertAuth: true}, false},
		{"mtls-without-ca", Config{CertFile: "cert", KeyFile: "key", ClientCertAuth: true}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := Validate(tc.cfg); (err == nil) != tc.valid {
				t.Fatalf("Validate = %v; valid=%v", err, tc.valid)
			}
		})
	}
}

func TestResolveDirectorySymlink(t *testing.T) {
	root := t.TempDir()
	alias := filepath.Join(t.TempDir(), "site")
	if err := os.Symlink(root, alias); err != nil {
		t.Fatal(err)
	}
	if got, err := ResolveDir(alias); err != nil || got != root {
		t.Fatalf("ResolveDir = %q, %v", got, err)
	}
}
