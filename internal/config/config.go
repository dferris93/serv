package config

import (
	"flag"
	"fmt"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"serv/internal/security"
)

type Config struct {
	Port                int
	ListenIP            string
	LogFile             string
	Directory           string
	CACertFile          string
	CertFile            string
	KeyFile             string
	ClientCertAuth      bool
	Username            string
	Password            string
	AllowInsecure       bool
	AllowDotFiles       bool
	AllowedIPs          []string
	Headers             map[string]string
	Redirects           map[string]string
	FilterGlobs         []string
	UploadEnabled       bool
	UploadMaxMB         int
	UploadOverwrite     bool
	OneTimeDownloadDirs []string
	OneTimeUploadDirs   []string
	TrustProxyHeaders   bool
}

type multiValueFlag []string

func (m *multiValueFlag) String() string {
	return fmt.Sprintf("%v", *m)
}

func (m *multiValueFlag) Set(value string) error {
	*m = append(*m, value)
	return nil
}

func parseRedirects(values multiValueFlag) (map[string]string, error) {
	redirects := make(map[string]string, len(values))
	for _, value := range values {
		if strings.IndexFunc(value, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0 {
			return nil, fmt.Errorf("invalid control character in -redirect")
		}
		from, to, found := strings.Cut(value, ":")
		from, to = strings.TrimSpace(from), strings.TrimSpace(to)
		if !found || !strings.HasPrefix(from, "/") || to == "" {
			return nil, fmt.Errorf("invalid -redirect: expected /path:destination")
		}
		target, err := url.Parse(to)
		if err != nil || ((target.Scheme == "http" || target.Scheme == "https") && target.Hostname() == "") {
			return nil, fmt.Errorf("invalid -redirect destination")
		}
		redirects[from] = to
	}
	return redirects, nil
}

func parseHeaders(values multiValueFlag) (map[string]string, error) {
	headers := make(map[string]string, len(values))
	for _, input := range values {
		name, value, found := strings.Cut(input, ":")
		name = strings.Trim(name, " \t")
		value = strings.Trim(value, " \t")
		if !found || name == "" || strings.Trim(name, "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ!#$%&'*+-.^_`|~") != "" {
			return nil, fmt.Errorf("invalid -header field name")
		}
		if strings.IndexFunc(value, func(r rune) bool { return (r < 0x20 && r != '\t') || r == 0x7f }) >= 0 {
			return nil, fmt.Errorf("invalid -header field value for %s", name)
		}
		headers[http.CanonicalHeaderKey(name)] = value
	}
	return headers, nil
}

func splitCommaList(value string) []string {
	if strings.TrimSpace(value) == "" {
		return nil
	}
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		trimmed := strings.TrimSpace(part)
		if trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func Parse() (Config, error) {
	flag.CommandLine.Usage = func() {
		out := flag.CommandLine.Output()
		fmt.Fprintln(out, "serv is a lightweight HTTP/HTTPS file server for sharing a directory.")
		fmt.Fprintln(out, "It supports TLS/mTLS, basic auth with .htaccess overrides, IP allowlists,")
		fmt.Fprintln(out, "custom headers/redirects, and a custom directory listing with")
		fmt.Fprintln(out, "secure-by-default file access.")
		fmt.Fprintln(out, "")
		fmt.Fprintf(out, "Usage of %s:\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "Htaccess:")
		fmt.Fprintln(out, "  If a .htaccess file exists in a directory (or any parent up to the served root),")
		fmt.Fprintln(out, "  its username/password override -username/-password for that subtree.")
		fmt.Fprintln(out, "  Format supports username/password entries with ':' or '=' (e.g. username: admin).")
		fmt.Fprintln(out, "  .htaccess is never served to clients.")
	}

	port := flag.Int("port", 8889, "Port to listen on")
	listenIP := flag.String("ip", "127.0.0.1", "IP to listen on")
	logFile := flag.String("log", "", "Log file path (empty for stdout)")
	directory := flag.String("dir", ".", "Directory to serve")
	CACertFile := flag.String("cacert", "", "Path to CA certificate file for TLS (optional).")
	certFile := flag.String("cert", "", "Path to host certificate file for TLS (optional)")
	keyFile := flag.String("key", "", "Path to private key file for TLS (optional)")
	clientCertAuth := flag.Bool("mtls", false, "Require client certificate for TLS (optional)")
	username := flag.String("username", "", "Username for basic auth (optional). Supports env:VAR or file:/path/to/file")
	password := flag.String("password", "", "Password for basic auth (optional). Supports env:VAR or file:/path/to/file")
	allowInsecure := flag.Bool("insecure", false, "Allow insecure symlinks and files (optional)")
	allowDotFiles := flag.Bool("allowdotfiles", false, "Allow files starting with a dot (optional)")
	allowedIPs := flag.String("allowedips", "", "Comma separated list of allowed IPs (optional)")
	uploadEnabled := flag.Bool("upload", false, "Enable raw file POSTs and browser uploads (optional)")
	uploadMaxMB := flag.Int("uploadmaxmb", 100, "Maximum size per uploaded file in MiB (optional, 0 for unlimited)")
	uploadOverwrite := flag.Bool("uploadoverwrite", false, "Allow uploaded files to overwrite existing files (optional)")
	trustProxyHeaders := flag.Bool("trustproxyheaders", false, "Trust X-Forwarded-For and X-Real-IP headers in request logs (optional)")

	var headersFlag multiValueFlag
	flag.Var(&headersFlag, "header", "HTTP headers to include in the response. Can specify multiple.")

	var redirectsFlag multiValueFlag
	flag.Var(&redirectsFlag, "redirect", "Redirect an exact /path to a destination (/path:destination). Can specify multiple.")

	var filtersFlag multiValueFlag
	flag.Var(&filtersFlag, "filter", "Glob patterns to hide from directory listings and block direct access. Can specify multiple.")

	var oneTimeDownloadDirsFlag multiValueFlag
	flag.Var(&oneTimeDownloadDirsFlag, "otd", "Directory whose files are deleted after one successful GET. Can specify multiple.")

	var oneTimeUploadDirsFlag multiValueFlag
	flag.Var(&oneTimeUploadDirsFlag, "otu", "Directory that accepts one-time uploads and blocks downloads. Can specify multiple.")

	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		return Config{}, err
	}
	if flag.NArg() != 0 {
		return Config{}, fmt.Errorf("unexpected positional arguments; use -dir to select the serving directory")
	}
	var emptyFlag string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ip", "dir", "username", "password", "cert", "key", "cacert":
			if f.Value.String() == "" {
				emptyFlag = f.Name
			}
		case "allowedips":
			if len(splitCommaList(f.Value.String())) == 0 {
				emptyFlag = f.Name
			}
		}
	})
	if emptyFlag != "" {
		return Config{}, fmt.Errorf("-%s requires a nonempty value", emptyFlag)
	}

	headers, err := parseHeaders(headersFlag)
	if err != nil {
		return Config{}, err
	}
	redirects, err := parseRedirects(redirectsFlag)
	if err != nil {
		return Config{}, err
	}
	cfg := Config{
		Port:                *port,
		ListenIP:            *listenIP,
		LogFile:             *logFile,
		Directory:           *directory,
		CACertFile:          *CACertFile,
		CertFile:            *certFile,
		KeyFile:             *keyFile,
		ClientCertAuth:      *clientCertAuth,
		Username:            *username,
		Password:            *password,
		AllowInsecure:       *allowInsecure,
		AllowDotFiles:       *allowDotFiles,
		AllowedIPs:          splitCommaList(*allowedIPs),
		Headers:             headers,
		Redirects:           redirects,
		FilterGlobs:         filtersFlag,
		UploadEnabled:       *uploadEnabled,
		UploadMaxMB:         *uploadMaxMB,
		UploadOverwrite:     *uploadOverwrite,
		OneTimeDownloadDirs: oneTimeDownloadDirsFlag,
		OneTimeUploadDirs:   oneTimeUploadDirsFlag,
		TrustProxyHeaders:   *trustProxyHeaders,
	}

	if err := Validate(cfg); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

func Validate(cfg Config) error {
	for _, pattern := range cfg.FilterGlobs {
		if err := security.ValidateGlob(pattern); err != nil {
			return fmt.Errorf("invalid -filter %q: %w", pattern, err)
		}
	}
	for _, dirs := range [][]string{cfg.OneTimeUploadDirs, cfg.OneTimeDownloadDirs} {
		for _, dir := range dirs {
			if strings.TrimSpace(dir) == "" {
				return fmt.Errorf("one-time transfer directory must have a nonempty path")
			}
		}
	}
	if strings.ContainsAny(cfg.ListenIP, "[]") {
		host, bracketed := strings.CutPrefix(cfg.ListenIP, "[")
		host, closed := strings.CutSuffix(host, "]")
		ip, err := netip.ParseAddr(host)
		if !bracketed || !closed || err != nil || !ip.Is6() {
			return fmt.Errorf("brackets in -ip require an IPv6 address")
		}
	}
	if int64(cfg.UploadMaxMB) > math.MaxInt64/(1<<20) {
		return fmt.Errorf("-uploadmaxmb exceeds the largest supported request size")
	}
	if (cfg.CertFile == "") != (cfg.KeyFile == "") {
		return fmt.Errorf("TLS requires both -cert and -key")
	}
	if cfg.ClientCertAuth && (cfg.CertFile == "" || cfg.KeyFile == "" || cfg.CACertFile == "") {
		return fmt.Errorf("-mtls requires -cert, -key, and -cacert")
	}
	if cfg.CACertFile != "" && cfg.CertFile == "" {
		return fmt.Errorf("-cacert requires -cert and -key")
	}
	return nil
}

func ResolveDir(dir string) (string, error) {
	abs, err := security.AbsoluteConfigPath(dir)
	if err != nil {
		return "", err
	}
	resolved, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("serving root is not a directory")
	}
	return resolved, nil
}
