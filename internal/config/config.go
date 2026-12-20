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
	"time"

	"serv/internal/security"
)

type Config struct {
	TransferTimeout     time.Duration
	Bandwidth           int64
	MaxConnections      int
	Port                int
	ListenIP            string
	AllowedHosts        security.HostChecker
	LogFile             string
	Directory           string
	CACertFile          string
	CertFile            string
	KeyFile             string
	HTTP3               bool
	ClientCertAuth      bool
	Username            string
	Password            string
	PasswordHash        string
	UsersFile           string
	HashPassword        bool
	LinkKeyFile         string
	DownloadLink        string
	UploadLink          string
	LinkTTL             time.Duration
	AllowInsecure       bool
	AllowDotFiles       bool
	Compress            bool
	AllowedIPs          []string
	Headers             map[string]string
	Redirects           map[string]string
	FilterGlobs         []string
	UploadEnabled       bool
	Resume              bool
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
		fmt.Fprintln(out, "Share a directory over HTTP or HTTPS. Uploads are disabled by default.")
		fmt.Fprintln(out, "Run serv without flags to browse the current directory on 127.0.0.1:8889.")
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "Usage:")
		fmt.Fprintf(out, "  %s [options]\n", os.Args[0])
		fmt.Fprintf(out, "  %s -hashpassword\n", os.Args[0])
		fmt.Fprintf(out, "  %s -linkkey FILE -linkttl DURATION (-downloadlink URL | -uploadlink URL)\n\n", os.Args[0])
		flag.PrintDefaults()
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "Per-directory authentication:")
		fmt.Fprintln(out, "  If a .htaccess file exists in a directory (or any parent up to the served root),")
		fmt.Fprintln(out, "  its credentials override the global credentials for that subtree.")
		fmt.Fprintln(out, "  Use username and either password or passwordhash with ':' or '='.")
		fmt.Fprintln(out, "  For multiple users use a single users: line with the JSON object from -users.")
		fmt.Fprintln(out, "  .htaccess is never served to clients.")
		fmt.Fprintln(out, "")
		fmt.Fprintln(out, "Basic auth limits:")
		fmt.Fprintln(out, "  Eight failures in 30s pause attempts from the same peer IP for 5s (HTTP 429).")
		fmt.Fprintln(out, "  The process limits concurrent bcrypt checks to 2 through 8 based on GOMAXPROCS.")
		fmt.Fprintln(out, "  If all slots are busy, serv returns HTTP 503.")
		fmt.Fprintln(out, "  Follow Retry-After for either response.")
	}

	transferTimeout := flag.Duration("transfertimeout", 30*time.Second, "Idle limit per request body read and response write (e.g. 1m, 0 to disable)")
	bandwidth := flag.Int64("bandwidth", 0, "Aggregate upload and download body bytes per second per peer IP (0 for unlimited)")
	maxConnections := flag.Int("maxconnections", 0, "Maximum simultaneous connections per peer IP, including idle connections (0 for unlimited)")
	port := flag.Int("port", 8889, "TCP port (also UDP with -http3), 0 for an available port")
	listenIP := flag.String("ip", "127.0.0.1", "Listen address or hostname (0.0.0.0 for IPv4 only, :: for IPv6 only, '*' for both where supported)")
	logFile := flag.String("log", "", "Log file path (empty for stdout)")
	directory := flag.String("dir", ".", "Directory to serve")
	CACertFile := flag.String("cacert", "", "Path to CA certificate file for TLS (optional).")
	certFile := flag.String("cert", "", "TLS server certificate or leaf-first chain. Checked with -key at startup and on SIGHUP reload")
	keyFile := flag.String("key", "", "Private key matching the TLS server certificate")
	http3 := flag.Bool("http3", false, "Also serve HTTP/3 on the same UDP port as HTTPS (requires -cert and -key)")
	clientCertAuth := flag.Bool("mtls", false, "Require client certificate for TLS (optional)")
	username := flag.String("username", "", "Username for basic auth (optional). Supports env:VAR or file:/path/to/file")
	password := flag.String("password", "", "Password for basic auth (optional). Supports env:VAR or file:/path/to/file")
	passwordHash := flag.String("passwordhash", "", "Basic auth bcrypt hash. Accepts a literal, env:VAR or file:PATH (JSON passwordhash). Use with -username only in place of -password")
	hashPassword := flag.Bool("hashpassword", false, "Read one password (1 to 72 bytes) from stdin, print its bcrypt hash and exit. Use alone")
	usersFile := flag.String("users", "", "Basic auth JSON file mapping usernames to bcrypt hashes. Mutually exclusive with -username, -password and -passwordhash")
	linkKey := flag.String("linkkey", "", "Require signed links for all requests using a protected 32-byte key file")
	downloadLink := flag.String("downloadlink", "", "Print a signed download URL and exit. Use only with -linkkey and -linkttl")
	uploadLink := flag.String("uploadlink", "", "Print a signed upload URL and exit. Use only with -linkkey and -linkttl")
	linkTTL := flag.Duration("linkttl", 0, "Validity of a new signed URL, e.g. 10m. Required for -downloadlink or -uploadlink")
	allowInsecure := flag.Bool("insecure", false, "Allow insecure symlinks and files (optional)")
	allowDotFiles := flag.Bool("allowdotfiles", false, "Allow files starting with a dot (optional)")
	compress := flag.Bool("compress", false, "Negotiate zstd and gzip for public text files (ranges and private responses stay uncompressed)")
	allowedIPs := flag.String("allowedips", "", "Comma separated list of allowed IPs (optional)")
	uploadEnabled := flag.Bool("upload", false, "Enable raw file POSTs and browser uploads (optional)")
	resume := flag.Bool("resume", false, "Allow resumable Content-Range POSTs (8 sessions per uploader, 64 total, byte quotas, 15m idle expiry)")
	uploadMaxMB := flag.Int("uploadmaxmb", 100, "Maximum MiB per file (0 allows unlimited single POSTs and resumable files up to 1 GiB)")
	uploadOverwrite := flag.Bool("uploadoverwrite", false, "Allow uploaded files to overwrite existing files (optional)")
	trustProxyHeaders := flag.Bool("trustproxyheaders", false, "Trust X-Forwarded-For and X-Real-IP headers in request logs (optional)")

	var hostsFlag multiValueFlag
	flag.Var(&hostsFlag, "host", "Allow an additional HTTP hostname (ASCII, no port). Repeat for each name. Signed links verify their own host and port")

	var headersFlag multiValueFlag
	flag.Var(&headersFlag, "header", "Set a response header on successful files, listings and signed upload forms. Can specify multiple.")

	var redirectsFlag multiValueFlag
	flag.Var(&redirectsFlag, "redirect", "Redirect an exact /path to a destination (/path:destination). Can specify multiple.")

	var filtersFlag multiValueFlag
	flag.Var(&filtersFlag, "filter", "Glob patterns to hide from directory listings and block direct access. Can specify multiple.")

	var oneTimeDownloadDirsFlag multiValueFlag
	flag.Var(&oneTimeDownloadDirsFlag, "otd", "Directory whose files are deleted after one successful GET. Can specify multiple.")

	var oneTimeUploadDirsFlag multiValueFlag
	flag.Var(&oneTimeUploadDirsFlag, "otu", "Write-only upload directory. Reject duplicates across the drop or per signed link with -linkkey. Can specify multiple.")

	if err := flag.CommandLine.Parse(os.Args[1:]); err != nil {
		return Config{}, err
	}
	if flag.NArg() != 0 {
		return Config{}, fmt.Errorf("unexpected positional arguments; use -dir to select the serving directory")
	}
	if *hashPassword && flag.NFlag() != 1 {
		return Config{}, fmt.Errorf("-hashpassword must be used alone")
	}
	var emptyFlag string
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "ip", "dir", "username", "password", "passwordhash", "users", "cert", "key", "cacert", "linkkey", "downloadlink", "uploadlink":
			if f.Value.String() == "" {
				emptyFlag = f.Name
			}
		case "linkttl":
			if *linkTTL < time.Millisecond {
				emptyFlag = f.Name
			}
		case "allowedips":
			if len(splitCommaList(f.Value.String())) == 0 {
				emptyFlag = f.Name
			}
		}
	})
	if emptyFlag == "linkttl" {
		return Config{}, fmt.Errorf("-linkttl must be at least 1ms")
	}
	if emptyFlag != "" {
		return Config{}, fmt.Errorf("-%s requires a nonempty value", emptyFlag)
	}

	if *downloadLink != "" || *uploadLink != "" {
		if *linkKey == "" || *linkTTL == 0 || flag.NFlag() != 3 {
			return Config{}, fmt.Errorf("use exactly -linkkey, -linkttl and either -downloadlink or -uploadlink")
		}
	} else if *linkTTL != 0 {
		return Config{}, fmt.Errorf("-linkttl requires -downloadlink or -uploadlink")
	}

	hosts, err := security.ParseAllowedHosts(*listenIP, hostsFlag)
	if err != nil {
		return Config{}, err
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
		TransferTimeout:     *transferTimeout,
		Bandwidth:           *bandwidth,
		MaxConnections:      *maxConnections,
		Port:                *port,
		ListenIP:            *listenIP,
		AllowedHosts:        hosts,
		LogFile:             *logFile,
		Directory:           *directory,
		CACertFile:          *CACertFile,
		CertFile:            *certFile,
		KeyFile:             *keyFile,
		HTTP3:               *http3,
		ClientCertAuth:      *clientCertAuth,
		Username:            *username,
		Password:            *password,
		PasswordHash:        *passwordHash,
		UsersFile:           *usersFile,
		HashPassword:        *hashPassword,
		LinkKeyFile:         *linkKey,
		LinkTTL:             *linkTTL,
		DownloadLink:        *downloadLink,
		UploadLink:          *uploadLink,
		AllowInsecure:       *allowInsecure,
		AllowDotFiles:       *allowDotFiles,
		Compress:            *compress,
		AllowedIPs:          splitCommaList(*allowedIPs),
		Headers:             headers,
		Redirects:           redirects,
		FilterGlobs:         filtersFlag,
		UploadEnabled:       *uploadEnabled,
		Resume:              *resume,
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
	if cfg.UsersFile != "" && (cfg.Username != "" || cfg.Password != "" || cfg.PasswordHash != "") {
		return fmt.Errorf("-users conflicts with -username, -password and -passwordhash")
	}
	if cfg.PasswordHash != "" && (cfg.Password != "" || cfg.Username == "") {
		return fmt.Errorf("-passwordhash requires -username and conflicts with -password")
	}
	if cfg.TransferTimeout < 0 {
		return fmt.Errorf("-transfertimeout must not be negative")
	}
	if cfg.Bandwidth < 0 {
		return fmt.Errorf("-bandwidth must not be negative")
	}
	if cfg.MaxConnections < 0 {
		return fmt.Errorf("-maxconnections must not be negative")
	}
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
	if cfg.HTTP3 && cfg.CertFile == "" {
		return fmt.Errorf("-http3 requires -cert and -key")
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
