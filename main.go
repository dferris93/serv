package main

import (
	jsonv1 "encoding/json"
	"encoding/json/v2"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"serv/internal/config"
	"serv/internal/handler"
	"serv/internal/logging"
	"serv/internal/security"
	"serv/internal/tlsconfig"
)

func main() {
	diagnostics, closeDiagnostics := startupDiagnostics(os.Stderr, os.Args[1:])
	defer closeDiagnostics()
	log.SetOutput(diagnostics.Writer())
	flag.CommandLine.SetOutput(diagnostics.Writer())
	cfg, err := config.Parse()
	if err != nil {
		log.Printf("Error parsing flags: %v", err)
		os.Exit(1)
	}

	if cfg.HashPassword {
		if err := hashPassword(os.Stdin, os.Stdout, diagnostics.Writer()); err != nil {
			log.Fatalf("Error hashing password: %v", err)
		}
		return
	}

	sensitiveFiles, err := security.ResolveSensitiveFiles(configurationInputs(cfg))
	if err != nil {
		log.Fatalf("Error configuring protected inputs: %v", err)
	}
	// Resolve inputs before creating a log, and compare the actual opened log
	// descriptor before startup warnings or request records can reach it.
	var protected []os.FileInfo
	for _, input := range sensitiveFiles {
		protected = append(protected, input.Info)
	}
	logging.ProtectDiagnostics(diagnostics, protected)
	log.SetOutput(diagnostics.Writer())
	flag.CommandLine.SetOutput(diagnostics.Writer())

	var linkKey *security.LinkKey
	if cfg.LinkKeyFile != "" {
		linkKey, err = security.ReadLinkKey(cfg.LinkKeyFile, sensitiveFiles)
		if err != nil {
			log.Fatalf("Error reading -linkkey: %v", err)
		}
		if cfg.DownloadLink != "" || cfg.UploadLink != "" {
			raw, purpose := cfg.DownloadLink, security.DownloadLink
			if cfg.UploadLink != "" {
				raw, purpose = cfg.UploadLink, security.UploadLink
			}
			link, err := linkKey.Issue(raw, purpose, time.Now().Add(cfg.LinkTTL))
			if err != nil {
				log.Fatal(err)
			}
			out, err := os.Stdout.Stat()
			if err != nil {
				log.Fatal(err)
			}
			for _, input := range protected {
				if os.SameFile(out, input) {
					log.Fatal("stdout shares a file with -linkkey")
				}
			}
			if _, err := fmt.Println(link); err != nil {
				log.Fatal(err)
			}
			return
		}
	}

	configuredRoot, err := security.AbsoluteConfigPath(cfg.Directory)
	if err != nil {
		log.Fatalf("Error getting working directory: %v", err)
	}
	dir, err := config.ResolveDir(configuredRoot)
	if err != nil {
		log.Printf("Error getting working directory: %v", err)
		os.Exit(1)
	}

	root, err := os.OpenRoot(dir)
	if err != nil {
		log.Fatalf("Open serving directory: %v", err)
	}
	defer root.Close()
	tree := security.Tree{Root: root, ConfiguredRoot: configuredRoot, AllowInsecure: cfg.AllowInsecure}

	logger, closeLog, err := logging.NewLogger(cfg.LogFile, protected...)
	if err != nil {
		log.Printf("Error opening log file: %v", err)
		os.Exit(1)
	}
	defer func() {
		if err := closeLog(); err != nil {
			log.Printf("Error closing log file: %v", err)
		}
	}()

	ipChecker, err := security.ParseAllowedIPs(cfg.AllowedIPs)
	if err != nil {
		log.Printf("Error parsing allowed IPs: %v", err)
		os.Exit(1)
	}

	if cfg.LogFile != "" && cfg.LogFile != "-" {
		logPaths, err := security.ResolveSensitiveFiles([]string{cfg.LogFile})
		if err != nil {
			log.Fatalf("Error protecting access log: %v", err)
		}
		sensitiveFiles = append(sensitiveFiles, logPaths...)
	}
	// The handler protects its access log descriptor. Protect a separately
	// redirected diagnostic stream as well, even after its file is renamed.
	if file := logging.LogFile(diagnostics.Writer()); file != nil {
		info, err := file.Stat()
		if err != nil {
			log.Fatalf("Error protecting diagnostic stream: %v", err)
		}
		if info.Mode().IsRegular() {
			sensitiveFiles = append(sensitiveFiles, security.SensitiveFile{Info: info})
		}
	}

	oneTimeDownloadDirs, err := handler.ResolveOneTimeDownloadDirs(tree, cfg.OneTimeDownloadDirs)
	if err != nil {
		log.Printf("Error configuring one-time download directories: %v", err)
		os.Exit(1)
	}

	oneTimeUploadDirs, err := handler.ResolveOneTimeUploadDirs(tree, cfg.OneTimeUploadDirs)
	if err != nil {
		log.Printf("Error configuring one-time upload directories: %v", err)
		os.Exit(1)
	}
	if err := handler.ValidateOneTimeDirSeparation(oneTimeDownloadDirs, oneTimeUploadDirs); err != nil {
		log.Printf("Error configuring one-time directories: %v", err)
		os.Exit(1)
	}

	creds, err := resolveBasicAuthCredentials(logger, cfg, sensitiveFiles...)
	if err != nil {
		log.Printf("Error configuring basic auth: %v", err)
		os.Exit(1)
	}

	h := &handler.Handler{
		Tree:                tree,
		AllowDotFiles:       cfg.AllowDotFiles,
		Compress:            cfg.Compress,
		AllowedHosts:        cfg.AllowedHosts,
		AllowedIPs:          ipChecker,
		Sensitive:           sensitiveFiles,
		Username:            creds.Username,
		Password:            creds.Password,
		PasswordHash:        creds.PasswordHash,
		Users:               creds.Users,
		LinkKey:             linkKey,
		Headers:             cfg.Headers,
		Redirects:           cfg.Redirects,
		FilterGlobs:         cfg.FilterGlobs,
		RequestChecks:       security.DefaultRequestChecks(),
		EntryFilters:        security.DefaultEntryFilters(),
		UploadEnabled:       cfg.UploadEnabled,
		Resume:              cfg.Resume,
		UploadMaxBytes:      maxUploadBytes(cfg.UploadMaxMB),
		UploadOverwrite:     cfg.UploadOverwrite,
		OneTimeDownloadDirs: oneTimeDownloadDirs,
		OneTimeUploadDirs:   oneTimeUploadDirs,
		TrustProxyHeaders:   cfg.TrustProxyHeaders,
		Logger:              logger,
	}

	addr, tcpNetwork, udpNetwork := listenNetworks(cfg.ListenIP, cfg.Port)
	limits := newClientLimits(cfg.MaxConnections, cfg.Bandwidth)
	// Delays imposed by pacing must occur outside each network I/O deadline.
	server := newHTTPServer(addr, withTransferTimeout(limits.limitBandwidth(h), cfg.TransferTimeout))

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		config, err := tlsconfig.Configure(cfg.CACertFile, cfg.CertFile, cfg.KeyFile, cfg.ClientCertAuth, sensitiveFiles...)
		if err != nil {
			log.Printf("Error configuring TLS: %v", err)
			os.Exit(1)
		}
		h.RotatedInputs = new(security.InputHistory)
		reload := tlsconfig.EnableReload(config, cfg.CertFile, cfg.KeyFile, h.RotatedInputs)
		stop := watchCertificate(reload)
		defer stop()
		server.TLSConfig = config
	}

	tcp, err := net.Listen(tcpNetwork, addr)
	if err == nil {
		listener := limits.listener(tcp)
		if cfg.HTTP3 {
			err = serveWithHTTP3(server, listener, udpNetwork, limits)
		} else if server.TLSConfig != nil {
			err = server.ServeTLS(listener, "", "")
		} else {
			err = server.Serve(listener)
		}
	}

	if err != nil {
		log.Printf("Error starting server: %v", err)
		os.Exit(1)
	}
}

// Generic TCP and UDP can widen a wildcard bind to both IP families.
// Pin literal addresses, including wildcards, to their own family.
func listenNetworks(host string, port int) (address, tcpNetwork, udpNetwork string) {
	host = strings.Trim(host, "[]") // Bracketed literals were validated in config.Parse.
	if host == "*" {
		host = ""
	}
	address = net.JoinHostPort(host, strconv.Itoa(port))
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Let the OS choose for the explicit dual-stack wildcard, and
		// preserve Go's normal address selection for hostnames.
		return address, "tcp", "udp"
	}
	if ip.Unmap().Is4() {
		return address, "tcp4", "udp4"
	}
	return address, "tcp6", "udp6"
}

func watchCertificate(reload func() error) func() {
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			if err := reload(); err != nil {
				log.Printf("TLS certificate reload failed, retaining previous pair: %v", err)
				continue
			}
			log.Print("TLS certificate reloaded")
		}
	}()
	return func() {
		signal.Stop(hup)
		close(hup)
	}
}

// Flag parsing can itself print usage or exit on errors. Identify potential
// input collisions before that first diagnostic, even for a malformed CLI.
func startupDiagnostics(stderr *os.File, args []string) (*log.Logger, func() error) {
	var inputs []os.FileInfo
	if info, err := stderr.Stat(); err == nil && info.Mode().IsRegular() {
		for i, arg := range args {
			if !strings.HasPrefix(arg, "-") {
				continue
			}
			name, value, assigned := strings.Cut(strings.TrimLeft(arg, "-"), "=")
			if !assigned && i+1 < len(args) {
				value = args[i+1]
			}
			switch name {
			case "username", "password", "passwordhash":
				var ok bool
				if value, ok = strings.CutPrefix(value, "file:"); !ok {
					continue
				}
			case "cert", "key", "cacert", "users", "linkkey":
			default:
				continue
			}
			if st, err := os.Stat(value); err == nil {
				inputs = append(inputs, st)
			}
		}
	}
	return logging.NewDiagnosticLogger(stderr, inputs...)
}

func configurationInputs(cfg config.Config) []string {
	paths := []string{cfg.CACertFile, cfg.CertFile, cfg.KeyFile, cfg.UsersFile, cfg.LinkKeyFile}
	for _, value := range []string{cfg.Username, cfg.Password, cfg.PasswordHash} {
		if p, ok := strings.CutPrefix(value, "file:"); ok {
			paths = append(paths, p)
		}
	}
	return paths
}

func newHTTPServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}
}

func maxUploadBytes(maxMB int) int64 {
	if maxMB < 0 {
		maxMB = 100
	}
	if maxMB == 0 {
		return 0
	}
	return int64(maxMB) * 1024 * 1024
}

type basicAuthCredentials struct {
	Users        *security.Users
	Username     string
	Password     string
	PasswordHash string
}

func resolveBasicAuthCredentials(logger *log.Logger, cfg config.Config, protected ...security.SensitiveFile) (basicAuthCredentials, error) {
	if cfg.UsersFile != "" {
		content, err := security.ReadConfigInput(cfg.UsersFile, protected)
		if err != nil {
			return basicAuthCredentials{}, fmt.Errorf("read -users: %w", err)
		}
		users, err := security.ParseUsers(content)
		if err != nil {
			return basicAuthCredentials{}, fmt.Errorf("invalid -users file: %w", err)
		}
		return basicAuthCredentials{Users: users}, nil
	}
	fileCache := map[string]basicAuthCredentials{}
	var creds basicAuthCredentials
	var err error
	creds.Username, err = resolveCredentialValue(logger, "username", cfg.Username, false, fileCache, protected...)
	if err != nil {
		return basicAuthCredentials{}, err
	}
	if cfg.PasswordHash != "" {
		creds.PasswordHash, err = resolveCredentialValue(logger, "passwordhash", cfg.PasswordHash, false, fileCache, protected...)
		if err == nil {
			err = security.ValidatePasswordHash(creds.PasswordHash)
		}
	} else {
		creds.Password, err = resolveCredentialValue(logger, "password", cfg.Password, true, fileCache, protected...)
	}
	if err != nil {
		return basicAuthCredentials{}, err
	}
	if (creds.Username == "") != (creds.Password == "" && creds.PasswordHash == "") {
		return basicAuthCredentials{}, fmt.Errorf("both username and password must be configured for basic auth")
	}
	return creds, nil
}

func resolveCredentialValue(logger *log.Logger, label string, value string, warnOnPlain bool, fileCache map[string]basicAuthCredentials, protected ...security.SensitiveFile) (string, error) {
	const envPrefix = "env:"
	if strings.HasPrefix(value, envPrefix) {
		key := strings.TrimPrefix(value, envPrefix)
		if key == "" {
			return "", fmt.Errorf("%s environment variable name is empty", label)
		}
		environmentValue, ok := os.LookupEnv(key)
		if !ok {
			return "", fmt.Errorf("%s environment variable %q is not set", label, key)
		}
		if environmentValue == "" {
			return "", fmt.Errorf("%s environment variable %q is empty", label, key)
		}
		return environmentValue, nil
	}

	const filePrefix = "file:"
	if strings.HasPrefix(value, filePrefix) {
		path := strings.TrimPrefix(value, filePrefix)
		if path == "" {
			return "", fmt.Errorf("%s file path is empty", label)
		}
		creds, ok := fileCache[path]
		if !ok {
			content, err := security.ReadConfigInput(path, protected)
			if err != nil {
				return "", fmt.Errorf("read %s credential file %q: %w", label, path, err)
			}
			// Preserve case-insensitive JSON field names and reject duplicate
			// fields, including a second spelling of the same credential.
			var fields struct {
				Username     string  `json:"username"`
				Password     *string `json:"password"`
				PasswordHash *string `json:"passwordhash"`
			}
			if err := json.Unmarshal(content, &fields, json.MatchCaseInsensitiveNames(true), jsonv1.MatchCaseSensitiveDelimiter(true)); err != nil {
				// A JSON syntax error can include part of the credential.
				return "", fmt.Errorf("could not parse %s credential file %q as JSON", label, path)
			}
			creds.Username = fields.Username
			switch {
			case fields.Password != nil && fields.PasswordHash != nil:
				return "", fmt.Errorf("credential file %q contains both password and passwordhash", path)
			case fields.Password != nil:
				creds.Password = *fields.Password
			case fields.PasswordHash != nil:
				creds.PasswordHash = *fields.PasswordHash
			}
			fileCache[path] = creds
		}

		resolved := creds.Username
		switch label {
		case "password":
			resolved = creds.Password
		case "passwordhash":
			resolved = creds.PasswordHash
		}
		if resolved == "" {
			return "", fmt.Errorf("%s missing in credential file %q", label, path)
		}
		return resolved, nil
	}

	if warnOnPlain && value != "" {
		logger.Printf("Warning: password provided via -password is visible to other users; use env:<VAR> or file:<PATH> instead")
	}

	return value, nil
}
