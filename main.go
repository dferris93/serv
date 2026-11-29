package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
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

	credentialFileCache := map[string]basicAuthCredentials{}
	username, password, err := resolveBasicAuthCredentials(logger, cfg.Username, cfg.Password, credentialFileCache, sensitiveFiles...)
	if err != nil {
		log.Printf("Error configuring basic auth: %v", err)
		os.Exit(1)
	}

	h := &handler.Handler{
		Tree:                tree,
		AllowDotFiles:       cfg.AllowDotFiles,
		AllowedIPs:          ipChecker,
		Sensitive:           sensitiveFiles,
		Username:            username,
		Password:            password,
		Headers:             cfg.Headers,
		Redirects:           cfg.Redirects,
		FilterGlobs:         cfg.FilterGlobs,
		RequestChecks:       security.DefaultRequestChecks(),
		EntryFilters:        security.DefaultEntryFilters(),
		UploadEnabled:       cfg.UploadEnabled,
		UploadMaxBytes:      maxUploadBytes(cfg.UploadMaxMB),
		UploadOverwrite:     cfg.UploadOverwrite,
		OneTimeDownloadDirs: oneTimeDownloadDirs,
		OneTimeUploadDirs:   oneTimeUploadDirs,
		TrustProxyHeaders:   cfg.TrustProxyHeaders,
		Logger:              logger,
	}

	host := strings.Trim(cfg.ListenIP, "[]") // Bracketed literals were validated in config.Parse.
	addr := net.JoinHostPort(host, strconv.Itoa(cfg.Port))
	server := newHTTPServer(addr, h)

	if cfg.CertFile != "" && cfg.KeyFile != "" {
		config, err := tlsconfig.Configure(cfg.CACertFile, cfg.CertFile, cfg.KeyFile, cfg.ClientCertAuth, sensitiveFiles...)
		if err != nil {
			log.Printf("Error configuring TLS: %v", err)
			os.Exit(1)
		}
		server.TLSConfig = config
		err = server.ListenAndServeTLS("", "")
	} else {
		err = server.ListenAndServe()
	}

	if err != nil {
		log.Printf("Error starting server: %v", err)
		os.Exit(1)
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
			case "username", "password":
				var ok bool
				if value, ok = strings.CutPrefix(value, "file:"); !ok {
					continue
				}
			case "cert", "key", "cacert":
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
	paths := []string{cfg.CACertFile, cfg.CertFile, cfg.KeyFile}
	for _, value := range []string{cfg.Username, cfg.Password} {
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
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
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
	Username string `json:"username"`
	Password string `json:"password"`
}

func resolveBasicAuthCredentials(logger *log.Logger, usernameValue string, passwordValue string, fileCache map[string]basicAuthCredentials, protected ...security.SensitiveFile) (string, string, error) {
	username, err := resolveCredentialValue(logger, "username", usernameValue, false, fileCache, protected...)
	if err != nil {
		return "", "", err
	}
	password, err := resolveCredentialValue(logger, "password", passwordValue, true, fileCache, protected...)
	if err != nil {
		return "", "", err
	}

	if (usernameValue != "" || passwordValue != "") && (username == "" || password == "") {
		return "", "", fmt.Errorf("both username and password must be configured for basic auth")
	}

	return username, password, nil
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
			if err := json.Unmarshal(content, &creds); err != nil {
				return "", fmt.Errorf("parse %s credential file %q as JSON: %w", label, path, err)
			}
			fileCache[path] = creds
		}

		if label == "password" {
			if creds.Password == "" {
				return "", fmt.Errorf("password missing in credential file %q", path)
			}
			return creds.Password, nil
		}
		if creds.Username == "" {
			return "", fmt.Errorf("username missing in credential file %q", path)
		}
		return creds.Username, nil
	}

	if warnOnPlain && value != "" {
		logger.Printf("Warning: password provided via -password is visible to other users; use env:<VAR> or file:<PATH> instead")
	}

	return value, nil
}
