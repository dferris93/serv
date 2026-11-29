# Working on serv

serv is a Go HTTP/HTTPS file server. Build with Go 1.27.4 or later using `make`. Run `./serv -dir ./test` for the example site or `./serv -h` for flag help. The default invocation serves the current directory at `http://127.0.0.1:8889/`. The operator guide and examples are in [README.md](README.md). The installed manual is built from [man/serv.1](man/serv.1).

## Runtime behavior

| Area | CLI and behavior to preserve |
| --- | --- |
| Serving | `-dir`, `-ip`, `-port`. Keep serving the root opened at startup if its pathname changes. Directories redirect to the trailing-slash URL and serve an accessible `index.html` or a sorted listing. GET and HEAD support validators and byte ranges. Files up to 1 MiB receive a strong SHA-256 ETag. |
| Logging | `-log` appends Common Log Format records to a dedicated file or uses stdout by default. `-trustproxyheaders` enables proxy addresses for logs. `-allowedips` checks the actual socket peer against IPs and CIDRs. |
| TLS | `-cert` is the server certificate or leaf-first chain. `-key` is its private key. Both are required for HTTPS. `-mtls` also requires a `-cacert` bundle of trusted client CAs. Minimum TLS version is 1.2. |
| Authentication | `-username` and `-password` must both resolve to nonempty values. They accept literals, `env:NAME` or `file:PATH` to JSON credentials. The nearest `.htaccess` overrides them for a subtree. Symlink routes must satisfy alias and target credentials. |
| Visibility | `-allowdotfiles` enables ordinary dotfiles. `-insecure` permits external symlinks and verified same-directory hardlinks. Filters and access rules still apply. Protect `.htaccess`, reserved staging names and configured TLS, credential and log files on reads, listings and uploads. |
| Routing and headers | Repeat `-filter` to block matching names, paths and descendants. Repeat `-redirect` for exact-path HTTP 302 redirects or `-header` for success headers. Preserve server-generated framing, validators and private cache policy. |
| Uploads | `-upload` enables one raw file POST per filename URL. `-uploadmaxmb` limits the whole request (default 100 MiB, zero for unlimited). `-uploadoverwrite` permits verified replacement. Ordinary filename POSTs support conditional writes. The browser supports selection and drag-and-drop with per-file progress. Ordinary browser uploads with overwrites enabled accept one file at a time. |
| One-time downloads | Repeat `-otd` for existing directories inside the served tree. A successful full GET claims, flushes, verifies and removes the file. HEAD, 304 and partial reads retain it. A full transfer needs a Linux read lease. |
| One-time uploads | Repeat `-otu` to enable write-only drop directories independently of `-upload`. Hide entries, store names with SHA-256 suffixes, reject duplicate content and report retryable scans. Upload and download scopes must be disjoint. |

## Code and validation

- `main.go` wires runtime inputs into the server. `internal/config` defines CLI flags. Access checks live in `internal/security`, the HTTP and transfer behavior in `internal/handler`, and TLS and access logging in their respective packages.
- Run `go test ./...` and `scripts/integration.sh` before committing and pushing. Use `go test -race ./...` for concurrency changes and `go vet ./...` for static checks. Install Node.js to exercise the rendered upload-form JavaScript in the Go tests.
- `scripts/integration.sh` is the CI entry point. It builds the binary by default and starts real listeners on loopback. `scripts/integration/` contains CLI, HTTP, transfer and browser scenarios. Add a live case there for changes visible to a client or operator. Use Go tests for filesystem races and injected failures that require precise timing.
- The integration runner needs Bash, Go, curl, OpenSSL, Python 3 and headless Chrome or Chromium. Run it as a regular user. Linux with lease and advisory-lock support exercises successful one-time consumption and overwrites. Install `setfacl` for POSIX ACL checks and enable IPv6 loopback for IPv6 listener coverage. Fixtures, browser state, generated certificates and uploads belong in temporary directories.
- Set `BIN_PATH` to test a prebuilt executable, `KEEP_TMP=1` to inspect fixtures, or `PID_FILE` to publish the current test server PID at an unused pathname. Update the README, manual and CLI help when changing user-visible options.
