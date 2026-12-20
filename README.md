# serv

serv shares a directory over HTTP or HTTPS. You can give people separate accounts, send [expiring links](#expiring-links), accept [resumable uploads](#resumable-uploads) in a write-only directory, or remove a file after a full download.

serv focuses on file transfers. Caddy can handle automatic certificate renewal and reverse proxying for a public deployment. When running serv directly, you can reload a renewed certificate and key with SIGHUP.

## Getting started

Building requires Go 1.27.5 or newer. Build and run from the checkout with these commands.

```sh
git clone https://github.com/dferris93/serv.git
cd serv
make
./serv -dir ./test
```

Open `http://127.0.0.1:8889/` to view the example site. Running `./serv` with no flags serves the current directory on that same loopback address. To listen on all IPv4 interfaces and log requests to a file, run `./serv -dir "$HOME/public_html" -ip 0.0.0.0 -port 8080 -log "$HOME/access_log"`.

Earlier versions could accept both IPv4 and IPv6 connections with either wildcard address. Now `-ip 0.0.0.0` accepts only IPv4 and `-ip ::` accepts only IPv6, for both TCP and QUIC. To listen on all interfaces of both families where the OS supports it, use `-ip '*'`. Quote the asterisk to prevent shell expansion.

`make install` installs the binary and manual under `/usr/local` by default. Set `PREFIX` to choose another prefix.

GitHub Actions runs unit and integration tests before packaging. Pull requests, branch builds and manual runs (even on a tag) build snapshots with read-only access to repository contents. Only a push that creates or moves a `v*` tag grants the release job write access to publish Linux x86_64 and arm64 binaries, DEBs and RPMs.

## Usage

Run `./serv [options]` or `./serv -h` for help. Use `-dir` to select the serving directory. Boolean options are off by default.

| Option | Behavior |
| --- | --- |
| `-dir PATH` | Serve this directory. Defaults to the current directory. |
| `-compress` | Negotiate Zstandard (`zstd`) or gzip for public text files. Range requests and private transfers keep their original bytes. |
| `-ip ADDRESS` | Listen on one IP address or hostname. Defaults to `127.0.0.1`. Use `0.0.0.0` for all IPv4 interfaces, `::` for all IPv6 interfaces or `'*'` for both where supported. |
| `-host NAME` | Allow an additional HTTP hostname. Supply one ASCII name without a port or wildcard. Repeat for additional names. |
| `-port N` | Listen on this TCP port and, with `-http3`, the same UDP port. Defaults to `8889`. Use `0` to let the OS choose a port. |
| `-transfertimeout DURATION` | Set the inactivity timeout for body reads and response writes. The default is `30s`. Use `1m` for one minute or `0` to disable it. |
| `-bandwidth N` | Limit the combined upload and download body bytes per second for each peer IP. Defaults to `0` for unlimited. |
| `-maxconnections N` | Limit simultaneous connections per peer IP, including idle connections. Defaults to `0` for unlimited. |
| `-log PATH` | Append Common Log Format records here. An empty value or `-` uses stdout. |
| `-trustproxyheaders` | Use a proxy-supplied IP in access logs. The IP allowlist always checks the socket peer. |
| `-cert FILE` | PEM server certificate. For a chain, put the leaf first and append the issuing intermediate certificates. Requires `-key`. SIGHUP reloads the pair. |
| `-key FILE` | PEM private key matching the server certificate. Requires `-cert`. |
| `-http3` | Add HTTP/3 over QUIC to HTTPS. Requires `-cert` and `-key`. |
| `-mtls` | Require and verify a client certificate. Requires `-cert`, `-key` and `-cacert`. |
| `-cacert FILE` | Trusted CA certificates in PEM format for TLS. With mTLS, these are the issuers trusted for client authentication. |
| `-username VALUE` | Basic auth username. Accepts a literal, `env:NAME` or `file:PATH` to JSON credentials. Requires either `-password` or `-passwordhash`. |
| `-password VALUE` | Basic auth password. Accepts the same sources as the username. Literal passwords are visible in the process arguments. |
| `-passwordhash VALUE` | Basic auth bcrypt hash. Accepts a literal, `env:NAME` or `file:PATH` to JSON containing `passwordhash`. Requires `-username` and conflicts with `-password`. |
| `-hashpassword` | Read one password from stdin, print a bcrypt hash to stdout and exit. Use alone. |
| `-users PATH` | Load a JSON object mapping usernames to bcrypt hashes at startup. Mutually exclusive with `-username`, `-password` and `-passwordhash`. |
| `-linkkey FILE` | Require a signed URL for every file request on this listener. Supply a private file with exactly 32 random bytes. |
| `-downloadlink URL` | Sign an absolute file URL for GET and HEAD, print it and exit. Use with `-linkkey` and `-linkttl`. |
| `-uploadlink URL` | Sign an absolute filename URL for a browser upload or raw POST, print it and exit. Use with `-linkkey` and `-linkttl`. |
| `-linkttl DURATION` | Set the validity of one new link, e.g. `30m` or `24h`. Required when signing. |
| `-allowedips LIST` | Allow requests from these comma-separated IP addresses and CIDR networks. |
| `-allowdotfiles` | Permit dotfiles subject to the protected-file and filter rules below. |
| `-insecure` | Permit external symlink targets and eligible same-directory hardlinks. The access rules below still apply. |
| `-filter GLOB` | Hide matching entries and block matching routes and uploads. Repeat for additional patterns. |
| `-header 'NAME: VALUE'` | Set a header on successful file responses, directory listings and signed upload forms, including HTTP 304 responses. Repeat for additional fields. |
| `-redirect 'FROM:TO'` | Return HTTP 302 for an exact URL path after access checks. The destination may be a path or an absolute URL. Repeat for additional paths. |
| `-upload` | Enable raw filename POSTs and the upload form on directory listings. |
| `-resume` | Enable [resumable uploads](#resumable-uploads) and automatic browser chunk retries where uploads are allowed. |
| `-uploadmaxmb N` | Maximum size per uploaded file in MiB. Defaults to 100. Zero allows unlimited single POSTs and resumable files up to 1 GiB. Negative values select the default. |
| `-uploadoverwrite` | Allow ordinary uploads to replace existing regular files. Use with `-upload`. |
| `-otd DIR` | Delete a file after one successful full GET. Repeat for additional directories. |
| `-otu DIR` | Accept uploads, hide directory contents and block downloads in this directory. Repeat for additional directories. |

Both one-time options require existing directories inside the serving tree. Relative paths start at the served root. Download and upload scopes must be disjoint.

## Examples

* Serve behind a reverse proxy that preserves the public `Host` header

```sh
./serv -dir public -host files.example.org -host archive.example.org
```

By default, serv accepts requests for the connection's local IP address, the hostname supplied to `-ip`, and `localhost` on loopback. Even on wildcard listeners, other hostnames receive HTTP 421 unless listed with `-host`. This helps prevent DNS rebinding. If clients already use a public hostname, add it when upgrading. Configure the proxy to preserve `Host` and restrict which names it routes to serv. Forwarded host headers are ignored.

Hostnames match case-insensitively with an optional trailing dot. Ordinary requests can omit the port or specify any port from 1 to 65535, so a proxy can use a different public port. [Expiring links](#expiring-links) check the signed host and port independently and need no `-host` option.

* Serve over HTTPS using a certificate and matching key stored outside the served directory. The example creates a local, self-signed test certificate.

```sh
mkdir -p tls public
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
  -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' -keyout tls/server.key -out tls/server.crt
./serv -dir public -cert tls/server.crt -key tls/server.key -port 8443
# Run in a second terminal
curl --cacert tls/server.crt https://localhost:8443/
```

* Serve HTTP/3 alongside HTTP/1.1 and HTTP/2

```sh
./serv -dir public -cert tls/server.crt -key tls/server.key -port 8443 -http3
# With a curl build that supports HTTP/3
curl --http3-only --cacert tls/server.crt https://localhost:8443/
```

Allow both TCP and UDP on the chosen port. If either bind fails, serv exits. The HTTPS listener advertises HTTP/3 with `Alt-Svc`. QUIC requires TLS 1.3 and disables 0-RTT because even a GET can consume a one-time file. Both listeners share the certificate, client authentication, transfer policies and per-IP limits.

* Reload a renewed server certificate

After your certificate manager replaces both files at their configured paths, run `kill -HUP "$serv_pid"` with the PID of the HTTPS server. Keep keys and renewal files outside the served tree. Check stderr for `TLS certificate reloaded` or an error. New full handshakes use the replacement pair. Active connections and transfers continue uninterrupted.

At startup and on SIGHUP, serv checks that the key matches, each certificate is currently valid for server authentication, and each issuer in the supplied chain signed the preceding certificate. A failed check stops startup. A failed reload keeps the previous pair active. Verify the hostname and client trust separately. Restart to change the `-cacert` trust bundle.

* Generate a bcrypt hash and use it for Basic Auth

```sh
creds="$(mktemp)"
hash="$(./serv -hashpassword)" &&
  printf '{"username":"admin","passwordhash":"%s"}\n' "$hash" >"$creds" &&
  ./serv -dir public -username "file:$creds" -passwordhash "file:$creds"
```

The prompt disables terminal echo. For scripts, pipe a single password to `-hashpassword` and close stdin. The password must be 1 to 72 bytes, excluding an optional final LF or CRLF. New hashes use bcrypt cost 10. serv accepts bcrypt `$2a$`, `$2b$` and `$2y$` with costs 04 through 16. Clients still send the original password, so use HTTPS on the network.

Provide a nonempty username with exactly one password or hash. The `password` and `passwordhash` fields are mutually exclusive. Plain passwords remain literal, even when they look like hashes. Missing environment variables, unreadable credential files, invalid credential JSON, malformed hashes or partial credentials stop startup. TLS and credential inputs must resolve to regular files. If an input is replaced while serv starts, retry startup with the intended files in place.

* Give two users separate passwords with the same access

```sh
users="$(mktemp)" &&
  alice="$(./serv -hashpassword)" &&
  bob="$(./serv -hashpassword)" &&
  printf '{"alice":"%s","bob":"%s"}\n' "$alice" "$bob" >"$users" &&
  ./serv -dir public -users "$users"
```

Enter Alice's password first, then Bob's. The JSON object must have at least one entry. Names are unique and case-sensitive. They cannot be empty or contain a colon, control characters or surrounding whitespace. Restart serv after changing the file.

Basic Auth limits apply to global and `.htaccess` credentials across all connections and streams. After eight failed attempts from one socket peer IP in a 30-second window, serv returns HTTP 429 for further credentials from that IP for five seconds. Requests without credentials still receive the usual 401 challenge. serv tracks up to 4,096 recently failing IPs. Clients behind a NAT or proxy share the same limit, even with `-trustproxyheaders`. Configure per-client throttling at the trusted proxy.

The process permits as many simultaneous bcrypt checks as its startup `GOMAXPROCS`, with a minimum of two and a maximum of eight. When all slots are in use, a new check returns HTTP 503. For both 429 and 503, wait the number of seconds in `Retry-After` before retrying.

* Use HTTP Basic Auth with environment variables
```
export SERV_USER=admin
export SERV_PASS=admin
./serv -username env:SERV_USER -password env:SERV_PASS
```

* Use HTTP Basic Auth with a JSON credentials file
```
creds="$(mktemp)"
cat >"$creds" <<'EOF'
{"username":"admin","password":"admin"}
EOF
./serv -dir public -username "file:$creds" -password "file:$creds"
```

* Use HTTP Basic Auth with .htaccess (per-directory override)
```
hash="$(./serv -hashpassword)" &&
  printf 'username: admin\npasswordhash: %s\n' "$hash" > /path/to/served/.htaccess &&
  ./serv -dir /path/to/served
```
* If a `.htaccess` file exists in a directory (or any parent up to the served root), its credentials override the global credentials for that subtree. Use one `username` with one `passwordhash` or `password`. To allow multiple users, put `users:` and the same JSON object as `-users` on a single line in `.htaccess`. Mixing these formats or duplicating entries blocks the subtree.

* Use HTTP Basic Auth with TLS
```
./serv -dir public -cert tls/server.crt -key tls/server.key -username env:SERV_USER -password env:SERV_PASS
```

* Delete files after one successful download
```
mkdir -p /path/to/served/once
./serv -dir /path/to/served -otd once
```
Publish completed files under `once` by closing them and renaming them into place. After a full GET, serv flushes the response to the transport. A flush error or a request already canceled at that point leaves the file available. Once the flush succeeds with the request still active, serv finishes local verification and removal even if the client closes the connection. If the source changes during delivery, serv can abort the response after headers have been sent and retains the file. HEAD, conditional 304, and range 206 responses leave it in place. serv sends `Cache-Control: no-store` and declines recognized browser prefetches. A successful flush cannot confirm that the client saved its copy.

One-time consumption requires a Linux read lease. The service account normally owns the file, and the filesystem must support leases. Before sending a full GET, serv must also be able to prepare a private recovery directory next to the file. A full GET returns HTTP 503 if serv cannot prepare recovery or detects that removal is unavailable, for example because the file is immutable or is a mount point. After flushing, serv rereads the file under a lease and compares its SHA-256 digest with the bytes it wrote to the response. Before removal, serv rechecks that the requested URL still leads to the delivered file and that the request still has access. A content change, moved directory, retargeted alias or revoked credential leaves the file available to an authorized request. If a process stops during final removal, look for the original basename inside a private `.serv-upload-hold-*` directory next to the public name.

* Accept uploads without allowing downloads
```
mkdir -p /path/to/served/drop
./serv -dir /path/to/served -otu drop
```
Directories configured with `-otu` show the upload UI, hide all entries and block direct file downloads. On an unsigned listener, serv stores uploads as `name_<sha256>.ext` (or `name_<sha256>` when there is no extension) and rejects a submission with the same bytes as an eligible existing file. This can reveal whether a known document is present. For confidential submissions, use a separate [signed upload link](#expiring-links) for each submitter and keep that drop off unsigned listeners.

Unsigned duplicate checks compare the submitted bytes against eligible, same-size files in the drop directory. Protected files and subtrees the submitter cannot access are excluded. If a previous comparison found a differing byte, serv checks that byte again to avoid a full comparison. Across a request, full comparisons have a budget of 4 MiB or the size of the submitted file, whichever is greater, plus one byte per candidate checked at a remembered offset. If more work is needed or another scan is running, serv returns HTTP 503 with `Retry-After: 1`. Retry that file after the indicated delay.

One-time transfers use filesystem locks so separate serv processes sharing a directory can coordinate. The filesystem must support advisory locking on the download file or upload directory.

* Require a client certificate (mTLS). Supply a server certificate and matching key, a CA trusted for client certificates, and a client certificate and matching key. If a leaf was issued by an intermediate, include that intermediate in the corresponding chain file.

```sh
./serv -dir public -port 8443 -cert tls/server-chain.pem -key tls/server.key \
  -mtls -cacert tls/client-ca.pem
# Run in a second terminal
curl --cacert tls/server-ca.pem --cert tls/client-chain.pem --key tls/client.key \
  https://localhost:8443/
```

The client verifies the server against `server-ca.pem`. The server verifies the client against `client-ca.pem`. Both roles can use the same CA. Basic auth can also be enabled on this listener.

* Prevent framing and MIME type sniffing
```sh
./serv -header "Content-Security-Policy: frame-ancestors 'none'" -header 'X-Content-Type-Options: nosniff'
```

Generated listings and signed upload forms default to `X-Frame-Options: SAMEORIGIN`. To change who can embed these pages, set `X-Frame-Options` or the `frame-ancestors` directive in `Content-Security-Policy`. The default does not apply to files such as `index.html`. Upload forms use inline JavaScript and same-origin requests, so a policy blocking either will disable browser uploads. Signed responses always keep `Cache-Control: no-store` and `Referrer-Policy: no-referrer`.

* IP ACLs
```
./serv -allowedips 192.168.1.0/24,10.10.10.1,172.16.5.0/22
```

* Redirects
```
./serv -redirect '/g:https://www.google.com' -redirect '/a:https://www.amazon.com'
```

* Filter entries from directory listings
```
./serv -filter '*.log' -filter 'node_modules' -filter 'private/*'
```

* Enable browser drag-and-drop uploads (multi-file)
```
./serv -upload
```

* Enable uploads with a 250 MiB limit and allow overwrites
```
./serv -upload -uploadmaxmb 250 -uploadoverwrite
```

* Enable uploads with no request size limit
```
./serv -upload -uploadmaxmb 0
```

* Upload a file with `curl` (filename is in the URL)
```
mkdir -p public/uploads
./serv -dir public -upload
# Run in a second terminal
curl -X POST --data-binary @./example.txt http://127.0.0.1:8889/uploads/example.txt
```

HTTP 201 confirms the file was stored. The JSON response contains the `uploaded` and `failed` counts and a single entry in `files`. A rejected request can return a plain HTTP error.

## Expiring links

Use a dedicated listener for signed links. Generate a key once, outside the served directory, and keep it private. This example serves a report and accepts submissions to an existing write-only drop.

```sh
umask 077
openssl rand -out links.key 32
mkdir -p public/drop
./serv -dir public -linkkey links.key -otu drop -resume
```

In another terminal, sign each URL with the same key. Replace the loopback address with the public HTTPS address when sharing over a network.

```sh
./serv -linkkey links.key -linkttl 30m -downloadlink http://127.0.0.1:8889/report.pdf
./serv -linkkey links.key -linkttl 2h -uploadlink http://127.0.0.1:8889/drop/reply.pdf
```

Open an upload link in a browser to select one file, or use `curl --data-binary @local.pdf "$UPLOAD_URL"`. The link chooses the destination name, even when the local file has another name. A signed download returns an attachment. Links require a file path without a query, fragment or credentials. Directories and redirect routes are unavailable.

With `-linkkey` and `-otu`, serv stores each submission as `name_<link-id>_<sha256>.ext`. The link ID is the first 32 hexadecimal digits of the SHA-256 digest of the verified query. The final digest covers the uploaded bytes. Allow 98 extra bytes in the filename for the digests and separators, 33 more than in previous versions.

Submitting the same bytes through the same link returns HTTP 400 while that file remains in place. Separately issued links can submit identical content even to the same destination. Signed uploads skip the directory-wide duplicate scan.

Links remain reusable until expiry, subject to normal access, overwrite and one-time transfer rules. Signing an upload does not enable writes on its own. Each request, including each resumable chunk, must start before expiry. Use the original link to resume. In-flight transfers can finish after expiry. Rotating the key and restarting serv invalidates outstanding links.

Treat the entire URL as a secret. The signature covers the host, non-default port, exact escaped path, purpose and expiry. When proxying, preserve the public Host and request URI, enforce HTTPS and omit query strings from proxy logs. serv omits queries from access logs in this mode and sends `no-store` and `no-referrer`. Browsers may still record URLs in history.

## Serving and access rules

* TLS requires version 1.2 or higher.
* Incomplete TLS configuration stops startup. `-mtls` requires `-cert`, `-key`, and `-cacert`.
* By default serv will not follow symlinks outside of the directory tree.
* serv opens the served directory at startup. If that directory is renamed or replaced, reads, uploads, and access checks continue in the originally opened directory. Restart serv to serve the replacement.
* Symlink aliases respect the target's filters and dotfile policy. Credentials must satisfy both the alias and target policies, including intermediate aliases. Each inherits the global Basic Auth settings unless its own subtree has a `.htaccess` override.
* With `-insecure`, an external symlink target inherits the nearest `.htaccess` in its own directory or ancestors. The serving tree's alias-side credentials still apply.
* serv blocks hardlinks by default. With `-insecure`, a shared file is eligible only when every hardlink is in the same directory and each name passes the access rules. serv checks directories of up to 4,096 entries for this exception. One-time transfers require a single link.
* By default serv will not allow access to dot files (use `-allowdotfiles` to allow them)
* An invalid `.htaccess` entry blocks access to its subtree. To share a credential file with a symlink, name the target `.htaccess` as well. These names are reserved even with `-insecure` or `-allowdotfiles`.
* Requests for `.htaccess` or configured TLS cert/key/CA files return 404 (including `.htaccess` parse errors). These files are never listed or served, even if they live in the served tree or are symlinked or hardlinked into it.
* serv returns HTTP 414 if the decoded URL path exceeds 4,096 bytes or 128 nonempty components. These limits apply before cleaning `.` and `..` and include the slashes in the byte count. The query string is excluded. The offline link issuer applies the same limits.
* Directory URLs redirect to the trailing-slash form and serve an accessible `index.html` when present. Otherwise, they show a filtered listing with directories first. Write-only drops show the upload form.
* `-filter` patterns also block direct access by URL (404).
* Filters match literal spaces and Go glob escapes. For compatibility, serv also checks the pattern with surrounding whitespace removed and backslashes treated as directory separators.
* Malformed redirect rules, invalid filter patterns, empty IP allowlists, explicitly empty `-ip`, `-dir` or one-time directory options, and unexpected positional arguments stop startup.
* With `-filter`, spell existing names as they appear in the directory listing. serv verifies those names even on filesystems that accept alternate capitalization or Unicode spellings.
* Filtering a directory also blocks its descendants.

## Upload behavior

* Enable ordinary uploads with `-upload`.
* `-otu` enables uploads only for the configured write-only directories, even when `-upload` is not set.
* Uploads respect ACLs and security rules, including auth/IP restrictions, `-filter` patterns, dotfile policy, and sensitive file protections.
* A URL ending in `/` or `/.` requires an existing directory. Filename URLs can include leading or trailing spaces encoded as `%20`. One-time directory options preserve leading and trailing spaces. Configured filesystem paths follow symlinks before resolving a subsequent `..`.
* Send one file per request as the raw body of `POST /path/to/<filename>`. A raw POST to a directory returns HTTP 400. Multipart uploads, including `curl -F`, return HTTP 415.
* For an ordinary filename POST, send `If-None-Match: *` to create only if absent. With `-uploadoverwrite`, send the ETag from a previous GET or HEAD in `If-Match` to replace only those exact bytes. A failed precondition returns HTTP 412. Send at most one `If-Unmodified-Since` date. It has one-second precision. Repeated dates return HTTP 400. Write-only drop uploads reject write preconditions. Without `-resume`, a `Content-Range` on the request returns HTTP 400 before publication.
* Drop files onto the directory listing or choose them from disk. The browser requires JavaScript and uploads each file separately. The progress bar shows how much of the current file serv has received. The browser reports success after serv confirms storage. If confirmation is lost, it marks the upload unconfirmed. Check the destination or ask the operator to check the access log before retrying. Behind a reverse proxy, incremental progress requires the proxy to stream the request body and send progress checks to the same serv process. When ordinary overwrites are enabled, choose or drop one file at a time.
* Same-origin browser uploads and command-line uploads work as usual. Browser POSTs identified as cross-origin return HTTP 403 before serv reads the upload body.
* Unsupported HTTP content encodings and MIME transfer encodings return HTTP 415. Ambiguous or malformed content types return HTTP 400. The browser uploader stops on redirects.
* A regular upload directory publishes HTML and JavaScript under the site's origin. Give upload access there to trusted publishers. Use `-otu` for people who should only submit files.
* `-otu` directories reject duplicates across the drop for unsigned uploads or per link for signed uploads, even when `-uploadoverwrite` is set.
* `.htaccess` uploads are always blocked.
* Overwrites accept existing regular files and preserve their owner, group, and ordinary permission bits. Linux also preserves the POSIX access ACL. Treat the replacement as a new file for other extended attributes and special permission bits. Before retiring the recovery entry, serv verifies the public filename and its parent directory again after syncing them.
* Replacing an existing file requires the same Linux read-lease support as one-time consumption. If a local process has the destination open for writing, close it before retrying the upload. Creating a new file does not require a lease.
* Before an overwrite, serv hashes the existing file when it learns the name, then verifies those bytes again before publishing. The size of the existing file to verify is limited to `-uploadmaxmb` (100 MiB by default). With `-uploadmaxmb 0`, the existing-file verification limit is 100 MiB. Exceeding the limit returns HTTP 413 before publication. To replace a larger existing file, set an explicit limit that covers it.
* If an upload reports that publication could not be confirmed, check the destination and the access log before retrying. The log identifies the private staging or holding path when serv retains a recovery copy.
* The configured access log and file-based credential sources receive the same path and inode protection as TLS files. serv rejects an access log that shares an inode with a configured TLS or credential file and suppresses diagnostics directed into such a file. Use a dedicated, single-link file outside upload staging and recovery directories for the log. When a service manager opens a regular log file without truncating it and passes it as stdout or stderr, serv appends its records.
* Uploads become visible only after the entire file has been written. Names beginning with `.serv-upload-` are reserved for temporary uploads and are never served, even with `-allowdotfiles`.

## Resumable uploads

Add `-resume` to `-upload` or `-otu`. The browser sends files larger than 4 MiB in 4 MiB chunks. On a lost response it checks the server's offset and can retry an interrupted chunk once while the page stays open. Ordinary single POSTs still work.

Send ordered chunks to the same filename URL. Use a fresh random 128-bit hex ID per file and keep it private. Repeat the same credentials, client certificate and any upload preconditions. Byte ranges are inclusive and the total must fit `-uploadmaxmb`.

```sh
# With ./serv -upload -resume running
url=http://127.0.0.1:8889/example.txt
id="Serv-Upload-ID: $(openssl rand -hex 16)"
curl -i -H "$id" -H 'Content-Range: bytes 0-2/6' --data-binary abc "$url"
curl -I -H "$id" "$url"
curl -i -H "$id" -H 'Content-Range: bytes 3-5/6' --data-binary def "$url"
```

A partial POST or HEAD returns HTTP 204 and `Serv-Upload-Offset`, the first byte of the next chunk. An interrupted chunk must be sent again from that offset. `Serv-Upload-Received` may include bytes still in flight. Wait for `Serv-Upload-Active: 1` to disappear before continuing. Overlapping chunks or changed totals return HTTP 409. Only the final HTTP 201 confirms storage. If that response is lost and HEAD returns 404, check the destination before restarting.

Send all requests to one serv process. It allows **8 resumable uploads per uploader and 64 in total**. To identify each uploader, serv uses the authenticated username, signed upload link, verified client certificate or socket peer IP, in that order. Anonymous users behind a proxy share its IP quota. Forwarded headers only affect logging.

Each session reserves the declared file size rounded up to a whole MiB, starting with the first chunk. The default budgets are **256 MiB per uploader and 2 GiB per process**. Setting `-uploadmaxmb` above 256 raises the uploader budget to that size and the process budget to eight times that size. With `-uploadmaxmb 0`, the budgets are 1 GiB and 8 GiB. The browser uses one ordinary POST for files larger than 1 GiB in this mode. Set an explicit larger limit to resume those files.

An oversized file returns HTTP 413. When capacity runs out, new sessions return HTTP 503 with `Retry-After`. Existing uploads can continue. Sessions release their reservations on completion, terminal failure, restart or after 15 idle minutes. Use filesystem quotas for temporary and published storage. Allow additional space for ordinary writes and final staging.

## Transfer limits

Use `./serv -dir public -upload -bandwidth 1048576 -maxconnections 8` to give each peer IP a combined 1 MiB/s across all uploads and downloads with up to eight simultaneous connections. The bandwidth limit applies to body bytes read or written by serv. Headers, protocol overhead and network buffering can make the measured wire rate differ. Time spent pacing transfers does not count toward the inactivity timeout.

TCP and QUIC share the connection cap. Excess connections are refused before HTTP processing. Pending TLS handshakes and idle keep-alives count toward the cap. Multiple HTTP/2 or HTTP/3 streams on a single connection share one slot. Both limits use the actual peer IP even with `-trustproxyheaders`. Clients sharing a proxy or NAT address also share its limits.

Uploads and downloads may run longer than `-transfertimeout`. Each read or bounded write gets a fresh deadline. A stalled upload leaves no partial file at its destination. This limit is independent of `-uploadmaxmb`. The 5s header timeout and 2m keep-alive idle timeout apply separately.

## Downloads and caching

Use `./serv -dir public -compress` to compress public text, JSON, XML, JavaScript and WebAssembly files. The server honors `Accept-Encoding` quality weights, prefers Zstandard over gzip at equal weights and sends `Vary: Accept-Encoding`. It skips directory listings, pre-encoded files, private and one-time transfers, byte ranges and requests or responses marked `no-transform`. If the client rules out every available encoding, the file request returns HTTP 406.

Small compressed responses carry the SHA-256 ETag of the encoded bytes. Larger files stream without a precomputed compressed length or tag. For a resumable download or a conditional upload, request the original file's ETag with `curl -I -H 'Accept-Encoding: identity' http://127.0.0.1:8889/example.txt`.

* GET and HEAD return a strong SHA-256 ETag for files up to 1 MiB. A matching `If-Range` ETag permits resuming a download. For a valid byte range, a stale strong tag or an HTTP date requests a full response. Larger files have no strong ETag. Files larger than 1 MiB stream with metadata checks. Publish large files by renaming a completed file into place so active readers keep a stable version.
* Use a single `Range` header with at most 200 byte ranges. For a one-time file, a range probe that would otherwise be ignored returns HTTP 416 and leaves the file available. A repeated, weak or malformed `If-Range` with a range request also returns HTTP 416, unless a precondition such as a matching `If-None-Match` already selects a response. `If-Match` and `If-None-Match` lists can span multiple header lines.
* Public reads default to `Cache-Control: no-cache`. Authenticated, IP-restricted, one-time and error responses use `no-store`. Custom success headers cannot override the response framing or file validators.

## Access logs

Access logs use Common Log Format (CLF).

```text
host - - [time] "method request-target HTTP/Version" responseCode bytesSent
```

The `host` field is the socket remote address by default. Use `-trustproxyheaders` only behind a trusted proxy that strips client-supplied `X-Forwarded-For` and `X-Real-IP`. When enabled, serv uses the first `X-Forwarded-For` value, or `X-Real-IP` if the forwarded header is empty. An invalid IP falls back to the socket peer.

## Testing

```sh
go test ./...
scripts/integration.sh
```

The integration script builds the binary, runs it on local loopback ports, and creates temporary files and certificates. It uses Bash, Go, curl, OpenSSL, Python 3 (standard library), and headless Chrome or Chromium on `PATH`. Run as a regular user with temporary storage on a filesystem supporting Linux read leases and advisory locks for the full transfer suite. The unlimited upload case writes just over 100 MiB. Install `setfacl` for the Linux ACL preservation test and enable IPv6 loopback for the IPv6 listener test. Node.js enables the rendered-form JavaScript tests in the Go suite.

Set `BIN_PATH=./serv` to test an existing executable. Set `KEEP_TMP=1` to retain the integration fixtures or `PID_FILE=/path/to/new.pid` to expose the current test server PID during the run. For race detection and static checks, run `go test -race ./...` and `go vet ./...` respectively.

GitHub Actions runs unit tests and then `SERV_TEST_STRICT=1 scripts/integration.sh` on pull requests, pushes to `main` or `master`, pushes of `v*` tags and manual runs. Packaging depends on both jobs passing. Strict mode requires a non-root Linux user, hardlinks, symlinks, POSIX ACL tools and IPv6 loopback. It fails on skipped integration tests. The runner also checks that every CLI flag in `serv -h` was exercised and every discovered Python test was selected exactly once.

| Live checks | Where to find them |
| --- | --- |
| CLI help, configuration errors, credentials, logging, IP rules, TLS and mTLS | `scripts/integration.sh`, `startup.py`, `reload.py` |
| Listings, filters, permissions, redirects, caching, compression and ranges | `reads.py` |
| Uploads, resume, overwrite, browser interactions and expiring links | `uploads.py`, `browser.html`, `links.py` |
| One-time transfers, stalled connections and per-IP limits | `reads.py`, `uploads.py`, `transfers.py`, `timeouts.py`, `limits.py` |
| HTTP/2, HTTP/3, shared TCP/QUIC limits and Zstandard decoding | `http3_test.go` |

The scenario files live in `scripts/integration/`. Run the shell script to start the listeners needed by the live Go tests. The ordinary Go suite also tests timing and filesystem failures that are difficult to reproduce on demand, including the 15-minute expiry of idle upload sessions.
