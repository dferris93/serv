# Simple HTTP Based Go File server

This is a simple go program that will serve files in a specified directory over HTTP.
Compared to Caddy, `serv` is intentionally narrow: it focuses on lightweight static file serving with explicit flags, while Caddy is a full-featured web server and reverse proxy with automatic HTTPS and broader app routing/config support.

## Getting Started

### Prerequisites

Building requires [Go](https://golang.org/dl/) 1.25 or newer. The server uses Go's rooted filesystem APIs to keep file operations inside the served tree.

### Installation

```
git clone https://github.com/dferris93/serv.git
cd serv
make
```

### Release Artifacts

GitHub Actions runs unit tests, then integration tests, then packaging. Pull
requests and branch pushes build snapshot artifacts; tags matching `v*` publish
a GitHub Release.

The release pipeline builds Linux `x86_64` and `arm64` binaries, plus `.deb` and
`.rpm` packages for both architectures.

### Running
By default, serv will run on 127.0.0.1:8889

Once, the program is running, point your browser to http://127.0.0.1:8889

## Useage

```
  -allowedips string
    	Comma separated list of allowed IPs (optional)
  -allowdotfiles
    	Allow files starting with a dot (optional)
  -insecure
    	Allow insecure symlinks and files (optional)
  -cacert string
    	Path to CA certificate file for TLS (optional)
  -cert string
    	Path to CA certificate file for TLS (optional)
  -mtls
    	Require client certificate for TLS (optional)
  -dir string
    	Directory to serve (default ".")
  -filter value
    	Glob patterns to hide from directory listings and block direct access. Can specify multiple.
  -header value
    	HTTP headers to include in the response. Can specify multiple.
  -ip string
    	IP to listen on (default "127.0.0.1")
  -key string
    	Path to private key file for TLS (optional)
  -log string
    	Log file path (empty for stdout)
  -otd value
        Directory whose files are deleted after one successful GET. Can specify multiple.
  -otu value
        Directory that accepts one-time uploads and blocks downloads. Can specify multiple.
  -password string
    	Password for basic auth (optional). Use env:VAR to read from an environment variable or file:/path/to/file to read JSON credentials.
  -port int
    	Port to listen on (default 8889)
  -redirect value
    	Redirects to add. Can specify multiple.
  -upload
    	Enable browser uploads (optional)
  -uploadmaxmb int
    	Maximum upload request size in MB (optional, 0 for unlimited) (default 100)
  -uploadoverwrite
    	Allow uploaded files to overwrite existing files (optional)
  -trustproxyheaders
    	Trust X-Forwarded-For and X-Real-IP headers in request logs (optional)
  -username string
    	Username for basic auth (optional). Use env:VAR to read from an environment variable or file:/path/to/file to read JSON credentials.

```

## Example

* Serve files in $HOME/public_html to the entire world on port 8080

```
./serv -dir $HOME/public_html -ip 0.0.0.0 -port 8080 
```

* Serve files in $HOME/public_html to the entire world on port 8080 and log to $HOME/access_log

```
./serv -dir $HOME/public_html -ip 0.0.0.0 -port 8080 -log $HOME/access_log
```

* Make a self signed TLS key pair and serve with it
```
openssl genpkey -algorithm RSA -out server.key
openssl req -new -x509 -key server.key -out server.crt -days 365

<answer the questions needed for the CSR>

./serv -cert server.crt -key server.key -port 8443

```

* Use http basic auth
```
./serv -username admin -password admin 
```
Both `-username` and `-password` must resolve to non-empty values. Missing environment variables, unreadable credential files, invalid credential JSON, or partial credentials stop startup. TLS and credential inputs must resolve to regular files. If an input is replaced while serv starts, retry startup with the intended files in place.

* Use http basic auth with environment variables
```
export SERV_USER=admin
export SERV_PASS=admin
./serv -username env:SERV_USER -password env:SERV_PASS
```

* Use http basic auth with a JSON credentials file
```
cat >/tmp/serv-creds.json <<'EOF'
{"username":"admin","password":"admin"}
EOF
./serv -username file:/tmp/serv-creds.json -password file:/tmp/serv-creds.json
```

* Use http basic auth with .htaccess (per-directory override)
```
echo "username: admin" > /path/to/served/.htaccess
echo "password: admin" >> /path/to/served/.htaccess
./serv -dir /path/to/served
```
* If a `.htaccess` file exists in a directory (or any parent up to the served root), its credentials override the CLI `-username`/`-password` for that subtree.

* Use http basic auth with TLS
```
./serv -cert server.crt -key server.key -username admin -password admin
```

* Delete files after one successful download
```
mkdir -p /path/to/served/once
./serv -dir /path/to/served -otd once
```
Publish completed files under `once` by closing them and renaming them into place. After a full GET, serv flushes the response to the transport. A flush error or a request already canceled at that point leaves the file available. Once the flush succeeds with the request still active, serv finishes local verification and removal even if the client closes the connection. If the source changes during delivery, serv can abort the response after headers have been sent and retains the file. HEAD, conditional 304, and range 206 responses leave it in place. serv sends `Cache-Control: no-store` and declines recognized browser prefetches. A successful flush cannot confirm that the client saved its copy.

One-time consumption requires a Linux read lease. The service account normally owns the file, and the filesystem must support leases. A full GET returns HTTP 503 when serv cannot take the lease. After flushing, serv rereads the file under a lease and compares its SHA-256 digest with the bytes it wrote to the response. If the contents differ or the parent directory moves during delivery, serv retains the file. If a process stops during final removal, look for the original basename inside a private `.serv-upload-hold-*` directory next to the public name.

* Accept uploads without allowing downloads
```
mkdir -p /path/to/served/drop
./serv -dir /path/to/served -otu drop
```
Directories configured with `-otu` show the upload UI, hide all entries, block direct file downloads, and store uploads as `name_<sha256>.ext` (or `name_<sha256>` when there is no extension). A submission with the same bytes as an eligible existing file is rejected.

Duplicate checks compare the submitted bytes against eligible, same-size files in the drop directory. Protected files and subtrees the submitter cannot access are excluded. If a previous comparison found a differing byte, serv checks that byte again to avoid a full comparison. Across a request, full comparisons have a budget of 4 MiB or the size of the largest submitted file, whichever is greater, plus one byte per candidate checked at a remembered offset. If more work is needed or another scan is running, serv returns `Retry-After: 1`. A single-file upload gets HTTP 503 and can be retried. For a partially successful batch (HTTP 207), retry only the files marked for retry.

One-time transfers use filesystem locks so separate serv processes sharing a directory can coordinate. The filesystem must support advisory locking on the download file or upload directory.

* TLS cert auth
```
 openssl genpkey -algorithm RSA -out ca-key.pem
 openssl req -new -x509 -key ca-key.pem -out ca-cert.pem -days 3650 -subj "/CN=My CA"
 openssl genpkey -algorithm RSA -out server-key.pem
 openssl req -new -key server-key.pem -out server-csr.pem -subj "/CN=localhost"
 openssl x509 -req -in server-csr.pem -CA ca-cert.pem -CAkey ca-key.pem -CAcreateserial -out server-cert.pem -days 365
 openssl genpkey -algorithm RSA -out client-key.pem
 openssl req -new -key client-key.pem -out client-csr.pem -subj "/CN=Client"
 openssl x509 -req -in client-csr.pem -CA

 ./serv -cacert ca-cert.pem -cert server-cert.pem -key server-key.pem -mtls

#And then on the client
curl https://localhost:8889/ --cert client-cert.pem --key client-key.pem  --cacert ca-cert.pem

```

* Setting Headers
```
./serv -header 'X-Test-Header:Value' -header 'X-Another-Header:Value2' 
```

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

* Enable uploads with a 250MB limit and allow overwrites
```
./serv -upload -uploadmaxmb 250 -uploadoverwrite
```

* Enable uploads with no request size limit
```
./serv -upload -uploadmaxmb 0
```

* Upload a file with `curl` (filename is in the URL)
```
mkdir -p /path/to/served/uploads
curl -X POST --data-binary @./example.txt http://127.0.0.1:8889/uploads/example.txt
```

* Upload multiple files with `curl`
```
curl -X POST --data-binary @./example.txt http://127.0.0.1:8889/uploads/example.txt
curl -X POST --data-binary @./image.png  http://127.0.0.1:8889/uploads/image.png
```

## Notes

* I have not tested TLS with an intermediary certificate chain at all, although it should work the same way it works with nginx where you have to order your ca certificates properly in the cacert file.
* TLS is locked to a minimum of version 1.2.  I really don't recommend changing this.
* Incomplete TLS configuration stops startup. `-mtls` requires `-cert`, `-key`, and `-cacert`.
* By default serv will not follow symlinks outside of the directory tree.
* serv opens the served directory at startup. If that directory is renamed or replaced, reads, uploads, and access checks continue in the originally opened directory. Restart serv to serve the replacement.
* Symlink aliases respect the target's filters and dotfile policy. Credentials must satisfy both the alias and target policies, including intermediate aliases. Each inherits the global Basic Auth settings unless its own subtree has a `.htaccess` override.
* With `-insecure`, an external symlink target inherits the nearest `.htaccess` in its own directory or ancestors. The serving tree's alias-side credentials still apply.
* serv blocks hardlinks by default. With `-insecure`, a shared file is eligible only when every hardlink is in the same directory and each name passes the access rules. serv checks directories of up to 4,096 entries for this exception. One-time transfers require a single link.
* By default serv will not allow access to dot files (use `-allowdotfiles` to allow them)
* An invalid `.htaccess` entry blocks access to its subtree. To share a credential file with a symlink, name the target `.htaccess` as well. These names are reserved even with `-insecure` or `-allowdotfiles`.
* Requests for `.htaccess` or configured TLS cert/key/CA files return 404 (including `.htaccess` parse errors). These files are never listed or served, even if they live in the served tree or are symlinked or hardlinked into it.
* serv will look for an index.html file, if it isn't found, it will serve the entire directory.
* `-filter` patterns also block direct access by URL (404).
* Filters match literal spaces and Go glob escapes. For compatibility, serv also checks the pattern with surrounding whitespace removed and backslashes treated as directory separators.
* Invalid filter patterns, empty IP allowlists, explicitly empty `-ip`, `-dir` or one-time directory options, and unexpected positional arguments stop startup.
* With `-filter`, spell existing names as they appear in the directory listing. serv verifies those names even on filesystems that accept alternate capitalization or Unicode spellings.
* Filtering a directory also blocks its descendants.
* Uploads are disabled by default; enable with `-upload`.
* `-otu` enables uploads only for the configured write-only directories, even when `-upload` is not set.
* Uploads respect ACLs and security rules, including auth/IP restrictions, `-filter` patterns, dotfile policy, and sensitive file protections.
* A URL ending in `/` or `/.` requires an existing directory. Multipart filenames and one-time directory options preserve leading and trailing spaces. Configured filesystem paths follow symlinks before resolving a subsequent `..`.
* Upload requests can target a directory with multipart form data, or a specific file path via `POST /path/to/<filename>`.
* For an ordinary filename POST, send `If-None-Match: *` to create only if absent. With `-uploadoverwrite`, send the ETag from a previous GET or HEAD in `If-Match` to replace only those exact bytes. A failed precondition returns HTTP 412. `If-Unmodified-Since` has one-second precision. Directory and one-time uploads reject write preconditions. A `Content-Range` on the request or a multipart part returns HTTP 400 before publication.
* A regular multipart upload with repeated destination names is rejected before any file in the batch is published. Separate one-time uploads with different contents can share an original filename because their stored names include the content hash.
* With `-uploadoverwrite`, the browser submits a multi-file selection as one multipart request so serv can check destination versions before publishing. The upload size limit applies to the whole selection, including the multipart headers.
* Same-origin browser uploads and command-line uploads work as usual. Browser POSTs identified as cross-origin return HTTP 403 before serv reads the upload body.
* Send raw file bytes or multipart form data. Unsupported HTTP content encodings and MIME transfer encodings return HTTP 415 before publication. Multipart file parts also accept quoted-printable. Ambiguous content types or malformed multipart field headers return HTTP 400 before publication. The browser uploader stops on redirects.
* A regular upload directory publishes HTML and JavaScript under the site's origin. Give upload access there to trusted publishers. Use `-otu` for people who should only submit files.
* `-otu` directories store uploads with a SHA-256 suffix and reject duplicate file content, even when `-uploadoverwrite` is set.
* `.htaccess` uploads are always blocked.
* Overwrites accept existing regular files and preserve their owner, group, and ordinary permission bits. Linux also preserves the POSIX access ACL. Treat the replacement as a new file for other extended attributes and special permission bits. A successful upload response follows a sync of the file and its parent directory.
* Replacing an existing file requires the same Linux read-lease support as one-time consumption. If a local process has the destination open for writing, close it before retrying the upload. Creating a new file does not require a lease.
* Before an overwrite, serv hashes the existing file when it learns the name, then verifies those bytes again before publishing. Across one request, the total size of existing files to verify is limited to `-uploadmaxmb` (100 MiB by default). With `-uploadmaxmb 0`, incoming data is unlimited and the existing-file verification limit is 100 MiB. Exceeding the limit returns HTTP 413 before publication. To replace a larger existing file, set an explicit limit that covers it.
* If an overwrite reports that publication could not be confirmed, check the access log before retrying. When serv preserves a displaced file for recovery, the log identifies its private staging or holding directory.
* The configured access log and file-based credential sources receive the same path and inode protection as TLS files. serv rejects an access log that shares an inode with a configured TLS or credential file and suppresses diagnostics directed into such a file. Use a dedicated, single-link file for the log.
* Uploads become visible only after the entire file has been written. Names beginning with `.serv-upload-` are reserved for temporary uploads and are never served, even with `-allowdotfiles`.
* GET and HEAD return a strong SHA-256 ETag for files up to 1 MiB. A matching `If-Range` ETag permits resuming a download. A stale tag, a date, or a conditional range for a larger file requests a full response. Files larger than 1 MiB stream with metadata checks. Publish large files by renaming a completed file into place so active readers keep a stable version.
* Use a single `Range` header with at most 200 byte ranges. For a one-time file, a range probe that would otherwise be ignored returns HTTP 416 and leaves the file available. A stale `If-Range` still requests a full download.
* Public reads default to `Cache-Control: no-cache`. Authenticated, IP-restricted, one-time and error responses use `no-store`. Custom success headers cannot override the response framing or file validators.
* Access logs use Common Log Format (CLF):
```
host - - [time] "method request-target HTTP/Version" responseCode bytesSent
```
* The `host` field is the socket remote address by default. Use `-trustproxyheaders` only behind a trusted proxy that strips client-supplied `X-Forwarded-For` and `X-Real-IP`; when enabled, the first `X-Forwarded-For` value or `X-Real-IP` is logged.

serv is secure by default, but you have to be intelligent.  If you serve your private ssh keys (or other private data) to the Internet, that's on you.
