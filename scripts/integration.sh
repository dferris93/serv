#!/usr/bin/env bash
set -euo pipefail
IFS=$'\n\t'

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP_DIR="$(mktemp -d)"
SITE_DIR="$TMP_DIR/site"
TLS_DIR="$SITE_DIR/tls"
LOG_FILE="$TMP_DIR/serv.log"
BIN_INPUT="${BIN_PATH:-}"
BIN_PATH="${BIN_INPUT:-$TMP_DIR/serv}"
PID_OUTPUT="${PID_FILE:-}"
PID_STATE="$TMP_DIR/serv.pid"
SERVER_PID=""
SERVER_PORT=""
UPLOADED_TEST_FILES=()

cleanup() {
  stop_server
  cleanup_uploaded_test_files
  if [[ -n "$PID_OUTPUT" && -L "$PID_OUTPUT" && "$(readlink "$PID_OUTPUT")" == "$PID_STATE" ]]; then
    rm -f -- "$PID_OUTPUT"
  fi
  if [[ "${KEEP_TMP:-0}" == "1" ]]; then
    log "retained test directory: $TMP_DIR"
  else
    rm -rf "${TMP_DIR}"
  fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

log() {
  echo "==> $*"
}

fail() {
  echo "error: $*" >&2
  exit 1
}

register_uploaded_test_file() {
  UPLOADED_TEST_FILES+=("$1")
}

cleanup_uploaded_test_files() {
  local file
  for file in "${UPLOADED_TEST_FILES[@]}"; do
    if [[ -n "${file}" && -e "${file}" ]]; then
      rm -f "${file}" || true
    fi
  done
  UPLOADED_TEST_FILES=()
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || fail "missing required command: $1"
}

curl() {
  command curl --disable --noproxy '*' --max-time 10 "$@"
}

build_binary() {
  log "building serv"
  (cd "${ROOT_DIR}" && go build -o "${BIN_PATH}" .)
}

setup_site() {
  mkdir -p "${SITE_DIR}/protected"
  mkdir -p "${SITE_DIR}/broken"
  mkdir -p "${SITE_DIR}/subauth"
  mkdir -p "${SITE_DIR}/uploads"
  mkdir -p "${SITE_DIR}/otd"
  mkdir -p "${SITE_DIR}/drop"
  mkdir -p "${TMP_DIR}/outside"
  echo "hello" >"${SITE_DIR}/hello.txt"
  echo "secret" >"${SITE_DIR}/.hidden"
  echo "log" >"${SITE_DIR}/app.log"
  echo "hardlink" >"${SITE_DIR}/hardlink-source.txt"
  echo "protected" >"${SITE_DIR}/protected/secret.txt"
  echo "broken" >"${SITE_DIR}/broken/file.txt"
  echo "subauth" >"${SITE_DIR}/subauth/secret.txt"
  echo "download once" >"${SITE_DIR}/otd/once.txt"
  echo "existing upload" >"${SITE_DIR}/drop/existing.txt"
  cat >"${SITE_DIR}/protected/.htaccess" <<'EOF'
username: ht
password: pass
EOF
  cat >"${SITE_DIR}/subauth/.htaccess" <<'EOF'
username: sub
password: dir
EOF
  cat >"${SITE_DIR}/broken/.htaccess" <<'EOF'
username: only
EOF
  echo "outside" >"${TMP_DIR}/outside/secret.txt"
  if ln -s "${TMP_DIR}/outside/secret.txt" "${SITE_DIR}/escape.txt" 2>/dev/null; then
    SYMLINK_READY=1
  else
    SYMLINK_READY=0
  fi
  if ln "${SITE_DIR}/hardlink-source.txt" "${SITE_DIR}/hardlink.txt" 2>/dev/null; then
    HARDLINK_READY=1
  else
    HARDLINK_READY=0
  fi
}

generate_certs() {
  mkdir -p "${TLS_DIR}"

  cat >"${TMP_DIR}/server.cnf" <<'EOF'
[ req ]
distinguished_name = dn
prompt = no

[ dn ]
CN = 127.0.0.1

[ req_ext ]
subjectAltName = @alt_names
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid:always

[ alt_names ]
DNS.1 = localhost
IP.1 = 127.0.0.1
IP.2 = ::1
EOF

  cat >"${TMP_DIR}/client.cnf" <<'EOF'
[ req ]
distinguished_name = dn
req_extensions = req_ext
prompt = no

[ dn ]
CN = serv test client

[ req_ext ]
extendedKeyUsage = clientAuth
EOF

  openssl genrsa -out "${TLS_DIR}/ca.key" 2048 >/dev/null 2>&1
  openssl req -x509 -new -nodes -key "${TLS_DIR}/ca.key" -sha256 -days 1 \
    -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
    -addext 'subjectKeyIdentifier=hash' \
    -subj "/CN=serv test ca" -out "${TLS_DIR}/ca.pem" >/dev/null 2>&1

  openssl genrsa -out "${TLS_DIR}/server.key" 2048 >/dev/null 2>&1
  openssl req -new -key "${TLS_DIR}/server.key" -out "${TLS_DIR}/server.csr" \
    -config "${TMP_DIR}/server.cnf" >/dev/null 2>&1
  openssl x509 -req -in "${TLS_DIR}/server.csr" -CA "${TLS_DIR}/ca.pem" \
    -CAkey "${TLS_DIR}/ca.key" -CAcreateserial -out "${TLS_DIR}/server.pem" \
    -days 1 -sha256 -extfile "${TMP_DIR}/server.cnf" -extensions req_ext >/dev/null 2>&1

  openssl genrsa -out "${TLS_DIR}/client.key" 2048 >/dev/null 2>&1
  openssl req -new -key "${TLS_DIR}/client.key" -out "${TLS_DIR}/client.csr" \
    -config "${TMP_DIR}/client.cnf" >/dev/null 2>&1
  openssl x509 -req -in "${TLS_DIR}/client.csr" -CA "${TLS_DIR}/ca.pem" \
    -CAkey "${TLS_DIR}/ca.key" -CAcreateserial -out "${TLS_DIR}/client.pem" \
    -days 1 -sha256 -extfile "${TMP_DIR}/client.cnf" -extensions req_ext >/dev/null 2>&1

  # Issue a second pair of leaf certificates through an intermediate CA.
  local pki="$TMP_DIR/chain" leaf
  mkdir -p "$pki"
  openssl req -new -newkey rsa:2048 -nodes -subj '/CN=serv test intermediate' \
    -keyout "$pki/issuer.key" -out "$pki/issuer.csr" >/dev/null 2>&1
  cat >"$pki/issuer.cnf" <<'EOF'
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
EOF
  openssl x509 -req -in "$pki/issuer.csr" -CA "$TLS_DIR/ca.pem" -CAkey "$TLS_DIR/ca.key" \
    -CAcreateserial -days 1 -extfile "$pki/issuer.cnf" -out "$pki/issuer.pem" >/dev/null 2>&1
  for leaf in server client; do
    openssl x509 -req -in "$TLS_DIR/$leaf.csr" -CA "$pki/issuer.pem" -CAkey "$pki/issuer.key" \
      -CAcreateserial -days 1 -extfile "$TMP_DIR/$leaf.cnf" -extensions req_ext \
      -out "$pki/$leaf.pem" >/dev/null 2>&1
    cat "$pki/$leaf.pem" "$pki/issuer.pem" >"$pki/$leaf-chain.pem"
  done
  openssl req -x509 -newkey rsa:2048 -nodes -subj '/CN=unrelated test client' -days 1 \
    -keyout "$pki/untrusted.key" -out "$pki/untrusted.pem" >/dev/null 2>&1

}

pick_port() {
  for _ in {1..20}; do
    PORT="$((RANDOM % 10000 + 40000))"
    if command -v lsof >/dev/null 2>&1; then
      if ! lsof -iTCP:"${PORT}" -sTCP:LISTEN >/dev/null 2>&1; then
        echo "${PORT}"
        return
      fi
    else
      echo "${PORT}"
      return
    fi
  done
  fail "unable to pick a free port"
}

start_server() {
  local port="$1"
  shift
  (cd "$SITE_DIR" && exec "$BIN_PATH" -port "$port" "$@") >"$LOG_FILE" 2>&1 &
  SERVER_PID="$!"
  printf "%s\n" "$SERVER_PID" >"$PID_STATE"
}

start_server_retry() {
  local attempts=20
  local port
  for _ in $(seq 1 "${attempts}"); do
    port="$(pick_port)"
    start_server "${port}" "$@"
    sleep 0.1
    if kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
      SERVER_PORT="${port}"
      # Record options on live listeners, excluding their values and all
      # deliberately invalid invocations in the startup tests.
      local arg
      for arg in -port "$@"; do
        if [[ "$arg" =~ ^-[a-z][a-z0-9-]*$ ]]; then
          printf '%s\n' "$arg" >>"$TMP_DIR/flags"
        fi
      done
      return 0
    fi
    if grep -qi "address already in use" "${LOG_FILE}"; then
      stop_server
      continue
    fi
    fail "server failed to start on port ${port}. Logs:\n$(cat "${LOG_FILE}")"
  done
  fail "unable to start server after ${attempts} attempts"
}

stop_server() {
  if [[ -n "$SERVER_PID" ]]; then
    if jobs -p | grep -Fxq "$SERVER_PID"; then
      kill "$SERVER_PID" 2>/dev/null || true
    fi
    wait "$SERVER_PID" 2>/dev/null || true
    SERVER_PID=""
    : >"$PID_STATE"
  fi
}

wait_for_url() {
  local url="$1"
  shift
  local deadline=$((SECONDS + 5))
  while ((SECONDS < deadline)); do
    if curl --fail --silent --show-error --max-time 2 --connect-timeout 1 "$@" "${url}" >/dev/null 2>&1; then
      return 0
    fi
    if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  fail "server did not become ready for ${url}. Logs:\n$(cat "${LOG_FILE}")"
}

expect_status() {
  local expected="$1"
  local url="$2"
  shift 2
  local code
  code="$(curl --silent --show-error --output /dev/null --write-out "%{http_code}" "$@" "${url}")"
  if [[ -z "${code}" || "${code}" == "000" ]]; then
    fail "request failed for ${url}"
  fi
  if [[ "${code}" != "${expected}" ]]; then
    fail "expected HTTP ${expected} for ${url}, got ${code}"
  fi
}

wait_for_status() {
  local expected="$1"
  local url="$2"
  shift 2
  local deadline=$((SECONDS + 5))
  while ((SECONDS < deadline)); do
    local code
    code="$(curl --silent --output /dev/null --write-out "%{http_code}" "$@" "${url}" || true)"
    if [[ "${code}" == "${expected}" ]]; then
      return 0
    fi
    if ! kill -0 "${SERVER_PID}" >/dev/null 2>&1; then
      break
    fi
    sleep 0.1
  done
  fail "server did not return ${expected} for ${url}. Logs:\n$(cat "${LOG_FILE}")"
}

expect_body() {
  local expected="$1"
  local url="$2"
  shift 2
  local body
  body="$(curl --fail --silent --show-error "$@" "${url}")"
  if [[ -z "${body}" && "${expected}" != "" ]]; then
    fail "request failed for ${url}"
  fi
  if [[ "${body}" != "${expected}" ]]; then
    fail "unexpected body for ${url}: ${body}"
  fi
}

expect_header() {
  local header="$1"
  local expected="$2"
  local url="$3"
  shift 3
  local headers
  headers="$(curl --silent --show-error --dump-header - --output /dev/null "$@" "${url}")"
  if [[ -z "${headers}" ]]; then
    fail "request failed for ${url}"
  fi
  local value
  value="$(printf "%s" "${headers}" | awk -F': ' -v h="${header}" 'tolower($1)==tolower(h){print $2}' | tr -d '\r')"
  if [[ "${value}" != "${expected}" ]]; then
    fail "expected header ${header}: ${expected} for ${url}, got ${value}"
  fi
}

expect_no_header() {
  local header="$1"
  local url="$2"
  shift 2
  local headers
  headers="$(curl --silent --show-error --dump-header - --output /dev/null "$@" "${url}")"
  if [[ -z "${headers}" ]]; then
    fail "request failed for ${url}"
  fi
  local value
  value="$(printf "%s" "${headers}" | awk -F': ' -v h="${header}" 'tolower($1)==tolower(h){print $2}' | tr -d '\r')"
  if [[ -n "${value}" ]]; then
    fail "expected header ${header} to be absent for ${url}, got ${value}"
  fi
}

expect_listing_contains() {
  local expected="$1"
  local url="$2"
  shift 2
  local body
  body="$(curl --fail --silent --show-error "$@" "${url}")"
  if [[ -z "${body}" ]]; then
    fail "request failed for ${url}"
  fi
  if [[ "${body}" != *"${expected}"* ]]; then
    fail "expected listing to contain ${expected}"
  fi
}

expect_listing_absent() {
  local forbidden="$1"
  local url="$2"
  shift 2
  local body
  body="$(curl --fail --silent --show-error "$@" "${url}")"
  if [[ -z "${body}" ]]; then
    fail "request failed for ${url}"
  fi
  if [[ "${body}" == *"${forbidden}"* ]]; then
    fail "expected listing to omit ${forbidden}"
  fi
}

expect_tls_failure() {
  local url="$1" code
  shift
  # HTTP errors have a status code. Certificate rejection must fail before HTTP.
  if code="$(curl --silent --output /dev/null --write-out "%{http_code}" "$@" "$url")" || [[ "$code" != 000 ]]; then
    fail "expected TLS negotiation failure for ${url}, got HTTP ${code}"
  fi
}

expect_file_content() {
  local expected="$1"
  local file_path="$2"
  if [[ ! -f "${file_path}" ]]; then
    fail "expected file to exist: ${file_path}"
  fi
  local actual
  actual="$(<"${file_path}")"
  if [[ "${actual}" != "${expected}" ]]; then
    fail "unexpected file content for ${file_path}: ${actual}"
  fi
}

expect_file_absent() {
  local file_path="$1"
  if [[ -e "${file_path}" ]]; then
    fail "expected file to be absent: ${file_path}"
  fi
}

wait_for_log_contains() {
  local expected="$1"
  local deadline=$((SECONDS + 5))
  while ((SECONDS < deadline)); do
    if grep -Fq "${expected}" "${LOG_FILE}"; then
      return 0
    fi
    sleep 0.1
  done
  fail "expected logs to contain: ${expected}. Logs:\n$(cat "${LOG_FILE}")"
}

run_cases() {
  SERV_TEST_BIN="$BIN_PATH" SERV_TEST_SITE="$SITE_DIR" SERV_TEST_FLAGS="$TMP_DIR/flags" \
    SERV_TEST_PORT="$SERVER_PORT" SERV_TEST_LOG="$LOG_FILE" \
    python3 -B "$ROOT_DIR/scripts/integration/runner.py" "$TMP_DIR/cases" "$@"
}

# Run in a subshell so PID_FILE continues to refer to the primary listener.
start_peer() {
  SERVER_PID=""
  PID_STATE="$TMP_DIR/peer.pid"
  LOG_FILE="$TMP_DIR/peer.log"
  trap stop_server EXIT
  start_server_retry "$@"
}

main() {
  require_cmd go
  require_cmd curl
  require_cmd openssl
  require_cmd python3
  if [[ -n "$BIN_INPUT" && ( ! -f "$BIN_INPUT" || ! -x "$BIN_INPUT" ) ]]; then
    fail "BIN_PATH must name an existing executable"
  fi
  if [[ -n "$BIN_INPUT" && "$BIN_INPUT" != /* ]]; then
    BIN_PATH="$PWD/$BIN_INPUT"
  fi
  if [[ -n "$PID_OUTPUT" ]]; then
    [[ ! -e "$PID_OUTPUT" && ! -L "$PID_OUTPUT" ]] || fail "PID_FILE already exists"
    : >"$PID_STATE"
    ln -s -- "$PID_STATE" "$PID_OUTPUT" || fail "could not publish PID_FILE"
  fi

  setup_site
  if [[ "${SERV_TEST_STRICT:-0}" == 1 ]]; then
    [[ "$(uname -s)" == Linux && "$EUID" != 0 ]] || fail "strict tests require a regular Linux user"
    [[ "$SYMLINK_READY" == 1 && "$HARDLINK_READY" == 1 ]] || fail "strict tests require symlinks and hardlinks"
    require_cmd setfacl
  fi
  if [[ -z "$BIN_INPUT" ]]; then
    build_binary
  fi

  log "testing CLI help, invalid configurations and protected startup inputs"
  run_cases startup

  log "testing transfer timeouts"
  start_server_retry -transfertimeout 500ms -upload -otd otd
  run_cases timeouts
  stop_server

  log "testing per-IP connection and bandwidth limits"
  start_server_retry -maxconnections 2 -bandwidth 65536 -transfertimeout 400ms -trustproxyheaders -upload
  run_cases limits
  stop_server

  log "testing negotiated compression, validators and raw ranges"
  start_server_retry -compress -otd otd -header "Vary: Origin"
  run_cases reads Compression
  stop_server
  start_server_retry -compress -header "Cache-Control: public, no-transform"
  expect_body hello "http://127.0.0.1:$SERVER_PORT/hello.txt" -H 'Accept-Encoding: gzip'
  expect_no_header Content-Encoding "http://127.0.0.1:$SERVER_PORT/hello.txt" -H 'Accept-Encoding: gzip'
  stop_server

  log "testing HTTP"
  local port
  start_server_retry -filter "*.log" -filter archives -redirect "/r:https://example.com" \
    -redirect "/home:/hello.txt" -redirect "/protected/redirect:/hello.txt" -header "X-Test: ok" -header "X-Second: two" \
    -header 'ETag: configured' -header 'Content-Length: 999'
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  run_cases reads Public DefaultLogs
  expect_body "hello" "http://127.0.0.1:${port}/hello.txt"
  expect_status 421 "http://127.0.0.1:${port}/hello.txt" -H 'Host: unknown.example'
  expect_header "X-Test" "ok" "http://127.0.0.1:${port}/hello.txt"
  expect_no_header "X-Test" "http://127.0.0.1:${port}/missing.txt"
  expect_listing_contains "hello.txt" "http://127.0.0.1:${port}/"
  expect_listing_absent "app.log" "http://127.0.0.1:${port}/"
  expect_listing_absent ".htaccess" "http://127.0.0.1:${port}/"
  expect_listing_absent ".hidden" "http://127.0.0.1:${port}/"
  expect_status "404" "http://127.0.0.1:${port}/.hidden"
  expect_status "401" "http://127.0.0.1:${port}/protected/secret.txt"
  expect_body "protected" "http://127.0.0.1:${port}/protected/secret.txt" -u "ht:pass"
  expect_status "401" "http://127.0.0.1:${port}/subauth/secret.txt"
  expect_body "subauth" "http://127.0.0.1:${port}/subauth/secret.txt" -u "sub:dir"
  expect_status "404" "http://127.0.0.1:${port}/protected/.htaccess"
  expect_status "404" "http://127.0.0.1:${port}/broken/file.txt"
  expect_status "404" "http://127.0.0.1:${port}/app.log"
  expect_status "403" "http://127.0.0.1:${port}/../hello.txt" --path-as-is
  expect_status "403" "http://127.0.0.1:${port}/%2e%2e/hello.txt" --path-as-is
  expect_status "404" "http://127.0.0.1:${port}/%252e%252e/hello.txt" --path-as-is
  local disabled_upload_source disabled_upload_name disabled_upload_target disabled_upload_response disabled_upload_code
  disabled_upload_source="${TMP_DIR}/upload-disabled-source.txt"
  disabled_upload_name="upload-without-flag.txt"
  disabled_upload_target="${SITE_DIR}/uploads/${disabled_upload_name}"
  disabled_upload_response="${TMP_DIR}/upload-disabled-response.txt"
  printf "upload must be disabled by default" >"${disabled_upload_source}"
  disabled_upload_code="$(curl --silent --show-error --output "${disabled_upload_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${disabled_upload_source}" "http://127.0.0.1:${port}/uploads/${disabled_upload_name}")"
  if [[ "${disabled_upload_code}" != "405" ]]; then
    fail "expected HTTP 405 when upload is disabled, got ${disabled_upload_code} body=$(cat "${disabled_upload_response}")"
  fi
  expect_file_absent "${disabled_upload_target}"
  wait_for_log_contains "\"POST /uploads/${disabled_upload_name} HTTP/1.1\" 405"
  expect_status "302" "http://127.0.0.1:${port}/r"
  expect_header "Location" "https://example.com" "http://127.0.0.1:${port}/r"
  if [[ "${SYMLINK_READY}" == "1" ]]; then
    expect_status "403" "http://127.0.0.1:${port}/escape.txt"
  fi
  if [[ "${HARDLINK_READY}" == "1" ]]; then
    expect_status "403" "http://127.0.0.1:${port}/hardlink.txt"
  fi
  stop_server

  log "testing one-time downloads"
  mkdir "$SITE_DIR/out" "$SITE_DIR/out "
  printf '%s' keep >"$SITE_DIR/out/report"
  printf '%s' private >"$SITE_DIR/out /report"
  if [[ "$SYMLINK_READY" == 1 ]]; then
    local site_alias="$TMP_DIR/site-link"
    ln -s "$SITE_DIR" "$site_alias"
    start_server_retry -dir "$site_alias" -otd "$site_alias/otd" -otu "$site_alias/out "
  else
    start_server_retry -otd otd -otu 'out '
  fi
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  run_cases reads Downloads
  expect_body keep "http://127.0.0.1:${port}/out/report"
  expect_status 404 "http://127.0.0.1:${port}/out%20/report"
  expect_status 404 "http://127.0.0.1:${port}/otd/once.txt/"
  expect_status 416 "http://127.0.0.1:${port}/otd/once.txt" -H 'Range: bytes=0-,0-'
  expect_file_content "download once" "${SITE_DIR}/otd/once.txt"
  if [[ "$(uname -s)" == "Linux" ]]; then
    expect_body "download once" "http://127.0.0.1:${port}/otd/once.txt"
    # The last response bytes can reach curl before post-flush removal finishes.
    local cleanup_deadline=$((SECONDS + 5))
    while [[ -e "${SITE_DIR}/otd/once.txt" && $SECONDS -lt $cleanup_deadline ]]; do
      sleep 0.05
    done
    expect_file_absent "${SITE_DIR}/otd/once.txt"
    expect_status "404" "http://127.0.0.1:${port}/otd/once.txt"
  else
    expect_status "503" "http://127.0.0.1:${port}/otd/once.txt"
    expect_file_content "download once" "${SITE_DIR}/otd/once.txt"
  fi
  stop_server

  log "testing one-time uploads"
  start_server_retry -otu drop -uploadoverwrite
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  run_cases uploads Drop
  expect_listing_absent "existing.txt" "http://127.0.0.1:${port}/drop/"
  local otu_source otu_target otu_name otu_hash otu_stored_name otu_response otu_code
  otu_source="${TMP_DIR}/one-time-upload-source.txt"
  otu_name="new-upload.txt"
  otu_response="${TMP_DIR}/one-time-upload-response.json"
  printf "one-time upload payload" >"${otu_source}"
  otu_hash="$(openssl dgst -sha256 -r "${otu_source}" 2>/dev/null | awk '{print $1}')"
  otu_stored_name="new-upload_${otu_hash}.txt"
  otu_target="${SITE_DIR}/drop/${otu_stored_name}"
  otu_code="$(curl --silent --show-error --output "${otu_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${otu_source}" "http://127.0.0.1:${port}/drop/${otu_name}")"
  if [[ "${otu_code}" != "201" ]]; then
    fail "expected HTTP 201 for one-time upload, got ${otu_code} body=$(cat "${otu_response}")"
  fi
  expect_file_content "one-time upload payload" "${otu_target}"
  expect_file_absent "${SITE_DIR}/drop/${otu_name}"
  expect_status "404" "http://127.0.0.1:${port}/drop/${otu_stored_name}"
  expect_listing_absent "${otu_stored_name}" "http://127.0.0.1:${port}/drop/"

  otu_code="$(curl --silent --show-error --output "${otu_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${otu_source}" "http://127.0.0.1:${port}/drop/existing.txt")"
  if [[ "${otu_code}" != "400" ]]; then
    fail "expected HTTP 400 for one-time upload duplicate sha256, got ${otu_code} body=$(cat "${otu_response}")"
  fi
  expect_file_content "existing upload" "${SITE_DIR}/drop/existing.txt"

  printf "replacement content" >"${otu_source}"
  otu_hash="$(openssl dgst -sha256 -r "${otu_source}" 2>/dev/null | awk '{print $1}')"
  otu_stored_name="existing_${otu_hash}.txt"
  otu_code="$(curl --silent --show-error --output "${otu_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${otu_source}" "http://127.0.0.1:${port}/drop/existing.txt")"
  if [[ "${otu_code}" != "201" ]]; then
    fail "expected HTTP 201 for one-time upload with reused filename and different sha256, got ${otu_code} body=$(cat "${otu_response}")"
  fi
  expect_file_content "existing upload" "${SITE_DIR}/drop/existing.txt"
  expect_file_content "replacement content" "${SITE_DIR}/drop/${otu_stored_name}"
  stop_server

  log "testing one-time transfers across two server processes"
  mkdir "$SITE_DIR/second-drop" "$SITE_DIR/second-out"
  start_server_retry -otd otd -otd second-out -otu drop -otu second-drop
  (
    # The peer has its own process state and log. The public PID_FILE still names the first server.
    peer_of="$SERVER_PORT"
    start_peer -otd otd -otd second-out -otu drop -otu second-drop
    SERV_TEST_PEER_PORT="$peer_of" run_cases transfers
  )
  stop_server

  log "testing HTTP allowdotfiles + insecure"
  start_server_retry -allowdotfiles -insecure -upload -uploadoverwrite -filter '*.log'
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  expect_body "secret" "http://127.0.0.1:${port}/.hidden"
  SERV_TEST_SYMLINK="$SYMLINK_READY" SERV_TEST_HARDLINK="$HARDLINK_READY" run_cases reads Visibility
  if [[ "${SYMLINK_READY}" == "1" ]]; then
    expect_body "outside" "http://127.0.0.1:${port}/escape.txt"
  fi
  if [[ "${HARDLINK_READY}" == "1" ]]; then
    expect_body "hardlink" "http://127.0.0.1:${port}/hardlink.txt"
  fi
  expect_status 404 "http://127.0.0.1:${port}/protected/.htaccess" -u ht:pass
  if [[ "$SYMLINK_READY" == 1 ]]; then
    printf 'user=outside\npass=test\n' >"$TMP_DIR/outside/.htaccess"
    expect_status 401 "http://127.0.0.1:${port}/escape.txt"
    expect_body outside "http://127.0.0.1:${port}/escape.txt" -u outside:test
  fi
  stop_server

  log "testing basic auth"
  start_server_retry -username "user" -password "pass" -upload
  port="${SERVER_PORT}"
  wait_for_status "401" "http://127.0.0.1:${port}/hello.txt"
  run_cases reads Auth
  expect_body "hello" "http://127.0.0.1:${port}/hello.txt" -u "user:pass"
  expect_status 201 "http://127.0.0.1:${port}/protected/nested/new" -u ht:pass --data-binary authorized
  expect_file_content authorized "$SITE_DIR/protected/nested/new"
  stop_server

  log "testing upload + cleanup"
  start_server_retry -ip 127.0.0.1 -dir "$SITE_DIR" -upload -uploadmaxmb 1 -filter "*.log" \
    -host files.example -host alias.example -trustproxyheaders
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  run_cases uploads Uploads
  local upload_source upload_target upload_name upload_response upload_code upload_payload
  upload_source="${TMP_DIR}/upload-source.txt"
  upload_name="uploaded-integration.txt"
  upload_target="${SITE_DIR}/uploads/${upload_name}"
  upload_response="${TMP_DIR}/upload-response.json"
  upload_payload="uploaded integration payload"
  printf "%s" "${upload_payload}" >"${upload_source}"
  register_uploaded_test_file "${upload_target}"
  upload_code="$(curl --silent --show-error --output "${upload_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${upload_source}" "http://127.0.0.1:${port}/uploads/${upload_name}")"
  if [[ "${upload_code}" != "201" ]]; then
    fail "expected HTTP 201 for upload, got ${upload_code} body=$(cat "${upload_response}")"
  fi
  if ! grep -q '"uploaded":[[:space:]]*1' "${upload_response}"; then
    fail "expected uploaded count in response body: $(cat "${upload_response}")"
  fi
  if ! grep -q "\"name\":\"${upload_name}\"" "${upload_response}"; then
    fail "expected uploaded filename in response body: $(cat "${upload_response}")"
  fi
  expect_file_content "${upload_payload}" "${upload_target}"
  expect_body "${upload_payload}" "http://127.0.0.1:${port}/uploads/${upload_name}"
  cleanup_uploaded_test_files
  expect_file_absent "${upload_target}"
  expect_status "404" "http://127.0.0.1:${port}/uploads/${upload_name}"
  wait_for_log_contains "\"POST /uploads/${upload_name} HTTP/1.1\" 201"

  local blocked_source blocked_response blocked_upload_code
  blocked_source="${TMP_DIR}/upload-htaccess-source.txt"
  blocked_response="${TMP_DIR}/upload-htaccess-response.json"
  printf "username: bad\npassword: bad\n" >"${blocked_source}"
  blocked_upload_code="$(curl --silent --show-error --output "${blocked_response}" --write-out "%{http_code}" \
    -X POST --data-binary "@${blocked_source}" "http://127.0.0.1:${port}/uploads/.htaccess")"
  if [[ "${blocked_upload_code}" != "404" ]]; then
    fail "expected HTTP 404 for blocked upload target, got ${blocked_upload_code} body=$(cat "${blocked_response}")"
  fi
  wait_for_log_contains "\"POST /uploads/.htaccess HTTP/1.1\" 404"
  expect_file_absent "${SITE_DIR}/uploads/.htaccess"
  stop_server

  log "testing resumable uploads and browser file selection, drops and retries"
  local -a browser_headers=(-header "Content-Security-Policy: frame-ancestors 'self'"
    -header "X-Frame-Options: SAMEORIGIN" -header "X-Content-Type-Options: nosniff")
  start_server_retry -upload -resume -uploadmaxmb 9 -otu drop -host other.example \
    -redirect "/uploads/browser-redirect:/uploads/redirected" "${browser_headers[@]}"
  run_cases uploads Resumable
  run_cases uploads Browser
  stop_server

  log "testing upload session capacity and restart"
  start_server_retry -upload -resume -uploadmaxmb -1 -transfertimeout 0 -host upload.example
  run_cases uploads BeforeRestart
  stop_server
  start_server_retry -upload -resume -host upload.example
  run_cases uploads AfterRestart
  stop_server

  log "testing replacement, verification budgets and unlimited upload size"
  start_server_retry -upload -uploadoverwrite -uploadmaxmb 1 -resume
  run_cases uploads Overwrites BrowserOverwrite
  stop_server
  start_server_retry -upload -uploadoverwrite -uploadmaxmb 0
  run_cases uploads Unlimited
  stop_server

  log "testing signed download and upload URLs"
  local signed_site="$TMP_DIR/signed"
  mkdir -p "$signed_site/drop" "$signed_site/once"
  openssl rand -out "$signed_site/link.key" 32
  start_server_retry -dir "$signed_site" -linkkey "$signed_site/link.key" -upload -resume -otu drop -otd once \
    -filter blocked -compress -redirect /redirect:/blocked "${browser_headers[@]}" \
    -header "Cache-Control: public" -header "Referrer-Policy: unsafe-url"
  SITE_DIR="$signed_site" run_cases links SignedLinks
  stop_server
  start_server_retry -dir "$signed_site" -linkkey "$signed_site/link.key" -username reader -password fixture
  SITE_DIR="$signed_site" run_cases links SignedReadOnly
  stop_server

  log "testing a renamed serving root"
  local rename_site="$TMP_DIR/rename-site"
  mkdir -p "$rename_site"
  printf original >"$rename_site/hello.txt"
  start_server_retry -dir "$rename_site" -upload
  SITE_DIR="$rename_site" run_cases reads RootRename
  stop_server

  log "testing basic auth via env"
  export SERV_AUTH_USER="envuser"
  export SERV_AUTH_PASS="envpass"
  start_server_retry -username "env:SERV_AUTH_USER" -password "env:SERV_AUTH_PASS"
  port="${SERVER_PORT}"
  wait_for_status "401" "http://127.0.0.1:${port}/hello.txt"
  expect_body "hello" "http://127.0.0.1:${port}/hello.txt" -u "envuser:envpass"
  stop_server
  unset SERV_AUTH_USER
  unset SERV_AUTH_PASS

  log "testing bcrypt generation, authentication and directory overrides"
  local pass_hash pass_url
  pass_hash="$(printf '%s\n' 'fixture' | "$BIN_PATH" -hashpassword)"
  echo '-hashpassword' >>"$TMP_DIR/flags"
  printf '{"passwordhash":"%s"}\n' "$pass_hash" >"$SITE_DIR/hash.json"
  mkdir "$SITE_DIR/hashed"
  printf 'user: local\npasswordhash: %s\n' "$pass_hash" >"$SITE_DIR/hashed/.htaccess"
  printf 'local' >"$SITE_DIR/hashed/file"
  start_server_retry -username reader -passwordhash "file:$SITE_DIR/hash.json" -upload -uploadoverwrite
  pass_url="http://127.0.0.1:$SERVER_PORT"
  wait_for_status 401 "$pass_url/hello.txt"
  expect_status 401 "$pass_url/hello.txt" -u reader:wrong
  expect_body hello "$pass_url/hello.txt" -u reader:fixture
  expect_status 404 "$pass_url/hash.json" -u reader:fixture
  expect_status 404 "$pass_url/hash.json" -u reader:fixture --data-binary replacement
  expect_listing_absent hash.json "$pass_url/" -u reader:fixture
  expect_status 401 "$pass_url/hashed/file" -u reader:fixture
  expect_body local "$pass_url/hashed/file" -u local:fixture
  expect_status 201 "$pass_url/hashed/uploaded" -u local:fixture --data-binary contents
  printf 'password: fixture\n' >>"$SITE_DIR/hashed/.htaccess"
  expect_status 404 "$pass_url/hashed/file" -u local:fixture
  stop_server
  export SERV_TEST_HASH="$pass_hash"
  start_server_retry -username reader -passwordhash env:SERV_TEST_HASH
  expect_body hello "http://127.0.0.1:$SERVER_PORT/hello.txt" -u reader:fixture
  stop_server
  unset SERV_TEST_HASH
  start_server_retry -username reader -passwordhash "$pass_hash" -trustproxyheaders
  expect_body hello "http://127.0.0.1:$SERVER_PORT/hello.txt" -u reader:fixture
  run_cases reads AuthCooldown
  stop_server

  log "testing multiple users, protected user file and subtree credentials"
  local second_hash
  second_hash="$(printf '%s\n' 'other' | "$BIN_PATH" -hashpassword)"
  printf '{"alice":"%s","bob":"%s"}\n' "$pass_hash" "$second_hash" >"$SITE_DIR/users.json"
  printf 'users: {"carol":"%s","bob":"%s"}\n' "$pass_hash" "$second_hash" >"$SITE_DIR/hashed/.htaccess"
  start_server_retry -users "$SITE_DIR/users.json" -upload -uploadoverwrite -resume
  pass_url="http://127.0.0.1:$SERVER_PORT"
  wait_for_status 401 "$pass_url/hello.txt"
  expect_body hello "$pass_url/hello.txt" -u alice:fixture
  expect_status 401 "$pass_url/hello.txt" -u bob:fixture
  expect_status 401 "$pass_url/hello.txt" -u carol:fixture
  expect_status 201 "$pass_url/uploads/multiple-users" -u bob:other --data-binary published
  expect_body published "$pass_url/uploads/multiple-users" -u alice:fixture
  # Both accounts can write this target. Only the initiating account can
  # inspect or continue a partial upload, even with the same upload ID.
  local resume_url="$pass_url/uploads/owned" resume_id="Serv-Upload-ID: 00112233445566778899aabbccddeeff"
  expect_status 204 "$resume_url" -u alice:fixture -H "$resume_id" -H 'Content-Range: bytes 0-2/6' --data-binary abc
  expect_status 404 "$resume_url" -u bob:other -H "$resume_id" --head
  expect_status 409 "$resume_url" -u bob:other -H "$resume_id" -H 'Content-Range: bytes 3-5/6' --data-binary xyz
  expect_file_absent "$SITE_DIR/uploads/owned"
  expect_status 201 "$resume_url" -u alice:fixture -H "$resume_id" -H 'Content-Range: bytes 3-5/6' --data-binary def
  expect_file_content abcdef "$SITE_DIR/uploads/owned"
  # Reserve 256 MiB in three one-byte chunks. Bob shares Alice's socket
  # address but has his own capacity and can still start an upload.
  local reserved
  for reserved in 100 99 57; do
    expect_status 204 "$pass_url/uploads/reserved-$reserved" -u alice:fixture -H "$resume_id" \
      -H "Content-Range: bytes 0-0/$((reserved * 1024 * 1024))" --data-binary a
  done
  expect_status 503 "$pass_url/uploads/extra" -u alice:fixture -H "$resume_id" -H 'Content-Range: bytes 0-0/2' --data-binary a
  expect_status 204 "$pass_url/uploads/extra" -u bob:other -H "$resume_id" -H 'Content-Range: bytes 0-0/2' --data-binary a
  expect_status 404 "$pass_url/users.json" -u alice:fixture
  expect_status 404 "$pass_url/users.json" -u bob:other --data-binary replacement
  expect_listing_absent users.json "$pass_url/" -u bob:other
  expect_status 401 "$pass_url/hashed/file" -u alice:fixture
  expect_body local "$pass_url/hashed/file" -u carol:fixture
  expect_body protected "$pass_url/protected/secret.txt" -u ht:pass
  if [[ "$SYMLINK_READY" == 1 ]]; then
    ln -s hashed/file "$SITE_DIR/users-link"
    expect_status 401 "$pass_url/users-link" -u alice:fixture
    expect_status 401 "$pass_url/users-link" -u carol:fixture
    expect_body local "$pass_url/users-link" -u bob:other
  fi
  stop_server

  log "testing basic auth via file"
  cat >"${SITE_DIR}/auth.json" <<'EOF'
{"username":"fileuser","password":"filepass"}
EOF
  start_server_retry -username "file:${SITE_DIR}/auth.json" -password "file:${SITE_DIR}/auth.json" -log "${SITE_DIR}/access.log" -upload -uploadoverwrite
  port="${SERVER_PORT}"
  wait_for_status "401" "http://127.0.0.1:${port}/hello.txt"
  expect_body "hello" "http://127.0.0.1:${port}/hello.txt" -u "fileuser:filepass"
  local protected
  local protected_files=(auth.json access.log)
  if [[ "$SYMLINK_READY" == 1 ]]; then
    ln -s auth.json "$SITE_DIR/credentials-link"
    ln -s access.log "$SITE_DIR/log-link"
    protected_files+=(credentials-link log-link)
  fi
  for protected in "${protected_files[@]}"; do
    expect_status "404" "http://127.0.0.1:${port}/${protected}" -u "fileuser:filepass"
    expect_status "404" "http://127.0.0.1:${port}/${protected}" -u "fileuser:filepass" --data-binary "replacement"
    expect_listing_absent "${protected}" "http://127.0.0.1:${port}/" -u "fileuser:filepass"
  done
  expect_file_content '{"username":"fileuser","password":"filepass"}' "${SITE_DIR}/auth.json"
  grep -q 'GET /hello.txt' "${SITE_DIR}/access.log" || fail "missing access log entry"
  stop_server

  log "testing allowed IPs"
  start_server_retry -allowedips "10.0.0.1" -upload -trustproxyheaders
  port="${SERVER_PORT}"
  wait_for_status "403" "http://127.0.0.1:${port}/hello.txt"
  expect_status 403 "http://127.0.0.1:${port}/uploads/denied" -H 'X-Forwarded-For: 10.0.0.1' --data-binary denied
  expect_file_absent "$SITE_DIR/uploads/denied"
  stop_server
  start_server_retry -allowedips "192.0.2.1,127.0.0.0/8" -trustproxyheaders -log -
  port="${SERVER_PORT}"
  wait_for_url "http://127.0.0.1:${port}/hello.txt"
  expect_body "hello" "http://127.0.0.1:${port}/hello.txt"
  expect_header "Cache-Control" "no-store" "http://127.0.0.1:${port}/hello.txt"
  run_cases reads TrustedLogs
  stop_server

  local public_ip=127.0.0.1
  if python3 -c 'import socket; s = socket.socket(socket.AF_INET6); s.bind(("::1", 0))' 2>/dev/null; then
    # Exercise both TCP and QUIC on IPv6 for the public HTTPS listener.
    public_ip='[::1]'
    log "testing IPv6 loopback and CIDR allowlist"
    start_server_retry -ip '[::1]' -allowedips '::1/128'
    expect_body hello "http://[::1]:$SERVER_PORT/hello.txt"
    expect_body hello "http://[::1]:$SERVER_PORT/hello.txt" -H 'Host: localhost'
    expect_status 421 "http://[::1]:$SERVER_PORT/hello.txt" -H 'Host: unknown.example'
    stop_server
  else
    [[ "${SERV_TEST_STRICT:-0}" != 1 ]] || fail "strict tests require IPv6 loopback"
    log "skipping IPv6 listener (no IPv6 loopback)"
  fi

  log "testing TLS"
  generate_certs
  start_server_retry -cert "${TLS_DIR}/server.pem" -key "${TLS_DIR}/server.key" -insecure -allowdotfiles -upload -uploadoverwrite
  port="${SERVER_PORT}"
  wait_for_url "https://127.0.0.1:${port}/hello.txt" --cacert "${TLS_DIR}/ca.pem"
  expect_no_header Alt-Svc "https://127.0.0.1:${port}/hello.txt" --cacert "$TLS_DIR/ca.pem"
  expect_body "hello" "https://127.0.0.1:${port}/hello.txt" --cacert "${TLS_DIR}/ca.pem"
  expect_listing_absent "server.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem"
  expect_listing_absent "server.key" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem"
  expect_listing_contains "ca.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem"
  expect_listing_contains "client.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem"
  expect_listing_contains "client.key" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem"
  expect_status "404" "https://127.0.0.1:${port}/tls/server.pem" --cacert "${TLS_DIR}/ca.pem"
  expect_status "404" "https://127.0.0.1:${port}/tls/server.key" --cacert "${TLS_DIR}/ca.pem"
  expect_status "200" "https://127.0.0.1:${port}/tls/ca.pem" --cacert "${TLS_DIR}/ca.pem"
  expect_status "200" "https://127.0.0.1:${port}/tls/client.pem" --cacert "${TLS_DIR}/ca.pem"
  expect_status "200" "https://127.0.0.1:${port}/tls/client.key" --cacert "${TLS_DIR}/ca.pem"
  if [[ "$SYMLINK_READY" == 1 ]]; then
    ln -s tls/server.key "$SITE_DIR/key-link"
    expect_status 404 "https://127.0.0.1:$port/key-link" --cacert "$TLS_DIR/ca.pem"
    expect_listing_absent key-link "https://127.0.0.1:$port/" --cacert "$TLS_DIR/ca.pem"
  fi
  expect_status 404 "https://127.0.0.1:$port/tls/server.key" --cacert "$TLS_DIR/ca.pem" --data-binary replacement
  stop_server

  log "testing mTLS"
  start_server_retry -cert "${TLS_DIR}/server.pem" -key "${TLS_DIR}/server.key" -cacert "${TLS_DIR}/ca.pem" -mtls -upload -resume
  port="${SERVER_PORT}"
  wait_for_url "https://127.0.0.1:${port}/hello.txt" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_tls_failure "https://127.0.0.1:${port}/hello.txt" --cacert "${TLS_DIR}/ca.pem"
  expect_body "hello" "https://127.0.0.1:${port}/hello.txt" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_listing_absent "server.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_listing_absent "server.key" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_listing_absent "ca.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_listing_contains "client.pem" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_listing_contains "client.key" "https://127.0.0.1:${port}/tls/" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_status "404" "https://127.0.0.1:${port}/tls/server.pem" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_status "404" "https://127.0.0.1:${port}/tls/server.key" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_status "404" "https://127.0.0.1:${port}/tls/ca.pem" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_status "200" "https://127.0.0.1:${port}/tls/client.pem" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  expect_status "200" "https://127.0.0.1:${port}/tls/client.key" --cacert "${TLS_DIR}/ca.pem" --cert "${TLS_DIR}/client.pem" --key "${TLS_DIR}/client.key"
  # Both certificates are trusted and use the same client key. Only the
  # original certificate can inspect or finish this partial upload.
  local mtls_url="https://127.0.0.1:$port/uploads/mtls"
  local mtls_args=(--cacert "$TLS_DIR/ca.pem" --key "$TLS_DIR/client.key" -H "$resume_id")
  local owner=("${mtls_args[@]}" --cert "$TLS_DIR/client.pem")
  local other=("${mtls_args[@]}" --cert "$TMP_DIR/chain/client-chain.pem")
  expect_status 204 "$mtls_url" "${owner[@]}" -H 'Content-Range: bytes 0-2/6' --data-binary abc
  expect_status 404 "$mtls_url" "${other[@]}" --head
  expect_status 409 "$mtls_url" "${other[@]}" -H 'Content-Range: bytes 3-5/6' --data-binary xyz
  expect_file_absent "$SITE_DIR/uploads/mtls"
  expect_status 201 "$mtls_url" "${owner[@]}" -H 'Content-Range: bytes 3-5/6' --data-binary def
  expect_file_content abcdef "$SITE_DIR/uploads/mtls"
  stop_server

  log "testing TLS certificate chains and mTLS with basic auth"
  local pki="$TMP_DIR/chain" url
  start_server_retry -cert "$pki/server-chain.pem" -key "$TLS_DIR/server.key" -cacert "$TLS_DIR/ca.pem"
  url="https://127.0.0.1:$SERVER_PORT/hello.txt"
  expect_body hello "$url" --tlsv1.2 --tls-max 1.2 --cacert "$TLS_DIR/ca.pem"
  # Check the server's TLS alert, so a client-side protocol restriction cannot pass the test.
  local tls_alert="$TMP_DIR/tls11.log"
  if openssl s_client -connect "127.0.0.1:$SERVER_PORT" -tls1_1 -cipher 'DEFAULT:@SECLEVEL=0' \
      </dev/null >"$tls_alert" 2>&1; then
    fail "server accepted TLS 1.1"
  fi
  grep -Eiq 'alert protocol version|alert number 70' "$tls_alert" || fail "expected a TLS protocol-version alert"
  expect_tls_failure "$url" --cacert "$pki/untrusted.pem"
  stop_server

  start_server_retry -cert "$pki/server-chain.pem" -key "$TLS_DIR/server.key" -cacert "$TLS_DIR/ca.pem" \
    -mtls -username reader -password fixture
  url="https://127.0.0.1:$SERVER_PORT/hello.txt"
  local client_options=(--cacert "$TLS_DIR/ca.pem" --cert "$pki/client-chain.pem" --key "$TLS_DIR/client.key")
  expect_status 401 "$url" "${client_options[@]}"
  expect_body hello "$url" "${client_options[@]}" -u reader:fixture
  expect_tls_failure "$url" --cacert "$TLS_DIR/ca.pem" --cert "$pki/untrusted.pem" --key "$pki/untrusted.key"
  stop_server

  log "testing HTTP/3 with mTLS, HTTP/2 fallback, shared limits and streamed Zstandard"
  start_server_retry -cert "$TLS_DIR/server.pem" -key "$TLS_DIR/server.key" \
    -mtls -cacert "$TLS_DIR/ca.pem" -http3 -upload -maxconnections 3
  url="https://127.0.0.1:$SERVER_PORT"
  expect_header Alt-Svc "h3=\":$SERVER_PORT\"; ma=86400" "$url/hello.txt" "${client_options[@]}"
  # Run the whole Go integration package with both listeners available. A
  # renamed or newly added test must never disappear behind a -run filter.
  python3 -c 'import sys; sys.stdout.buffer.write(b"x" * (2 << 20))' >"$SITE_DIR/large.txt"
  (
    start_peer -ip "$public_ip" -cert "$TLS_DIR/server.pem" -key "$TLS_DIR/server.key" -http3 -compress -maxconnections 2
    cd "$ROOT_DIR"
    SERV_TEST_HTTP3="$url" SERV_TEST_HTTP3_PUBLIC="https://$public_ip:$SERVER_PORT" SERV_TEST_TLS="$TLS_DIR" \
      go test -v -count=1 ./scripts/integration | tee "$TMP_DIR/live-go.log"
  )
  grep -q '^--- PASS: ' "$TMP_DIR/live-go.log" || fail "no live Go tests ran"
  if grep -q -- '--- SKIP: ' "$TMP_DIR/live-go.log"; then
    fail "a live Go test was skipped"
  fi
  wait_for_log_contains 'POST /uploads/http3.txt HTTP/3.0'
  stop_server

  log "testing SIGHUP certificate rotation with mTLS"
  local rotation="$SITE_DIR/rotation"
  mkdir "$rotation"
  cp "$TLS_DIR/server.key" "$rotation/active.key"
  cp "$TLS_DIR/server.pem" "$rotation/active.pem"
  start_server_retry -cert "$rotation/active.pem" -key "$rotation/active.key" \
    -mtls -cacert "$TLS_DIR/ca.pem" -upload -uploadoverwrite
  SERV_TEST_PID="$SERVER_PID" run_cases reload
  expect_tls_failure "https://127.0.0.1:$SERVER_PORT/hello.txt" --cacert "$TLS_DIR/ca.pem"
  stop_server

  run_cases --check
  log "integration checks passed"
}

main "$@"
