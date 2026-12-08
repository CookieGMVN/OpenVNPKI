#!/usr/bin/env bash
# Tests for scripts/release.sh: the version rules, the manifest, and the upload against a stand-in S3 server on
# 127.0.0.1 that checks every request's SigV4 signature itself. Never touches a real bucket, Apple or the keychain.
# Needs bash, curl 7.75 or newer and python3.
#
#   bash scripts/release-test.sh
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."
# shellcheck source=release.sh
. scripts/release.sh

TMP=$(mktemp -d "${TMPDIR:-/tmp}/ovnp-release-test.XXXXXX")
SERVER_PID=''
stop_standin() { if [[ -n $SERVER_PID ]]; then kill "$SERVER_PID" 2>/dev/null || true; wait "$SERVER_PID" 2>/dev/null || true; fi; }
trap 'stop_standin; rm -rf "$TMP"' EXIT

passed=0
failed=0
check() { # check NAME COMMAND…
  local name=$1
  shift
  if "$@" >"$TMP/out.txt" 2>&1; then
    passed=$((passed + 1))
    echo "ok    $name"
  else
    failed=$((failed + 1))
    echo "FAIL  $name"
    sed 's/^/      /' "$TMP/out.txt"
  fi
}
expect() { [[ $1 == "$2" ]] || { echo "expected [$2], got [$1]"; return 1; }; }
expect_fail() { # expect_fail PATTERN COMMAND…: the command fails and its output matches PATTERN
  local pattern=$1 output
  shift
  if output=$("$@" 2>&1); then echo "expected a failure, got: $output"; return 1; fi
  grep -Eq -- "$pattern" <<<"$output" || { echo "expected /$pattern/ in: $output"; return 1; }
}

# --- Versions and the manifest -------------------------------------------------------------------------------------

t_channels() {
  expect "$(channel_of 0.2.0)" latest
  expect "$(channel_of 0.2.0-beta.1)" beta
  expect "$(channel_of 1.0.0-alpha)" alpha
  ! channel_of 0.2.0-rc.1
  ! channel_of 0.2
  ! channel_of 'v0.2.0'
}
t_version_order() {
  local pair
  for pair in '0.2.0 0.1.9 1' '0.1.9 0.2.0 -1' '1.0.0 1.0.0 0' '0.10.0 0.9.0 1' '1.0.0 1.0.0-beta.10 1' \
    '1.0.0-beta.10 1.0.0-beta.2 1' '1.0.0-beta 1.0.0-beta.1 -1' '1.0.0-alpha.1 1.0.0-beta -1' '1.0.0-beta.2 1.0.0-alpha 1' \
    '1.0.0-beta.1 1.0.0-beta.x -1' '0.2.0-beta.1 0.2.0-beta.1 0'; do
    # shellcheck disable=SC2086
    set -- $pair
    [[ $(version_cmp "$1" "$2") == "$3" ]] || { echo "version_cmp $1 $2: expected $3, got $(version_cmp "$1" "$2")"; return 1; }
  done
}
t_manifest() {
  mkdir -p "$TMP/m"
  printf 'dmg bytes' >"$TMP/m/OpenVNPKI-0.2.0-macos-arm64.dmg"
  write_manifest "$TMP/m" 0.2.0 https://downloads.example.com/ovnp/
  python3 -c '
import json, sys
m = json.load(open(sys.argv[1]))
assert m["version"] == "0.2.0", m
d = m["downloads"]["mac"]["arm64"]
assert d["url"] == "https://downloads.example.com/ovnp/OpenVNPKI-0.2.0-macos-arm64.dmg", d
assert d["size"] == 9, d
' "$TMP/m/latest.json"
  expect "$(manifest_version "$TMP/m/latest.json")" 0.2.0
  expect "$(python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["downloads"]["mac"]["arm64"]["sha256"])' "$TMP/m/latest.json")" \
    "$(shasum -a 256 "$TMP/m/OpenVNPKI-0.2.0-macos-arm64.dmg" | awk '{ print $1 }')"
}
t_manifest_missing_dmg() { expect_fail 'is missing' write_manifest "$TMP/nowhere" 0.2.0 https://x.example; }

# --- Settings ------------------------------------------------------------------------------------------------------

settings() { # a valid set, pointing at the stand-in when it's running
  OVNP_S3_ENDPOINT=${STANDIN:-https://abc.r2.cloudflarestorage.com}
  OVNP_S3_BUCKET=maby-downloads
  OVNP_S3_REGION=auto
  OVNP_S3_PATH=ovnp
  OVNP_S3_ACCESS_KEY_ID=TESTKEY
  OVNP_S3_SECRET_ACCESS_KEY='se"cret\with/odd+chars'
  OVNP_DOWNLOAD_URL=${STANDIN:-https://downloads.example.com}/public/ovnp
}
t_settings_ok() { settings; check_bucket_settings; expect "$(object_url x.dmg)" "$OVNP_S3_ENDPOINT/maby-downloads/ovnp/x.dmg"; }
t_settings_missing() { expect_fail 'not set: OVNP_S3_BUCKET OVNP_DOWNLOAD_URL' bash -c '. scripts/release.sh; OVNP_S3_ENDPOINT=https://s3.example.com OVNP_S3_ACCESS_KEY_ID=k OVNP_S3_SECRET_ACCESS_KEY=s check_bucket_settings'; }
t_settings_bad_endpoint() { expect_fail 'OVNP_S3_ENDPOINT should be' bash -c '. scripts/release.sh; '"$(declare -f settings)"'; settings; OVNP_S3_ENDPOINT=https://user:pw@s3.example.com; check_bucket_settings'; }
t_settings_r2_download() { expect_fail "Cloudflare R2's S3 API" bash -c '. scripts/release.sh; '"$(declare -f settings)"'; settings; OVNP_DOWNLOAD_URL=https://abc.r2.cloudflarestorage.com/maby-downloads/ovnp; check_bucket_settings'; }
t_settings_http() { expect_fail 'OVNP_DOWNLOAD_URL should be the public https URL' bash -c '. scripts/release.sh; '"$(declare -f settings)"'; settings; OVNP_DOWNLOAD_URL=http://downloads.example.com/ovnp; check_bucket_settings'; }

# --- Against the stand-in ------------------------------------------------------------------------------------------

start_standin() {
  cat >"$TMP/standin.py" <<'PY'
# A tiny S3: PUT, GET, HEAD and DELETE under /<bucket>/…, each checked against its SigV4 signature, which is computed
# here independently of curl. Anonymous GETs under /public/… read the bucket, as a public custom domain would, unless
# the file "private" exists. The file "faults" holds lines "METHOD name status" answered once each. Every request is
# appended to "log" as "METHOD path signed|anonymous".
import hashlib, hmac, os, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATE, SECRET = sys.argv[1], sys.argv[2]
objects = {}

def signature_ok(handler):
    auth = handler.headers.get("Authorization", "")
    if not auth.startswith("AWS4-HMAC-SHA256 "):
        return False
    fields = dict(part.strip().split("=", 1) for part in auth[len("AWS4-HMAC-SHA256 "):].split(","))
    key_id, day, region, service, _ = fields["Credential"].split("/")
    names = fields["SignedHeaders"].split(";")
    for required in ("host", "x-amz-date", "x-amz-content-sha256"):
        if required not in names:
            return False
    canonical = "\n".join([
        handler.command, handler.path.split("?")[0], "",
        "".join(f"{n}:{' '.join(handler.headers.get(n, '').split())}\n" for n in names),
        ";".join(names), handler.headers["x-amz-content-sha256"],
    ])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", handler.headers["x-amz-date"], scope, hashlib.sha256(canonical.encode()).hexdigest()])
    k = ("AWS4" + SECRET).encode()
    for part in (day, region, service, "aws4_request"):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    expected = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    return key_id == "TESTKEY" and region == "auto" and service == "s3" and hmac.compare_digest(expected, fields["Signature"])

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, status, body=b"", headers=()):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def fault(self):
        path = os.path.join(STATE, "faults")
        if not os.path.exists(path):
            return None
        lines = open(path).read().splitlines()
        for i, line in enumerate(lines):
            method, name, status = line.split()
            if method == self.command and self.path.endswith("/" + name):
                del lines[i]
                open(path, "w").write("".join(l + "\n" for l in lines))
                return int(status)
        return None

    def handle_any(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        anonymous = "Authorization" not in self.headers
        with open(os.path.join(STATE, "log"), "a") as log:
            log.write(f"{self.command} {self.path} {'anonymous' if anonymous else 'signed'}\n")
        if anonymous:
            if self.command != "GET" or not self.path.startswith("/public/"):
                return self.reply(403)
            if os.path.exists(os.path.join(STATE, "private")):
                return self.reply(403, b"<Error><Code>AccessDenied</Code></Error>")
            key = "/maby-downloads/" + self.path[len("/public/"):]
            return self.reply(200, objects[key]["body"]) if key in objects else self.reply(404)
        status = self.fault()
        if status:
            return self.reply(status, f"<Error><Code>Injected{status}</Code></Error>".encode())
        if not signature_ok(self):
            return self.reply(403, b"<Error><Code>SignatureDoesNotMatch</Code></Error>")
        if self.command == "PUT":
            objects[self.path] = {"body": body, "type": self.headers.get("Content-Type"), "cache": self.headers.get("Cache-Control")}
            with open(os.path.join(STATE, "stored"), "a") as stored:
                stored.write(f"{self.path} {self.headers.get('Content-Type')} {self.headers.get('Cache-Control')}\n")
            return self.reply(200)
        if self.command == "DELETE":
            objects.pop(self.path, None)
            return self.reply(204)
        obj = objects.get(self.path)
        return self.reply(200, obj["body"]) if obj else self.reply(404, b"<Error><Code>NoSuchKey</Code></Error>")

    do_GET = do_PUT = do_HEAD = do_DELETE = handle_any

server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
open(os.path.join(STATE, "port"), "w").write(str(server.server_address[1]))
server.serve_forever()
PY
  mkdir -p "$TMP/s3"
  python3 "$TMP/standin.py" "$TMP/s3" 'se"cret\with/odd+chars' &
  SERVER_PID=$!
  for _ in $(seq 50); do [[ -s $TMP/s3/port ]] && break; sleep 0.1; done
  STANDIN=http://127.0.0.1:$(cat "$TMP/s3/port")
}
reset_standin() { # a fresh, empty bucket for each test
  stop_standin
  rm -rf "$TMP/s3"
  start_standin
  settings
  check_bucket_settings
}
release_dir() { # release_dir VERSION: what main leaves in release/<version>/ before the upload
  local dir=$TMP/release-$1
  rm -rf "$dir"
  mkdir -p "$dir"
  printf 'the dmg of %s' "$1" >"$dir/$(dmg_name "$1")"
  write_manifest "$dir" "$1" "$OVNP_DOWNLOAD_URL"
  echo "$dir"
}

t_upload() {
  reset_standin
  upload "$(release_dir 0.2.0)" 0.2.0
  expect "$(cut -d' ' -f1 "$TMP/s3/stored")" "$(printf '%s\n' /maby-downloads/ovnp/OpenVNPKI-0.2.0-macos-arm64.dmg /maby-downloads/ovnp/latest.json)"
  grep -qx '/maby-downloads/ovnp/OpenVNPKI-0.2.0-macos-arm64.dmg application/x-apple-diskimage public, max-age=31536000, immutable' "$TMP/s3/stored"
  grep -qx '/maby-downloads/ovnp/latest.json application/json no-cache' "$TMP/s3/stored"
  ! grep -q 'Signature\|403' "$TMP/s3/log"
  expect "$(curl -fsS "$OVNP_DOWNLOAD_URL/OpenVNPKI-0.2.0-macos-arm64.dmg")" 'the dmg of 0.2.0'
}
t_upload_never_overwrites() {
  reset_standin
  upload "$(release_dir 0.2.0)" 0.2.0 >/dev/null
  : >"$TMP/s3/stored"
  expect_fail 'already exists: 0\.2\.0 is published' upload "$(release_dir 0.2.0)" 0.2.0
  [[ ! -s $TMP/s3/stored ]]
}
t_upload_only_newer() {
  reset_standin
  upload "$(release_dir 0.3.0)" 0.3.0 >/dev/null
  : >"$TMP/s3/stored"
  expect_fail 'already offers 0\.3\.0, and 0\.2\.0 is not newer' upload "$(release_dir 0.2.0)" 0.2.0
  [[ ! -s $TMP/s3/stored ]]
  upload "$(release_dir 0.3.1)" 0.3.1 >/dev/null
  expect "$(curl -fsS "$OVNP_DOWNLOAD_URL/latest.json" | sed -n 's/.*"version": "\(.*\)".*/\1/p')" 0.3.1
}
t_beta_has_its_own_manifest() {
  reset_standin
  upload "$(release_dir 0.3.0)" 0.3.0 >/dev/null
  upload "$(release_dir 0.4.0-beta.1)" 0.4.0-beta.1 >/dev/null
  grep -q '/maby-downloads/ovnp/beta.json' "$TMP/s3/stored"
  expect "$(curl -fsS "$OVNP_DOWNLOAD_URL/latest.json" | sed -n 's/.*"version": "\(.*\)".*/\1/p')" 0.3.0
}
t_retries_then_succeeds() {
  reset_standin
  echo 'PUT OpenVNPKI-0.2.0-macos-arm64.dmg 503' >"$TMP/s3/faults"
  upload "$(release_dir 0.2.0)" 0.2.0 2>"$TMP/stderr.txt" >/dev/null
  grep -q 'HTTP 503.*trying again' "$TMP/stderr.txt"
}
t_denied_stops_before_manifest() {
  reset_standin
  echo 'PUT OpenVNPKI-0.2.0-macos-arm64.dmg 403' >"$TMP/s3/faults"
  expect_fail 'HTTP 403 Injected403 \(check the keys' upload "$(release_dir 0.2.0)" 0.2.0
  ! grep -q latest.json "$TMP/s3/stored" 2>/dev/null # read to compare versions, but never written
}
t_wrong_secret_is_refused() {
  reset_standin
  OVNP_S3_SECRET_ACCESS_KEY=not-the-secret
  expect_fail 'HEAD .*HTTP 403' upload "$(release_dir 0.2.0)" 0.2.0
}
t_probe_public() {
  reset_standin
  probe
  grep -q '^GET /public/ovnp/release-probe-.* anonymous$' "$TMP/s3/log"
  grep -q '^DELETE /maby-downloads/ovnp/release-probe-' "$TMP/s3/log"
}
t_probe_private() {
  reset_standin
  touch "$TMP/s3/private"
  expect_fail "doesn't serve the bucket's ovnp/ folder to everyone" probe
  grep -q '^DELETE /maby-downloads/ovnp/release-probe-' "$TMP/s3/log" # cleaned up anyway
}
t_keys_not_on_command_line() {
  reset_standin
  # curl gets the keys through a file descriptor; its arguments must not carry them.
  local args
  args=$(curl() { printf '%s\n' "$@"; }; s3 HEAD x "$TMP/h.txt")
  ! grep -q 'TESTKEY\|cretwith' <<<"$args"
  grep -q -- '--config' <<<"$args"
}

for t in $(declare -F | awk '{ print $3 }' | grep '^t_'); do check "${t#t_}" "$t"; done
echo
echo "$passed passed, $failed failed"
((failed == 0))
