#!/usr/bin/env bash
# Builds, signs, notarizes and publishes an OVNP release from a maintainer's Mac.
#
#   scripts/release.sh             the whole release
#   scripts/release.sh --dry-run   everything except the upload
#
# Settings come from release.env (copy release.env.example) or the environment; a variable already set in the shell
# wins. docs/releasing.md explains the one-time setup and what each step checks.
#
# The order matters. Everything that can be checked without a build is checked first: the signing identity, Apple's
# notary credentials, the bucket, and whether the public download URL really serves the bucket's files. Then the tests
# run and the app is built, signed and notarized. Then the app and the DMG are checked the way Gatekeeper will see them.
# Only then does anything get uploaded: the DMG first and the download manifest (latest.json) last, so the download
# page never points at a file that isn't there. A version that is already published is never overwritten.
#
# Uploads use curl's built-in AWS signing (--aws-sigv4), so nothing needs installing beyond Xcode, Rust and the tools
# adapters/opensc-castle/build.sh lists. The bucket keys go to curl through a config file descriptor, never on its
# command line, so they don't show up in `ps`.
#
# scripts/release-test.sh tests the parts that don't need Apple or a real bucket. It sources this file, which is why
# everything is in functions and main only runs when the file is executed.
set -euo pipefail
export LC_ALL=C

PUBLISHER='StickUpz LLC' # README.md tells users to refuse any build signed by someone else
APP_NAME=OpenVNPKI
PAGE_ORIGIN=https://opensource.maby.vn # the download page, which reads the manifest from another origin

SETTINGS='OVNP_S3_ENDPOINT OVNP_S3_BUCKET OVNP_S3_REGION OVNP_S3_PATH OVNP_S3_ACCESS_KEY_ID OVNP_S3_SECRET_ACCESS_KEY
  OVNP_DOWNLOAD_URL OVNP_SIGN_IDENTITY OVNP_NOTARY_PROFILE APPLE_API_KEY_PATH APPLE_API_KEY_ID APPLE_API_ISSUER'

# --- Output --------------------------------------------------------------------------------------------------------

die() {
  printf '\nrelease: %s\n' "$1" >&2
  shift
  local line
  for line in "$@"; do printf '%s\n' "$line" | sed 's/^/  /' >&2; done
  exit 1
}
warn() { printf 'release: warning: %s\n' "$*" >&2; }
step() { printf '\n==> %s\n' "$*"; }
ok() { printf '  ✓ %s\n' "$*"; }

# --- Versions and the manifest -------------------------------------------------------------------------------------

VERSION_RE='^[0-9]+\.[0-9]+\.[0-9]+(-(alpha|beta)(\.[0-9A-Za-z-]+)*)?$'

# channel_of VERSION: latest, beta or alpha. The manifest is named after it, so a beta never replaces latest.json.
channel_of() {
  [[ $1 =~ $VERSION_RE ]] || return 1
  case $1 in
    *-alpha*) echo alpha ;;
    *-beta*) echo beta ;;
    *) echo latest ;;
  esac
}

# version_cmp A B: prints -1, 0 or 1. Semantic-version order: 1.0.0-beta.2 < 1.0.0-beta.10 < 1.0.0.
version_cmp() {
  local a=$1 b=$2 a_pre='' b_pre='' i x y
  if [[ $a == *-* ]]; then a_pre=${a#*-}; fi
  if [[ $b == *-* ]]; then b_pre=${b#*-}; fi
  local -a a_core b_core a_ids b_ids
  IFS=. read -r -a a_core <<<"${a%%-*}"
  IFS=. read -r -a b_core <<<"${b%%-*}"
  for i in 0 1 2; do
    x=$((10#${a_core[i]})) y=$((10#${b_core[i]}))
    if ((x != y)); then
      if ((x > y)); then echo 1; else echo -1; fi
      return
    fi
  done
  # A release outranks its own prereleases.
  if [[ -z $a_pre || -z $b_pre ]]; then
    if [[ -z $a_pre && -z $b_pre ]]; then echo 0; elif [[ -z $a_pre ]]; then echo 1; else echo -1; fi
    return
  fi
  IFS=. read -r -a a_ids <<<"$a_pre"
  IFS=. read -r -a b_ids <<<"$b_pre"
  for ((i = 0; i < ${#a_ids[@]} && i < ${#b_ids[@]}; i++)); do
    x=${a_ids[i]} y=${b_ids[i]}
    [[ $x == "$y" ]] && continue
    if [[ $x =~ ^[0-9]+$ && $y =~ ^[0-9]+$ ]]; then
      if ((10#$x > 10#$y)); then echo 1; else echo -1; fi
    elif [[ $x =~ ^[0-9]+$ ]]; then
      echo -1 # numbers sort before words
    elif [[ $y =~ ^[0-9]+$ ]]; then
      echo 1
    elif [[ $x > $y ]]; then
      echo 1
    else
      echo -1
    fi
    return
  done
  if ((${#a_ids[@]} > ${#b_ids[@]})); then echo 1; elif ((${#a_ids[@]} < ${#b_ids[@]})); then echo -1; else echo 0; fi
}

dmg_name() { echo "$APP_NAME-$1-macos-arm64.dmg"; }

# manifest_version FILE: the "version" of a manifest this script wrote, or nothing.
manifest_version() { sed -n 's/^[[:space:]]*"version":[[:space:]]*"\([^"]*\)".*$/\1/p' "$1" | head -n 1; }

# write_manifest DIR VERSION BASE_URL: writes DIR/<channel>.json for the download page. Every value is checked or
# computed here, so plain printf can't produce broken JSON.
write_manifest() {
  local dir=$1 version=$2 base=$3 channel dmg size sha256
  channel=$(channel_of "$version") || die "not a release version: $version"
  dmg=$(dmg_name "$version")
  [[ -f $dir/$dmg ]] || die "write_manifest: $dir/$dmg is missing"
  size=$(wc -c <"$dir/$dmg" | tr -d ' ')
  sha256=$(shasum -a 256 "$dir/$dmg" | awk '{ print $1 }')
  printf '{\n  "version": "%s",\n  "releaseDate": "%s",\n  "downloads": {\n    "mac": {\n      "arm64": {\n        "url": "%s/%s",\n        "size": %s,\n        "sha256": "%s"\n      }\n    }\n  }\n}\n' \
    "$version" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "${base%/}" "$dmg" "$size" "$sha256" >"$dir/$channel.json"
}

# --- Settings ------------------------------------------------------------------------------------------------------

# load_settings: release.env, without overriding what the shell already has.
load_settings() {
  [[ -f release.env ]] || return 0
  local name
  local -a keep=()
  for name in $SETTINGS; do
    if [[ -n ${!name:-} ]]; then keep+=("$name=${!name}"); fi
  done
  set -a
  # shellcheck source=/dev/null
  . ./release.env
  set +a
  for name in ${keep[@]+"${keep[@]}"}; do export "$name"; done
  echo "release: read release.env"
}

is_loopback() { [[ $1 =~ ^http://(127\.0\.0\.1|localhost)(:[0-9]+)?(/|$) ]]; }

# check_bucket_settings: the S3 settings, strictly. Strict patterns are what keep the object URLs and the manifest
# free of anything that would need escaping.
check_bucket_settings() {
  local name missing=''
  for name in OVNP_S3_ENDPOINT OVNP_S3_BUCKET OVNP_S3_ACCESS_KEY_ID OVNP_S3_SECRET_ACCESS_KEY OVNP_DOWNLOAD_URL; do
    if [[ -z ${!name:-} ]]; then missing="$missing $name"; fi
  done
  [[ -z $missing ]] || die "not set:$missing" 'Copy release.env.example to release.env and fill it in.'
  OVNP_S3_ENDPOINT=${OVNP_S3_ENDPOINT%/}
  OVNP_S3_REGION=${OVNP_S3_REGION:-auto}
  OVNP_S3_PATH=${OVNP_S3_PATH:-ovnp}
  OVNP_DOWNLOAD_URL=${OVNP_DOWNLOAD_URL%/}
  if [[ ! $OVNP_S3_ENDPOINT =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?$ ]] && ! is_loopback "$OVNP_S3_ENDPOINT"; then
    die "OVNP_S3_ENDPOINT should be https://<host>, with no bucket, path or credentials: $OVNP_S3_ENDPOINT"
  fi
  [[ $OVNP_S3_BUCKET =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || die "OVNP_S3_BUCKET is not a bucket name: $OVNP_S3_BUCKET"
  [[ $OVNP_S3_PATH =~ ^[A-Za-z0-9._-]+(/[A-Za-z0-9._-]+)*$ ]] || die "OVNP_S3_PATH should look like ovnp or downloads/ovnp: $OVNP_S3_PATH"
  [[ $OVNP_S3_REGION =~ ^[a-z0-9-]+$ ]] || die "OVNP_S3_REGION is not a region: $OVNP_S3_REGION"
  if [[ ! $OVNP_DOWNLOAD_URL =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._~-]+)*$ ]] && ! is_loopback "$OVNP_DOWNLOAD_URL"; then
    die "OVNP_DOWNLOAD_URL should be the public https URL of the bucket folder: $OVNP_DOWNLOAD_URL"
  fi
  if [[ $OVNP_DOWNLOAD_URL == *.r2.cloudflarestorage.com* ]]; then
    die "OVNP_DOWNLOAD_URL is Cloudflare R2's S3 API, which never serves files without credentials" \
      "Use the bucket's custom domain (or its r2.dev address) followed by /$OVNP_S3_PATH."
  fi
}

# --- The bucket ----------------------------------------------------------------------------------------------------

object_url() { echo "$OVNP_S3_ENDPOINT/$OVNP_S3_BUCKET/$OVNP_S3_PATH/$1"; }

# curl config with the bucket keys, read through a file descriptor so they never appear in a command line.
s3_credentials() {
  local id=${OVNP_S3_ACCESS_KEY_ID//\\/\\\\} secret=${OVNP_S3_SECRET_ACCESS_KEY//\\/\\\\}
  printf 'user = "%s:%s"\n' "${id//\"/\\\"}" "${secret//\"/\\\"}"
}

# s3 METHOD NAME OUT [curl args…]: one signed request, retried on a network error, 429 or 5xx. Prints the HTTP status
# (000 when no answer came); OUT gets the body, or the headers for HEAD.
s3() {
  local method=$1 name=$2 out=$3 status attempt
  shift 3
  local -a how=(-X "$method" -o "$out")
  if [[ $method == HEAD ]]; then how=(--head -o /dev/null -D "$out"); fi
  for attempt in 1 2 3; do
    status=$(curl -sS -w '%{http_code}' "${how[@]}" --aws-sigv4 "aws:amz:$OVNP_S3_REGION:s3" \
      --config <(s3_credentials) -H 'x-amz-content-sha256: UNSIGNED-PAYLOAD' \
      --connect-timeout 20 --max-time 3600 "$@" "$(object_url "$name")" 2>"$TMP/curl.err") || true
    status=${status:-000}
    case $status in
      000 | 429 | 5??)
        if ((attempt < 3)); then
          warn "$method $name: $(s3_problem "$status" "$out"); trying again in $((attempt * 2)) s"
          sleep $((attempt * 2))
        fi
        ;;
      *) break ;;
    esac
  done
  echo "$status"
}

# s3_problem STATUS FILE: what went wrong, readably (S3 puts <Code> and <Message> in error bodies).
s3_problem() {
  if [[ $1 == 000 ]]; then
    printf 'no answer (%s)' "$(tr -d '\n' <"$TMP/curl.err")"
    return
  fi
  local detail=''
  if [[ -f $2 ]]; then detail=$(sed -n 's/.*<Code>\([^<]*\)<\/Code>.*/\1/p' "$2" | head -n 1); fi
  printf 'HTTP %s%s' "$1" "${detail:+ $detail}"
  case $1 in
    401 | 403) printf ' (check the keys, OVNP_S3_REGION and what the key is allowed to do)' ;;
    301 | 307 | 400) printf ' (check OVNP_S3_ENDPOINT and OVNP_S3_REGION)' ;;
  esac
}

# s3_size NAME: the object's size, or "absent". Anything but 200 or 404 stops the release.
s3_size() {
  local status
  status=$(s3 HEAD "$1" "$TMP/head.txt") || exit 1
  case $status in
    200) tr -d '\r' <"$TMP/head.txt" | awk 'tolower($1) == "content-length:" { print $2 }' | tail -n 1 ;;
    404) echo absent ;;
    *) die "HEAD $(object_url "$1"): $(s3_problem "$status" /dev/null)" ;;
  esac
}

# s3_put FILE NAME CONTENT_TYPE CACHE_CONTROL: uploads, then checks the stored size.
s3_put() {
  local file=$1 name=$2 status size stored
  status=$(s3 PUT "$name" "$TMP/put.txt" -T "$file" -H "Content-Type: $3" -H "Cache-Control: $4") || exit 1
  [[ $status == 2?? ]] || die "PUT $(object_url "$name"): $(s3_problem "$status" "$TMP/put.txt")"
  size=$(wc -c <"$file" | tr -d ' ')
  stored=$(s3_size "$name") || exit 1
  [[ $stored == "$size" ]] || die "$(object_url "$name") reads back as $stored bytes; $size were sent"
}

# published_version MANIFEST: the version the bucket's manifest offers now, or "none".
published_version() {
  local status version
  status=$(s3 GET "$1" "$TMP/published.json") || exit 1
  case $status in
    404) echo none ;;
    200)
      version=$(manifest_version "$TMP/published.json")
      [[ $version =~ $VERSION_RE ]] || die "$(object_url "$1") has no version this script understands; was it written by hand?"
      echo "$version"
      ;;
    *) die "GET $(object_url "$1"): $(s3_problem "$status" "$TMP/published.json")" ;;
  esac
}

# check_newer VERSION MANIFEST: stops unless VERSION is newer than what the manifest offers.
check_newer() {
  local published
  published=$(published_version "$2") || exit 1
  if [[ $published != none && $(version_cmp "$1" "$published") != 1 ]]; then
    die "$2 already offers $published, and $1 is not newer" "Raise the version in Cargo.toml above $published."
  fi
  echo "$published"
}

# probe: proves OVNP_DOWNLOAD_URL serves this bucket folder to anyone. Puts a small random object, fetches it through
# the public URL without credentials, and deletes it again whatever happened.
probe() {
  local name token status got=''
  token=$(od -An -N12 -tx1 /dev/urandom | tr -d ' \n')
  name=release-probe-$token.txt
  printf '%s\n' "$token" >"$TMP/probe.txt"
  s3_put "$TMP/probe.txt" "$name" text/plain no-store
  got=$(curl -fsSL --max-time 30 "$OVNP_DOWNLOAD_URL/$name" 2>"$TMP/probe.err") || got=''
  status=$(s3 DELETE "$name" "$TMP/delete.txt") || true
  if [[ $status != 2?? ]]; then warn "could not delete the probe object $(object_url "$name"); delete it by hand"; fi
  if [[ $got != "$token" ]]; then
    die "$OVNP_DOWNLOAD_URL doesn't serve the bucket's $OVNP_S3_PATH/ folder to everyone" \
      "Fetched $OVNP_DOWNLOAD_URL/$name without credentials: $(tr -d '\n' <"$TMP/probe.err")${got:+ (got other content)}" \
      'The bucket needs public read access for that folder, through a custom domain or a bucket policy.'
  fi
}

# upload DIR VERSION: the DMG, then the manifest. Checks again right before the manifest, in case another release went
# up meanwhile.
upload() {
  local dir=$1 version=$2 dmg manifest
  dmg=$(dmg_name "$version")
  manifest=$(channel_of "$version").json
  [[ -f $dir/$dmg && -f $dir/$manifest ]] || die "upload: $dir needs both $dmg and $manifest"
  local state
  state=$(s3_size "$dmg") || exit 1
  [[ $state == absent ]] || die "$(object_url "$dmg") already exists: $version is published" \
    'Raise the version in Cargo.toml. A published file is never replaced, since browsers and caches keep the old one.'
  check_newer "$version" "$manifest" >/dev/null || exit 1
  s3_put "$dir/$dmg" "$dmg" application/x-apple-diskimage 'public, max-age=31536000, immutable'
  ok "uploaded $dmg"
  check_newer "$version" "$manifest" >/dev/null || exit 1
  s3_put "$dir/$manifest" "$manifest" application/json no-cache
  ok "uploaded $manifest"
}

# --- Signing and verification (macOS only) -------------------------------------------------------------------------

# pick_identity: sets SIGN_HASH and SIGN_NAME from OVNP_SIGN_IDENTITY, which must name exactly one valid Developer ID
# Application identity of the publisher.
pick_identity() {
  [[ -n ${OVNP_SIGN_IDENTITY:-} ]] || die 'OVNP_SIGN_IDENTITY is not set' \
    "Set it to the certificate's name, e.g. \"Developer ID Application: $PUBLISHER (TEAMID1234)\", or its SHA-1 hash." \
    'security find-identity -v -p codesigning lists both.'
  local found
  found=$(security find-identity -v -p codesigning | grep -F -- "$OVNP_SIGN_IDENTITY" |
    grep -F "\"Developer ID Application: $PUBLISHER (" | awk '!seen[$2]++' || true)
  if [[ -z $found ]]; then
    die "no valid \"Developer ID Application: $PUBLISHER\" identity matches OVNP_SIGN_IDENTITY ($OVNP_SIGN_IDENTITY)" \
      'Valid code signing identities in your keychains:' "$(security find-identity -v -p codesigning | sed -n 's/^ *[0-9]*) //p')" \
      'A Developer ID certificate only shows up as valid once the "Developer ID - G2" intermediate is installed (Xcode does it).'
  fi
  [[ $(grep -c . <<<"$found") == 1 ]] || die 'OVNP_SIGN_IDENTITY matches more than one identity; use the SHA-1 hash' "$found"
  SIGN_HASH=$(awk '{ print $2 }' <<<"$found")
  SIGN_NAME=$(sed 's/^[^"]*"\(.*\)"$/\1/' <<<"$found")
}

# pick_notary: sets NOTARY to notarytool's credential arguments: a keychain profile, or an App Store Connect API key.
pick_notary() {
  local key_vars=${APPLE_API_KEY_PATH:-}${APPLE_API_KEY_ID:-}${APPLE_API_ISSUER:-}
  if [[ -n ${OVNP_NOTARY_PROFILE:-} && -n $key_vars ]]; then
    die 'set OVNP_NOTARY_PROFILE or the APPLE_API_KEY_* variables, not both'
  elif [[ -n ${OVNP_NOTARY_PROFILE:-} ]]; then
    NOTARY=(--keychain-profile "$OVNP_NOTARY_PROFILE")
  elif [[ -n $key_vars ]]; then
    [[ -n ${APPLE_API_KEY_PATH:-} && -n ${APPLE_API_KEY_ID:-} && -n ${APPLE_API_ISSUER:-} ]] ||
      die 'an API key needs all three of APPLE_API_KEY_PATH, APPLE_API_KEY_ID and APPLE_API_ISSUER'
    [[ -f $APPLE_API_KEY_PATH ]] || die "APPLE_API_KEY_PATH is not a file: $APPLE_API_KEY_PATH"
    NOTARY=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
  else
    die 'no notarization credentials' \
      'Recommended: save them in your keychain once, then set OVNP_NOTARY_PROFILE=ovnp-notary:' \
      '  xcrun notarytool store-credentials ovnp-notary --key AuthKey_XXXXXXXXXX.p8 --key-id <id> --issuer <issuer>'
  fi
}

# check_app APP LABEL: what Gatekeeper and OVNP's README promise about the app.
check_app() {
  local app=$1 label=$2 info entitlements module=$1/Contents/Frameworks/opensc-castle-pkcs11.so
  [[ -d $app ]] || die "$label is missing"
  codesign --verify --deep --strict "$app" 2>"$TMP/codesign.err" || die "$label: the signature doesn't verify" "$(cat "$TMP/codesign.err")"
  info=$(codesign -dvvv "$app" 2>&1)
  grep -qxF "Authority=$SIGN_NAME" <<<"$info" || die "$label is not signed by $SIGN_NAME"
  grep -Eq '^CodeDirectory .*flags=0x[0-9a-f]+\([^)]*runtime' <<<"$info" || die "$label: no hardened runtime"
  grep -q '^Timestamp=' <<<"$info" || die "$label: no secure timestamp"
  [[ -f $module ]] || die "$label: the bundled OpenSC module is missing"
  grep -qxF "Authority=$SIGN_NAME" <<<"$(codesign -dvvv "$module" 2>&1)" || die "$label: the bundled OpenSC module is not signed by $SIGN_NAME"
  # Exactly the one exception OVNP needs to load CA drivers (docs/releasing.md says why).
  entitlements=$(codesign -d --entitlements - --xml "$app" 2>/dev/null | plutil -convert json -o - - 2>/dev/null || true)
  [[ $entitlements == '{"com.apple.security.cs.disable-library-validation":true}' ]] ||
    die "$label: unexpected entitlements: ${entitlements:-none}"
  xcrun stapler validate "$app" >"$TMP/staple.txt" 2>&1 || die "$label: no notarization ticket stapled" "$(cat "$TMP/staple.txt")"
  spctl -a -vv -t exec "$app" >"$TMP/spctl.txt" 2>&1 || die "$label: Gatekeeper refuses it" "$(cat "$TMP/spctl.txt")"
  grep -qx 'source=Notarized Developer ID' "$TMP/spctl.txt" || die "$label: Gatekeeper doesn't see it as notarized" "$(cat "$TMP/spctl.txt")"
  ok "$label: signed by $PUBLISHER, hardened runtime, one entitlement, notarized and stapled"
}

check_dmg() {
  local dmg=$1 label
  label=$(basename "$dmg")
  codesign --verify --strict "$dmg" 2>"$TMP/codesign.err" || die "$label: the signature doesn't verify" "$(cat "$TMP/codesign.err")"
  xcrun stapler validate "$dmg" >"$TMP/staple.txt" 2>&1 || die "$label: no notarization ticket stapled" "$(cat "$TMP/staple.txt")"
  spctl -a -vv -t open --context context:primary-signature "$dmg" >"$TMP/spctl.txt" 2>&1 || die "$label: Gatekeeper refuses it" "$(cat "$TMP/spctl.txt")"
  grep -qx 'source=Notarized Developer ID' "$TMP/spctl.txt" || die "$label: Gatekeeper doesn't see it as notarized"
  ok "$label: signed, notarized and stapled"
  MOUNTED=$TMP/mnt
  hdiutil attach -quiet -nobrowse -readonly -noautoopen -mountpoint "$MOUNTED" "$dmg" || die "$label: can't be mounted"
  check_app "$MOUNTED/$APP_NAME.app" "$label → $APP_NAME.app"
  hdiutil detach -quiet "$MOUNTED" || { sleep 3 && hdiutil detach -quiet -force "$MOUNTED"; } || die "could not detach $MOUNTED"
  MOUNTED=''
}

# --- Main ----------------------------------------------------------------------------------------------------------

main() {
  local dry_run=0 arg
  for arg in "$@"; do
    case $arg in
      --dry-run) dry_run=1 ;;
      -h | --help)
        sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
        return 0
        ;;
      *) die "unknown option: $arg" 'usage: scripts/release.sh [--dry-run]' ;;
    esac
  done

  cd "$(dirname "${BASH_SOURCE[0]}")/.."
  TMP=$(mktemp -d "${TMPDIR:-/tmp}/ovnp-release.XXXXXX")
  MOUNTED=''
  trap 'if [[ -n $MOUNTED ]]; then hdiutil detach -quiet -force "$MOUNTED" || true; fi; rm -rf "$TMP"' EXIT
  trap 'exit 130' INT TERM

  step 'Checking this Mac'
  [[ $(uname -s) == Darwin && $(uname -m) == arm64 ]] || die 'releases are built on an Apple Silicon Mac'
  xcrun --find notarytool >/dev/null 2>&1 && xcrun --find stapler >/dev/null 2>&1 ||
    die 'notarytool or stapler is missing' 'Install Xcode, then: sudo xcode-select -s /Applications/Xcode.app/Contents/Developer'
  command -v cargo >/dev/null || die 'cargo is not on PATH'
  load_settings
  if [[ -f release.env && $(stat -f %Lp release.env) != 600 ]]; then
    warn 'release.env holds the bucket keys and is readable by others: chmod 600 release.env'
  fi
  local version channel manifest dmg out
  version=$(cargo pkgid -p ovnp) || die "cargo could not read the version of the ovnp package"
  version=${version##*[#@]}
  channel=$(channel_of "$version") || die "Cargo.toml's version is not a release version: $version" \
    'Use x.y.z, or x.y.z-beta.N / x.y.z-alpha.N for a prerelease.'
  manifest=$channel.json
  dmg=$(dmg_name "$version")
  out=release/$version
  ok "$APP_NAME $version ($channel)"
  if [[ -n $(git status --porcelain) ]]; then
    ((dry_run)) || die 'the git tree has uncommitted changes' 'A release is built from a commit, so it can be tagged and rebuilt.'
    warn 'the git tree has uncommitted changes (fine for a dry run)'
  else
    ok "built from $(git rev-parse --short HEAD)"
  fi

  step 'Checking the signing identity and notarization credentials'
  pick_identity
  ok "signing as $SIGN_NAME"
  pick_notary
  xcrun notarytool history "${NOTARY[@]}" >/dev/null 2>"$TMP/notary.err" ||
    die "Apple's notary service refused the credentials" "$(cat "$TMP/notary.err")"
  ok "Apple accepts the notarization credentials"

  step 'Checking the bucket'
  check_bucket_settings
  local state published
  state=$(s3_size "$dmg") || exit 1
  [[ $state == absent ]] || die "$version is already published: $(object_url "$dmg") exists" 'Raise the version in Cargo.toml.'
  published=$(check_newer "$version" "$manifest") || exit 1
  ok "$dmg is not published yet; $manifest offers ${published/none/nothing yet}"
  probe
  ok "$OVNP_DOWNLOAD_URL serves the bucket folder to everyone"

  step 'Running the tests'
  cargo test --workspace --locked
  bash scripts/release-test.sh

  step "Building, signing and notarizing $APP_NAME $version (Apple's notary service takes a few minutes per file)"
  local built app
  built=$(OVNP_NOTARY_PROFILE=${OVNP_NOTARY_PROFILE:-} scripts/package-macos.sh --sign "$SIGN_HASH" --dmg --notarize) || die "the build, signing or notarization failed (above)"
  app=$(sed -n 1p <<<"$built")
  [[ $(basename "$(sed -n 2p <<<"$built")") == "$dmg" ]] || die "package-macos.sh didn't make $dmg" "$built"
  rm -rf "$out"
  mkdir -p "$out"
  cp "$(sed -n 2p <<<"$built")" "$out/$dmg"

  step 'Checking the app and the DMG'
  check_app "$app" "$APP_NAME.app"
  check_dmg "$out/$dmg"
  write_manifest "$out" "$version" "$OVNP_DOWNLOAD_URL"
  ok "wrote $out/$manifest"

  if ((dry_run)); then
    step "Dry run done: $out holds the build, and nothing was uploaded"
    return 0
  fi

  step 'Uploading'
  upload "$out" "$version"

  step 'Checking the public download'
  curl -fsSL --max-time 60 -o "$TMP/live.json" "$OVNP_DOWNLOAD_URL/$manifest" || die "$OVNP_DOWNLOAD_URL/$manifest can't be read"
  if cmp -s "$TMP/live.json" "$out/$manifest"; then
    ok "$OVNP_DOWNLOAD_URL/$manifest is this release's"
  else
    warn "$OVNP_DOWNLOAD_URL/$manifest still serves an older copy; a cache in front of the bucket shouldn't keep it long"
  fi
  if curl -fsSIL --max-time 60 -H "Origin: $PAGE_ORIGIN" "$OVNP_DOWNLOAD_URL/$manifest" | grep -qi '^access-control-allow-origin:'; then
    ok "$manifest can be read from $PAGE_ORIGIN"
  else
    warn "no Access-Control-Allow-Origin on $manifest, so the page at $PAGE_ORIGIN can't read it; add a CORS rule (GET) to the bucket"
  fi
  curl -fsSIL --max-time 60 -o /dev/null "$OVNP_DOWNLOAD_URL/$dmg" || die "$OVNP_DOWNLOAD_URL/$dmg can't be downloaded"
  ok "$OVNP_DOWNLOAD_URL/$dmg downloads"

  step "$APP_NAME $version is out"
  echo "  $OVNP_DOWNLOAD_URL/$dmg"
  echo "  SHA-256 $(shasum -a 256 "$out/$dmg" | awk '{ print $1 }')"
  echo "  Now tag the commit:  git tag -a v$version -m \"$APP_NAME $version\" && git push origin v$version"
}

if [[ ${BASH_SOURCE[0]} == "$0" ]]; then main "$@"; fi
