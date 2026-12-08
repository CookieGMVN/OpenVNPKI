#!/usr/bin/env bash
# Builds OpenVNPKI.app (and optionally a .dmg) for the Mac this runs on.
#
# The bundle carries OVNP's OpenSC build (adapters/opensc-castle) in
# Contents/Frameworks, with its licenses in Contents/Resources/licenses.
# Building it needs the tools listed in adapters/opensc-castle/build.sh.
#
# Usage: scripts/package-macos.sh [--debug] [--sign IDENTITY] [--dmg] [--notarize]
#   --debug          debug build in target/debug (default: release, target/release)
#   --sign IDENTITY  a "Developer ID Application: …" identity from the keychain.
#                    The code is then signed with the hardened runtime, a secure
#                    timestamp and scripts/macos/entitlements.plist, ready for
#                    notarization. Without it the bundle is ad-hoc signed, for
#                    this Mac only.
#   --dmg            also make OpenVNPKI-<version>-macos-<arch>.dmg next to the app
#   --notarize       with --sign: send the app (and the .dmg) to Apple's notary
#                    service and staple the tickets. Needs either a notarytool
#                    keychain profile named in OVNP_NOTARY_PROFILE, or an App
#                    Store Connect API key in APPLE_API_KEY_PATH (the .p8 file),
#                    APPLE_API_KEY_ID and APPLE_API_ISSUER.
#
# Prints the paths it made, one per line, on stdout.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
profile=release
identity=-
dmg=no
notarize=no
while [ $# -gt 0 ]; do
  case "$1" in
    --debug) profile=debug ;;
    --sign) identity="${2:?--sign needs an identity}"; shift ;;
    --dmg) dmg=yes ;;
    --notarize) notarize=yes ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
  shift
done

notary=()
if [ "$notarize" = yes ]; then
  [ "$identity" != - ] || { echo "--notarize needs --sign" >&2; exit 2; }
  if [ -n "${OVNP_NOTARY_PROFILE:-}" ]; then
    notary=(--keychain-profile "$OVNP_NOTARY_PROFILE")
  else
    for v in APPLE_API_KEY_PATH APPLE_API_KEY_ID APPLE_API_ISSUER; do
      [ -n "${!v:-}" ] || { echo "--notarize needs OVNP_NOTARY_PROFILE, or $v and the other APPLE_API_KEY_* variables" >&2; exit 2; }
    done
    notary=(--key "$APPLE_API_KEY_PATH" --key-id "$APPLE_API_KEY_ID" --issuer "$APPLE_API_ISSUER")
  fi
fi

# Sends $1 to the notary service, waits, and staples the ticket to $2.
notarize() {
  local result id status
  result=$(mktemp)
  xcrun notarytool submit "$1" "${notary[@]}" --wait --timeout 1h --output-format json > "$result"
  id=$(plutil -extract id raw -o - "$result")
  status=$(plutil -extract status raw -o - "$result")
  rm -f "$result"
  echo "notarization $id: $status" >&2
  if [ "$status" != Accepted ]; then
    xcrun notarytool log "$id" "${notary[@]}" >&2 || true
    exit 1
  fi
  # Right after "Accepted" the ticket isn't always published yet, and stapling
  # fails with "Record not found". Give Apple a minute.
  local try
  for try in 1 2 3 4; do
    xcrun stapler staple "$2" >&2 && break
    [ "$try" -lt 4 ] || { echo "could not staple $2 (submission $id); try xcrun stapler staple later" >&2; exit 1; }
    sleep 20
  done
  xcrun stapler validate "$2" >&2
}

target_dir="${CARGO_TARGET_DIR:-$root/target}"
{
  # The same minimum macOS as the bundled OpenSC.
  export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
  if [ "$profile" = release ]; then
    cargo build -p ovnp --release --locked --manifest-path "$root/Cargo.toml"
  else
    cargo build -p ovnp --manifest-path "$root/Cargo.toml"
  fi
  bash "$root/adapters/opensc-castle/build.sh"
} >&2
opensc_out="$root/target/opensc-castle/out"

# "path+file:///…/app#ovnp@0.1.0" or "…/app#0.1.0"
version=$(cargo pkgid -p ovnp --manifest-path "$root/Cargo.toml")
version=${version##*[#@]}
arch=$(uname -m)

app="$target_dir/$profile/OpenVNPKI.app"
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources/licenses" "$app/Contents/Frameworks"
cp "$target_dir/$profile/ovnp" "$app/Contents/MacOS/ovnp"
# The name must match BUNDLED_MODULE_FILE in crates/pkcs11/src/discovery.rs.
cp "$opensc_out/opensc-castle-pkcs11.so" "$app/Contents/Frameworks/opensc-castle-pkcs11.so"
cp "$opensc_out/licenses/"* "$app/Contents/Resources/licenses/"
sips -s format icns "$root/app/assets/icon-256.png" \
    --out "$app/Contents/Resources/AppIcon.icns" >/dev/null

cat > "$app/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>vn.openvnpki.ovnp</string>
  <key>CFBundleName</key><string>OpenVNPKI</string>
  <key>CFBundleDisplayName</key><string>OpenVNPKI</string>
  <key>CFBundleExecutable</key><string>ovnp</string>
  <key>CFBundleIconFile</key><string>AppIcon</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>${version}</string>
  <key>CFBundleVersion</key><string>${version}</string>
  <key>LSMinimumSystemVersion</key><string>${MACOSX_DEPLOYMENT_TARGET:-11.0}</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF

# Nested code first, then the bundle that seals it.
if [ "$identity" = - ]; then
  sign=(codesign --force --sign -)
else
  sign=(codesign --force --sign "$identity" --options runtime --timestamp
        --entitlements "$root/scripts/macos/entitlements.plist")
fi
"${sign[@]}" "$app/Contents/Frameworks/opensc-castle-pkcs11.so" >&2
"${sign[@]}" "$app" >&2
codesign --verify --strict --deep "$app" >&2
if [ "$notarize" = yes ]; then
  zip="$target_dir/$profile/OpenVNPKI-notarize.zip"
  ditto -c -k --keepParent "$app" "$zip"
  notarize "$zip" "$app"
  rm -f "$zip"
fi
echo "$app"

if [ "$dmg" = yes ]; then
  out="$target_dir/$profile/OpenVNPKI-$version-macos-$arch.dmg"
  stage=$(mktemp -d)
  trap 'rm -rf "$stage"' EXIT
  ditto "$app" "$stage/OpenVNPKI.app"
  ln -s /Applications "$stage/Applications"
  rm -f "$out"
  hdiutil create -volname OpenVNPKI -srcfolder "$stage" -format UDZO -ov "$out" >&2
  if [ "$identity" != - ]; then
    codesign --force --sign "$identity" --timestamp "$out" >&2
  fi
  if [ "$notarize" = yes ]; then
    notarize "$out" "$out"
  fi
  echo "$out"
fi
