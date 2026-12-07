#!/usr/bin/env bash
# Wraps the debug build in target/debug/OpenVNPKI.app, so macOS treats it as
# a real app: it gets its own bundle id (vn.openvnpki.ovnp) and shows up in
# System Settings > Notifications once it has posted a notification.
#
# For development only. The bundle is ad-hoc signed, not notarized.
#
# Usage: scripts/make-dev-app.sh
# Then run the app binary directly, so environment variables reach it:
#   target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cargo build -p ovnp --manifest-path "$root/Cargo.toml"

app="$root/target/debug/OpenVNPKI.app"
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/app/Cargo.toml" | head -1)
rm -rf "$app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
cp "$root/target/debug/ovnp" "$app/Contents/MacOS/ovnp"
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
  <key>CFBundleShortVersionString</key><string>${version:-0.0.0}</string>
  <key>CFBundleVersion</key><string>${version:-0.0.0}</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>LSUIElement</key><true/>
</dict>
</plist>
EOF

codesign --force --sign - "$app" >/dev/null 2>&1
# Tell Launch Services about the bundle, so the notification library finds
# vn.openvnpki.ovnp.
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"

echo "$app"
