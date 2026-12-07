#!/usr/bin/env bash
# Wraps the debug build in target/debug/OpenVNPKI.app, so macOS treats it as
# a real app: it gets its own bundle id (vn.openvnpki.ovnp) and shows up in
# System Settings > Notifications once it has posted a notification.
#
# The bundle is made by scripts/package-macos.sh and carries OVNP's OpenSC
# build (adapters/opensc-castle). Building it needs the tools listed in
# adapters/opensc-castle/build.sh.
#
# For development only. The bundle is ad-hoc signed, not notarized.
#
# Usage: scripts/make-dev-app.sh
# Then run the app binary directly, so environment variables reach it:
#   target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
app=$("$root/scripts/package-macos.sh" --debug)
# Tell Launch Services about the bundle, so the notification library finds
# vn.openvnpki.ovnp.
/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister -f "$app"

echo "$app"
