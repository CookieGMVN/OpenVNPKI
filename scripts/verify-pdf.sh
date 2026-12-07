#!/usr/bin/env bash
# Checks the signatures in a PDF with tools that are not OVNP's:
#   1. pyHanko: integrity, signature, coverage, later changes, timestamp token.
#      No trust anchor is set, so "who signed" is not checked.
#   2. openssl cms -verify -noverify over each signature's ByteRange.
# Usage: scripts/verify-pdf.sh path/to/signed.pdf
# Exits non-zero if anything fails. Installs pinned packages from PyPI into
# target/verify-pdf-venv the first time.
set -euo pipefail

PYHANKO=pyHanko==0.38.2
CERTVALIDATOR=pyhanko-certvalidator==0.33.0

if [ $# -ne 1 ] || [ ! -f "$1" ]; then
  echo "usage: $0 signed.pdf" >&2
  exit 2
fi
pdf="$1"
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd "$here/.." && pwd)"
venv="$root/target/verify-pdf-venv"

if [ ! -x "$venv/bin/python" ] || ! "$venv/bin/python" -I -c '
import importlib.metadata as m, sys
sys.exit(not (m.version("pyHanko") == "0.38.2" and m.version("pyhanko-certvalidator") == "0.33.0"))
' 2>/dev/null; then
  python3 -m venv "$venv"
  "$venv/bin/python" -m pip install --quiet "$PYHANKO" "$CERTVALIDATOR"
fi
py=("$venv/bin/python" -I -W ignore)

# The system openssl may be LibreSSL, which has no `cms`.
openssl_bin=""
for c in openssl /opt/homebrew/bin/openssl /usr/local/bin/openssl; do
  if command -v "$c" >/dev/null 2>&1 && "$c" cms -help 2>&1 | grep -q -i 'verify'; then
    openssl_bin="$(command -v "$c")"
    break
  fi
done
if [ -z "$openssl_bin" ]; then
  echo "no OpenSSL with the 'cms' command found (try: brew install openssl)" >&2
  exit 2
fi

status=0
echo "== pyHanko ($pdf)"
"${py[@]}" "$here/verify-pdf-pyhanko.py" "$pdf" || status=1

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
echo "== openssl ($("$openssl_bin" version))"
count="$("${py[@]}" "$here/verify-pdf-extract.py" "$pdf" "$tmp")"
if [ "$count" -eq 0 ]; then
  echo "FAIL: no signatures found"
  status=1
fi
for ((n = 1; n <= count; n++)); do
  printf 'signature %d of %d: ' "$n" "$count"
  if "$openssl_bin" cms -verify -noverify -binary -inform DER \
    -in "$tmp/cms-$n.der" -content "$tmp/content-$n.bin" -out /dev/null 2>"$tmp/err"; then
    cat "$tmp/err"
  else
    cat "$tmp/err"
    echo "FAIL"
    status=1
  fi
done

if [ "$status" -eq 0 ]; then echo "ALL OK"; else echo "FAILED"; fi
exit "$status"
