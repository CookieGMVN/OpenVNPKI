#!/usr/bin/env bash
# Creates a SoftHSM token with two test keys+certs. Prints only two `export` lines.
set -euo pipefail
DIR="${OVNP_TEST_DIR:-$PWD/.ovnp-test}"
# Homebrew on Apple Silicon by default; elsewhere (Linux CI) the tools come
# from PATH and the module from the first usual location that exists.
if [ -d /opt/homebrew/bin ]; then
  MOD=/opt/homebrew/lib/softhsm/libsofthsm2.so
  UTIL=/opt/homebrew/bin/softhsm2-util
  P11=/opt/homebrew/bin/pkcs11-tool
  SSL=/opt/homebrew/bin/openssl
else
  MOD=""
  for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so \
           /usr/lib64/softhsm/libsofthsm2.so /usr/local/lib/softhsm/libsofthsm2.so; do
    if [ -f "$m" ]; then MOD="$m"; break; fi
  done
  [ -n "$MOD" ] || { echo "libsofthsm2.so not found" >&2; exit 1; }
  UTIL=softhsm2-util
  P11=pkcs11-tool
  SSL=openssl
fi
{
  mkdir -p "$DIR"; DIR="$(cd "$DIR" && pwd)"
  # Only ever delete what this script creates, never the whole directory.
  rm -rf "$DIR/tokens" "$DIR/softhsm2.conf"
  rm -f "$DIR"/rsa.* "$DIR"/ec.*
  mkdir -p "$DIR/tokens"
  cat > "$DIR/softhsm2.conf" <<CONF
directories.tokendir = $DIR/tokens
objectstore.backend = file
log.level = ERROR
CONF
  export SOFTHSM2_CONF="$DIR/softhsm2.conf"
  "$UTIL" --init-token --free --label "OVNP Test" --so-pin 12345678 --pin 123456
  cd "$DIR"
  "$SSL" req -x509 -newkey rsa:2048 -nodes -utf8 -days 365 -keyout rsa.key -out rsa.crt \
    -subj "/CN=CÔNG TY TNHH GIẢI PHÁP ABC/O=CÔNG TY TNHH GIẢI PHÁP ABC/UID=MST:0101234567"
  "$SSL" ecparam -name prime256v1 -genkey -noout -out ec.key
  "$SSL" req -x509 -new -key ec.key -utf8 -days 365 -out ec.crt \
    -subj "/CN=NGUYỄN VĂN AN/UID=CCCD:001090000789"
  "$SSL" pkcs8 -topk8 -nocrypt -in rsa.key -outform DER -out rsa.p8
  "$SSL" pkcs8 -topk8 -nocrypt -in ec.key -outform DER -out ec.p8
  "$SSL" x509 -in rsa.crt -outform DER -out rsa.der
  "$SSL" x509 -in ec.crt -outform DER -out ec.der
  C=(--module "$MOD" --token-label "OVNP Test" --login --pin 123456)
  "$P11" "${C[@]}" --write-object rsa.p8 --type privkey --id 01 --label rsa
  "$P11" "${C[@]}" --write-object rsa.der --type cert --id 01 --label rsa
  "$P11" "${C[@]}" --write-object ec.p8 --type privkey --id 02 --label ec
  "$P11" "${C[@]}" --write-object ec.der --type cert --id 02 --label ec
  rm -f ./*.key ./*.p8
} >&2
echo "export SOFTHSM2_CONF=$DIR/softhsm2.conf"
echo "export SOFTHSM2_MODULE=$MOD"
