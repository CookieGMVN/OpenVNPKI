#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Build OpenSC 0.27.1 with the read-only Feitian Castle emulator and leave a
# self-contained PKCS#11 module at target/opensc-castle/out/opensc-castle-pkcs11.so
# OpenSSL is built from a pinned release and linked in statically, with its
# legacy provider built in, so the module needs nothing outside the OS.
#
#   bash adapters/opensc-castle/build.sh          # incremental build + unit tests
#   bash adapters/opensc-castle/build.sh --clean  # wipe target/opensc-castle first
#
# Needs: git, curl, perl, make, a C compiler, autoconf, automake, libtool,
# pkg-config and cmocka. On macOS: brew install autoconf automake libtool pkgconf cmocka

set -euo pipefail

OPENSC_TAG=0.27.1
OPENSC_COMMIT=19868984dc4dc697af6a86d65ab32a1f19a43ea4
OPENSC_URL=https://github.com/OpenSC/OpenSC.git

# OpenSSL 3.5 is a long-term support release. The checksum is the one
# published on github.com/openssl/openssl and openssl.org.
OPENSSL_VERSION=3.5.10
OPENSSL_SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03
OPENSSL_URL="https://github.com/openssl/openssl/releases/download/openssl-$OPENSSL_VERSION/openssl-$OPENSSL_VERSION.tar.gz"

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$ROOT/target/opensc-castle"
SRC="$WORK/src"
OUT="$WORK/out"
OSSL_SRC="$WORK/openssl-src"
# Paths compiled into the module (config files, OpenSSL modules and engines)
# point under /nonexistent, which only an administrator could create. A path
# in the build directory could be writable by other users on the machine
# that runs the app, and an opensc.conf planted there could load code.
BAKED=/nonexistent/ovnp
OSSL_DEST="$WORK/openssl-dest"
OSSL="$OSSL_DEST$BAKED/openssl"
OSSL_CONFIG_FLAGS=(no-shared no-module no-tests no-apps no-docs)
PATCH="$HERE/opensc-$OPENSC_TAG-castle.patch"
MODULE=opensc-castle-pkcs11.so

say() { printf '==> %s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

if [[ "${1:-}" == "--clean" ]]; then
	say "removing $WORK"
	rm -rf "$WORK"
elif [[ -n "${1:-}" ]]; then
	die "unknown option: $1"
fi

# ---- toolchain -------------------------------------------------------------
if [[ "$(uname -s)" == "Darwin" ]] && command -v brew >/dev/null 2>&1; then
	for formula in cmocka libtool; do
		prefix="$(brew --prefix "$formula" 2>/dev/null)" || die "missing Homebrew formula $formula"
		[[ -d "$prefix" ]] || die "Homebrew formula $formula is not installed"
	done
	export PKG_CONFIG_PATH="$(brew --prefix cmocka)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	# configure's AC_CHECK_HEADER([cmocka.h]) ignores CMOCKA_CFLAGS
	export CPPFLAGS="-I$(brew --prefix cmocka)/include${CPPFLAGS:+ $CPPFLAGS}"
	# Homebrew installs GNU libtoolize as glibtoolize
	export LIBTOOLIZE="${LIBTOOLIZE:-glibtoolize}"
fi
if [[ "$(uname -s)" == "Darwin" ]]; then
	# The same minimum macOS as the Rust app on Apple Silicon
	export MACOSX_DEPLOYMENT_TARGET="${MACOSX_DEPLOYMENT_TARGET:-11.0}"
fi
for tool in git curl perl make autoreconf automake pkg-config strings nm "${LIBTOOLIZE:-libtoolize}"; do
	command -v "$tool" >/dev/null 2>&1 || die "missing build tool: $tool"
done
pkg-config --exists cmocka || die "cmocka not found by pkg-config"

if command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
	JOBS="$(sysctl -n hw.ncpu)"
else
	JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
fi

sha256_of() {
	if command -v shasum >/dev/null 2>&1; then
		shasum -a 256 "$1" | cut -d' ' -f1
	else
		sha256sum "$1" | cut -d' ' -f1
	fi
}

# ---- OpenSSL ---------------------------------------------------------------
# Static, with the legacy provider inside libcrypto (no-module): OpenSC loads
# "legacy" for older card algorithms, and a module file would be looked for
# at a path fixed at build time. Configured for $BAKED/openssl and installed
# under $OSSL_DEST, so no openssl.cnf from the system or Homebrew is read.
mkdir -p "$WORK"
# The stamp records everything the build depends on; any change rebuilds.
ossl_id="$OPENSSL_VERSION macos-${MACOSX_DEPLOYMENT_TARGET:-none} prefix-$BAKED ${OSSL_CONFIG_FLAGS[*]}"
OSSL_STAMP="$OSSL_DEST/.ovnp-built"
if [[ "$(cat "$OSSL_STAMP" 2>/dev/null)" != "$ossl_id" ]]; then
	rm -rf "$OSSL_DEST"
	tarball="$WORK/openssl-$OPENSSL_VERSION.tar.gz"
	if [[ ! -f "$tarball" ]] || [[ "$(sha256_of "$tarball")" != "$OPENSSL_SHA256" ]]; then
		say "downloading OpenSSL $OPENSSL_VERSION"
		curl -sSfL -o "$tarball.part" "$OPENSSL_URL"
		mv "$tarball.part" "$tarball"
	fi
	got="$(sha256_of "$tarball")"
	[[ "$got" == "$OPENSSL_SHA256" ]] || die "OpenSSL tarball checksum is $got, expected $OPENSSL_SHA256"
	rm -rf "$OSSL_SRC" "$OSSL_DEST" "$WORK/openssl"
	mkdir -p "$OSSL_SRC"
	tar -xzf "$tarball" -C "$OSSL_SRC" --strip-components 1
	say "building OpenSSL $OPENSSL_VERSION (static)"
	(
		cd "$OSSL_SRC"
		./Configure "${OSSL_CONFIG_FLAGS[@]}" \
			--prefix="$BAKED/openssl" --libdir=lib \
			--openssldir="$BAKED/openssl/ssl" >/dev/null
		make -j"$JOBS" build_libs >/dev/null
		make install_dev DESTDIR="$OSSL_DEST" >/dev/null
	) || die "OpenSSL build failed"
	printf '%s\n' "$ossl_id" >"$OSSL_STAMP"
fi
[[ -f "$OSSL/lib/libcrypto.a" ]] || die "OpenSSL build left no libcrypto.a"
# grep without -q reads all of nm's output, so pipefail sees no SIGPIPE.
nm "$OSSL/lib/libcrypto.a" 2>/dev/null | grep -E ' T _?ossl_legacy_provider_init$' >/dev/null \
	|| die "the legacy provider is not built into libcrypto"

# ---- source ----------------------------------------------------------------
if [[ ! -d "$SRC/.git" ]]; then
	say "cloning OpenSC $OPENSC_TAG"
	git -c advice.detachedHead=false clone --quiet --depth 1 --branch "$OPENSC_TAG" "$OPENSC_URL" "$SRC"
fi
head="$(git -C "$SRC" rev-parse HEAD)"
[[ "$head" == "$OPENSC_COMMIT" ]] || die "OpenSC checkout is at $head, expected $OPENSC_COMMIT ($OPENSC_TAG)"

if git -C "$SRC" apply --check --reverse "$PATCH" >/dev/null 2>&1; then
	say "patch already applied"
else
	say "applying $(basename "$PATCH")"
	git -C "$SRC" checkout --quiet -- .
	git -C "$SRC" apply "$PATCH"
fi

# New files: copy only when changed, so make stays incremental
copy_if_changed() {
	if ! cmp -s "$1" "$2"; then
		cp "$1" "$2"
	fi
}
for f in pkcs15-ftcastle.c ftcastle-parse.c ftcastle-parse.h; do
	copy_if_changed "$HERE/src/libopensc/$f" "$SRC/src/libopensc/$f"
done
for f in ftcastle.c ftcastle-fixture.h; do
	copy_if_changed "$HERE/src/tests/unittests/$f" "$SRC/src/tests/unittests/$f"
done

# ---- configure and build ---------------------------------------------------
cd "$SRC"
if [[ ! -x configure || "$PATCH" -nt configure ]]; then
	say "bootstrap"
	./bootstrap >/dev/null 2>&1 || { ./bootstrap; die "bootstrap failed"; }
	rm -f Makefile
fi
# Reconfigure when the OpenSSL build or the target macOS changes.
CONF_STAMP="$WORK/.ovnp-configured"
conf_id="openssl $ossl_id"
if [[ "$(cat "$CONF_STAMP" 2>/dev/null)" != "$conf_id" && -f Makefile ]]; then
	# Paths and libraries are compiled in: drop every old object file.
	say "configuration changed, cleaning"
	make distclean >/dev/null 2>&1 || true
	rm -f Makefile
fi
if [[ ! -f Makefile ]]; then
	say "configure"
	# Point at the static libcrypto by path, so no libcrypto.dylib found on
	# a -L path (Homebrew's, for one) can be linked instead.
	export OPENSSL_CFLAGS="-I$OSSL/include"
	export OPENSSL_LIBS="$OSSL/lib/libcrypto.a"
	# The pinned headers go first, so no other OpenSSL's (Homebrew's, found
	# through cmocka's include path) can be compiled against.
	export CPPFLAGS="-I$OSSL/include${CPPFLAGS:+ $CPPFLAGS}"
	# The prefix is never installed to; it only fixes the default
	# opensc.conf path to one that does not exist (see BAKED), so the
	# built-in defaults apply and this build never reads the system
	# OpenSC's opensc.conf.
	./configure --quiet \
		--prefix="$BAKED/opensc" \
		--enable-shared \
		--enable-openssl --enable-sm --enable-pcsc \
		--enable-cmocka \
		--disable-cryptotokenkit --disable-ctapi --disable-openct \
		--disable-notify --disable-readline --disable-openpace \
		--disable-doc --disable-man \
		--disable-dependency-tracking
	printf '%s\n' "$conf_id" >"$CONF_STAMP"
fi

say "make (-j$JOBS)"
make -j"$JOBS" >/dev/null || make  # on failure, rerun serially to show the error

say "unit tests (ftcastle)"
# Only the Castle parser tests gate the build. Upstream's own unit tests can
# be run with: make -C target/opensc-castle/src/src/tests/unittests check
make -C src/tests/unittests check TESTS=ftcastle >/dev/null || {
	cat src/tests/unittests/ftcastle.log 2>/dev/null || true
	die "ftcastle unit tests failed"
}
tail -n 3 src/tests/unittests/ftcastle.log

# ---- install the module ----------------------------------------------------
built="src/pkcs11/.libs/$MODULE"
[[ -f "$built" ]] || die "module not built: $built"
mkdir -p "$OUT"
cp "$built" "$OUT/$MODULE"

# The module must load nothing but the OS: libopensc and OpenSSL are linked
# in statically, so no system or Homebrew copy can be picked up.
if [[ "$(uname -s)" == "Darwin" ]]; then
	deps="$(otool -L "$OUT/$MODULE" | tail -n +2)"
	if grep -vqE '^[[:space:]]+(/usr/lib/|/System/)' <<<"$deps"; then
		printf '%s\n' "$deps" >&2
		die "$MODULE links a library outside /usr/lib and /System"
	fi
else
	deps="$(ldd "$OUT/$MODULE" 2>/dev/null || true)"
fi
if grep -qE 'libopensc|libcrypto|libssl' <<<"$deps"; then
	printf '%s\n' "$deps" >&2
	die "$MODULE links an OpenSC or OpenSSL shared library"
fi

# No path in the build directory, or in any other folder an ordinary user
# could write to, may be compiled in (see BAKED). Source file names in
# assertion messages are relative, so they don't match.
writable='^/(Users|home|private|tmp|var|opt|usr/local|Library|Applications|Volumes)/'
if strings "$OUT/$MODULE" | grep -F "$WORK" >/dev/null \
	|| strings "$OUT/$MODULE" | grep -E "$writable" >/dev/null; then
	strings "$OUT/$MODULE" | grep -E -e "$writable" | sort -u >&2
	strings "$OUT/$MODULE" | grep -F "$WORK" | sort -u >&2
	die "$MODULE has a path in a user-writable folder compiled in"
fi

# Licenses for whoever ships the module: OpenSC is LGPL-2.1-or-later,
# OpenSSL is Apache-2.0.
mkdir -p "$OUT/licenses"
cp "$SRC/COPYING" "$OUT/licenses/OpenSC-COPYING.txt"
cp "$OSSL_SRC/LICENSE.txt" "$OUT/licenses/OpenSSL-LICENSE.txt"
ovnp_commit="$(git -C "$ROOT" rev-parse --short=12 HEAD 2>/dev/null || echo unknown)"
if [[ -n "$(git -C "$ROOT" status --porcelain -- adapters/opensc-castle 2>/dev/null)" ]]; then
	ovnp_commit="$ovnp_commit, with uncommitted changes"
fi
cat >"$OUT/licenses/NOTICE.txt" <<EOF
$MODULE is OpenSC $OPENSC_TAG (commit $OPENSC_COMMIT) with
OVNP's Feitian Castle emulator, linked statically with OpenSSL $OPENSSL_VERSION.
It was built from OVNP commit $ovnp_commit.

OVNP changed OpenSC in these ways (opensc-$OPENSC_TAG-castle.patch):
- added a read-only emulator for Feitian Castle tokens (pkcs15-ftcastle.c,
  ftcastle-parse.c) and its unit test;
- changed card-epass2003.c and cardctl.h to address RSA keys by their
  vendor handle and to refuse erasing or writing keys, taken from OpenSC
  pull request #3835 by Manoel Neto;
- changed card-epass2003.c so the user PIN of a Castle token can be
  changed: max tries are read from 3F00/2003/9F00 before the old PIN is
  checked, new PINs outside 8 to 16 characters are refused, and the model
  reads "ePass2003 Castle";
- built this module with libopensc linked in statically.

OpenSC is licensed under the GNU Lesser General Public License, version 2.1
or later (OpenSC-COPYING.txt). Its source is at $OPENSC_URL;
OVNP's changes and the script that builds this file are in
adapters/opensc-castle/ at https://github.com/CookieGMVN/OpenVNPKI.
You may replace $MODULE with your own build.

OpenSSL is licensed under the Apache License, version 2.0
(OpenSSL-LICENSE.txt). Source: $OPENSSL_URL
EOF

say "done: $OUT/$MODULE"
printf '%s\n' "$deps"
