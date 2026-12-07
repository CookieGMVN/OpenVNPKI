#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-2.1-or-later
#
# Build OpenSC 0.27.1 with the read-only Feitian Castle emulator and leave a
# self-contained PKCS#11 module at target/opensc-castle/out/opensc-castle-pkcs11.so
#
#   bash adapters/opensc-castle/build.sh          # incremental build + unit tests
#   bash adapters/opensc-castle/build.sh --clean  # wipe target/opensc-castle first
#
# Needs: git, make, a C compiler, autoconf, automake, libtool, pkg-config,
# OpenSSL 3 and cmocka. On macOS: brew install autoconf automake libtool pkgconf openssl@3 cmocka

set -euo pipefail

OPENSC_TAG=0.27.1
OPENSC_COMMIT=19868984dc4dc697af6a86d65ab32a1f19a43ea4
OPENSC_URL=https://github.com/OpenSC/OpenSC.git

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
WORK="$ROOT/target/opensc-castle"
SRC="$WORK/src"
OUT="$WORK/out"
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
	for formula in openssl@3 cmocka libtool; do
		prefix="$(brew --prefix "$formula" 2>/dev/null)" || die "missing Homebrew formula $formula"
		[[ -d "$prefix" ]] || die "Homebrew formula $formula is not installed"
	done
	export PKG_CONFIG_PATH="$(brew --prefix openssl@3)/lib/pkgconfig:$(brew --prefix cmocka)/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	# configure's AC_CHECK_HEADER([cmocka.h]) ignores CMOCKA_CFLAGS
	export CPPFLAGS="-I$(brew --prefix cmocka)/include${CPPFLAGS:+ $CPPFLAGS}"
	# Homebrew installs GNU libtoolize as glibtoolize
	export LIBTOOLIZE="${LIBTOOLIZE:-glibtoolize}"
fi
for tool in git make autoreconf automake pkg-config "${LIBTOOLIZE:-libtoolize}"; do
	command -v "$tool" >/dev/null 2>&1 || die "missing build tool: $tool"
done
pkg-config --exists 'openssl >= 3' || die "OpenSSL 3 not found by pkg-config"
pkg-config --exists cmocka || die "cmocka not found by pkg-config"

if command -v sysctl >/dev/null 2>&1 && sysctl -n hw.ncpu >/dev/null 2>&1; then
	JOBS="$(sysctl -n hw.ncpu)"
else
	JOBS="$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 2)"
fi

# ---- source ----------------------------------------------------------------
mkdir -p "$WORK"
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
if [[ ! -f Makefile ]]; then
	say "configure"
	# The prefix is never installed to; it only fixes the default
	# opensc.conf path to one that does not exist, so the built-in defaults
	# apply and this build never reads the system OpenSC's opensc.conf.
	./configure --quiet \
		--prefix="$WORK/prefix" \
		--enable-shared \
		--enable-openssl --enable-sm --enable-pcsc \
		--enable-cmocka \
		--disable-cryptotokenkit --disable-ctapi --disable-openct \
		--disable-notify --disable-readline \
		--disable-doc --disable-man \
		--disable-dependency-tracking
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

# The module must not load any libopensc dylib (in particular not the system
# or Homebrew one): libopensc is linked in statically.
if [[ "$(uname -s)" == "Darwin" ]]; then
	deps="$(otool -L "$OUT/$MODULE")"
else
	deps="$(ldd "$OUT/$MODULE" 2>/dev/null || true)"
fi
if grep -q 'libopensc' <<<"$deps"; then
	printf '%s\n' "$deps" >&2
	die "$MODULE links a libopensc shared library"
fi

say "done: $OUT/$MODULE"
printf '%s\n' "$deps"
