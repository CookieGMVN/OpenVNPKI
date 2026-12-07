# OpenSC adapter for Feitian Castle tokens (read-only)

[Tiếng Việt](README.vi.md)

Status: **read-only**. It lists the certificate on the token. It cannot sign.

Some Feitian ePass2003 tokens issued by Vietnamese CAs (seen so far: MATBAO-CA) carry no PKCS#15 application. The CA's Windows middleware, a branded build of Feitian's "Castle" software, keeps the PKCS#11 objects in its own file layout instead. Stock OpenSC talks to the chip but cannot read that layout, so it reports the token as "not recognized". The layout is described in [docs/research/feitian-castle-epass2003.md](../../docs/research/feitian-castle-epass2003.md).

This directory adds a small PKCS#15 emulator for that layout to OpenSC 0.27.1 and builds a PKCS#11 module from it.

## What it does and does not do

- It binds only to an ePass2003 card (OpenSC's `epass2003` driver) whose DF `3F00/2003` has the DF name `ENTERSAFE-ESPK` and whose EF `2003/6F01` parses as a Castle directory table. Every other card is left alone, and the `epass2003` driver itself is unchanged.
- It shows each X.509 certificate in the `pkcs11` folder, with its label and `CKA_ID`. OpenSC derives a matching public key object from the certificate.
- It defines **no PIN object and no private key object**. The token reports itself as write-protected, with no user PIN (`CKF_USER_PIN_INITIALIZED` is clear). The token label is "Feitian Castle (read-only)", and the serial number is the chip's own serial, read with the driver's GET DATA command.
- The only commands it sends to the token are SELECT FILE, READ BINARY and GET DATA. It never sends VERIFY or any write. We don't yet know how the Castle middleware presents the PIN to the chip, and every wrong guess would use up one of the token's few tries. Signing waits until that is known.
- Everything read from the token is treated as untrusted. Every length is checked, and a malformed object is skipped and logged.

If you choose one of these certificates to sign in OVNP, OVNP refuses before it opens a session, because the token has no user PIN. Your PIN never reaches the token. The website gets the error `internal`.

## Build

macOS with Homebrew:

```sh
brew install autoconf automake libtool pkgconf openssl@3 cmocka
bash adapters/opensc-castle/build.sh          # add --clean to start from scratch
```

The script:

1. clones OpenSC tag 0.27.1 into `target/opensc-castle/src` and checks the commit,
2. applies `opensc-0.27.1-castle.patch` (build files and the emulator list) and copies in the new sources from `src/`,
3. configures and builds OpenSC, then runs the emulator's unit tests (`src/tests/unittests/ftcastle.c`),
4. copies the module to **`target/opensc-castle/out/opensc-castle-pkcs11.so`**.

`target/` is ignored by git. Nothing is installed system-wide.

The module has its own copy of libopensc linked in statically, and it does not read the system `opensc.conf`. It can be loaded in the same process as Homebrew's `/opt/homebrew/lib/opensc-pkcs11.so`, which OVNP also loads. The script checks with `otool -L` that the module links no libopensc dylib.

## Use it in OVNP

1. Build the module as above.
2. In OVNP, open **Settings → Drivers → Add vendor library…** and choose `target/opensc-castle/out/opensc-castle-pkcs11.so`. If you prefer to edit the settings file, add the full path to `custom_modules`.
3. Plug in the token. The **Tokens** page lists it as "Feitian Castle (read-only)", together with its certificate.

## Test it without OVNP

These commands only read from the token. None of them asks for a PIN.

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # the token, read-only, no login required
pkcs11-tool --module "$M" -O     # one certificate and its public key, no private key
target/opensc-castle/src/src/tools/pkcs15-tool -D   # no PIN objects
```

Don't use `--login`, `--pin` or any write or init option against a Castle token.

## Files

| File | What it is |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | the emulator: detection, reading files, adding certificates |
| `src/libopensc/ftcastle-parse.c`, `.h` | pure parsers for the directory table and object files (no card access) |
| `src/tests/unittests/ftcastle.c` | cmocka unit tests for the parsers |
| `src/tests/unittests/ftcastle-fixture.h` | a synthetic self-signed test certificate (made-up subject) |
| `opensc-0.27.1-castle.patch` | adds the files to OpenSC's build and the emulator to the built-in list |
| `build.sh` | the reproducible build described above |

## License

Unlike the rest of OVNP, which is MIT, **everything in `adapters/opensc-castle/` is licensed under the GNU Lesser General Public License, version 2.1 or later (LGPL-2.1-or-later)**, the same as OpenSC. It is meant to be offered to OpenSC upstream.
