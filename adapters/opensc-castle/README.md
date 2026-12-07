# OpenSC adapter for Feitian Castle tokens

[Tiếng Việt](README.vi.md)

Status: **signs**. It lists the certificate, the private key and the user PIN, and signs with the token's RSA key. Signing follows OpenSC pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835). On 2026-12-07 a MATBAO-CA token accepted the standard PIN login on the first try and produced an RSA SHA-256 signature that verified against its certificate.

Some Feitian ePass2003 tokens issued by Vietnamese CAs (seen so far: MATBAO-CA) carry no PKCS#15 application. The CA's Windows middleware, a branded build of Feitian's "Castle" software, keeps the PKCS#11 objects in its own file layout instead. Stock OpenSC talks to the chip but cannot read that layout, so it reports the token as "not recognized". The layout is described in [docs/research/feitian-castle-epass2003.md](../../docs/research/feitian-castle-epass2003.md).

This directory adds a small PKCS#15 emulator for that layout to OpenSC 0.27.1 and builds a PKCS#11 module from it.

## What it does and does not do

- It binds only to an ePass2003 card (OpenSC's `epass2003` driver) whose DF `3F00/2003` has the DF name `ENTERSAFE-ESPK` and whose EF `2003/6F01` parses as a Castle directory table. Every other card is left alone, and the `epass2003` driver itself is unchanged.
- It shows each X.509 certificate in the `pkcs11` folder, with its label and `CKA_ID`. OpenSC derives a matching public key object from the certificate.
- It shows each RSA private key whose card key handle is between `0xA020` and `0xA0FF`, with the same `CKA_ID` as its certificate. Keys outside that range are skipped and logged: the ePass2003 driver passes only the low byte of the handle, so such a key would come back as a different key.
- It defines one user PIN (4 to 16 characters). The token label is "Feitian Castle", and the serial number is the chip's own serial, read with the driver's GET DATA command.
- Listing the token sends only SELECT FILE, READ BINARY and GET DATA. The PIN goes to the card only when you log in, through the `epass2003` driver's standard PIN check (GET CHALLENGE, then EXTERNAL AUTHENTICATE).
- The number of PIN tries left cannot be read without the PIN, so it is always reported as unknown. OVNP therefore cannot warn you before your last try. Type the PIN carefully.
- It cannot change the PIN, and the token is reported as write-protected, so OVNP does not offer Change PIN for it. Use your CA's own tool to change the PIN. OpenSC's `epass2003` PIN change reads a file (`3F00/5015/9F00`) that Castle tokens do not have, so it fails after checking the old PIN and before writing anything. Even if it worked, it would store the PIN the OpenSC way, and the CA's own driver might not accept the result.
- The token stays write-protected. Once the token is bound, the driver is switched to an "MSCP mode" in which it signs with the key at file `0xA000 | key reference` and refuses to erase the card or write keys. These driver changes come from pull request #3835, by Manoel Neto.
- Everything read from the token is treated as untrusted. Every length is checked, and a malformed object is skipped and logged.

Signing uses the card's raw RSA operation: OpenSC hashes and pads on the computer, and the card applies the private key.

## Build

macOS with Homebrew:

```sh
brew install autoconf automake libtool pkgconf cmocka
bash adapters/opensc-castle/build.sh          # add --clean to start from scratch
```

The script:

1. downloads OpenSSL 3.5.10, checks the tarball against its published SHA-256, and builds it as a static library with the legacy provider built in,
2. clones OpenSC tag 0.27.1 into `target/opensc-castle/src` and checks the commit,
3. applies `opensc-0.27.1-castle.patch` (build files and the emulator list) and copies in the new sources from `src/`,
4. configures and builds OpenSC, then runs the emulator's unit tests (`src/tests/unittests/ftcastle.c`),
5. copies the module to **`target/opensc-castle/out/opensc-castle-pkcs11.so`**, and the OpenSC and OpenSSL licenses, with a note on where the source is, to `target/opensc-castle/out/licenses/`.

`target/` is ignored by git. Nothing is installed system-wide.

The module is self-contained: libopensc and OpenSSL are linked in statically, and it loads nothing outside `/usr/lib` and `/System`, so it works on a Mac without Homebrew. It reads neither the system `opensc.conf` nor an `openssl.cnf`: the paths compiled into it point under `/nonexistent/ovnp`, a folder only an administrator could create. The script checks the libraries with `otool -L`, and uses `strings` to check that no path in the build folder or in another folder an ordinary user could write to (`/Users`, `/tmp`, `/opt` and the like) is compiled in; it stops if either check fails. The `OPENSC_CONF` and `OPENSSL_CONF` environment variables still point the module at another config file, but only someone who can already run programs as you can set them. The module needs macOS 11 or later, on Apple Silicon.

## Use it in OVNP

The module ships inside the app: `scripts/make-dev-app.sh` builds it and copies it to `OpenVNPKI.app/Contents/Frameworks/`, and OVNP loads it from there. **Settings → Drivers** lists it as "Bundled". Plug in the token, and the **Tokens** page lists it as "Feitian Castle", together with its certificate.

Because this module is a full OpenSC, OVNP then does not load a system OpenSC such as Homebrew's `/opt/homebrew/lib/opensc-pkcs11.so`. Two OpenSC copies talking to one ePass2003 would each run their own secure-messaging session and could reset each other's. A library you add by hand in Settings is still loaded, so remove any copy of this module you added earlier.

A bare `cargo run` binary has no bundle around it. To use the module there, open **Settings → Drivers → Add vendor library…** and choose `target/opensc-castle/out/opensc-castle-pkcs11.so`.

## Test it without OVNP

These commands only read from the token. None of them sends the PIN.

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # the token, write-protected, PIN tries unknown
pkcs11-tool --module "$M" -O     # the certificate, its public key; the private key needs a login
target/opensc-castle/src/src/tools/pkcs15-tool -D   # the PIN, the private key, the certificate
```

Never use any write or init option against a Castle token. Don't log in with a PIN you are not sure of: a wrong PIN uses up one of the token's few tries, and the adapter cannot tell you how many are left.

## Files

| File | What it is |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | the emulator: detection, reading files, adding the PIN, certificates and private keys |
| `src/libopensc/ftcastle-parse.c`, `.h` | pure parsers for the directory table and object files (no card access) |
| `src/tests/unittests/ftcastle.c` | cmocka unit tests for the parsers |
| `src/tests/unittests/ftcastle-fixture.h` | a synthetic self-signed test certificate (made-up subject) |
| `opensc-0.27.1-castle.patch` | adds the files to OpenSC's build and the emulator to the built-in list, and adds MSCP mode to the `epass2003` driver (from PR #3835) |
| `build.sh` | the reproducible build described above |

## License

Unlike the rest of OVNP, which is MIT, **everything in `adapters/opensc-castle/` is licensed under the GNU Lesser General Public License, version 2.1 or later (LGPL-2.1-or-later)**, the same as OpenSC. It is meant to be offered to OpenSC upstream.

The MSCP mode in `card-epass2003.c` and `cardctl.h`, and the PIN and private key settings in the emulator, are taken from [OpenSC pull request #3835](https://github.com/OpenSC/OpenSC/pull/3835) by Manoel Neto, under the same license.
