# OpenSC adapter for Feitian Castle tokens

[Tiếng Việt](README.vi.md)

Some Feitian ePass2003 tokens issued by Vietnamese CAs have no PKCS#15 application on them. So far we've only seen this on MATBAO-CA tokens. The CA's Windows middleware, which is a branded build of Feitian's "Castle" software, keeps the PKCS#11 objects in its own file layout instead. Stock OpenSC can talk to the chip but can't read that layout, so it reports the token as "not recognized". The layout is written up in [docs/research/feitian-castle-epass2003.md](../../docs/research/feitian-castle-epass2003.md).

This directory adds a small PKCS#15 emulator for that layout to OpenSC 0.27.1 and builds a PKCS#11 module from it. It works: you get the certificate, the private key and the user PIN, and it signs with the token's RSA key. The signing code follows OpenSC pull request [#3835](https://github.com/OpenSC/OpenSC/pull/3835). On 2026-12-07 a MATBAO-CA token accepted the standard PIN login on the first try and produced an RSA SHA-256 signature that verified against its certificate.

## What it does and doesn't do

The emulator binds only to an ePass2003 card (OpenSC's `epass2003` driver) whose DF `3F00/2003` has the DF name `ENTERSAFE-ESPK` and whose EF `2003/6F01` parses as a Castle directory table. Every other card is left alone. The driver changes described below only switch on after the emulator has bound, so the `epass2003` driver behaves exactly as before for other cards.

On a card it does bind to, it shows:

- each X.509 certificate in the `pkcs11` folder, with its label and `CKA_ID`. OpenSC derives a matching public key object from the certificate.
- each RSA private key whose card key handle is between `0xA020` and `0xA0FF`, with the same `CKA_ID` as its certificate.
- one user PIN, 4 to 16 characters.

Keys with a handle outside that range are skipped and logged. The ePass2003 driver passes only the low byte of the handle, so such a key would come back as a different key. The token label comes from the token's `tokeninfo` file, or is "Feitian Castle" when it has none, and the serial number is the chip's own serial, read with the driver's GET DATA command.

Listing the token sends only SELECT FILE, READ BINARY and GET DATA. The PIN goes to the card only when you log in or change it, through the `epass2003` driver's standard PIN check (GET CHALLENGE, then EXTERNAL AUTHENTICATE). Signing uses the card's raw RSA operation: OpenSC hashes and pads on the computer, and the card applies the private key.

The number of PIN tries left normally can't be read without the PIN, so the adapter reports it as unknown. When the token's `tokeninfo` file says the PIN is locked or on its final try, the adapter reports that instead, so OVNP can warn you. Only the CA's own software updates that file, after each PIN it checks; OpenSC never writes it. So wrong PINs typed through OVNP or any OpenSC tool don't show up there, and a warning the CA's software left behind stays until that software next checks a PIN, even if the PIN has worked through OVNP since. Either way, type the PIN carefully.

You can change the user PIN, in OVNP or with any PKCS#11 tool. The new PIN must be 8 to 16 characters: the CA's own software won't take a shorter one, and the `epass2003` driver can't handle a longer one. A new PIN outside that range is refused before any PIN reaches the card, so it costs no try. Otherwise the driver reads the PIN's maximum tries from `3F00/2003/9F00`, checks the old PIN (a wrong one costs a try), and straight after writes the new PIN key with the same commands the CA's own driver sends. The order matters: selecting anything from `3F00` between the PIN check and the write makes the token forget the check, and it refuses the write with `6982`. A MATBAO-CA token took a new PIN this way on 2026-12-10, and the CA's own software then accepted the new PIN. If anything goes wrong, your CA can reset the PIN. The token's model reads `ePass2003 Castle`; OVNP offers Change PIN on a write-protected token only when it carries that model and comes from OVNP's bundled OpenSC.

The token stays write-protected in general. Once the emulator binds, the driver is switched to an "MSCP mode" in which it signs with the key at file `0xA000 | key reference` and refuses to erase the card or write keys. These driver changes come from pull request #3835, by Manoel Neto. OVNP added the PIN change: in MSCP mode the driver reads the maximum tries from `3F00/2003/9F00` instead of `3F00/5015/9F00`, and before the old PIN is checked rather than after; it refuses new PINs outside 8 to 16 characters, and reports the model.

We treat everything read from the token as untrusted. Every length is checked, and a malformed object is skipped and logged.

## Build

On macOS with Homebrew:

```sh
brew install autoconf automake libtool pkgconf cmocka
bash adapters/opensc-castle/build.sh          # add --clean to start from scratch
```

The script:

1. downloads OpenSSL 3.5.10, checks the tarball against its published SHA-256, and builds it as a static library with the legacy provider built in,
2. clones OpenSC tag 0.27.1 into `target/opensc-castle/src` and checks the commit,
3. applies `opensc-0.27.1-castle.patch` (build files and the emulator list) and copies in the new sources from `src/`,
4. configures and builds OpenSC, then runs the emulator's unit tests (`src/tests/unittests/ftcastle.c`),
5. copies the module to `target/opensc-castle/out/opensc-castle-pkcs11.so`, and the OpenSC and OpenSSL licenses, with a note on where the source is, to `target/opensc-castle/out/licenses/`.

Everything stays under `target/`, which git ignores. Nothing is installed system-wide.

The module is self-contained. libopensc and OpenSSL are linked in statically, and it loads nothing outside `/usr/lib` and `/System`, so it works on a Mac without Homebrew. It needs macOS 11 or later, on Apple Silicon.

It also reads neither the system `opensc.conf` nor an `openssl.cnf`. The config paths compiled into it point under `/nonexistent/ovnp`, a folder only an administrator could create. The script checks the libraries with `otool -L`, and uses `strings` to check that no path in the build folder, or in another folder an ordinary user could write to (`/Users`, `/tmp`, `/opt` and the like), is compiled in. If either check fails, it stops. The `OPENSC_CONF` and `OPENSSL_CONF` environment variables can still point the module at another config file, but only someone who can already run programs as you can set them.

## Use it in OVNP

The module ships inside the app. `scripts/make-dev-app.sh` builds it and copies it to `OpenVNPKI.app/Contents/Frameworks/`, and OVNP loads it from there; **Settings → Drivers** lists it as "Bundled". Plug in the token and the **Tokens** page shows it as "Feitian Castle", with its certificate.

Because this module is a full OpenSC, OVNP then doesn't load a system OpenSC such as Homebrew's `/opt/homebrew/lib/opensc-pkcs11.so`. Two OpenSC copies talking to one ePass2003 would each run their own secure-messaging session and could reset each other's. A library you add by hand in Settings is still loaded, so if you added a copy of this module earlier, remove it.

A binary from a bare `cargo run` has no bundle around it. To use the module there, open **Settings → Drivers → Add vendor library…** and choose `target/opensc-castle/out/opensc-castle-pkcs11.so`.

## Test it without OVNP

These commands only read from the token, and none of them sends the PIN:

```sh
M=target/opensc-castle/out/opensc-castle-pkcs11.so
pkcs11-tool --module "$M" -L     # the token, write-protected, PIN tries unknown
pkcs11-tool --module "$M" -O     # the certificate, its public key; the private key needs a login
target/opensc-castle/src/src/tools/pkcs15-tool -D   # the PIN, the private key, the certificate
```

Don't use any write or init option against a Castle token, ever. And don't log in with a PIN you aren't sure of: a wrong PIN uses up one of the token's few tries, and the adapter can't tell you how many are left.

## Files

| File | What it is |
|---|---|
| `src/libopensc/pkcs15-ftcastle.c` | the emulator: detection, reading files, adding the PIN, certificates and private keys |
| `src/libopensc/ftcastle-parse.c`, `.h` | pure parsers for the directory table and object files (no card access) |
| `src/tests/unittests/ftcastle.c` | cmocka unit tests for the parsers |
| `src/tests/unittests/ftcastle-fixture.h` | a synthetic self-signed test certificate (made-up subject) |
| `opensc-0.27.1-castle.patch` | adds the files to OpenSC's build and the emulator to the built-in list, adds MSCP mode to the `epass2003` driver (from PR #3835), and lets that driver change a Castle token's user PIN |
| `build.sh` | the reproducible build described above |

## License

Everything in `adapters/opensc-castle/` is licensed under the GNU Lesser General Public License, version 2.1 or later (LGPL-2.1-or-later), the same as OpenSC. That's different from the rest of OVNP, which is MIT. We mean to offer this code to OpenSC upstream.

The MSCP mode in `card-epass2003.c` and `cardctl.h`, and the PIN and private key settings in the emulator, are taken from [OpenSC pull request #3835](https://github.com/OpenSC/OpenSC/pull/3835) by Manoel Neto, under the same license.
