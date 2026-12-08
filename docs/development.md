# Developing OVNP

[Tiếng Việt](development.vi.md)

This page covers building and testing OVNP, and trying it end to end with SoftHSM standing in for a USB token.

## What you need

Rust 1.88 or newer, since the workspace uses edition 2024. So far we've only tested on macOS. Windows and Linux builds are planned for milestone 3.

The token tests also need SoftHSM and OpenSC:

```sh
brew install softhsm opensc
```

## A test token

`scripts/softhsm-fixture.sh` creates a throwaway SoftHSM token with an RSA and an EC P-256 certificate on it. The PIN is `123456`. The script prints two `export` lines, so source it in the shell you'll run the tests or the app from:

```sh
source <(scripts/softhsm-fixture.sh)
```

## Running the app

Start it from that same shell. SoftHSM finds its configuration through `SOFTHSM2_CONF`, which the fixture just exported:

```sh
cargo run -p ovnp
```

OVNP doesn't go looking for SoftHSM by itself, so you have to add it:

1. Open Settings and go to Drivers.
2. Choose "Add vendor library…".
3. Pick `/opt/homebrew/lib/softhsm/libsofthsm2.so`. In the macOS file dialog, Cmd+Shift+G lets you type the path.

OVNP saves the library in its settings. Debug builds read `OVNP_CONFIG_DIR`, so if you'd rather keep the test library out of your normal settings, run it like this:

```sh
OVNP_CONFIG_DIR=.ovnp-test/config cargo run -p ovnp
```

## Tests

Without the SoftHSM variables, the token tests skip themselves and the rest still pass. With them set, the token tests run for real, including the end-to-end signing test in `app/tests/e2e_softhsm.rs`:

```sh
cargo test --workspace                                           # no SoftHSM: token tests skip
source <(scripts/softhsm-fixture.sh) && cargo test --workspace   # with SoftHSM
cargo clippy --workspace --all-targets -- -D warnings
```

## Signing from a browser

1. Keep OVNP running with the SoftHSM library added.
2. In another shell, serve the test page:

   ```sh
   python3 -m http.server 8000 -d tools/testpage
   ```

3. Open http://localhost:8000.
4. OVNP asks whether `http://localhost:8000` may connect. Allow it.
5. Pick a certificate, press Sign, and approve in the OVNP window.

The page checks the signature itself, and shows either "Signature valid" or the error code.

Further down, the page has an "E-invoice (XML)" section filled in with a made-up invoice. "Sign invoice" sends the whole invoice to `POST /v1/sign/xml`, and the OVNP window shows the invoice number, buyer and total it read from the invoice. The seller's tax code matches the SoftHSM RSA certificate; sign with the EC certificate and OVNP warns that it doesn't match. Once you approve, the page offers the signed invoice as a download.

## Checking PDF signatures with another verifier

OVNP verifies every PDF signature itself before returning it. To check a signed PDF with independent tools, give its path to `scripts/verify-pdf.sh`. The script validates the signature, the timestamp and the incremental update with pyHanko (in its own virtualenv), and runs `openssl cms -verify` over the file's `ByteRange`:

```sh
scripts/verify-pdf.sh path/to/signed.pdf
```

The first run installs pyHanko 0.38.2, pinned, from PyPI into `target/verify-pdf-venv`.

pyHanko runs without any trusted root. It checks integrity, coverage and the timestamp token's signature, but not who signed, so its bottom line says "judged INVALID" (untrusted certificate). That's expected. Go by the script's own `RESULT` lines.

To make signed samples from SoftHSM:

```sh
source <(scripts/softhsm-fixture.sh) && OVNP_PDF_SAMPLES=/absolute/dir cargo test -p ovnp-gateway --test pdf_samples -- --ignored
```

The test page also has a PDF section that signs a file you choose and offers the result as a download. Use a made-up document for that, not a real one.

## Checking XML signatures with another verifier

OVNP verifies every XML signature itself before returning it too. To check its output against an independent implementation, use signxml (which sits on lxml and libxml2):

```sh
python3 -m venv .venv-xml && .venv-xml/bin/pip install signxml
mkdir -p .ovnp-test/xml
OVNP_XMLDSIG_SAMPLES="$PWD/.ovnp-test/xml" cargo test -p ovnp-xmldsig --test einvoice write_samples
.venv-xml/bin/python scripts/verify-xmldsig.py .ovnp-test/xml
```

The test writes four signed samples: RSA, EC, an invoice with an extra namespace, and one without `DSCKS`. All of them use invented data and test keys. The script prints "valid" for each one, or the reason it failed. The path in `OVNP_XMLDSIG_SAMPLES` has to be absolute, because cargo runs tests from the crate's directory.

## macOS notifications and the dev app

On macOS, `cargo run` starts a bare binary, and macOS doesn't treat that as an app. Its notifications go out under some other app's name, and OVNP never shows up in System Settings → Notifications.

To test notifications, wrap the debug build in an app, then run the binary inside it so your environment variables still reach it:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

The bundle also carries OVNP's own OpenSC build, so the script builds that first. You'll need the tools listed in [adapters/opensc-castle/README.md](../adapters/opensc-castle/README.md#build).

Signing without a dialog ("Don't ask again for 10 minutes") is off for now. The only way to turn it on is a debug build started with `OVNP_TEST_SILENT_GRANTS=1`, and that exists so a person can check that every silent signature raises a notification.

## Screenshots

Debug builds can render one frame to a PNG and quit. That's how the screenshots in [docs/images/](images/) were made, using the SoftHSM test token:

```sh
OVNP_SCREENSHOT=out.png OVNP_SHOT_PAGE=tokens OVNP_SHOT_THEME=dark OVNP_SHOT_LANG=vi cargo run -p ovnp
```

`OVNP_SHOT_PROMPT=approval` stages a sample signature request; nothing can be signed through it. The full list of options is at the top of `app/src/debug_shot.rs`.

Never take screenshots with a real token plugged in and its driver loaded. A real certificate shows the holder's name, tax code and ID number.

## The Feitian Castle adapter

Some MATBAO-CA ePass2003 tokens need OVNP's own OpenSC build. It ships inside the app bundle that `scripts/make-dev-app.sh` makes, and inside the bundle it's used instead of a system OpenSC. [adapters/opensc-castle/README.md](../adapters/opensc-castle/README.md) explains how it's built and how to use it with a bare `cargo run`.

## Project layout

| Path | What it is |
|---|---|
| `app/` | the desktop app (egui): windows, tray, approval dialog |
| `crates/core/` | shared types |
| `crates/gateway/` | the localhost HTTP gateway and its origin and approval policy |
| `crates/pkcs11/` | driver discovery, the token worker, certificate parsing and signing |
| `crates/store/` | settings, allowed sites and the request log |
| `crates/xmldsig/` | reading and signing XML documents: canonicalization and the e-invoice profile |
| `adapters/opensc-castle/` | the OpenSC emulator for Feitian Castle tokens (LGPL) |
| `sdk/js/` | the JavaScript SDK for websites (`npm test` runs its tests) |
| `tools/testpage/` | a browser page for trying the protocol |
| `docs/protocol/` | the protocol specification and OpenAPI description |

## Releases

How we build, sign and publish releases on opensource.maby.vn/ovnp is in [releasing.md](releasing.md).
