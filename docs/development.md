# Developing OVNP

**English** · [Tiếng Việt](development.vi.md)

## Requirements

- Rust 1.88 or newer (the workspace uses edition 2024).
- macOS is the only platform tested so far. Windows and Linux builds are planned for milestone 3.
- For the token tests: SoftHSM and OpenSC.

```sh
brew install softhsm opensc
```

## A test token

`scripts/softhsm-fixture.sh` creates a throwaway SoftHSM token with an RSA and an EC P-256 certificate (PIN `123456`). It prints two `export` lines. Source it in the shell where you run the tests or the app:

```sh
source <(scripts/softhsm-fixture.sh)
```

## Run the app

Run it in the same shell, so that SoftHSM finds its configuration through `SOFTHSM2_CONF`:

```sh
cargo run -p ovnp
```

OVNP does not look for SoftHSM on its own. To see the test token:

1. Open Settings and go to Drivers.
2. Choose "Add vendor library…".
3. Pick `/opt/homebrew/lib/softhsm/libsofthsm2.so`. In the macOS file dialog, press Cmd+Shift+G to type the path.

OVNP saves the library in its settings. Debug builds read `OVNP_CONFIG_DIR`, so the following keeps the test library out of your normal settings:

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

## Sign from a browser

1. Keep OVNP running with the SoftHSM library added.
2. Serve the test page from another shell:

   ```sh
   python3 -m http.server 8000 -d tools/testpage
   ```

3. Open http://localhost:8000.
4. OVNP asks whether `http://localhost:8000` may connect. Allow it.
5. Pick a certificate, press Sign, and approve in the OVNP window.

The page checks the signature itself. It says "Signature valid" or shows the error code.

The page also has an "E-invoice (XML)" section, filled with an invented sample invoice. "Sign invoice" sends the whole invoice to `POST /v1/sign/xml`. The OVNP window shows the invoice number, buyer and total it read from the invoice. With the SoftHSM RSA certificate, the seller's tax code matches; with the EC certificate, OVNP warns that it does not. After you approve, the page offers the signed invoice as a download.

## Check PDF signatures with another verifier

OVNP verifies every PDF signature itself before returning it. To check a signed PDF with independent tools, run `scripts/verify-pdf.sh` with the path of the file. It validates the signature, the timestamp and the incremental update with pyHanko (in its own virtualenv), and runs `openssl cms -verify` over the file's `ByteRange`:

```sh
scripts/verify-pdf.sh path/to/signed.pdf
```

The first run installs pinned pyHanko 0.38.2 from PyPI into `target/verify-pdf-venv`. pyHanko is run without any trusted root, so it checks integrity, coverage and the timestamp token's signature but not who signed: its "judged INVALID" bottom line (untrusted certificate) is expected, and the script's own `RESULT` lines decide success. To make signed samples from SoftHSM: `source <(scripts/softhsm-fixture.sh) && OVNP_PDF_SAMPLES=/absolute/dir cargo test -p ovnp-gateway --test pdf_samples -- --ignored`.

The test page's PDF section signs a file of your choice and offers the result as a download. Use a made-up document, not a real one.

## Check XML signatures with another verifier

OVNP verifies every XML signature itself before returning it. To check its output with an independent implementation, signxml (lxml and libxml2):

```sh
python3 -m venv .venv-xml && .venv-xml/bin/pip install signxml
mkdir -p .ovnp-test/xml
OVNP_XMLDSIG_SAMPLES="$PWD/.ovnp-test/xml" cargo test -p ovnp-xmldsig --test einvoice write_samples
.venv-xml/bin/python scripts/verify-xmldsig.py .ovnp-test/xml
```

The test writes four signed samples (RSA, EC, an invoice with an extra namespace, and one without `DSCKS`), all from invented data and test keys. The script prints "valid" for each, or the reason it failed. The path must be absolute, because cargo runs tests from the crate's directory.

## macOS notifications and the dev app

On macOS, `cargo run` starts a bare binary that macOS does not treat as an app. Its notifications go out under another app's name, and OVNP never appears in System Settings → Notifications.

To test notifications, wrap the debug build as an app. Then run the binary inside it, so environment variables still reach it:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

The bundle also carries OVNP's own OpenSC build, so the script builds that first. It needs the tools listed in [adapters/opensc-castle/README.md](../adapters/opensc-castle/README.md#build).

Signing without a dialog ("Don't ask again for 10 minutes") is off for now. Only debug builds started with `OVNP_TEST_SILENT_GRANTS=1` turn it on, so that a person can check that every silent signature raises a notification.

## Screenshots

Debug builds can render a frame to a PNG and quit. The screenshots in [docs/images/](images/) were made this way, from the SoftHSM test token:

```sh
OVNP_SCREENSHOT=out.png OVNP_SHOT_PAGE=tokens OVNP_SHOT_THEME=dark OVNP_SHOT_LANG=vi cargo run -p ovnp
```

`OVNP_SHOT_PROMPT=approval` stages a sample signature request. Nothing can be signed through it. All the options are listed at the top of `app/src/debug_shot.rs`.

Never take screenshots with a real token plugged in and its driver loaded. A real certificate shows the holder's name, tax code and ID number.

## The Feitian Castle adapter

Some MATBAO-CA ePass2003 tokens need OVNP's own OpenSC build. It ships inside the app bundle that `scripts/make-dev-app.sh` makes, and replaces a system OpenSC there. See [adapters/opensc-castle/README.md](../adapters/opensc-castle/README.md) for how it is built, and how to use it with a bare `cargo run`.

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

How signed releases are built, and the one-time Apple, Azure and GitHub setup, are in [releasing.md](releasing.md).
