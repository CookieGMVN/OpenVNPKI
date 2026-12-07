# OpenVNPKI (OVNP)

**English** · [Tiếng Việt](README.VI.md)

One desktop app for signing with Vietnamese USB tokens (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2 and others), on macOS, Windows and Linux.

OVNP talks to your token through PKCS#11. It runs a small gateway on `127.0.0.1` so that websites and desktop apps you allow can list your certificates and ask for a signature. Nothing is signed until you approve it in OVNP's own window and enter your PIN.

> **Status:** early development (milestone 1). Not ready for production signing.

## About how this project is written

**This project is mainly written by AI, with human reviewers.** The code, tests and documents are mostly produced by an AI coding assistant. People review and direct the work, but it does not get the line-by-line scrutiny that fully hand-written security software usually gets.

Decide for yourself whether that fits your needs. You are free to use it, fork it, audit it, or not use it at all. If you rely on it for legal signatures, review the code and test it with your own tokens first. Reports of bugs and security problems are very welcome.

## What it does (milestone 1)

- Finds plugged-in tokens through OpenSC and vendor drivers installed in known locations, or through a PKCS#11 library you add in Settings.
- Shows each certificate: holder, tax code (MST) or ID number, issuer, validity and PIN state.
- Serves `GET /v1/status`, `GET /v1/certificates` and `POST /v1/sign` on `127.0.0.1:52080`, for allowed sites only.
- Asks you to approve every signature, in Vietnamese or English, with light and dark themes.
- Can open when you log in. This is off until you turn it on in Settings.

Planned next: XML signing for e-invoices and tax filings, PDF signing, a local HTTPS certificate (for Safari), installers, and adapters for existing vendor plugin protocols.

## Protocol

Websites talk to OVNP through the **OVNP Local Signing Protocol**, an open HTTP protocol on `127.0.0.1`:

- Specification: [docs/protocol/ovnp-local-signing-protocol-v1.md](docs/protocol/ovnp-local-signing-protocol-v1.md)
- OpenAPI 3.1 description: [docs/protocol/openapi.yaml](docs/protocol/openapi.yaml)
- Vietnamese translation: [docs/protocol/ovnp-local-signing-protocol-v1.vi.md](docs/protocol/ovnp-local-signing-protocol-v1.vi.md)

The protocol is written so that any signing helper can implement it, not only OVNP.

## An invitation to CAs and signing-plugin vendors

Today every Vietnamese CA and plugin vendor ships its own signing plugin with its own local API. As a result:

- a website that accepts tokens from five providers has to integrate five plugins;
- users install several plugins that do the same job;
- each plugin solves the same security problems (origin checks, PIN handling, user approval) in its own way.

We would like to agree on one open protocol instead. With it, a website integrates once and works with whichever compliant helper the user has, whether that is OVNP or a vendor's own helper.

We invite CAs, plugin vendors, and the developers of e-government, tax and e-invoice systems to review the draft and shape it with us. That includes VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm and others.

- **Comment on the draft.** Open an issue in this repository. Breaking changes are still possible while version 1 is a draft.
- **Implement it in your own helper.** The specification is published under [CC BY 4.0](docs/protocol/LICENSE.md), so you can adopt, adapt and translate it without asking, as long as you give attribution. Telling us helps us keep the protocol compatible.
- **Tell us what your current protocol needs.** Until a common protocol exists, OVNP plans compatibility adapters for existing plugin protocols. If you describe yours, the adapter can match it exactly and there is no guesswork.

OVNP is an independent open-source project. It is not affiliated with or endorsed by any of the organizations named here.

## Development

You need Rust, plus SoftHSM and OpenSC for the token tests:

```sh
brew install softhsm opensc
```

`scripts/softhsm-fixture.sh` makes a throwaway SoftHSM token with an RSA and an EC P-256 certificate (PIN `123456`) and prints two `export` lines. Source it in the shell where you run the tests:

```sh
source <(scripts/softhsm-fixture.sh)
```

Run the app in that same shell, so that SoftHSM finds its configuration through `SOFTHSM2_CONF`:

```sh
cargo run -p ovnp
```

OVNP does not look for SoftHSM on its own. To see the test token, open Settings, go to Drivers, choose "Add vendor library…" and pick `/opt/homebrew/lib/softhsm/libsofthsm2.so`. In the macOS file dialog, press Cmd+Shift+G to type the path. OVNP saves the library in its settings. Debug builds read `OVNP_CONFIG_DIR`, so `OVNP_CONFIG_DIR=.ovnp-test/config cargo run -p ovnp` keeps it out of your normal settings.

Run the tests. Without the SoftHSM variables the token tests skip themselves and the rest still pass. With them, they run for real, including the end-to-end signing test in `app/tests/e2e_softhsm.rs`:

```sh
cargo test --workspace                                  # no SoftHSM: token tests skip
source <(scripts/softhsm-fixture.sh) && cargo test --workspace   # with SoftHSM
```

To try signing from a browser, keep OVNP running with the SoftHSM library added, serve the test page from another shell, and open http://localhost:8000:

```sh
python3 -m http.server 8000 -d tools/testpage
```

OVNP will ask whether `http://localhost:8000` may connect. Allow it, pick a certificate, press Sign, and approve in the OVNP window. The page checks the signature itself and says "Signature valid" or shows the error code.

On macOS, `cargo run` starts a bare binary. macOS does not treat it as an app, so its notifications are sent under another app's name and OVNP never appears in System Settings → Notifications. To test notifications, wrap the debug build as an app and run the binary inside it:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

Signing without a dialog ("Don't ask again for 10 minutes") is off for now. Only debug builds started with `OVNP_TEST_SILENT_GRANTS=1` turn it on, so a person can check that every silent signature raises a notification.

## Design

- Design document: [docs/superpowers/specs/2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md) ([Tiếng Việt](docs/superpowers/specs/2026-12-07-openvnpki-design.vi.md))
- Milestone 1 plan: [docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md](docs/superpowers/plans/2026-12-07-ovnp-milestone-1.md)
- UI mock (canvas source): [docs/design/canvas/](docs/design/canvas/)

## License

Code: [MIT](LICENSE). Protocol specification (`docs/protocol/`): [CC BY 4.0](docs/protocol/LICENSE.md). OpenSC and any vendor PKCS#11 drivers keep their own licenses. OVNP does not bundle proprietary vendor drivers.

The OpenSC adapter in [`adapters/opensc-castle/`](adapters/opensc-castle/) is licensed under LGPL-2.1-or-later, like OpenSC, not MIT.
