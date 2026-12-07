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

## macOS notifications and the dev app

On macOS, `cargo run` starts a bare binary that macOS does not treat as an app. Its notifications go out under another app's name, and OVNP never appears in System Settings → Notifications.

To test notifications, wrap the debug build as an app. Then run the binary inside it, so environment variables still reach it:

```sh
scripts/make-dev-app.sh
target/debug/OpenVNPKI.app/Contents/MacOS/ovnp
```

Signing without a dialog ("Don't ask again for 10 minutes") is off for now. Only debug builds started with `OVNP_TEST_SILENT_GRANTS=1` turn it on, so that a person can check that every silent signature raises a notification.

## Screenshots

Debug builds can render a frame to a PNG and quit. The screenshots in [docs/images/](images/) were made this way, from the SoftHSM test token:

```sh
OVNP_SCREENSHOT=out.png OVNP_SHOT_PAGE=tokens OVNP_SHOT_THEME=dark OVNP_SHOT_LANG=vi cargo run -p ovnp
```

`OVNP_SHOT_PROMPT=approval` stages a sample signature request. Nothing can be signed through it. All the options are listed at the top of `app/src/debug_shot.rs`.

Never take screenshots with a real token plugged in and its driver loaded. A real certificate shows the holder's name, tax code and ID number.

## The Feitian Castle adapter

Some MATBAO-CA ePass2003 tokens need OVNP's own OpenSC build. See [adapters/opensc-castle/README.md](../adapters/opensc-castle/README.md) for how to build it and add it to OVNP.

## Project layout

| Path | What it is |
|---|---|
| `app/` | the desktop app (egui): windows, tray, approval dialog |
| `crates/core/` | shared types |
| `crates/gateway/` | the localhost HTTP gateway and its origin and approval policy |
| `crates/pkcs11/` | driver discovery, the token worker, certificate parsing and signing |
| `crates/store/` | settings, allowed sites and the request log |
| `adapters/opensc-castle/` | the OpenSC emulator for Feitian Castle tokens (LGPL) |
| `tools/testpage/` | a browser page for trying the protocol |
| `docs/protocol/` | the protocol specification and OpenAPI description |
