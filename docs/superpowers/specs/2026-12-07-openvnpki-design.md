# OpenVNPKI — Design

> Vietnamese translation: [2026-12-07-openvnpki-design.vi.md](2026-12-07-openvnpki-design.vi.md). This English text is authoritative.

Date: 2026-12-07 · Status: approved by the user on 2026-12-07

## 1. Intent

OpenVNPKI is one native desktop app for macOS, Windows and Linux that replaces the separate signing plugins each Vietnamese CA ships (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm CA2, …). It talks to USB signing tokens through PKCS#11. It also runs a gateway on `127.0.0.1` so that websites and desktop apps can list certificates and ask for signatures. A person approves every signature in a native dialog.

Who installs it first, and why now, has not been stated yet (open question O1).

## 2. Goals, non-goals, anti-goals

**Goals (v1)**
- Detect plugged-in tokens and the certificates on them. Use bundled OpenSC, any vendor PKCS#11 libraries already installed, and a library path the user picks.
- Sign on request from allowed sites and paired desktop apps, after the user approves and enters the PIN.
- A simple egui UI that matches the approved canvas (see §6), with light and dark themes and Vietnamese and English.
- Run from the tray or menu bar, and start at login.

**Non-goals for the first milestone** (planned later, see §8)
- XML-DSig (e-invoices, tax filings), PAdES/PDF signing, and CMS/PKCS#7 containers.
- Local HTTPS and Safari support.
- Installers, code signing and notarization, auto-update, and automatic driver installation.

**Anti-goals** (failures even if everything else works)
- Signing anything without an explicit approval in the native dialog. The only exception is the user-enabled "don't ask again for this site for 10 minutes" option.
- Listening on any interface other than loopback.
- Writing a PIN to disk, a log, or a crash report.
- A generic dashboard look. Follow the human UI rules the user adopted (no emoji, no stat-card grids, colour only where it means something).

## 3. Constraints and findings

- **Driver licensing.** Most vendor PKCS#11 libraries (SafeNet eToken and the CA-branded ones) are proprietary, and we may not be allowed to redistribute them. So we bundle OpenSC (LGPL-2.1, loaded dynamically), find vendor libraries at known paths on each OS, and let the user point to a custom library. Bundling a vendor library needs that vendor's written permission.
- **PIN retry counts.** PKCS#11 only exposes flags (`CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY`, `CKF_USER_PIN_LOCKED`), not a number. The UI shows "few tries left", "last try" or "locked" from these flags. It shows an exact count only where a vendor exposes one. The canvas's "3 of 10" text is illustrative.
- **Blocking, non-thread-safe drivers.** PKCS#11 calls block, and some vendor drivers are not thread-safe. One dedicated token worker thread owns every PKCS#11 context, and the rest of the app talks to it through channels.
- **Browsers.** Chrome 142+ shows a "Local Network Access" permission prompt when a public site calls `127.0.0.1`, and the JS SDK must explain that prompt. Chrome and Firefox treat `http://127.0.0.1` as a secure origin, so HTTPS pages may call it. Safari does not, so Safari needs local HTTPS (M2).
- **egui with no window visible.** eframe can stop running its update loop while the window is hidden on some platforms. A signature request must still bring up the approval dialog. Milestone 1 includes a spike to prove the approach: keep the window minimized rather than hidden, or open approval as its own always-on-top viewport.
- **Tray.** The `tray-icon` crate needs the main-thread event loop, and on Linux it needs GTK (or libappindicator).

## 4. Approaches considered

| | Approach | Trade-off |
|---|---|---|
| **A (chosen, my call)** | One process: eframe UI on the main thread, a tokio gateway thread, and a token worker thread | One binary and one install. Simplest to ship. If the UI crashes, the gateway goes down with it. |
| B | A background daemon (gateway and tokens) plus a separate GUI client over local IPC | More robust and the UI can restart independently, but IPC and two lifecycles add a lot of work. |
| C | A browser extension using native messaging, with no localhost gateway | Avoids the LNA prompt and TLS problems, but needs an extension per browser and store reviews, and does not serve desktop apps. |

A is chosen. The crates are split so that moving to B later means adding an IPC layer, not rewriting.

## 5. Architecture

Cargo workspace:

- `crates/core` holds the shared types: `TokenInfo`, `CertInfo` (subject, issuer, serial, validity, tax code, CCCD/ID number, SHA-256 fingerprint), `SignRequest`, `SignOutcome`, `RequestLogEntry`, errors and events.
- `crates/pkcs11` covers driver discovery and the token worker.
  - Discovery: the bundled OpenSC path, known vendor paths per OS, and custom paths from settings.
  - Uses the `cryptoki` crate to list slots and tokens, read certificates (parsed with `x509-parser`), and poll for plug and unplug events.
  - Signs with `CKM_RSA_PKCS` over a SHA-256 DigestInfo, and with `CKM_ECDSA` for EC keys.
  - The tax code (MST) and ID number come from the subject's UID attribute (`MST:…`, `CMND:…`/`CCCD:…`), as Vietnamese CAs encode them.
- `crates/gateway` is an axum server on `127.0.0.1:52080`, falling back to ports 52081–52089, with versioned JSON endpoints:
  - `GET /v1/status`
  - `GET /v1/certificates`
  - `POST /v1/sign`, with body `{certId, digestAlg: "SHA-256", digest: base64, document: {name, kind, summary}}`. It holds the request open until the user approves or denies, then returns `{signature, certificate}` (base64 DER) or an error.

  Access rules: CORS is allowed only for allowlisted origins. An unknown origin triggers a "connect?" prompt or is blocked, depending on the setting. The `Access-Control-Allow-Private-Network` preflight is answered. Desktop apps pair with a 4-digit code and then send a bearer token.
- `crates/store` keeps settings, allowed sites, paired apps and the request log as files in the platform config directory (found with the `directories` crate). The log is JSON Lines, pruned after 90 days. PINs are never stored. "Remember PIN" holds the PIN only in memory.
- `app` is the binary: eframe/egui UI, `tray-icon`, translation strings (`en` and `vi`, via `rust-i18n` YAML files), embedded fonts (Be Vietnam Pro and JetBrains Mono, both OFL), and the approved icon.

Data flow for a signature: the gateway receives a request and checks its origin. It sends an `ApprovalRequest` with a reply channel to the UI and asks the UI to repaint and show itself. The UI opens the modal. On approval, the UI sends the PIN and certificate ID to the token worker, which logs in, signs and logs out (unless the PIN is remembered). The result goes back to the gateway and is written to the request log.

## 6. UI (decided by the user)

The source of truth is the canvas "OpenVNPKI UI mock": https://claude.ai/artifact/Ey3aQJAoJZwAzUykH7aRbR

- egui (eframe), chosen over iced and gpui.
- A left side panel with four plain-text items: Tokens, Requests, Allowed sites, Settings. A count badge shows waiting requests. Theme switch, and "Version vX.X.X · Update" centered at the bottom.
- A full-width status bar showing the gateway state and today's count.
- A fixed window size. Long pages scroll inside the central panel and never grow the window.
- **Tokens:** a waiting-request banner (seal red), then one collapsible section per token with a grid of certificate fields and Change PIN / Export certificate buttons.
- **Requests:** a striped table with a filter, search and CSV export.
- **Allowed sites:** a table of allowed sites, a Blocked section, and the "ask about unknown sites" setting.
- **Settings:** General, Drivers and Gateway sections.
- **Approval dialog:** an egui modal showing the document summary, digest, certificate choice, PIN with retry state, "don't ask for 10 minutes", and Deny / Sign.
- Light and dark themes, and Vietnamese and English, following the system by default and overridable in Settings.
- App icon: option 4, "Signature" (a handwritten line on ink, with a red dot where the pen lifts). The tray uses its one-colour glyph.

## 7. Milestone 1: "the core things"

This milestone is my proposal for what "build the core things first" means.

1. Workspace, `core` types and CI-ready layout.
2. `pkcs11`: discovery, token worker, certificate parsing and signing. Tested against SoftHSM2 with generated RSA and EC keys and certificates whose UIDs follow the Vietnamese format.
3. `gateway`: status, certificates and sign endpoints, the origin allowlist, and the approval channel. Integration tests run with a fake approver.
4. `store`: settings, allowed sites and the request log.
5. `app`: an egui shell with a live Tokens page, the approval modal wired end to end, and the status bar and side panel. Requests, Allowed sites and Settings are functional but plain. Includes the hidden-window approval spike. EN/VI strings and both themes.
6. A plain HTML test page served from localhost that lists certificates, sends a sign request, and verifies the returned signature against the certificate's public key.

**Exit criteria:** on macOS, the test page lists SoftHSM certificates, plus certificates from any OpenSC-supported token that is plugged in. After approval in the app it receives a signature that verifies. Unit and integration tests pass with `cargo test`.

## 8. Later milestones

- **M2:** optional Safari support on macOS: one self-signed certificate, valid only for `127.0.0.1` and `localhost`, which the user trusts in the keychain with their password or Touch ID. There's no CA, and other browsers are still recommended over Safari. XML-DSig for e-invoices and tax filings. CMS/PAdES for PDF. The JS SDK package, which also handles the LNA prompt.
- **Later: vendor protocol adapters.** Reverse-engineer the local protocols of existing vendor plugins (their schemas, ports and message formats), so that sites already built for those plugins can work with OVNP unchanged. Each vendor gets its own adapter in front of the same token worker and approval flow.
- **M3:** Windows and Linux CI. Installers (dmg/pkg, MSI, deb/rpm/AppImage), code signing and notarization, auto-update, and a curated vendor driver path list for each CA.

## 9. Builder's calls (made while writing this, for the user to check)

- **Silent signing and remembered PIN.**
  - "Remember PIN" holds the PIN in memory for one token. It is cleared on unplug, screen lock or sleep, quit, or when its time runs out (choices: never, 5 minutes, until unplugged).
  - "Don't ask again for 10 minutes" covers one site and one certificate. It only works while that certificate's PIN is remembered. It is off by default, and every silent signature still shows a system notification.
  - Threat model: malware already running on the machine can forge an `Origin` header, and is out of scope for M1. This is why silent signing is opt-in, scoped narrowly, and always announced.
- **OpenSC in M1** means finding an installed OpenSC (the Homebrew path, and the official installer paths on each OS). Actually shipping our own OpenSC build happens in M3, alongside the installers.
- **Canvas access.** The builder has the canvas. Its source files are copied into `docs/design/canvas/` so the window size, field layout, dialog and colours are available offline.
- **M1 feature cut.** Export certificate is in M1 (read-only). Change PIN and desktop-app pairing move to M2. Pairing gets rate limiting and a longer code then.

## 10. Open questions

- **O1:** Who installs this first, and why now? This affects which CAs' tokens and which signing formats M2 prioritizes.

### Decisions recorded at approval

- **D1 (was O2):** For now OVNP exposes only its own localhost gateway API, and sites integrate with it. Compatibility with other vendors' plugins comes in a later update through vendor protocol adapters (§8), built by reverse-engineering those vendors' schemas.
- **Naming:** OVNP is the short name for OpenVNPKI.
- **D2, timestamping (TSA), for M2 format-aware signing:**
  - OVNP's default timestamp authority is the Vietnamese Government CA's public TSA: `tsa.ca.gov.vn`, with `ca.gov.vn/tsa` as an alternate address for the same service. The user confirmed on 2026-12-07 that both answer RFC 3161 requests with status `granted`.
  - Websites may ignore the default. They can timestamp on their own server (in M1 this is the only option, since OVNP signs only a digest), or name their own TSA in the sign request.
  - The user can set another TSA in Settings.
  - Order of precedence: the TSA named in the request, then the user's Settings, then the default.
  - Builder's call: OVNP may reach a TSA over http or https, but never at a loopback or private-network address. Integrity comes from the timestamp token itself: OVNP checks the response status, the nonce, the message imprint and the TSA's signature before using a token. A request that requires a timestamp fails with an error if the timestamp cannot be obtained; OVNP never returns it without one. The approval dialog shows which TSA will be used.

## 11. Left to the builder

Exact crate versions, module layout inside each crate, the port fallback range, error codes, log format details, translation key naming, and test fixture generation.
