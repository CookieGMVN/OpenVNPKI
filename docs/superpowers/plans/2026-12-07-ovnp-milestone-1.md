# OVNP Milestone 1 ("core things") Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A macOS-runnable OVNP app. It finds PKCS#11 tokens, lists their certificates, serves a loopback gateway, and signs a SHA-256 digest only after the user approves in an egui dialog. Proven by an automated test against SoftHSM2 and by a manual test page.

**Architecture:** One process with three threads:
- The eframe/egui UI on the main thread.
- A tokio runtime thread running the axum gateway.
- One token worker thread that owns every PKCS#11 context.

The gateway reaches tokens through a `TokenBackend` trait and reaches the UI through an `mpsc` channel of `GatewayEvent`s. The UI answers through `oneshot` replies.

**Tech Stack:** Rust 1.100 (Homebrew), eframe/egui/egui_extras/egui_kittest 0.38, cryptoki 0.12, x509-parser 0.18, rcgen 0.14 (tests), axum 0.8, tokio 1.54, tower 0.5, tower-http 0.7, rust-i18n 4.2, tray-icon 0.28, notify-rust 4.19, directories 6, rsa 0.10, p256 0.14, sha2 0.11, base64 0.23, time 0.3, serde/serde_json, thiserror 2, zeroize, tempfile 3 (tests), SoftHSM2 and OpenSC from Homebrew (dev).

**Spec:** `docs/superpowers/specs/2026-12-07-openvnpki-design.md`. The UI source of truth is `docs/design/canvas/*.dc.html` (a copy of the canvas).

## Global Constraints

- The gateway binds `127.0.0.1` only. Port `52080`, falling back through `52081..=52089`. Never bind `0.0.0.0` or `::`.
- No signature without an explicit approval in the dialog. The only exception is a silent grant: one origin plus one certificate, opt-in, for 10 minutes, only while that certificate's PIN is remembered. Every silent signature fires a system notification.
- A PIN is never written to disk, logs, `Debug` output or error strings. Hold it in `zeroize::Zeroizing<String>`.
- The remembered PIN is cleared on unplug, screen lock or sleep, quit, and expiry. The Remember PIN choices are `Never | FiveMinutes | UntilUnplug`.
- The PIN state comes from token flags only: `Ok | CountLow | FinalTry | Locked`. No invented retry counts.
- Only SHA-256 digests are accepted, and they must be exactly 32 bytes. Request bodies are capped at 64 KiB.
- Built-in allowed origins are `https://thuedientu.gdt.gov.vn` and `https://dichvucong.gov.vn`. They cannot be removed.
- The request log is kept as JSON Lines and pruned after 90 days.
- UI:
  - Fixed window of 860×560 that is not resizable. Long pages scroll inside the central panel.
  - Left side panel, 180 px wide, with Tokens, Requests, Allowed sites, Settings. A count badge shows waiting requests.
  - At the bottom of the panel: Theme, then "Version vX.X.X · Update" (VI: "Phiên bản vX.X.X · Cập nhật") centered.
  - A 28 px full-width status bar.
- Strings in English and Vietnamese. Every key in `en.yml` exists in `vi.yml`. The language follows the system by default.
- Fonts: Be Vietnam Pro (UI) and JetBrains Mono (codes, serials, ports), both embedded and both OFL.
- No emoji anywhere in the UI. Accent red is used only for the waiting-request banner, the count badge and the Sign button.
- App icon: canvas option 4 "Signature", from `docs/design/canvas/Icons.dc.html`.
- License: MIT (`LICENSE`, "Copyright (c) 2026 OpenVNPKI contributors"). Every crate's `Cargo.toml` sets `license = "MIT"`. The README keeps its AI-authorship disclaimer.

## Review Focus

1. **Token unplugged between approval and signing.** Expect the gateway to answer `409 {"error":"token_removed"}` and the UI to show a message, with nothing hanging. Test: `sign_token_removed_returns_409` in Task 6.
2. **Two sign requests at once** (two tabs). Expect them to be queued and shown one at a time, and neither lost. Test: `concurrent_signs_are_serialized` in Task 6.
3. **Browser tab closed while the dialog is open.** Expect the request to be cancelled, the dialog to close and the log to say `Cancelled`. Test: `client_disconnect_cancels_approval` in Task 6, plus `pending_closes_when_reply_dropped` in Task 8.
4. **Locked token or wrong PIN.** A wrong PIN returns `PinIncorrect` with no retry loop. A locked token is refused before calling `C_Login`, so no try is burned. Test: `wrong_pin_is_reported` and `locked_token_is_refused_without_login` in Task 3, plus `wrong_pin_reasks_within_same_request` in Task 6.
5. **Vietnamese diacritics in the certificate subject,** encoded as UTF8String or BMPString. Expect them to parse into the exact Unicode text. Test: `parses_bmpstring_vietnamese_cn` in Task 2.

---

## File Structure

```
Cargo.toml                         workspace (members: crates/*, app)
crates/core/src/{lib.rs, types.rs, vn_ids.rs, error.rs}
crates/pkcs11/src/{lib.rs, discovery.rs, cert.rs, worker.rs}
crates/pkcs11/tests/softhsm.rs     SoftHSM-backed tests (skip if env missing)
crates/store/src/{lib.rs, settings.rs, sites.rs, log.rs}
crates/gateway/src/{lib.rs, server.rs, routes.rs, origin.rs, policy.rs, events.rs, backend.rs}
crates/gateway/tests/api.rs
app/src/{main.rs, app.rs, theme.rs, fonts.rs, nav.rs, status_bar.rs, approval.rs, tray.rs, wiring.rs}
app/src/pages/{tokens.rs, requests.rs, sites.rs, settings.rs}
app/locales/{en.yml, vi.yml}
app/assets/fonts/*.ttf, app/assets/icon.svg, app/assets/icon-256.png, app/assets/tray-32.png
app/tests/e2e_softhsm.rs
scripts/softhsm-fixture.sh
tools/testpage/index.html
```

---

### Task 1: Workspace and core types

**Files:**
- Create: `Cargo.toml` (workspace, `license = "MIT"`, `version = "0.1.0"`), `crates/core/Cargo.toml`
- Already present: `.gitignore`, `LICENSE`, `README.md`, git repository, `crates/core/src/{lib.rs,types.rs,vn_ids.rs,error.rs}`

**Interfaces:**
- Produces (crate `ovnp-core`, all types `Clone + Debug + Serialize + Deserialize` except where noted):
  - `struct CertId(pub String)`: lowercase hex of `token_serial ‖ ":" ‖ CKA_ID`. `Eq + Hash`.
  - `enum KeyKind { Rsa { bits: u32 }, EcP256 }`
  - `enum PinState { Ok, CountLow, FinalTry, Locked }`
  - `struct CertInfo { id: CertId, subject_cn: String, organization: Option<String>, tax_code: Option<String>, personal_id: Option<String>, issuer_cn: String, serial_hex: String, not_before: OffsetDateTime, not_after: OffsetDateTime, key: KeyKind, sha256_fingerprint_hex: String, der: Vec<u8> }`, with `fn days_left(&self, now: OffsetDateTime) -> i64`
  - `struct TokenInfo { slot_id: u64, label: String, manufacturer: String, model: String, serial: String, module: PathBuf, pin_state: PinState, certs: Vec<CertInfo> }`
  - `enum DigestAlg { Sha256 }`, `struct DocumentMeta { name: String, kind: String, summary: Option<String> }`
  - `struct SignRequest { origin: String, cert_id: CertId, digest_alg: DigestAlg, digest: Vec<u8>, document: DocumentMeta }`
  - `struct SignResult { signature: Vec<u8>, certificate_der: Vec<u8>, public_key_spki: Vec<u8> }`
  - `enum Outcome { Signed, SignedSilently, Denied, Blocked, WrongPin, Cancelled, TokenRemoved, Error(String) }`, `enum Action { ListCertificates, Sign }`
  - `struct LogEntry { at: OffsetDateTime, origin: String, action: Action, document: Option<String>, cert_label: Option<String>, outcome: Outcome }`
  - `struct VnIds { tax_code: Option<String>, personal_id: Option<String> }`, `fn parse_vn_uid(uid: &str) -> VnIds`
  - `enum OvnpError { NoSuchCert, TokenRemoved, PinIncorrect, PinLocked, Pkcs11(String), Unsupported(String) }` (thiserror). No variant carries a PIN.
  - `const VERSION: &str = env!("CARGO_PKG_VERSION")` (workspace version `0.1.0`)

- [ ] **Step 1: Write the failing tests** in `vn_ids.rs` and `types.rs`:

```rust
#[test] fn parses_tax_code() { assert_eq!(parse_vn_uid("MST:0101234567").tax_code.as_deref(), Some("0101234567")); }
#[test] fn parses_branch_tax_code() { assert_eq!(parse_vn_uid("MST:0101234567-001").tax_code.as_deref(), Some("0101234567-001")); }
#[test] fn parses_cccd_and_cmnd() {
    assert_eq!(parse_vn_uid("CCCD:001090000789").personal_id.as_deref(), Some("001090000789"));
    assert_eq!(parse_vn_uid("CMND:012345678").personal_id.as_deref(), Some("012345678"));
}
#[test] fn ignores_unknown_and_tolerates_spaces() {
    assert_eq!(parse_vn_uid("FOO:1"), VnIds { tax_code: None, personal_id: None });
    assert_eq!(parse_vn_uid(" mst: 0101234567 ").tax_code.as_deref(), Some("0101234567"));
}
#[test] fn days_left_counts_whole_days() { /* not_after = now + 21d 3h → 21; expired 1d ago → -1 */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp-core`. Expect FAIL (unresolved items).
- [ ] **Step 3:** Implement the types above. `parse_vn_uid` matches the prefix case-insensitively and trims whitespace around both the prefix and the value.
- [ ] **Step 4:** Run `cargo test -p ovnp-core`. Expect PASS.
- [ ] **Step 5:** Commit: `feat(core): shared types and VN UID parsing`

---

### Task 2: Certificate parsing and driver discovery (no token needed)

**Files:**
- Create: `crates/pkcs11/Cargo.toml`, `src/lib.rs`, `src/cert.rs`, `src/discovery.rs`

**Interfaces:**
- Consumes: `CertInfo`, `CertId`, `KeyKind`, `parse_vn_uid`, `OvnpError` from Task 1.
- Produces:
  - `fn parse_cert(der: &[u8], id: CertId) -> Result<CertInfo, OvnpError>`
  - `struct ModuleInfo { path: PathBuf, source: ModuleSource }`, `enum ModuleSource { System, Custom }`
  - `fn known_module_paths() -> Vec<PathBuf>`
  - `fn discover_modules(custom: &[PathBuf]) -> Vec<ModuleInfo>`

- [ ] **Step 1: Write the failing tests.** Use rcgen to build certificates:

```rust
#[test] fn parses_vnpt_style_org_cert() {
    // DN: CN="CÔNG TY TNHH GIẢI PHÁP ABC", O=same, UID(0.9.2342.19200300.100.1.1)="MST:0101234567"; issuer CN="VNPT Certification Authority"; RSA 2048
    let c = parse_cert(&der, CertId("t:01".into())).unwrap();
    assert_eq!(c.subject_cn, "CÔNG TY TNHH GIẢI PHÁP ABC");
    assert_eq!(c.tax_code.as_deref(), Some("0101234567"));
    assert_eq!(c.key, KeyKind::Rsa { bits: 2048 });
    assert_eq!(c.sha256_fingerprint_hex.len(), 64);
}
#[test] fn parses_bmpstring_vietnamese_cn() { /* CN "NGUYỄN VĂN AN" encoded as BMPString, UID "CCCD:001090000789", P-256 → personal_id Some, key EcP256 */ }
#[test] fn rejects_garbage_der() { assert!(matches!(parse_cert(b"nope", id), Err(OvnpError::Unsupported(_)))); }
#[test] fn discover_keeps_existing_custom_and_drops_missing() { /* tempfile path exists → included as Custom; "/no/such.so" → excluded */ }
#[test] fn known_paths_include_homebrew_opensc_on_macos() { #[cfg(target_os="macos")] assert!(known_module_paths().contains(&"/opt/homebrew/lib/opensc-pkcs11.so".into())); }
```

- [ ] **Step 2:** Run `cargo test -p ovnp-pkcs11 --lib`. Expect FAIL.
- [ ] **Step 3:** Implement. For BMPString, decode the raw attribute bytes as UTF-16BE when `as_str()` fails.

  `known_module_paths()` returns these paths:

  | OS | Paths |
  |---|---|
  | macOS | `/opt/homebrew/lib/opensc-pkcs11.so`, `/usr/local/lib/opensc-pkcs11.so`, `/Library/OpenSC/lib/opensc-pkcs11.so`, `/usr/local/lib/libeTPkcs11.dylib` |
  | Windows | `C:\Windows\System32\opensc-pkcs11.dll`, `C:\Windows\System32\eTPKCS11.dll` |
  | Linux | `/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so`, `/usr/lib/opensc-pkcs11.so`, `/usr/lib/libeTPkcs11.so` |

  Vendor-specific Vietnamese CA paths are added in M3.
- [ ] **Step 4:** Run `cargo test -p ovnp-pkcs11 --lib`. Expect PASS.
- [ ] **Step 5:** Commit: `feat(pkcs11): certificate parsing and module discovery`

---

### Task 3: SoftHSM fixture and the token worker

**Files:**
- Create: `scripts/softhsm-fixture.sh`, `crates/pkcs11/src/worker.rs`, `crates/pkcs11/tests/softhsm.rs`

**Interfaces:**
- Consumes: `parse_cert`, `ModuleInfo` from Task 2. `TokenInfo`, `PinState`, `SignResult`, `DigestAlg`, `CertId`, `OvnpError` from Task 1.
- Produces:
  - `struct TokenHandle` (`Clone + Send + Sync`)
  - `fn spawn_worker(modules: Vec<ModuleInfo>, poll: Duration) -> TokenHandle`, which starts a named thread `ovnp-token-worker`
  - `impl TokenHandle`:
    - `fn tokens(&self) -> Vec<TokenInfo>`: the cached snapshot
    - `fn sign(&self, cert: &CertId, alg: DigestAlg, digest: &[u8], pin: &str) -> Result<SignResult, OvnpError>`
    - `fn export_cert(&self, cert: &CertId) -> Result<Vec<u8>, OvnpError>`
    - `fn subscribe(&self) -> std::sync::mpsc::Receiver<TokenEvent>`
    - `fn set_modules(&self, modules: Vec<ModuleInfo>)`
  - `enum TokenEvent { Changed, Removed { serial: String } }`

- [ ] **Step 1: Write the fixture script.** `brew install softhsm` (dev only). The script creates `$OVNP_TEST_DIR/softhsm2.conf` and a token labelled `OVNP Test` with user PIN `123456` and SO PIN `12345678`. It then imports two keys and their certificates with openssl and `pkcs11-tool --module $SOFTHSM2_MODULE`:
  - An RSA-2048 key with CKA_ID `01` and a certificate with DN `CN=CÔNG TY TNHH GIẢI PHÁP ABC, O=CÔNG TY TNHH GIẢI PHÁP ABC, UID=MST:0101234567`.
  - A P-256 key with CKA_ID `02` and a certificate with DN `CN=NGUYỄN VĂN AN, UID=CCCD:001090000789`.

  The script prints `export SOFTHSM2_CONF=…` and `export SOFTHSM2_MODULE=/opt/homebrew/lib/softhsm/libsofthsm2.so`. Verify: `pkcs11-tool --module $SOFTHSM2_MODULE -O` lists 2 certificates and 2 private keys.
- [ ] **Step 2: Write the failing tests** in `tests/softhsm.rs`. Each test returns early with `eprintln!("skipped: SOFTHSM2_MODULE unset")` when the env var is missing.

```rust
#[test] fn lists_both_certs() { /* tokens() after first poll: one token "OVNP Test", certs.len()==2, one tax_code "0101234567", one personal_id "001090000789" */ }
#[test] fn rsa_signature_verifies() { /* sha256(b"hello") → sign(cert01, Sha256, &d, "123456") → rsa::pkcs1v15 VerifyingKey<Sha256> from public_key_spki verifies prehash */ }
#[test] fn ec_signature_verifies() { /* cert02 → p256 VerifyingKey from spki, signature is raw r||s (64 bytes) → verify_prehash ok */ }
#[test] fn wrong_pin_is_reported() { assert!(matches!(h.sign(&c, Sha256, &d, "000000"), Err(OvnpError::PinIncorrect))); }
#[test] fn rejects_wrong_digest_length() { assert!(matches!(h.sign(&c, Sha256, &[0u8;31], "123456"), Err(OvnpError::Unsupported(_)))); }
#[test] fn export_returns_der() { assert_eq!(h.export_cert(&c).unwrap(), tokens[0].certs[0].der); }
```

  Also add a unit test in `worker.rs`: `locked_token_is_refused_without_login`. It calls the pure function `fn pin_state_from_flags(flags: TokenFlags) -> PinState` and `fn precheck(pin_state: PinState) -> Result<(), OvnpError>`, asserting `Locked → Err(PinLocked)`, `FinalTry → Ok`, and so on.
- [ ] **Step 3:** Run `source <(scripts/softhsm-fixture.sh) && cargo test -p ovnp-pkcs11`. Expect FAIL.
- [ ] **Step 4: Implement the worker.**
  - One thread owns `Vec<(ModuleInfo, Pkcs11)>`. Requests arrive over `std::sync::mpsc` with a reply channel.
  - Poll every `poll` interval with `get_slots_with_token`. Diff the token serials and emit `Changed` or `Removed`.
  - Read certificates: objects with `CKO_CERTIFICATE`, matched to `CKO_PRIVATE_KEY` by `CKA_ID`.
  - Sign: open an RW session, `login(User)`, then:
    - RSA: `CKM_RSA_PKCS` over the DER `DigestInfo` (prefix `30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20` followed by the digest).
    - EC: `CKM_ECDSA` over the raw digest.
    - Then `logout`.
  - Map `CKR_PIN_INCORRECT` to `PinIncorrect`, `CKR_PIN_LOCKED` to `PinLocked`, and `CKR_DEVICE_REMOVED` / `CKR_TOKEN_NOT_PRESENT` / `CKR_SESSION_HANDLE_INVALID` to `TokenRemoved`.
  - Check `precheck` before login.
- [ ] **Step 5:** Run the same command. Expect PASS for all 6 integration tests and the unit test.
- [ ] **Step 6:** Commit: `feat(pkcs11): token worker with SoftHSM tests`

---

### Task 4: Store (settings, sites, request log)

**Files:**
- Create: `crates/store/Cargo.toml`, `src/{lib.rs,settings.rs,sites.rs,log.rs}`

**Interfaces:**
- Consumes: `LogEntry` and `Outcome` from Task 1.
- Produces:
  - `struct Settings { language: Language, theme: ThemePref, start_at_login: bool, remember_pin: RememberPin, port: u16, custom_modules: Vec<PathBuf>, ask_unknown_sites: bool, log_raw: bool }`. `Default` gives `System, System, true, Never, 52080, [], true, false`.
  - `enum Language { System, Vi, En }`, `enum ThemePref { System, Light, Dark }`, `enum RememberPin { Never, FiveMinutes, UntilUnplug }`
  - `struct AllowedSite { origin: String, kind: SiteKind, builtin: bool, ask_every_time: bool, added: Date, last_request: Option<OffsetDateTime> }`, `enum SiteKind { Website, DesktopApp }`
  - `struct BlockedSite { origin: String, last_attempt: OffsetDateTime, document: Option<String> }`
  - `struct Sites { allowed: Vec<AllowedSite>, blocked: Vec<BlockedSite> }` with:
    - `fn is_allowed(&self, origin: &str) -> bool`
    - `fn allow(&mut self, origin: &str, kind: SiteKind) -> Result<(), StoreError>`
    - `fn remove(&mut self, origin: &str) -> Result<(), StoreError>`, which returns `Err(Builtin)` for built-in sites
    - `fn block(&mut self, origin: &str, document: Option<String>, at: OffsetDateTime)`
  - `fn normalize_origin(s: &str) -> Option<String>`: scheme, host and port only, lowercase, with the default port dropped
  - `struct Store` with:
    - `fn open(dir: &Path) -> Result<Store, StoreError>`
    - `fn settings(&self) -> &Settings`, `fn save_settings(&mut self, s: Settings) -> Result<(), StoreError>`
    - `fn sites(&self) -> &Sites`, `fn save_sites(&mut self, s: Sites) -> Result<(), StoreError>`
  - `struct RequestLog` with:
    - `fn open(path: &Path) -> Result<RequestLog, StoreError>`
    - `fn append(&mut self, e: &LogEntry) -> Result<(), StoreError>`
    - `fn recent(&self, limit: usize) -> Vec<LogEntry>`, newest first
    - `fn prune(&mut self, now: OffsetDateTime, keep_days: i64) -> Result<usize, StoreError>`
  - `fn default_config_dir() -> PathBuf`, using `directories::ProjectDirs::from("vn", "OpenVNPKI", "OVNP")`

- [ ] **Step 1: Write the failing tests** (tempdir):

```rust
#[test] fn defaults_include_builtin_sites() { let s = Store::open(dir).unwrap(); assert!(s.sites().is_allowed("https://thuedientu.gdt.gov.vn")); assert!(s.sites().is_allowed("https://dichvucong.gov.vn")); }
#[test] fn builtin_cannot_be_removed() { assert!(matches!(sites.remove("https://dichvucong.gov.vn"), Err(StoreError::Builtin))); }
#[test] fn origin_normalization() { assert_eq!(normalize_origin("HTTPS://Einvoice.Example.vn:443/path").as_deref(), Some("https://einvoice.example.vn")); assert_eq!(normalize_origin("http://localhost:8000").as_deref(), Some("http://localhost:8000")); assert_eq!(normalize_origin("null"), None); }
#[test] fn settings_roundtrip_and_atomic_write() { /* save then reopen equal; no *.tmp left in dir */ }
#[test] fn corrupt_settings_fall_back_to_default_and_keep_backup() { /* write "{" → open ok, settings()==Default, settings.json.bad exists */ }
#[test] fn log_prunes_after_90_days() { /* entries at now-91d, now-89d → prune(now,90)==1, recent(10).len()==1 */ }
#[test] fn log_never_contains_pin_field() { /* serialized line has no "pin" key */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp-store`. Expect FAIL.
- [ ] **Step 3:** Implement. Store JSON files `settings.json` and `sites.json`, written to `*.tmp` and then renamed. Store `requests.jsonl`, appended with `O_APPEND`.
- [ ] **Step 4:** Run `cargo test -p ovnp-store`. Expect PASS.
- [ ] **Step 5:** Commit: `feat(store): settings, allowed sites, request log`

---

### Task 5: Session policy (remembered PIN and silent grants)

**Files:**
- Create: `crates/gateway/Cargo.toml`, `crates/gateway/src/{lib.rs,policy.rs}`

**Interfaces:**
- Produces:
  - `trait Clock: Send + Sync { fn now(&self) -> OffsetDateTime }`, plus `SystemClock`
  - `struct SessionPolicy`, built with `SessionPolicy::new(clock: Arc<dyn Clock>)`
  - Remembered PINs:
    - `fn remember_pin(&mut self, token_serial: &str, pin: Zeroizing<String>, mode: RememberPin)`
    - `fn pin_for(&self, token_serial: &str) -> Option<Zeroizing<String>>`
    - `fn forget_token(&mut self, token_serial: &str)`
    - `fn forget_all(&mut self)`
  - Silent grants:
    - `fn grant_silent(&mut self, origin: &str, cert: &CertId) -> bool`. Returns false and does nothing unless a PIN is remembered for that certificate's token. Lasts 10 minutes.
    - `fn silent_allowed(&self, origin: &str, cert: &CertId, token_serial: &str) -> bool`

- [ ] **Step 1: Write the failing tests** (fake clock):

```rust
#[test] fn five_minute_pin_expires() { /* remember FiveMinutes; +4m59s Some; +5m1s None */ }
#[test] fn until_unplug_pin_cleared_by_forget_token() { /* remember UntilUnplug; +1h Some; forget_token → None */ }
#[test] fn never_mode_stores_nothing() { assert!(p.pin_for("S1").is_none()); }
#[test] fn grant_requires_remembered_pin() { assert!(!p.grant_silent("https://a.vn", &c1)); }
#[test] fn grant_is_scoped_to_origin_and_cert_and_lasts_10_minutes() { /* granted for (a.vn,c1): (a.vn,c2) false, (b.vn,c1) false, +9m59s true, +10m1s false */ }
#[test] fn grant_dies_with_pin() { /* forget_token → silent_allowed false */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp-gateway policy`. Expect FAIL.
- [ ] **Step 3:** Implement. Keys are `(origin, CertId)`, and each grant records its token serial so `forget_token` can drop it.
- [ ] **Step 4:** Run `cargo test -p ovnp-gateway policy`. Expect PASS.
- [ ] **Step 5:** Commit: `feat(gateway): session policy for remembered PIN and silent grants`

---

### Task 6: Gateway HTTP API

**Files:**
- Create: `crates/gateway/src/{server.rs,routes.rs,origin.rs,events.rs,backend.rs}`, `crates/gateway/tests/api.rs`

**Interfaces:**
- Consumes: Task 1 types, `Sites` / `normalize_origin` / `RequestLog` (Task 4), and `SessionPolicy` (Task 5).
- Produces:
  - `trait TokenBackend: Send + Sync + 'static { fn tokens(&self) -> Vec<TokenInfo>; fn sign(&self, cert: &CertId, alg: DigestAlg, digest: &[u8], pin: &str) -> Result<SignResult, OvnpError>; }`. `impl TokenBackend for ovnp_pkcs11::TokenHandle`. Blocking calls run in `spawn_blocking`.
  - `enum GatewayEvent { Approval(ApprovalRequest), Connect(ConnectRequest), Logged(LogEntry), SilentSigned { origin: String, document: String } }`
  - `struct ApprovalRequest { id: u64, request: SignRequest, cert: CertInfo, token_serial: String, pin_state: PinState, previous_error: Option<String>, reply: oneshot::Sender<ApprovalDecision> }`. After a wrong PIN, the gateway sends a new `ApprovalRequest` for the same `id` with `previous_error = Some("pin_incorrect")`.
  - `enum ApprovalDecision { Approve { pin: Zeroizing<String>, remember: bool, silent_10min: bool }, Deny }`
  - `struct ConnectRequest { origin: String, reply: oneshot::Sender<bool> }`
  - `struct GatewayState { backend: Arc<dyn TokenBackend>, sites: Arc<RwLock<Sites>>, ask_unknown: Arc<AtomicBool>, remember_mode: Arc<RwLock<RememberPin>>, policy: Arc<Mutex<SessionPolicy>>, events: mpsc::Sender<GatewayEvent>, log: Arc<Mutex<RequestLog>> }`
  - `fn router(state: GatewayState) -> axum::Router`
  - `async fn serve(state: GatewayState, first_port: u16) -> std::io::Result<(SocketAddr, JoinHandle<()>)>`

The API:

| Endpoint | Request | Success response |
|---|---|---|
| `GET /v1/status` | none | `{"version":"0.1.0","tokens":N,"certificates":M}` |
| `GET /v1/certificates` | none | `[{"id","subjectCn","organization","taxCode","personalId","issuerCn","serialHex","notBefore","notAfter","key","pinState","certificate"}]` |
| `POST /v1/sign` | `{"certId","digestAlg":"SHA-256","digest":b64,"document":{"name","kind","summary"}}` | `{"signature":b64,"certificate":b64,"publicKey":b64}` |

Field details: `notBefore` and `notAfter` are RFC 3339 strings. `certificate` and `publicKey` are base64 DER, and `publicKey` is the SPKI.

Errors are `{"error": code}` with these statuses:

| Status | Codes |
|---|---|
| 400 | `bad_request`, `bad_digest` |
| 403 | `origin_not_allowed`, `denied`, `cancelled` (499 is not a registered status; see docs/protocol) |
| 404 | `no_such_certificate` |
| 409 | `token_removed` |
| 423 | `pin_locked` |
| 500 | `internal` |

`PinIncorrect` is not returned to the client. The UI shows it and asks again within the same request.

- [ ] **Step 1: Write the failing tests** in `tests/api.rs`. Use a `FakeBackend` with one cert and scriptable results, a fake approver task reading `events`, and `tower::ServiceExt::oneshot`.

```rust
#[tokio::test] async fn status_reports_counts() { /* 200, body.version=="0.1.0", tokens==1 */ }
#[tokio::test] async fn certificates_allowed_origin_gets_cors() { /* Origin https://dichvucong.gov.vn → 200, header access-control-allow-origin == that origin, vary: origin */ }
#[tokio::test] async fn unknown_origin_blocked_when_ask_off() { /* ask_unknown=false, Origin https://evil.example → 403 origin_not_allowed, no ACAO header, Sites.blocked has it */ }
#[tokio::test] async fn unknown_origin_asks_user_and_allows() { /* approver answers Connect(true) → 200 and origin now allowed */ }
#[tokio::test] async fn preflight_answers_private_network() { /* OPTIONS with access-control-request-private-network: true from allowed origin → 204, access-control-allow-private-network: true, allow-methods includes POST */ }
#[tokio::test] async fn sign_approved_returns_signature() { /* approver Approve{pin:"123456"} → 200, base64-decodes to FakeBackend's bytes; log has Outcome::Signed */ }
#[tokio::test] async fn sign_denied_returns_403() { /* Deny → 403 denied; log Outcome::Denied */ }
#[tokio::test] async fn sign_rejects_bad_digest() { /* 31-byte digest → 400 bad_digest, approver never called */ }
#[tokio::test] async fn sign_body_over_64k_rejected() { /* 70 KiB body → 413 */ }
#[tokio::test] async fn wrong_pin_reasks_within_same_request() { /* backend returns PinIncorrect for "000000", Ok for "123456"; approver gets Approval twice with same id, second has previous_error Some; client gets one 200 */ }
#[tokio::test] async fn sign_token_removed_returns_409() { /* backend returns TokenRemoved after approval → 409 token_removed, log TokenRemoved */ }
#[tokio::test] async fn concurrent_signs_are_serialized() { /* two requests; approver sees second only after replying to first; both 200 */ }
#[tokio::test] async fn client_disconnect_cancels_approval() { /* drop the request future; approver's reply.is_closed() becomes true within 1s; log Cancelled */ }
#[tokio::test] async fn silent_grant_skips_dialog_and_announces() { /* policy has PIN + grant → 200 with no Approval event, one SilentSigned event, log SignedSilently */ }
#[tokio::test] async fn serve_binds_loopback_and_falls_back() { /* occupy 127.0.0.1:52080 → serve(...,52080) returns port 52081, addr.ip().is_loopback() */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp-gateway --test api`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Serialize approvals with a `tokio::sync::Mutex<()>` held around the approval and sign sequence.
  - Detect a client disconnect by racing the reply against a drop guard. On cancel, drop the `ApprovalRequest`'s sender so the UI sees it closed.
  - Apply `DefaultBodyLimit::max(64 * 1024)`.
  - Answer the CORS preflight by hand in `origin.rs`. Do not use `tower-http` permissive CORS.
  - On `Approve { remember, silent_10min }`, update `SessionPolicy`. Remember the PIN only when `remember_mode != Never`.
- [ ] **Step 4:** Run `cargo test -p ovnp-gateway`. Expect PASS for all of them, including Task 5's tests.
- [ ] **Step 5:** Commit: `feat(gateway): loopback HTTP API with origin policy and approval flow`

---

### Task 7: App shell (theme, fonts, i18n, layout)

**Files:**
- Create: `app/Cargo.toml` (bin `ovnp`), `app/src/{main.rs,app.rs,theme.rs,fonts.rs,nav.rs,status_bar.rs}`, `app/src/pages/{mod.rs,tokens.rs,requests.rs,sites.rs,settings.rs}`, `app/locales/{en.yml,vi.yml}`, `app/assets/fonts/{BeVietnamPro-Regular,BeVietnamPro-SemiBold,JetBrainsMono-Regular}.ttf`, `app/assets/icon.svg`, `app/assets/icon-256.png`, `app/assets/tray-32.png`

**Interfaces:**
- Consumes: `Store`, `Settings`, `TokenInfo`.
- Produces:
  - `enum Page { Tokens, Requests, Sites, Settings }`
  - `struct Palette { bg, bar, widget, input, stroke, stripe, text, weak, strong, accent, pending_bg, ok, warn, risk, link, sel_bg, sel_text: Color32 }`
  - `fn palette(dark: bool) -> Palette`
  - `fn apply_theme(ctx: &egui::Context, dark: bool)`
  - `fn install_fonts(ctx: &egui::Context)`
  - `fn ui_language(setting: Language, system_locale: Option<&str>) -> &'static str`, returning `"vi"` or `"en"`
  - `struct OvnpApp`, which implements `eframe::App` and owns `page: Page`, `pending: VecDeque<…>` (Task 8), `store`, `tokens: TokenHandle`, and `egui::Context` clones

Palette values, copied from the canvas:

| Mode | bg | bar | widget | input | stroke | stripe | text | weak | strong |
|---|---|---|---|---|---|---|---|---|---|
| Light | #F7F6F3 | #EFEDE8 | #E9E7E1 | #FFFFFF | #D8D5CD | #EFEDE8 | #26272B | #66686E | #111214 |
| Dark | #1E1F22 | #18191B | #2C2D31 | #151618 | #3A3B40 | #25262A | #DCDDE0 | #9C9EA4 | #FFFFFF |

| Mode | accent | pending_bg | ok | warn | risk | link | sel_bg | sel_text |
|---|---|---|---|---|---|---|---|---|
| Light | #B3261E | #FBEDEA | #1E7A46 | #8F5A00 | #B3261E | #2450A8 | #DCE6F7 | #1E3A8A |
| Dark | #C23B2F | #3A1E1B | #6CCB8F | #E5B05A | #F07A6E | #8FB0F5 | #24406E | #E6EEFF |

Widget corner radius is 4. Body text is 13.5, small text 12, headings 17 (semibold).

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn locales_have_same_keys() { /* parse en.yml and vi.yml into flattened key sets; assert equal */ }
#[test] fn no_emoji_in_locales() { /* every char in both files: not in U+1F300..=U+1FAFF, U+2600..=U+27BF */ }
#[test] fn language_follows_system_then_setting() { assert_eq!(ui_language(Language::System, Some("vi-VN")), "vi"); assert_eq!(ui_language(Language::System, Some("en-US")), "en"); assert_eq!(ui_language(Language::En, Some("vi-VN")), "en"); }
#[test] fn palette_text_contrast_meets_4_5() { /* WCAG contrast(text,bg), (weak,bg), (white,accent) >= 4.5 in both modes */ }
#[test] fn nav_renders_four_items_and_version() { /* egui_kittest Harness: query_by_label("Tokens"/"Requests"/"Allowed sites"/"Settings") exist; "Version v0.1.0" text exists */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - Window: `NativeOptions` with `viewport.with_inner_size([860.0, 560.0]).with_resizable(false).with_icon(icon-256)`.
  - Layout:
    - `TopBottomPanel::bottom("status")` with exact height 28, added first so it spans the full width.
    - `SidePanel::left("nav")` with exact width 180.
    - `CentralPanel` with `ScrollArea::vertical()`.
  - Copy for all strings comes from `docs/design/canvas/*.dc.html` (EN) and `*Vi.dc.html` (VI). Use translation keys like `nav.tokens`, `tokens.title`, etc.
  - Fonts and icon:
    - Download the fonts from github.com/google/fonts (OFL), and commit OFL.txt beside them.
    - `icon.svg` is option 4. Rasterize `icon-256.png` with any SVG rasterizer, and `tray-32.png` as a black template image of the single-colour glyph.
  - Pages show static placeholder sections for now. Task 8 makes Tokens live, and Task 9 does the other pages.
- [ ] **Step 4:** Run `cargo test -p ovnp`, then `cargo run -p ovnp`. Expect the tests to PASS and the window to match the canvas layout in light mode. Then switch the theme in code and check dark mode.
- [ ] **Step 5:** Commit: `feat(app): egui shell with theme, fonts, EN/VI and layout`

---

### Task 8: Live Tokens page, approval dialog and wiring

**Files:**
- Create: `app/src/{approval.rs,wiring.rs}`
- Modify: `app/src/{main.rs,app.rs}`, `app/src/pages/tokens.rs`, both locale files

**Interfaces:**
- Consumes: `spawn_worker`, `TokenHandle`, `TokenEvent` (Task 3), `serve`, `GatewayState`, `GatewayEvent`, `ApprovalDecision`, `SessionPolicy` (Tasks 5–6), and `Store` / `RequestLog` (Task 4).
- Produces:
  - `struct Runtime { tokens: TokenHandle, addr: SocketAddr, events: mpsc::Receiver<GatewayEvent>, policy: Arc<Mutex<SessionPolicy>> }`
  - `fn start_runtime(store: &Store, egui_ctx: egui::Context) -> Runtime`. This spawns the tokio thread `ovnp-gateway` and a forwarder that calls `ctx.request_repaint()` for every event.
  - `struct PendingApproval { req: ApprovalRequest, pin: Zeroizing<String>, cert_choice: CertId, remember: bool, silent: bool, error: Option<String> }`
  - `fn approval_modal(ui: &mut egui::Ui, p: &mut PendingApproval, pal: &Palette) -> Option<ApprovalDecision>`

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn banner_shows_only_with_pending() { /* AppState with 0 pending → no "wants to sign" text; 1 pending → text contains origin host */ }
#[test] fn pending_closes_when_reply_dropped() { /* push PendingApproval, drop gateway side (reply.is_closed) → after tick(), queue empty and log toast "cancelled" */ }
#[test] fn modal_sign_disabled_until_pin_entered() { /* kittest: Sign button disabled with empty PIN; enabled after typing "123456" */ }
#[test] fn silent_checkbox_disabled_when_remember_never() { /* Settings.remember_pin=Never → checkbox not enabled */ }
#[test] fn pin_state_labels() { /* CountLow → t!("pin.count_low"), FinalTry → t!("pin.final_try"), Locked → Sign disabled + t!("pin.locked") */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - **Tokens page:** one `CollapsingHeader` per certificate. The first is open by default. A cert with ≤30 days left or a non-`Ok` PIN state is collapsed, with a warning on its header line. The header and grid fields follow `docs/design/canvas/Main.dc.html`.
    - "Export certificate…" uses an `rfd` save dialog to write the DER (add `rfd` 0.15+).
  - **Approval dialog:** an `egui::Modal` showing the document summary and the first 4 and last 4 bytes of the digest in hex. The certificate combo, PIN field and tries line follow `SignRequest.dc.html`.
  - **Wiring:**
    - A wrong PIN shows the error inline, keeping the request open. The worker returns `PinIncorrect`, and the gateway forwards it as `GatewayEvent::Approval` again with `error`.
    - `TokenEvent::Removed` calls `policy.forget_token`.
    - Screen lock and sleep call `policy.forget_all()`. On macOS, observe `NSWorkspace` sleep and `com.apple.screenIsLocked` notifications through `objc2` in a small `#[cfg(target_os="macos")]` module. Leave a TODO for other OSes in M3.
- [ ] **Step 4: Run the hidden-window spike** (manual, macOS).
  - Closing the window hides it with `ViewportCommand::Visible(false)` (cancel the close).
  - When an approval arrives: `Visible(true)`, `Minimized(false)`, `Focus`.
  - Verify: hide the window, run `curl -s -XPOST http://127.0.0.1:52080/v1/sign -H 'Origin: http://localhost:8000' …`, and check the dialog appears within 1 s.
  - If it doesn't (the update loop is paused), switch close-to-tray to `Minimized(true)` instead of hiding, re-verify, and record which one worked in `docs/superpowers/plans/notes-m1.md`.
- [ ] **Step 5:** Run `cargo test -p ovnp`. Expect PASS.
- [ ] **Step 6:** Commit: `feat(app): live tokens, approval modal, runtime wiring`

---

### Task 9: Requests, Allowed sites and Settings pages, plus tray and notifications

**Files:**
- Create: `app/src/tray.rs`
- Modify: `app/src/pages/{requests.rs,sites.rs,settings.rs}`, `app/src/app.rs`, both locale files

**Interfaces:**
- Consumes: `RequestLog::recent`, `Sites`, `Settings`, `discover_modules`, `TokenHandle::set_modules`, `GatewayEvent::{Connect, SilentSigned, Logged}`.
- Produces:
  - `fn build_tray(ctx: egui::Context) -> tray_icon::TrayIcon`, with menu items: status line (disabled), "Review request…" (shown only while pending), Open OVNP, Pause gateway, Quit
  - `fn notify_silent(origin: &str, document: &str)`, using notify-rust

- [ ] **Step 1: Write the failing tests:**

```rust
#[test] fn requests_filter() { /* entries Signed, Denied, Blocked; filter "Denied or blocked" → 2 rows; search "einvoice" matches origin and document case-insensitively */ }
#[test] fn csv_export_escapes() { /* document `a,"b"` → CSV field `"a,""b"""`; header row Time,Site,Document,Certificate,Result */ }
#[test] fn remove_builtin_button_disabled() { /* kittest on Sites page: Remove for thuedientu disabled, for einvoice enabled */ }
#[test] fn settings_change_persists_and_applies() { /* set remember_pin FiveMinutes via UI → Store reopened has it; GatewayState.remember_mode updated */ }
#[test] fn custom_module_added_triggers_rescan() { /* Add vendor library path (tempfile) → set_modules called with it included */ }
```

- [ ] **Step 2:** Run `cargo test -p ovnp`. Expect FAIL.
- [ ] **Step 3: Implement.**
  - **Pages:** follow `Activity.dc.html`, `Sites.dc.html` and `Settings.dc.html`. Use `egui_extras::TableBuilder` with striped rows. "Pair desktop app…" and "Change PIN…" show disabled with the tooltip `t!("common.coming_later")`.
  - **Connect requests:** a small modal: "<origin> wants to connect" with Allow and Block buttons.
  - **Tray:**
    - `MenuEvent::set_event_handler` forwards to a channel and calls `ctx.request_repaint()`, so the tray still works while the window is hidden.
    - On macOS the tray icon is a template image.
    - Pause gateway stops the axum server (keep the `JoinHandle` and a shutdown `oneshot`) and changes the status bar to "Gateway paused".
  - **Start at login:** write `~/Library/LaunchAgents/vn.openvnpki.ovnp.plist` on macOS only. Leave a TODO for other OSes in M3.
- [ ] **Step 4:** Run `cargo test -p ovnp`. Expect PASS. Then `cargo run -p ovnp` and manually click through all 4 pages in both themes and both languages.
- [ ] **Step 5:** Commit: `feat(app): requests, sites, settings pages; tray and notifications`

---

### Task 10: End-to-end proof (automated SoftHSM test and manual test page)

**Files:**
- Create: `app/tests/e2e_softhsm.rs`, `tools/testpage/index.html`
- Modify: `README.md` (add a "Development" section: `brew install softhsm opensc`, the fixture script, `cargo run -p ovnp`, and the test page). Keep the AI disclaimer.

**Interfaces:**
- Consumes: `spawn_worker`, `serve`, `GatewayState`, and the HTTP API from Task 6.

- [ ] **Step 1: Write the failing test** `e2e_signs_with_softhsm_after_approval`. It skips without `SOFTHSM2_MODULE`.
  - Start the real worker against SoftHSM and `serve` on a free port, with an auto-approver task replying `Approve { pin: "123456" }` and `http://localhost:8000` added to the allowed sites.
  - Use `reqwest` to call `GET /v1/certificates`, taking the RSA cert id, then `POST /v1/sign` with `sha256(b"OVNP e2e")`.
  - Verify the signature with `rsa` against the returned `publicKey`. Assert the log ends with `Outcome::Signed`.
- [ ] **Step 2:** Run `source <(scripts/softhsm-fixture.sh) && cargo test -p ovnp --test e2e_softhsm`. Expect FAIL.
- [ ] **Step 3:** Fix any integration gaps the test exposes, without changing the Task 6 API.
- [ ] **Step 4: Write `tools/testpage/index.html`,** a plain page with no framework that:
  - lists certificates;
  - has a textarea whose text is hashed with WebCrypto SHA-256;
  - has a Sign button;
  - verifies the result with WebCrypto, using RSASSA-PKCS1-v1_5 for RSA and ECDSA P-256 (raw r‖s) for EC, imported from `publicKey`;
  - shows "Signature valid" or the exact `{"error"}` code.
- [ ] **Step 5: Verify by hand.**
  - Run `python3 -m http.server 8000 -d tools/testpage` and `cargo run -p ovnp`, and allow `http://localhost:8000` when asked.
  - Sign with the RSA cert and then the EC cert. Both should show "Signature valid".
  - Deny once and check "denied" appears.
  - If an OpenSC-supported physical token is plugged in, repeat with it.
- [ ] **Step 6:** Run `cargo test --workspace`. Expect everything to PASS (SoftHSM tests run with the env set).
- [ ] **Step 7:** Commit: `test: end-to-end SoftHSM signing and manual test page`
