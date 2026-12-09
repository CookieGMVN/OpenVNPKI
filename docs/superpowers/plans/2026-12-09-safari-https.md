# Safari Support over Local HTTPS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let Safari users turn on "Safari support" in Settings so HTTPS pages in Safari can reach OVNP over `https://127.0.0.1:<port>`, without changing anything for anyone who leaves it off.

**Architecture:** The gateway crate gains an `https` module (certificate generation, files, rustls config) and a swappable `TlsSwitch` that the accept loop reads per connection. When it holds a config, the loop peeks the first byte and sends `0x16` to tokio-rustls, everything else to the existing HTTP path. The same router serves both. The app gains a `safari` module: macOS keychain trust through `/usr/bin/security`, a pure state and notice calculation, and a controller that runs password-prompting work on a helper thread. A Settings row drives it.

**Tech Stack:** Rust (axum/hyper, rustls 0.23 with ring, tokio-rustls 0.26, rcgen 0.14, x509-parser 0.18), egui 0.38 + egui_kittest, plain JS SDK with `node --test`.

**Spec:** `docs/superpowers/specs/2026-12-09-safari-https-design.md`

## Global Constraints

- Plain HTTP stays the main path: with Safari support off, connections are not peeked, nothing is generated, no keychain call happens.
- Certificate: ECDSA P-256, SHA-256, self-signed, `CA:FALSE`, SANs exactly `IP:127.0.0.1` and `DNS:localhost`, EKU `serverAuth`, KU `digitalSignature`, CN `OpenVNPKI local connection`, valid 820 days starting one day before now.
- Files: `https-cert.pem`, `https-key.pem` in `ovnp_store::default_config_dir()`, owner-only, written atomically.
- Ports unchanged: `127.0.0.1`, 52080 to 52089. TLS 1.2 and 1.3, no client certs, ALPN `http/1.1` only.
- Peek plus handshake share one budget equal to `ServeLimits::header_read_timeout` (10 s by default), inside the existing connection cap.
- Host, Origin, CORS and approvals are identical over HTTPS: one router.
- Settings row is macOS only. The reminder is shown in every state. EN: "Safari support is not recommended and not compatible with Vietnamese government websites. Consider using Chrome or another browser for the best experience." VI: "Không khuyến khích dùng Safari, và Safari không tương thích với các trang web của cơ quan nhà nước Việt Nam. Bạn nên dùng Chrome hoặc trình duyệt khác để có trải nghiệm tốt nhất."
- OVNP never renews by itself. Notifications at 30 and 7 days, at most once each per certificate, remembered across restarts.
- All UI strings in `app/locales/en.yml` and `vi.yml` (the `locales_have_same_keys` test enforces parity). Vietnamese uses natural Vietnamese; docs follow the plain README voice.
- Tests never touch the real keychain or show a password dialog: the app uses a fake `Keychain`. Manual checks use the SoftHSM test token, never the real Castle token.
- New deps: `rcgen` moves to the gateway's runtime deps, `tokio-rustls` 0.26 is added (default features off, `ring` + `tls12`), `x509-parser` for reading the certificate back. All already in `Cargo.lock`.
- Docs need EN and VI twins.

## Review Focus

1. **A client that sends `0x16` and then stalls mid-handshake** holds a slot for at most the 10 s budget, then is dropped. (Task 3, `tls_handshake_that_stalls_is_dropped`.)
2. **Renew cancelled at the password dialog**: the old certificate keeps being served and its files are untouched. (Task 5, `cancelled_renew_keeps_old_certificate`.)
3. **The certificate expires while the app runs**: HTTPS stops at the next daily check and the row says Not trusted, rather than serving an expired certificate. (Task 6, `expiry_check_stops_https_after_expiry`.)
4. **Gateway paused and resumed with Safari support on**: the resumed server still answers TLS. (Task 6, `https_survives_pause_and_resume`.)
5. **Corrupt or half-present files** (one PEM missing, garbage in a PEM): no panic, HTTPS not served, the row offers "Turn on again…". (Task 2, `load_with_one_file_missing_is_none`, `load_rejects_garbage`; Task 4, `state_table`.)

---

### Task 1: Spike on a real Mac (manual, gates everything else) — DONE 2026-12-09, results in the spec

The user runs this; it needs their Mac password and Safari. Nothing here is committed except the results in the spec.

**Files:**
- Create (throwaway, scratchpad only): a small Rust or `openssl s_server` setup serving `/v1/status` with CORS on `https://127.0.0.1:52099`
- Modify: `docs/superpowers/specs/2026-12-09-safari-https-design.md` (new section "Spike results")

- [ ] **Step 1: Prepare the throwaway server and certificate**

Make a certificate with exactly the Global Constraints fields (`openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 820 -nodes -subj "/CN=OpenVNPKI local connection" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost" -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" -addext "keyUsage=critical,digitalSignature"`), and a server on port 52099 that answers `GET /v1/status` with `{"version":"spike"}` and `Access-Control-Allow-Origin: *`. Write it to the scratchpad and give the user the exact commands.

- [ ] **Step 2: User runs the checks and the builder records each answer**

For each, record the exact command, what macOS showed, the exit code and stderr:

1. `security add-trusted-cert -r trustRoot -p ssl -s 127.0.0.1 -s localhost -k ~/Library/Keychains/login.keychain-db cert.pem` (two `-s`): accepted? Then on `https://example.com` in Safari's Web Inspector console: `await (await fetch("https://127.0.0.1:52099/v1/status")).json()` and the same with `localhost`.
2. If (1) fails or only one host works: remove, retry with one `-s`, then with no `-s`. Record which form works for both names.
3. Was the `CA:FALSE` certificate accepted as its own anchor? If not, follow the spec's single-use CA fallback and record that it worked.
4. A second `add-trusted-cert` for a different certificate in the same session: password asked again?
5. `security verify-cert -c cert.pem -p ssl -s 127.0.0.1 -L -q`: exit 0 when trusted, non-zero after the trust is removed? (This is how the app will read trust back.)
6. `security remove-trusted-cert cert.pem` and `security delete-certificate -Z <SHA-1> ~/Library/Keychains/login.keychain-db`: which ask for the password, and does deleting the certificate also drop its trust setting?
7. Cancel the password dialog on `add-trusted-cert` and on `remove-trusted-cert`: record exit code and stderr, so the app can tell "cancelled" from "failed".

- [ ] **Step 3: Decide**

If Safari refuses the fetch with every trust form in place: stop, write down what was tried, and take it back to the user. Do not start Task 2. Otherwise write "Spike results" into the spec, including the final help-text line ("once" or "when you turn this on or renew it") and the cancel signature from check 7.

- [ ] **Step 4: Commit**

```bash
git add docs/superpowers/specs/2026-12-09-safari-https-design.md
git commit -m "docs: Safari HTTPS spike results"
```

---

### Task 2: Certificate, key files and TLS config (gateway crate)

**Files:**
- Modify: `crates/store/src/lib.rs` (public wrapper)
- Create: `crates/gateway/src/https.rs`
- Modify: `crates/gateway/src/lib.rs` (`pub mod https;`), `crates/gateway/Cargo.toml`, root `Cargo.toml` (`tokio-rustls` workspace entry)
- Test: unit tests in `crates/gateway/src/https.rs`

**Interfaces:**
- Produces, in `ovnp_store`: `pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError>` (calls `atomic_write`).
- Produces, in `ovnp_gateway::https`:
  - `pub const CERT_FILE: &str = "https-cert.pem"; pub const KEY_FILE: &str = "https-key.pem";`
  - `pub const PENDING_CERT_FILE: &str = "https-cert.new.pem"; pub const PENDING_KEY_FILE: &str = "https-key.new.pem";`
  - `pub const COMMON_NAME: &str = "OpenVNPKI local connection"; pub const VALID_DAYS: i64 = 820;`
  - `pub struct LocalCert { pub cert_pem: String, pub key_pem: zeroize::Zeroizing<String> }`
  - `pub struct CertInfo { pub not_after: time::OffsetDateTime, pub sha1_hex: String }` (upper-case hex, as `security -Z` prints it)
  - `#[derive(Debug, thiserror::Error)] pub enum HttpsError { Io(std::io::Error), Store(ovnp_store::StoreError), BadCert(String) }`
  - `pub fn generate(now: OffsetDateTime) -> Result<LocalCert, HttpsError>`
  - `pub fn cert_info(cert_pem: &str) -> Result<CertInfo, HttpsError>`
  - `pub fn save_pending(dir: &Path, cert: &LocalCert) -> Result<PathBuf, HttpsError>` (returns the pending cert path, for the keychain)
  - `pub fn promote_pending(dir: &Path) -> Result<(), HttpsError>` (renames pending over current: key first, then cert)
  - `pub fn delete_pending(dir: &Path) -> std::io::Result<()>`, `pub fn delete(dir: &Path) -> std::io::Result<()>` (missing files are fine)
  - `pub fn load(dir: &Path) -> Result<Option<LocalCert>, HttpsError>` (`None` unless both current files exist)
  - `pub fn server_config(cert: &LocalCert) -> Result<Arc<rustls::ServerConfig>, HttpsError>`

Turning on and renewing both go through pending files, so a cancelled password dialog never touches the current pair.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn generated_certificate_has_the_spec_fields() {
    let now = time::macros::datetime!(2026-12-09 12:00 UTC);
    let c = generate(now).unwrap();
    let (_, pem) = x509_parser::pem::parse_x509_pem(c.cert_pem.as_bytes()).unwrap();
    let x = pem.parse_x509().unwrap();
    assert_eq!(x.subject().iter_common_name().next().unwrap().as_str().unwrap(), COMMON_NAME);
    assert_eq!(x.issuer(), x.subject());
    let bc = x.basic_constraints().unwrap().unwrap().value;
    assert!(!bc.ca);
    // SANs: exactly IP 127.0.0.1 and DNS localhost
    // EKU: server_auth only; KU: digital_signature only
    // key: id-ecPublicKey with prime256v1; signature: ecdsa-with-SHA256
    let nb = x.validity().not_before.to_datetime();
    let na = x.validity().not_after.to_datetime();
    assert_eq!(nb, now - time::Duration::days(1));
    assert_eq!(na - nb, time::Duration::days(VALID_DAYS));
    assert!(na - nb <= time::Duration::days(825));
}

#[test]
fn cert_info_reads_expiry_and_sha1();          // not_after equals generate's; sha1_hex is 40 upper-case hex chars
#[test]
fn pending_then_promote_replaces_current();    // old pair loaded before, new pair loaded after; pending files gone
#[test]
fn delete_pending_leaves_current_alone();
#[test]
fn key_file_is_owner_only();                   // #[cfg(unix)] mode & 0o077 == 0 for both current files
#[test]
fn load_with_one_file_missing_is_none();       // remove KEY_FILE after promote: load(dir) == Ok(None)
#[test]
fn load_rejects_garbage();                     // write "not a pem" to both: server_config(&load(dir)?.unwrap()) is Err, no panic
#[test]
fn server_config_offers_http11_only();         // cfg.alpn_protocols == vec![b"http/1.1".to_vec()]
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp-gateway https::`
Expected: compile errors, `generate` not found.

- [ ] **Step 3: Implement `ovnp_store::write_private` and `crates/gateway/src/https.rs`**

`rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)`, `CertificateParams` with `is_ca = IsCa::ExplicitNoCa`, the two SANs, `ExtendedKeyUsagePurpose::ServerAuth`, `KeyUsagePurpose::DigitalSignature`, `not_before = now - 1 day`, `not_after = not_before + VALID_DAYS`. `server_config` uses `rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))` with safe default protocol versions (1.2 and 1.3), `with_no_client_auth()`, and `alpn_protocols = vec![b"http/1.1".to_vec()]`. Move `rcgen` from dev-deps to deps; add `x509-parser`, `sha1`, `thiserror` and `tokio-rustls = { version = "0.26", default-features = false, features = ["ring", "tls12"] }` (also in the workspace table).

- [ ] **Step 4: Run the tests**

Run: `cargo test -p ovnp-gateway https:: && cargo test -p ovnp-store`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add Cargo.toml Cargo.lock crates/store crates/gateway
git commit -m "gateway: generate and store the local HTTPS certificate"
```

---

### Task 3: Serve TLS on the same ports

**Files:**
- Modify: `crates/gateway/src/server.rs` (`serve_until`, `accept_loop`, new `serve_with_tls`)
- Modify: `crates/gateway/src/lib.rs` (re-export `TlsSwitch`, `serve_with_tls`)
- Test: `crates/gateway/tests/api.rs` (next to the `serve_with_limits` tests around line 1510)

**Interfaces:**
- Consumes: `https::generate`, `https::server_config` (Task 2).
- Produces:
  - `pub type TlsSwitch = Arc<std::sync::RwLock<Option<Arc<rustls::ServerConfig>>>>;`
  - `pub async fn serve_with_tls(state: GatewayState, first_port: u16, shutdown: oneshot::Receiver<()>, limits: ServeLimits, tls: TlsSwitch) -> std::io::Result<(SocketAddr, JoinHandle<()>)>`
  - `serve`, `serve_with_shutdown`, `serve_with_limits` keep their signatures and pass `TlsSwitch::default()`.

- [ ] **Step 1: Write the failing tests**

Add a test helper that serves with `serve_with_tls`, a rustls client config trusting only the generated certificate (`RootCertStore` with its DER), and a raw `GET` over TLS through `tokio_rustls::TlsConnector` (server name `127.0.0.1` as `ServerName::IpAddress`).

```rust
#[tokio::test]
async fn one_port_serves_tls_and_http() {
    // TLS: GET /v1/status with Host 127.0.0.1:<port> and Origin ALLOWED -> "200 OK" and CORS header for ALLOWED
    // plain: the same request over TcpStream -> "200 OK"
}
#[tokio::test]
async fn host_and_origin_checks_apply_over_tls() {
    // TLS with Host evil.example:<port> -> the same status the plain-HTTP host test gets
    // TLS sign request from a blocked origin -> same refusal as over HTTP
}
#[tokio::test]
async fn switching_tls_off_fails_handshakes_and_keeps_http() {
    // *tls.write().unwrap() = None; new TLS handshake -> Err; plain GET -> "200 OK"
}
#[tokio::test]
async fn silent_connection_still_times_out_with_tls_on() {
    // limits.header_read_timeout = 300 ms; connect, send nothing; read returns 0 bytes within 2 s
}
#[tokio::test]
async fn tls_handshake_that_stalls_is_dropped() {
    // limits.header_read_timeout = 300 ms, max_connections = 1; send [0x16] only;
    // within 2 s the server closes it AND a second plain GET then succeeds (the slot came back)
}
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp-gateway --test api tls`
Expected: compile error, `serve_with_tls` not found.

- [ ] **Step 3: Implement in `server.rs`**

`serve_until` takes `tls: TlsSwitch` and passes it and a clone of the `stopping` receiver to `accept_loop`. After accept, the loop clones `tls.read()` once. If `None`, serve exactly as today. If `Some(cfg)`, spawn a task that runs, under `tokio::time::timeout(limits.header_read_timeout, …)` and raced against `stopping` turning true: `stream.peek(&mut [0u8; 1])`; on `0x16`, `TlsAcceptor::from(cfg).accept(stream)`; otherwise keep the plain stream. Then serve it with the same `http1::Builder` settings and watch it with a `graceful.watcher()` taken before spawning. Timeout, shutdown, peek error or handshake error: drop the stream. The slot is released when the task ends in every case.

- [ ] **Step 4: Run the gateway tests**

Run: `cargo test -p ovnp-gateway`
Expected: PASS, including every existing test (plain HTTP behaviour unchanged).

- [ ] **Step 5: Commit**

```bash
git add crates/gateway
git commit -m "gateway: serve HTTPS on the same ports when a TLS config is set"
```

---

### Task 4: Keychain trust and the state/notice rules (app, pure parts)

**Files:**
- Create: `app/src/safari/mod.rs` (state, notices), `app/src/safari/keychain.rs`
- Modify: `app/src/main.rs` (`mod safari;`), `crates/store/src/settings.rs` (notice record)
- Test: unit tests in both new files, `crates/store/src/settings.rs`

**Interfaces:**
- Consumes: `ovnp_gateway::https::CertInfo` (Task 2).
- Produces, in `ovnp_store`: `#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)] pub struct HttpsNotice { pub not_after: i64, pub sent_days: u8 }` (unix seconds of the certificate it is about; the smallest notice sent, 30 or 7) and `Settings.https_notice: Option<HttpsNotice>` (default `None`).
- Produces, in `crate::safari`:
  - `pub const RENEW_WITHIN_DAYS: i64 = 30; pub const NOTICE_DAYS: [u8; 2] = [30, 7];`
  - `#[derive(Clone, Debug, PartialEq, Eq)] pub enum SafariState { Off { leftovers: bool }, On { until: time::Date }, Expiring { until: time::Date }, NotTrusted }`
  - `pub fn state(cert: Option<&CertInfo>, readable: bool, trusted: bool, leftovers: bool, now: OffsetDateTime) -> SafariState`
  - `pub fn due_notice(not_after: OffsetDateTime, now: OffsetDateTime, sent: Option<&HttpsNotice>) -> Option<u8>`
- Produces, in `crate::safari::keychain`:
  - `#[derive(Debug, PartialEq, Eq)] pub enum KeychainError { Cancelled, Failed(String) }`
  - `pub trait Keychain: Send + Sync { fn trust(&self, cert: &Path) -> Result<(), KeychainError>; fn is_trusted(&self, cert: &Path) -> bool; fn has_leftovers(&self, current_sha1: Option<&str>) -> bool; fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError>; }`
  - `#[cfg(target_os = "macos")] pub struct SecurityCli;` implementing it with `/usr/bin/security`, using the command forms and cancel signature recorded in the spike. `has_leftovers` and `remove_all` find OVNP's certificates by `find-certificate -a -c "OpenVNPKI local connection" -Z -p` in the login keychain. `has_leftovers` is true when any of them is not `current_sha1`. `remove_all` works on those plus `known_pems` (de-duplicated by SHA-1): for each one that `verify-cert` says is trusted, `remove-trusted-cert <temp pem>` (one Touch ID prompt each), and only after that succeeds, `delete-certificate -Z <sha1>`. **Never delete a certificate before its trust is removed:** the spike showed the trust survives the delete with nothing left in Keychain Access to remove it by. A cancel stops at once and returns `Cancelled`. Every `security` call runs with `LC_ALL=C` and `LANG=C`, so the cancel message is the English one.
  - `pub fn trust_args(cert: &Path, keychain: &Path) -> Vec<OsString>` and `pub fn classify(status: Option<i32>, stderr: &str) -> Result<(), KeychainError>`: pure, unit-tested, used by `SecurityCli`.
  - `#[cfg(test)] pub struct FakeKeychain` with settable answers (`trust_result`, `trusted`, `leftovers`, `remove_result`) and a call log.

- [ ] **Step 1: Write the failing tests**

```rust
#[test]
fn state_table() {
    // now = 2027-01-01; c(days) = CertInfo with not_after = now + days
    // (None, _, _, false)                 -> Off { leftovers: false }
    // (None, _, _, true)                  -> Off { leftovers: true }
    // (Some(c(400)), readable=false, ..)  -> NotTrusted
    // (Some(c(400)), true, trusted=false) -> NotTrusted
    // (Some(c(-1)),  true, true)          -> NotTrusted   (expired)
    // (Some(c(31)),  true, true)          -> On { until }
    // (Some(c(30)),  true, true)          -> Expiring { until }
}
#[test]
fn due_notice_table() {
    // 40 days left, none sent -> None; 30 left -> Some(30); 30 left, {same cert, 30} -> None;
    // 7 left, {same cert, 30} -> Some(7); 7 left, {same cert, 7} -> None;
    // 5 left, none sent (app was closed) -> Some(7) only; 30 left, {other cert, 7} -> Some(30);
    // already expired -> None
}
#[test]
fn trust_args_limit_to_ssl();          // == ["add-trusted-cert","-r","trustRoot","-p","ssl","-s","127.0.0.1","-s","localhost","-k",<keychain>,<cert>]
#[test]
fn classify_tells_cancel_from_failure(); // (Some(1), "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.") and the same for SecTrustSettingsRemoveTrustSettings -> Cancelled; (Some(1), other text) -> Failed(text trimmed); (Some(0), _) -> Ok; (None, _) (killed) -> Failed
#[test]
fn old_settings_file_has_no_https_notice(); // in settings.rs: {"port":52080} -> https_notice == None
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp safari:: && cargo test -p ovnp-store`
Expected: compile errors.

- [ ] **Step 3: Implement**

`state` checks in this order: no cert → Off; unreadable, untrusted or `not_after <= now` → NotTrusted; `not_after - now <= 30 days` → Expiring; else On. `until` is `not_after.date()` (shown in the local `dd/mm/yyyy` format the app already uses). `due_notice` treats a record whose `not_after` differs from this certificate's as no record.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p ovnp safari:: && cargo test -p ovnp-store`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/src/safari app/src/main.rs crates/store
git commit -m "app: keychain trust and Safari support state rules"
```

---

### Task 5: The Safari support controller

Runs every keychain call on a helper thread (the password dialog blocks) and reports back through a channel with a repaint, like `app/src/dialogs.rs`.

**Files:**
- Create: `app/src/safari/controller.rs`
- Test: unit tests in that file

**Interfaces:**
- Consumes: Task 2's `https::*`, Task 3's `TlsSwitch`, Task 4's `Keychain`, `state`, `SafariState`.
- Produces, in `crate::safari`:
  - `pub enum SafariOutcome { TurnedOn, Renewed, TurnedOff, Cancelled, Failed(String) }`
  - `pub struct SafariSupport` with
    - `pub fn new(dir: PathBuf, keychain: Arc<dyn Keychain>, tls: TlsSwitch, ctx: egui::Context) -> Self`
    - `pub fn refresh(&mut self, now: OffsetDateTime)`: recomputes the state and, as the only place that does, sets the TLS switch: `Some(server_config)` for On and Expiring, `None` otherwise.
    - `pub fn state(&self) -> &SafariState`, `pub fn busy(&self) -> bool`, `pub fn cert_info(&self) -> Option<&CertInfo>`
    - `pub fn turn_on(&mut self)` (also used for "Turn on again…" and "Renew…"), `pub fn turn_off(&mut self)`, `pub fn remove_leftovers(&mut self)`; each returns at once and does nothing while `busy()`.
    - `pub fn poll(&mut self, now: OffsetDateTime) -> Option<SafariOutcome>`: picks up a finished job, refreshes, returns its outcome.
  - `#[cfg(test)] pub fn wait(&mut self, now) -> Option<SafariOutcome>`: blocks until the job ends.

`turn_on`: `generate` → `save_pending` → thread: `keychain.trust(pending)` → `Ok`: `promote_pending` (`Renewed` if a current pair existed, else `TurnedOn`); `Cancelled` / `Failed`: `delete_pending`. `turn_off`: set the switch to `None` and `https::delete` on the UI thread first, then thread: `keychain.remove_all(&[current cert PEM, read into memory before the files were deleted])`; `Cancelled` leaves `Off { leftovers: true }`. `remove_leftovers` calls `remove_all(&[])`.

- [ ] **Step 1: Write the failing tests** (all with `FakeKeychain`, a tempdir and a fresh `TlsSwitch`)

```rust
#[test] fn turn_on_trusts_and_serves();            // TurnedOn; state On; switch is Some; trust called with the pending path
#[test] fn cancelled_turn_on_keeps_nothing();      // Cancelled; state Off; no https-*.pem files left; switch None
#[test] fn cancelled_renew_keeps_old_certificate();// after a TurnedOn, renew with trust_result=Cancelled: cert file bytes unchanged, switch still Some, state unchanged
#[test] fn renew_replaces_files();                 // Renewed; cert_info().sha1_hex changed; no pending files
#[test] fn turn_off_stops_serving_before_keychain(); // switch None and files gone immediately after turn_off(), before wait()
#[test] fn cancelled_cleanup_offers_leftovers();   // remove_result=Cancelled, leftovers=true -> Off { leftovers: true }
#[test] fn untrusted_files_are_not_served();       // files present, trusted=false: refresh -> NotTrusted, switch None
#[test] fn busy_ignores_a_second_click();          // turn_on twice while the fake blocks: trust called once
```

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp safari::controller`
Expected: compile errors.

- [ ] **Step 3: Implement `controller.rs`**

- [ ] **Step 4: Run the tests**

Run: `cargo test -p ovnp safari::`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add app/src/safari
git commit -m "app: turn Safari support on, renew it and turn it off"
```

---

### Task 6: Wiring, Settings row, expiry notices

**Files:**
- Modify: `app/src/wiring.rs` (`Gateway` holds a `TlsSwitch` and calls `serve_with_tls` in `start`; `Runtime` gains `tls`, `notice`, `keychain`)
- Modify: `app/src/notify.rs` (plain notice)
- Modify: `app/src/app.rs`, `app/src/app/actions.rs` (own a `SafariSupport`, refresh on entering Settings, poll each frame, daily expiry check, toasts)
- Modify: `app/src/pages/settings.rs` (row, actions; drop the "left out: local HTTPS is M2" note in the header comment)
- Modify: `app/locales/en.yml`, `app/locales/vi.yml`
- Test: `app/src/app/tests.rs`, `app/src/wiring.rs` tests

**Interfaces:**
- Consumes: Tasks 3 to 5.
- Produces:
  - `notify.rs`: `pub type Notice = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;` (title, body) and `pub fn system_notice() -> Notice`.
  - `wiring.rs`: `Gateway::new(state, gw_rx, ui_tx, ctx, tls: TlsSwitch)`; `Runtime { pub tls: TlsSwitch, pub notice: Notice, pub keychain: Option<Arc<dyn Keychain>>, … }` (`Some(SecurityCli)` on macOS, `None` elsewhere; `Runtime::detached` and the test fixture use `FakeKeychain`).
  - `settings.rs`: `show(…, safari: Option<SafariRow>)` with `pub struct SafariRow<'a> { pub state: &'a SafariState, pub busy: bool }`; `SettingsAction::{SafariTurnOn, SafariTurnOff, SafariRemoveLeftovers}` (Renew and Turn on again send `SafariTurnOn`).
  - `OvnpApp::check_safari_expiry(&mut self, now: OffsetDateTime)`: refreshes, sends `due_notice` through `notice`, saves `Settings.https_notice`. Runs at start and when 24 h have passed since the last run, with `ctx.request_repaint_after(1 h)` so it runs while the window is hidden.

Locale keys (EN copy fixed by the spec where it gives one; VI is natural Vietnamese, not a word-for-word copy):

| key | en |
|---|---|
| `settings.safari` | Safari support |
| `settings.safari_help` | Lets websites in Safari reach OVNP over a local secure connection. |
| `settings.safari_password` | macOS asks for your password or Touch ID when you turn this on, renew it or turn it off. |
| `settings.safari_others` | Other browsers don't need this. |
| `settings.safari_reminder` | the spec's reminder, verbatim |
| `settings.safari_turn_on` / `_turn_off` / `_renew` / `_turn_on_again` / `_remove_leftovers` | Turn on… / Turn off / Renew… / Turn on again… / Remove from keychain… |
| `settings.safari_on` | On. Certificate valid until %{date}. |
| `settings.safari_expiring` | The certificate expires on %{date}. |
| `settings.safari_not_trusted` | macOS no longer trusts OVNP's certificate, or it has expired. Safari can't connect. |
| `settings.safari_leftovers` | Off. OVNP's old certificate is still in your keychain. |
| `settings.safari_waiting` | Waiting for macOS… |
| `notify.safari_renew_title` / `_body` | Safari support needs renewing / Open Settings to renew. |
| `toast.safari_failed` | Safari support could not be changed: %{error} |

- [ ] **Step 1: Write the failing tests**

```rust
// app/src/app/tests.rs (macOS-only ones gated with #[cfg(target_os = "macos")])
#[test] fn safari_row_shows_reminder_in_every_state();
    // for each SafariState the fixture can reach (Off, On, Expiring, NotTrusted, Off{leftovers}):
    // query_by_label(t!("settings.safari_reminder")).is_some(), in "en" and "vi"
#[test] fn safari_turn_on_from_settings();
    // click t!("settings.safari_turn_on"); run until poll returns; label t!("settings.safari_on", date = …) shown
#[test] fn safari_buttons_disabled_while_waiting();
#[test] fn expiry_check_notifies_once_per_threshold();
    // cert with 29 days left: check -> one notice; check again -> none; restart fixture from same dir -> none;
    // move clock to 6 days left -> one more notice
#[test] fn expiry_check_stops_https_after_expiry();
    // On, then check with now past not_after: switch None, row shows t!("settings.safari_not_trusted")
// app/src/wiring.rs
#[test] fn https_survives_pause_and_resume();
    // Runtime::with_gateway, set the switch to a generated config, pause, start: TLS GET /v1/status -> 200
```

Settings row hidden on non-macOS: `#[cfg(not(target_os = "macos"))] fn no_safari_row_elsewhere()`.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp`
Expected: compile errors or missing labels.

- [ ] **Step 3: Implement**

Row layout follows the spec's sketch: label column "Safari support", right column with the state line and one button, then the help lines with `note`, then the reminder with `note` in the warning color. Buttons are disabled while `busy()`. Outcomes: `Failed(e)` raises `toast.safari_failed`; `Cancelled` changes nothing visible beyond the state.

- [ ] **Step 4: Run the app tests and clippy**

Run: `cargo test -p ovnp && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS, no warnings.

- [ ] **Step 5: Commit**

```bash
git add app crates
git commit -m "app: Safari support row in Settings, with expiry reminders"
```

---

### Task 7: JS SDK second pass and Safari message

**Files:**
- Modify: `sdk/js/ovnp.js` (`connect`, `HELP`, `helpText`), `sdk/js/ovnp.d.ts`
- Test: `sdk/js/test/ovnp.test.js`

**Interfaces:**
- `connect({ …, location = globalThis.location })`: after every `http://127.0.0.1:<port>` fails and `location?.protocol === "https:"`, tries `https://127.0.0.1:<port>` on the same ports with the same limits; unreachable HTTPS bases join the refused-site probe list.
- `OvnpError` from `not_found` gains `safari: boolean`.
- `export function isSafari(navigator): boolean` (user agent has `Safari/` and none of `Chrome`, `Chromium`, `CriOS`, `FxiOS`, `Edg`, `OPR`, `Android`).
- `helpText`: `blocked` wins, then `not_found` with `safari` uses `not_found_safari`.
  - en: "Safari can't reach OVNP. Open this page in Chrome, Edge or Firefox to sign, or turn on Safari support in OVNP → Settings."
  - vi: "Safari không kết nối được tới OVNP. Hãy mở trang này bằng Chrome, Edge hoặc Firefox để ký, hoặc bật Hỗ trợ Safari trong OVNP → Cài đặt."
- `ovnp.d.ts`: `ConnectOptions.location?: { protocol: string }`, `OvnpError.safari?: boolean`, `isSafari`.

- [ ] **Step 1: Write the failing tests**

Extend `helper(port, routes, { scheme = "http" })` so the fake answers only that scheme.

```js
test("on an https page, connect tries https after http", async () => {
  const h = helper(52081, {}, { scheme: "https" });
  const ovnp = await connect({ fetch: h.fetch, navigator: {}, location: { protocol: "https:" } });
  assert.equal(ovnp.base, "https://127.0.0.1:52081");
  // first 10 calls are http 52080..52089, then https 52080, 52081
});
test("on an http page, connect never tries https", async () => { /* not_found; no https URL in calls */ });
test("when http answers, https is never tried", async () => { /* base is http; no https call */ });
test("not_found in Safari says to use another browser", async () => {
  // navigator.userAgent = Safari 18 macOS UA; e.safari === true;
  // helpText(e, "en") and helpText(e, "vi") equal the strings above
});
test("isSafari tells Safari from Chrome, Edge and Firefox", () => { /* table of real UAs */ });
```

- [ ] **Step 2: Run them to see them fail**

Run: `cd sdk/js && node --test test/ovnp.test.js`
Expected: the new tests FAIL.

- [ ] **Step 3: Implement in `ovnp.js` and `ovnp.d.ts`**

- [ ] **Step 4: Run all SDK tests**

Run: `cd sdk/js && node --test test/ovnp.test.js`
Expected: all PASS.

- [ ] **Step 5: Commit**

```bash
git add sdk/js
git commit -m "sdk: find OVNP over https in Safari, and say what to do when it can't"
```

---

### Task 8: Protocol spec and docs (EN + VI)

**Files:**
- Modify: `docs/protocol/ovnp-local-signing-protocol-v1.md` and `.vi.md` (§3.1 item 4, a new MAY paragraph in §3.1, §11 port squatting bullet, Appendix B)
- Modify: `README.md`, `README.VI.md` (milestone 2 line), `sdk/js/README.md`, `sdk/js/README.vi.md` (browser support line at about line 123)

- [ ] **Step 1: Edit the protocol spec**

§3.1: a helper MAY also accept TLS 1.2 or later on the same ports; clients SHOULD try plain HTTP first and MAY try HTTPS when HTTP is unreachable; Host, Origin, CORS and approval rules apply unchanged. Item 4: Safari needs the helper's optional HTTPS. §11: this HTTPS does not authenticate the helper, so the port-squatting gap stays; pairing is still planned. Appendix B: drop local HTTPS from the planned list, keep pairing. `/v1/status` unchanged.

- [ ] **Step 2: Edit the READMEs**

Safari works once Safari support is turned on in Settings, but Chrome, Edge or Firefox is recommended, because Vietnamese government sites talk to signing helpers over plain HTTP. Plain voice, VI as natural Vietnamese.

- [ ] **Step 3: Check links and twins**

Run: `python3 /private/tmp/claude-501/s/383073570140/scratchpad/linkcheck.py` (or `grep -n "appendix-b" docs/protocol/*.md` if the scratchpad was cleared)
Expected: no new broken anchors; every EN change has its VI twin.

- [ ] **Step 4: Commit**

```bash
git add docs/protocol README.md README.VI.md sdk/js/README.md sdk/js/README.vi.md
git commit -m "docs: optional local HTTPS for Safari"
```

---

### Task 9: Manual check on the user's Mac

- [ ] **Step 1: Build and hand over the checklist** (`cargo build -p ovnp`, run from the `.app` or `target/debug`)

The user, with the SoftHSM test token only:
1. Settings → Safari support → Turn on…, enter the Mac password. Row shows "On. Certificate valid until …" and the reminder.
2. Safari, `https://example.com`, Web Inspector console: `fetch("https://127.0.0.1:52080/v1/status")` answers; a `/v1/sign` through the SDK with the SoftHSM token is approved and returns a signature.
3. Turn off. The same fetch fails; Keychain Access no longer lists "OpenVNPKI local connection".
4. Chrome on the same page still connects over HTTP throughout.

- [ ] **Step 2: Record the result in the spec's "Spike results" section and commit**

```bash
git add docs/superpowers/specs/2026-12-09-safari-https-design.md
git commit -m "docs: Safari support manual check"
```
