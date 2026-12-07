# Hardening Pass Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Close six holes from the milestone-1 reviews: gateway limits, file permissions, blocked-list cap, duplicate tokens, quick re-plug, and the oversized `app.rs`.

**Architecture:** Each item lives in one crate:
- `ovnp-store`: permissions and the blocked cap.
- `ovnp-gateway`: the serve loop, and forgetting the PIN on `TokenRemoved`.
- `ovnp-pkcs11`: dedupe and slot events.
- `app`: the split.

The logic that needs testing is pulled into pure functions, so it can be unit-tested without a token or a socket.

**Tech Stack:** Rust 2024, axum 0.8, hyper 1 / hyper-util, tokio, cryptoki 0.12, egui_kittest.

**Spec:** `docs/superpowers/specs/2026-12-07-hardening-design.md`

## Global Constraints

- Header read timeout **10 s**. At most **64** open connections. The approval wait inside `POST /v1/sign` is not limited.
- Config dir **0700**. `settings.json`, `sites.json`, the request log and the temp files **0600**. Unix only (`#[cfg(unix)]`). Existing files and dirs are tightened when written or opened.
- `Sites.blocked` holds at most **200** entries. When over the limit, drop the entry with the oldest `last_attempt`. Dropping never allows an origin.
- Token preference when serials collide: `ModuleSource::Custom` (rank 0), then other system modules (rank 1), then OpenSC (rank 2). A module is OpenSC when its file name starts with `opensc-pkcs11`.
- No change to protocol responses. No change in UI behaviour, apart from one entry per token.
- Every task ends green: `cargo test --workspace` and `cargo clippy --workspace --all-targets -- -D warnings`.
- Commits end with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.

## Review Focus

1. **A user who takes longer than the header timeout to approve still gets the signature.** The timeout covers headers only. Pinned in Task 3: `sign_waiting_longer_than_header_timeout_still_succeeds`.
2. **A token with an empty serial is never merged with another.** Pinned in Task 5: `dedupe_keeps_tokens_with_empty_serial`.
3. **OVNP's Castle adapter (`opensc-castle-pkcs11.so`) is not ranked as OpenSC.** Pinned in Task 5: `castle_adapter_is_not_ranked_as_opensc`.
4. **A driver that reports slot events endlessly cannot hang the poll.** Pinned in Task 6: `slot_event_drain_stops_at_cap`.
5. **A `sites.json` already holding more than 200 blocked entries is trimmed on load.** Pinned in Task 2: `open_trims_oversized_blocked_list`.

---

### Task 1: Owner-only config files

**Files:**
- Modify: `crates/store/src/lib.rs` (`atomic_write`, `Store::open`)
- Modify: `crates/store/src/log.rs` (`RequestLog::append` and the prune rewrite)
- Test: `crates/store/src/lib.rs` (tests module)

**Interfaces:**
- Produces: `pub(crate) fn secure_dir(dir: &Path) -> std::io::Result<()>`, which creates the dir if missing and sets it to 0700 on Unix (does nothing elsewhere). Also `pub(crate) fn owner_only(opts: &mut fs::OpenOptions) -> &mut fs::OpenOptions`, which applies `.mode(0o600)` on Unix.

- [ ] **Step 1: Write the failing tests** (all `#[cfg(unix)]`, using `std::os::unix::fs::PermissionsExt`, mode masked `& 0o777`):

```rust
#[test] fn new_store_dir_and_files_are_owner_only() {
    // fresh tempdir/sub: Store::open, save_settings(default), save_sites(default)
    // assert dir == 0o700, settings.json == 0o600, sites.json == 0o600
}
#[test] fn existing_loose_permissions_are_tightened() {
    // dir set to 0o755, sites.json written and set to 0o644, then Store::open + save_sites
    // assert dir == 0o700, sites.json == 0o600
}
#[test] fn request_log_file_is_owner_only() {
    // RequestLog::open(dir/requests.jsonl) then append one entry
    // assert file == 0o600; then chmod 0o644, append again, assert 0o600
}
```

- [ ] **Step 2: Run them and see them fail**

Run: `cargo test -p ovnp-store owner_only tightened`
Expected: FAIL. The modes are 0o755 and 0o644.

- [ ] **Step 3: Implement**
  - `atomic_write`: create the temp file through `owner_only`, so the rename keeps 0600. Call `secure_dir` in place of `create_dir_all`.
  - `Store::open`: call `secure_dir`.
  - `RequestLog::append` and the prune rewrite: open through `owner_only`. After opening, `set_permissions(0o600)`, so an existing loose file is tightened too.

- [ ] **Step 4: Run** `cargo test -p ovnp-store`. Expected: PASS.

- [ ] **Step 5: Commit** `fix(store): keep config dir and files owner-only`

---

### Task 2: Cap the blocked-sites list

**Files:**
- Modify: `crates/store/src/sites.rs` (`Sites::block`, new const and method)
- Modify: `crates/store/src/lib.rs` (`Store::open` trims on load)
- Test: `crates/store/src/sites.rs`, `crates/store/src/lib.rs`

**Interfaces:**
- Produces: `pub const MAX_BLOCKED: usize = 200;` and `pub fn trim_blocked(&mut self)`, which drops the oldest-`last_attempt` entries until `blocked.len() <= MAX_BLOCKED`.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn block_drops_oldest_beyond_cap() {
    // block 200 origins https://s{i}.example at t0 + i seconds, then one more at t0 + 1000 s
    assert_eq!(sites.blocked.len(), MAX_BLOCKED);
    assert!(!sites.blocked.iter().any(|b| b.origin == "https://s0.example"));
    assert!(sites.blocked.iter().any(|b| b.origin == "https://new.example"));
}
#[test] fn reblocking_existing_origin_does_not_evict() {
    // 200 entries, then block "https://s5.example" again: len 200, s0 still present
}
#[test] fn eviction_never_allows() {
    // after eviction, sites.allowed is unchanged
}
#[test] fn open_trims_oversized_blocked_list() {   // in lib.rs
    // write sites.json with 250 blocked entries; Store::open → sites().blocked.len() == 200,
    // and the 50 oldest are gone
}
```

- [ ] **Step 2: Run** `cargo test -p ovnp-store blocked`. Expected: FAIL. `MAX_BLOCKED` is not defined.

- [ ] **Step 3: Implement**
  - `block` pushes, then calls `trim_blocked`.
  - `Store::open` calls `trim_blocked` next to `ensure_builtins`. The existing "changed → write" check then saves the trimmed list.

- [ ] **Step 4: Run** `cargo test -p ovnp-store`. Expected: PASS.

- [ ] **Step 5: Commit** `fix(store): cap blocked sites at 200`

---

### Task 3: Gateway header timeout and connection cap

**Files:**
- Modify: `Cargo.toml` (workspace deps), `crates/gateway/Cargo.toml`
- Modify: `crates/gateway/src/server.rs` (`serve_until`; new `ServeLimits`, `serve_with_limits`)
- Modify: `crates/gateway/src/lib.rs` (re-export)
- Test: `crates/gateway/tests/api.rs`

**Interfaces:**
- Produces:

```rust
pub struct ServeLimits { pub header_read_timeout: Duration, pub max_connections: usize }
impl Default for ServeLimits // 10 s, 64
pub async fn serve_with_limits(state: GatewayState, first_port: u16,
    shutdown: oneshot::Receiver<()>, limits: ServeLimits)
    -> std::io::Result<(SocketAddr, JoinHandle<()>)>
```

  `serve` and `serve_with_shutdown` keep their signatures and use `ServeLimits::default()`.

- [ ] **Step 1: Add deps.** Workspace: `hyper = { version = "1", features = ["http1", "server"] }` and `hyper-util = { version = "0.1", features = ["tokio", "server", "http1", "server-graceful", "service"] }`. Use the versions already in `Cargo.lock`. The gateway crate uses both.

- [ ] **Step 2: Write the failing tests** (use the existing `raw_http` and `HANG`):

```rust
#[tokio::test] async fn slow_headers_are_dropped() {
    // serve_with_limits(.., ServeLimits { header_read_timeout: 200ms, max_connections: 64 })
    // connect, write "GET /v1/status HTTP/1.1\r\n" (no blank line), then read to end
    // within HANG: the read ends (0 bytes, or a response starting "HTTP/1.1 408")
}
#[tokio::test] async fn connections_beyond_cap_wait_for_a_free_slot() {
    // limits { header_read_timeout: 5s, max_connections: 2 }
    // open A and B idle; connect C and send a full GET /v1/status
    // no response within 300 ms; drop A; C gets "HTTP/1.1 200" within HANG
}
#[tokio::test] async fn sign_waiting_longer_than_header_timeout_still_succeeds() {
    // limits { header_read_timeout: 200ms, .. }; raw POST /v1/sign from ALLOWED with a valid body;
    // await h.next_approval(), sleep 600 ms, reply Approve with PIN; response is "HTTP/1.1 200"
}
```

  The existing `serve_with_shutdown_stops_accepting` and `serve_binds_loopback_and_falls_back` must keep passing unchanged.

- [ ] **Step 3: Run** `cargo test -p ovnp-gateway --test api headers cap header_timeout`. Expected: FAIL. `serve_with_limits` is not defined.

- [ ] **Step 4: Implement `serve_until` as an accept loop.**
  - Take a permit from `Arc<Semaphore>(max_connections)` before `accept()`. The permit moves into the connection task.
  - Serve each connection with `hyper::server::conn::http1::Builder::new().timer(TokioTimer::new()).header_read_timeout(limits.header_read_timeout)` and `TowerToHyperService` over the router. Watch the connection with `hyper_util::server::graceful::GracefulShutdown`.
  - On shutdown: stop accepting, drop the listener at once (the existing test checks connect is refused), then await `graceful.shutdown()`. The existing `stopping` watch still flips first, so in-flight requests end as `cancelled`.

- [ ] **Step 5: Run** `cargo test -p ovnp-gateway`. Expected: all PASS, including the new tests.

- [ ] **Step 6: Commit** `fix(gateway): header read timeout and connection cap`

---

### Task 4: Forget the PIN when a sign finds the token removed

**Files:**
- Modify: `crates/gateway/src/routes.rs` (the two `Err(e) => … outcome.fail(e)` arms in the sign flow, and `fresh_pin_state`'s `None` arm)
- Test: `crates/gateway/tests/api.rs`

**Interfaces:**
- Produces: `fn forget_if_removed(app: &App, serial: &str, e: &OvnpError)`, private to `routes.rs`. It calls `policy.forget_token(serial)` when `e` is `TokenRemoved`.

- [ ] **Step 1: Write the failing tests**

```rust
#[tokio::test] async fn token_removed_during_sign_forgets_remembered_pin() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::TokenRemoved)));
    remember(&h, "123456");
    // spawn sign, approve with ApproveWithRememberedPin { silent_10min: false }
    // status 409, error "token_removed"
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
}
#[tokio::test] async fn silent_token_removed_forgets_pin_and_grant() {
    // like silent_token_removed_returns_409, plus pin_for(SERIAL).is_none()
}
```

- [ ] **Step 2: Run** `cargo test -p ovnp-gateway --test api token_removed`. Expected: the new tests FAIL (the PIN is still remembered).

- [ ] **Step 3: Implement.** Call `forget_if_removed` before each `outcome.fail(e)` in the silent path and the dialog path. Call `forget_token` in `fresh_pin_state` when the token is gone.

- [ ] **Step 4: Run** `cargo test -p ovnp-gateway`. Expected: PASS.

- [ ] **Step 5: Commit** `fix(gateway): forget a token's PIN when signing finds it removed`

---

### Task 5: One entry per token

**Files:**
- Modify: `crates/pkcs11/src/worker.rs` (`Worker::scan` calls the dedupe; new pure functions)
- Test: `crates/pkcs11/src/worker.rs` (tests module)

**Interfaces:**
- Produces, both private to `worker.rs`:
  - `fn module_rank(info: &ModuleInfo) -> u8`: `Custom` → 0; `System` whose file name starts with `opensc-pkcs11` → 2; otherwise 1.
  - `fn dedupe_by_serial(tokens: Vec<TokenInfo>, rank: impl Fn(&Path) -> u8) -> Vec<TokenInfo>`. For each non-empty serial it keeps the token with the lowest rank; on a tie, the first. Tokens with an empty serial are always kept. The order of first appearance is preserved.

- [ ] **Step 1: Write the failing tests** (build `TokenInfo`s with the existing `fake_token()` helper, changing `serial` and `module`):

```rust
#[test] fn dedupe_prefers_custom_then_vendor_then_opensc() {
    // same serial "S1" from /x/opensc-pkcs11.so (2), /x/vendor.dylib (1), /x/mine.so (0)
    // → one token, module /x/mine.so
}
#[test] fn dedupe_keeps_distinct_serials_in_order() { /* S1, S2, S1 → [S1, S2] */ }
#[test] fn dedupe_keeps_tokens_with_empty_serial() { /* two "" tokens → both kept */ }
#[test] fn castle_adapter_is_not_ranked_as_opensc() {
    // ModuleInfo { path: "/x/opensc-castle-pkcs11.so", source: System } → 1; Custom → 0;
    // "/opt/homebrew/lib/opensc-pkcs11.so" System → 2
}
```

- [ ] **Step 2: Run** `cargo test -p ovnp-pkcs11 dedupe castle`. Expected: FAIL. The functions are not defined.

- [ ] **Step 3: Implement.** At the end of building `new` in `scan`, call `dedupe_by_serial(new, |p| rank of the Loaded module with that path)`. `find_cert` and `locate` then resolve to the kept module unchanged.

- [ ] **Step 4: Run** `cargo test -p ovnp-pkcs11`. Expected: PASS (the SoftHSM tests skip without the fixture).

- [ ] **Step 5: Commit** `fix(pkcs11): show a token seen through two drivers once`

---

### Task 6: Quick re-plug via slot events

**Files:**
- Modify: `crates/pkcs11/src/worker.rs` (`Worker::scan`; new pure functions)
- Test: `crates/pkcs11/src/worker.rs`

**Interfaces:**
- Produces, all private:
  - `const MAX_SLOT_EVENTS: usize = 16;`
  - `fn drain_slot_events(next: impl FnMut() -> Option<u64>, cap: usize) -> Vec<u64>` calls `next` until it returns `None`, or `cap` times.
  - `fn replugged(old: &[TokenInfo], events: &[(PathBuf, u64)]) -> Vec<String>` gives the serials of old tokens whose `(module, slot_id)` had an event.
  - `fn diff_events(old: &[TokenInfo], new: &[TokenInfo], replugged: &[String]) -> Vec<TokenEvent>` gives:
    - `Removed { serial }` for each old serial missing from `new`, **or** listed in `replugged` (no duplicates);
    - then `Changed` if any token in `new` is not in `old`, **or** `replugged` is non-empty.

- [ ] **Step 1: Write the failing tests**

```rust
#[test] fn slot_event_drain_stops_at_cap() { /* next always Some(1) → len == cap */ }
#[test] fn slot_event_drain_stops_at_none() { /* Some(1), Some(2), None → [1, 2] */ }
#[test] fn replug_on_same_slot_reports_removed_even_if_unchanged() {
    // old == new == [S1 on (/m.so, slot 3)], events [(/m.so, 3)]
    // diff_events(&old, &new, &replugged(&old, &events)) == [Removed{S1}, Changed]
}
#[test] fn event_on_other_slot_or_module_is_ignored() { /* (/m.so, 4) and (/n.so, 3) → [] */ }
#[test] fn diff_events_without_replug_matches_old_behaviour() {
    // S1 removed → [Removed S1]; S2 added → [Changed]; same → []
}
```

- [ ] **Step 2: Run** `cargo test -p ovnp-pkcs11 slot_event replug diff_events`. Expected: FAIL.

- [ ] **Step 3: Implement in `scan`.**
  - **Before reading slots:** for each module, `drain_slot_events(|| m.ctx.get_slot_event().ok().flatten().map(|s| s.id()), MAX_SLOT_EVENTS)`. A module without slot-event support returns `Err`, which drains nothing.
  - **Cert cache:** a token in `replugged` must not reuse cached certificates (treat it like a retry key).
  - **Events:** replace the inline diff with `diff_events`. Do not return early when `new == old` while `replugged` is non-empty.

- [ ] **Step 4: Run** `cargo test --workspace`. Expected: PASS.

- [ ] **Step 5: Commit** `fix(pkcs11): forget PINs on a re-plug faster than the poll`

---

### Task 7: Split `app.rs`

**Files:**
- Create: `app/src/app/actions.rs`, holding the `impl OvnpApp` block with the action handlers. That means every method from `apply_settings` through `settings_page_port` (current lines 244–640), plus `on_sites_action`.
- Create: `app/src/app/tests.rs`, holding the current `mod tests` body.
- Modify: `app/src/app.rs`. Add `mod actions;` and `#[cfg(test)] mod tests;`. It keeps the types, `new`, `tick`, the UI methods and the `eframe::App` impl.

**Interfaces:**
- Produces: no new API. Method names, visibility (`pub` stays `pub`, private methods become `pub(super)` only where `app.rs` calls them) and behaviour are unchanged.

- [ ] **Step 1: Record the baseline.** Run `cargo test -p ovnp 2>&1 | grep "test result"` and note the counts.
- [ ] **Step 2: Move the code.** Make no edits beyond `use` lines and visibility.
- [ ] **Step 3: Verify.** Run `cargo test -p ovnp` (same counts as Step 1) and `cargo clippy --workspace --all-targets -- -D warnings`. `wc -l app/src/app.rs` should be well under 1000.
- [ ] **Step 4: Update the backlog.** In `docs/superpowers/plans/m2-backlog.md`, remove the lines this plan resolved (no header timeout/connection limit, `Sites.blocked` without a cap, store umask, duplicate certificate ids, until-unplug PIN surviving a re-plug, `app.rs` about 1800 lines).
- [ ] **Step 5: Commit** `refactor(app): move action handlers and tests out of app.rs`
