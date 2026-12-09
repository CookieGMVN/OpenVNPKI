# Castle Change PIN Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Let OVNP change the user PIN of a Feitian Castle (MATBAO-CA ePass2003) token through its bundled OpenSC, while the token stays write-protected for everything else.

**Architecture:** OVNP's patched OpenSC `epass2003` driver already has a Castle switch (`mscp_mode`, turned on by the `ftcastle` emulator). In that mode the driver reads max tries from `3F00/2003/9F00`, refuses new PINs shorter than 8 before sending anything, and reports the model `ePass2003 Castle`. OVNP recognises that model on a token from its bundled module and lets Change PIN through its write-protect gate, with an 8–16 character rule.

**Tech Stack:** C (OpenSC 0.27.1 patch + cmocka), Rust (cryptoki, egui/egui_kittest), YAML locales.

**Spec:** `docs/superpowers/specs/2026-12-10-castle-change-pin-design.md`

## Global Constraints

- Castle model string, exact: `ePass2003 Castle`.
- New PIN length for Castle: 8 to 16 characters (bytes), inclusive.
- Castle max-tries file: `3F00/2003/9F00` (2 bytes; byte 0 = user max tries). Non-Castle cards keep `3F00/5015/9F00`.
- The token stays `SC_PKCS15_TOKEN_READONLY`; nothing else in the emulator's write protection changes.
- Every behaviour change in `card-epass2003.c` is behind `exdata->mscp_mode`; with it off the driver behaves exactly as OpenSC 0.27.1 plus the existing patch.
- A refused change must reach the token with nothing: the length check runs before the old-PIN EXTERNAL AUTHENTICATE.
- The real token is never used by tests. The only real-token step is the holder's own Change PIN, started by them.
- Docs change in English and Vietnamese together; Vietnamese says "công cụ AI", never "tác tử AI".
- `opensc-0.27.1-castle.patch` = its existing 22-line header + `git -C target/opensc-castle/src diff` (tracked files only).
- Commits: only after the user has said commits are fine for this branch.

## Review Focus

1. A non-Castle epass2003 token (mscp_mode off) must behave exactly as before: max tries from `3F00/5015/9F00`, no `GET_MODEL` answer, no length rule. Pinned in Task 1 Step 6 (diff review of every hunk for the `mscp_mode` guard) and Task 2 (`castle_pin_change` false for any other model).
2. A 7-character new PIN on Castle is refused before the token sees anything, so no try is used. Pinned in Task 1 (`test_new_pin_len_ok`) and Task 2 (`castle_new_pin_out_of_range_is_refused`).
3. A 17-character new PIN on Castle is refused. Same tests.
4. A token that reports `ePass2003 Castle` from a module other than OVNP's bundled one (a user's own OpenSC build) stays refused. Pinned in Task 2 (`castle_model_from_another_module_is_refused`).
5. Other write-protected tokens keep today's refusal, in the worker and on the Tokens page. Pinned by the existing tests `a_write_protected_token_is_refused_before_the_pin_is_sent` and `change_pin_is_off_on_a_write_protected_token`, which must still pass unchanged.

---

### Task 0: Commit the tokeninfo work this builds on

The branch carries uncommitted `tokeninfo` reading (adapter, tests, docs) from earlier today. It is reviewed work and goes in as its own commit before any change here.

- [ ] **Step 1: Run the adapter build and unit tests**

Run: `bash adapters/opensc-castle/build.sh`
Expected: `[  PASSED  ] 32 test(s).`

- [ ] **Step 2: Commit (after the user's OK)**

```bash
git add adapters/opensc-castle/README.md adapters/opensc-castle/README.vi.md \
  adapters/opensc-castle/src docs/research/feitian-castle-epass2003.md \
  docs/research/feitian-castle-epass2003.vi.md
git commit -m "opensc-castle: read the token's own label and PIN flags from tokeninfo"
```

`docs/superpowers/specs/2026-12-09-vendor-adapters-design.md` belongs to the vendor-adapters branch and stays uncommitted here.

---

### Task 1: Castle PIN change in the patched OpenSC

**Files:**
- Modify: `adapters/opensc-castle/src/libopensc/ftcastle-parse.h`, `ftcastle-parse.c`
- Modify: `target/opensc-castle/src/src/libopensc/card-epass2003.c` (then regenerate the patch)
- Modify: `adapters/opensc-castle/opensc-0.27.1-castle.patch` (regenerated)
- Modify: `adapters/opensc-castle/build.sh` (the "OVNP changed OpenSC in these ways" list)
- Test: `adapters/opensc-castle/src/tests/unittests/ftcastle.c`

**Interfaces:**
- Produces (C, `ftcastle-parse.h`):
  - `#define FTCASTLE_MODEL "ePass2003 Castle"`
  - `#define FTCASTLE_NEW_PIN_MIN 8`, `#define FTCASTLE_NEW_PIN_MAX 16`
  - `int ftcastle_new_pin_len_ok(size_t len);` → 1 when `8 <= len <= 16`, else 0.
- Produces (PKCS#11, for Task 2): `CK_TOKEN_INFO.model` = `ePass2003 Castle` (space-padded) for a bound Castle token.

- [ ] **Step 1: Write the failing test** `test_new_pin_len_ok` in `ftcastle.c`, registered in `main`:

```c
assert_false(ftcastle_new_pin_len_ok(0));
assert_false(ftcastle_new_pin_len_ok(7));
assert_true(ftcastle_new_pin_len_ok(8));
assert_true(ftcastle_new_pin_len_ok(16));
assert_false(ftcastle_new_pin_len_ok(17));
assert_string_equal(FTCASTLE_MODEL, "ePass2003 Castle");
```

- [ ] **Step 2: Run it to see it fail**

Run: `bash adapters/opensc-castle/build.sh`
Expected: build fails, `ftcastle_new_pin_len_ok` undeclared.

- [ ] **Step 3: Implement the helper and constants** in `ftcastle-parse.h` / `.c`, with a header comment saying the 8 comes from the CA's own software (its PIN dialog and token init accept 8–255) and the 16 from `internal_sanitize_pin_info()` in `card-epass2003.c`.

- [ ] **Step 4: Change `card-epass2003.c`** (in `target/opensc-castle/src/src/libopensc/`), each change behind `exdata->mscp_mode`. Add `#include "ftcastle-parse.h"`.
  - `get_external_key_maxtries`: take the `epass2003_exdata` from `card->drv_data`; in MSCP mode select `3F00/2003/9F00`, otherwise the existing `3F00/5015/9F00`. Comment: Castle keeps the max-tries file in its own DF; read `08 08` on a MATBAO-CA token, 2026-12-10.
  - `epass2003_pin_cmd`, `SC_PIN_CMD_CHANGE` branch: before `external_key_auth`, when in MSCP mode and `!ftcastle_new_pin_len_ok(data->pin2.len)`, return `SC_ERROR_INVALID_PIN_LENGTH` (PKCS#11: `CKR_PIN_LEN_RANGE`). Note the guard sits in the `CMD_CHANGE || CMD_UNBLOCK` branch: apply it only when `data->cmd == SC_PIN_CMD_CHANGE`.
  - `epass2003_card_ctl`: new case `SC_CARDCTL_GET_MODEL`: in MSCP mode set `*(char **)ptr = FTCASTLE_MODEL` and return `SC_SUCCESS`; otherwise `SC_ERROR_NOT_SUPPORTED` (today's answer).

- [ ] **Step 5: Regenerate the patch**

```bash
P=adapters/opensc-castle/opensc-0.27.1-castle.patch
{ head -22 "$P"; git -C target/opensc-castle/src diff; } > "$P.new" && mv "$P.new" "$P"
git -C target/opensc-castle/src checkout -- . && bash adapters/opensc-castle/build.sh
```
Expected: `applying opensc-0.27.1-castle.patch`, then `[  PASSED  ] 33 test(s).` Check the header's change list still describes the patch; add a line for the Castle PIN change. Add the same line to the `OVNP changed OpenSC in these ways` list in `build.sh`.

- [ ] **Step 6: Review the epass2003 hunks**

Run: `git diff adapters/opensc-castle/opensc-0.27.1-castle.patch`
Expected: every new hunk in `card-epass2003.c` is guarded by `mscp_mode`; the non-MSCP paths are byte-identical to before.

- [ ] **Step 7: Check the model with no PIN** (token plugged in; lists only)

Run: `target/opensc-castle/src/src/tools/pkcs11-tool --module target/opensc-castle/out/opensc-castle-pkcs11.so -L`
Expected: `model: ePass2003 Castle`, `token flags` include write protected; label `MATBAO-CA Token v1.0`.

- [ ] **Step 8: Commit**

```bash
git add adapters/opensc-castle
git commit -m "opensc-castle: change the user PIN on Castle tokens"
```

---

### Task 2: OVNP gate lets Castle tokens change their PIN

**Files:**
- Modify: `crates/core/src/types.rs` (`TokenInfo`)
- Modify: `crates/pkcs11/src/worker.rs` (`FreshToken`, `pin_change_allowed`, `Worker::change_pin`, token listing, tests)
- Modify: `crates/gateway/tests/api.rs:143`, `pdf.rs:57`, `xml.rs:56` (struct literals)

**Interfaces:**
- Consumes: model `ePass2003 Castle` (Task 1); `ModuleSource::Bundled` (`crates/pkcs11/src/discovery.rs`).
- Produces:
  - `pub const CASTLE_MODEL: &str = "ePass2003 Castle";` and `pub const CASTLE_PIN_LEN: (usize, usize) = (8, 16);` in `worker.rs`.
  - `pub fn castle_pin_change(model: &str, source: &ModuleSource) -> bool` — true only for `Bundled` and `model.trim() == CASTLE_MODEL`.
  - `FreshToken { …, pub castle: bool }`.
  - `TokenInfo { …, #[serde(default)] pub castle: bool }` — doc: "A Castle token served by OVNP's bundled OpenSC: write-protected, but its user PIN can be changed (8–16 characters)." `write_protected` keeps meaning `CKF_WRITE_PROTECTED`.

- [ ] **Step 1: Write the failing tests** in `pin_change_tests` (`fresh()` gets `castle: false`):
  - `castle_pin_change_needs_bundled_and_model`: `castle_pin_change("ePass2003 Castle", &Bundled)` true; with trailing spaces true; `("PKCS#15 emulated", &Bundled)` false; `("ePass2003 Castle", &System)` false; `(…, &Custom)` false.
  - `a_castle_token_may_change_its_pin`: `FreshToken { write_protected: true, castle: true, min_pin_len: 4, max_pin_len: 16, ..fresh() }` with `new_len` 8 → `Ok(())`.
  - `castle_new_pin_out_of_range_is_refused`: same token, `new_len` 7 and 17 → `Err(OvnpError::PinNotAccepted)`; 16 → `Ok`. (Castle limits win over the token's 4.)
  - `castle_model_from_another_module_is_refused`: `write_protected: true, castle: false` → `Err(OvnpError::Unsupported(_))`.

- [ ] **Step 2: Run them to see them fail**

Run: `cargo test -p ovnp-pkcs11 pin_change_tests`
Expected: compile errors for `castle` / `castle_pin_change`.

- [ ] **Step 3: Implement.** `pin_change_allowed`: refuse write-protected unless `fresh.castle`; when `fresh.castle`, use `CASTLE_PIN_LEN` as the limits instead of `min_pin_len`/`max_pin_len`. `Worker::change_pin`: `castle: castle_pin_change(fresh.model(), &module.info.source)`. Token listing: `castle: castle_pin_change(ti.model(), &m.info.source)`. Add `castle: false` to the three gateway test literals.

- [ ] **Step 4: Run the tests**

Run: `cargo test -p ovnp-pkcs11 && cargo test -p ovnp-gateway`
Expected: all pass, including the unchanged `a_write_protected_token_is_refused_before_the_pin_is_sent`.

- [ ] **Step 5: Commit**

```bash
git add crates
git commit -m "pkcs11: allow Change PIN on Castle tokens from the bundled OpenSC"
```

---

### Task 3: Tokens page and wording

**Files:**
- Modify: `app/src/pages/tokens.rs:388-400` and its tests
- Modify: `app/locales/en.yml:256`, `app/locales/vi.yml:256`

**Interfaces:**
- Consumes: `TokenInfo::castle` (Task 2).

- [ ] **Step 1: Write the failing test** `change_pin_is_on_for_a_castle_token` next to `change_pin_is_off_on_a_write_protected_token`: `TokenInfo { write_protected: true, castle: true, ..token(PinState::Ok) }` → the Change PIN button is enabled, and clicking it yields `Some(TokensAction::ChangePin { .. })`.

- [ ] **Step 2: Run it to see it fail**

Run: `cargo test -p ovnp change_pin_is_on_for_a_castle_token`
Expected: FAIL (button disabled).

- [ ] **Step 3: Implement.** A token may change its PIN when `!write_protected || castle`; the disabled hint picks `change_pin.unsupported` only when that is false. Reword `change_pin.not_accepted` to say the length may be the problem:
  - en: `"The token did not accept the new PIN. It may be too short or too long; try a different one."`
  - vi: `"Token không nhận PIN mới này. PIN có thể quá ngắn hoặc quá dài; hãy chọn PIN khác."`

- [ ] **Step 4: Run the app tests**

Run: `cargo test -p ovnp && cargo clippy --workspace --all-targets -- -D warnings`
Expected: all pass, including the unchanged `change_pin_is_off_on_a_write_protected_token` and `a_disabled_change_pin_says_why`; clippy clean.

- [ ] **Step 5: Commit**

```bash
git add app
git commit -m "app: offer Change PIN on Castle tokens"
```

---

### Task 4: Docs (EN + VI)

**Files:**
- Modify: `adapters/opensc-castle/README.md`, `README.vi.md`
- Modify: `docs/research/feitian-castle-epass2003.md`, `.vi.md`

- [ ] **Step 1: Adapter README.** Replace the "You can't change the PIN" paragraph: Change PIN works on Castle tokens through OVNP; the new PIN must be 8–16 characters (the CA's software wants at least 8, OpenSC handles at most 16); OpenSC checks the old PIN (one try if wrong), reads max tries from `3F00/2003/9F00` and writes the new PIN key the way the CA's driver does; the token stays write-protected for everything else; if something goes wrong, the CA can reset the PIN. Mention the model `ePass2003 Castle`. Update the patch table row to include the PIN change.
- [ ] **Step 2: Research doc.** In the file-layout tree, `2440` (40 bytes, READ/UPDATE `NONE`), `2460` (16 bytes, READ/UPDATE `NONE`) and `9F00` (2 bytes, READ `NONE`, UPDATE `CHV1`) are selectable: read with `opensc-explorer` on 2026-12-10, no PIN; the earlier "not selectable" was wrong. Add what the DLL does with the tokeninfo flags (rewrites them from the card's status word after every PIN check; its unlock sets TO_BE_CHANGED), and that its Change PIN matches OpenSC's command for command except the `9F00` location. Add "Change PIN, done" to "What OVNP does with this".
- [ ] **Step 3: Check the twins match** section for section, then commit.

```bash
git add adapters/opensc-castle/README*.md docs/research/feitian-castle-epass2003*.md
git commit -m "docs: Castle Change PIN, and what the token's files really hold"
```

---

### Task 5: Hand over for the real-token test

- [ ] **Step 1:** `scripts/make-dev-app.sh`, then `open target/debug/OpenVNPKI.app`.
- [ ] **Step 2:** Tell the holder what to check, without starting anything on the token: Tokens page shows `MATBAO-CA Token v1.0` with Change PIN enabled; they change the PIN themselves (new PIN 8–16 chars), then sign once in OVNP with the new PIN, then log in once with MATBAO's own software. If the CA's software refuses the new PIN, MATBAO resets it.
