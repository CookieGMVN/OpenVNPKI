# Castle Change PIN — design

**Status:** approved approach (A), design awaiting approval
**Date:** 2026-12-10

## Why

The token holder wants to change their MATBAO-CA Castle token's user PIN from
OVNP's Change PIN page. They accept the risk: MATBAO can reset the PIN if a
change goes wrong.

## What we know

- Static analysis of `matbaoca_csp11_v1.dll` shows the CA's Change PIN sends the
  same commands OpenSC's `epass2003` driver does: EXTERNAL AUTHENTICATE with the
  old key (3DES key = SHA-1(PIN) followed by the PIN length as a big-endian u32),
  then `80 E5 04 01` with `[(max<<4)|max][24-byte new key]`, where `max` comes
  from EF `9F00`.
- On the token (read-only probe, 2026-12-10): `3F00/2003/9F00` is a 2-byte
  transparent EF, READ `NONE`, contents `08 08` (user and SO max tries 8).
  OpenSC reads `3F00/5015/9F00`, which Castle tokens don't have; that is the
  only reason OpenSC's change fails today.
- OpenSC's `C_SetPIN` doesn't check `CKF_WRITE_PROTECTED`. OVNP does
  (`pin_change_allowed` in `crates/pkcs11/src/worker.rs`), on purpose.
- The CA's software accepts PINs of 8–255 characters; OpenSC's epass2003
  driver handles at most 16.

## Goals

- Change the user PIN of a Castle token from OVNP's Change PIN page.
- The new PIN works in OVNP and in the CA's own software.

## Non-goals

- SO PIN change, PIN unblock, token init.
- Updating the CA's PIN-state flags in `tokeninfo` after a change.

## Anti-goals

- The token must stay write-protected for objects: nothing may write
  certificates, keys or PKCS#15 structures to a Castle token.
- Nothing reaches the token when a check fails before the PIN change.
- No change to non-Castle epass2003 behaviour.

## Approaches

- **A (picked).** Keep `SC_PKCS15_TOKEN_READONLY`. OVNP allows Change PIN on a
  write-protected token only when OVNP's bundled module serves it and the token
  carries the Castle model marker, and then requires a new PIN of 8–16 chars.
- B. Drop READONLY: opens object writes through OpenSC (pkcs15init) onto a
  CA-laid-out token. Rejected.
- C. Drop OVNP's write-protect check for every token: reopens the unclear-result
  problem the check was added for. Rejected.

## Design

1. **OpenSC patch (`card-epass2003.c`).** When the Castle mode the emulator
   already switches on via `card_ctl` is set:
   - `get_external_key_maxtries` reads `3F00/2003/9F00` instead of
     `3F00/5015/9F00`.
   - `SC_PIN_CMD_CHANGE` refuses a new PIN shorter than 8 with
     `SC_ERROR_INVALID_PIN_LENGTH`, before any APDU (before the old-PIN check).
   - `SC_CARDCTL_GET_MODEL` returns `"ePass2003 Castle"`, so `CK_TOKEN_INFO.model`
     says so.
   Non-Castle epass2003 cards keep today's behaviour exactly.
2. **OVNP (`pin_change_allowed` and the Tokens page).** A write-protected token
   may change its PIN when its module is the bundled one and its model is
   `ePass2003 Castle`. For such tokens the new PIN must be 8–16 characters,
   whatever `ulMinPinLen` says. All other write-protected tokens are refused as
   today.
3. **Docs (EN + VI).** The adapter README and the research doc say Change PIN
   works on Castle, why, and the 8–16 rule.

## Testing

- cmocka/unit tests for the pure parts; Rust tests for the OVNP gate
  (Castle-bundled allowed, Castle with a 7- or 17-char PIN refused, other
  write-protected tokens refused, Castle model from a non-bundled module refused).
- SoftHSM can't model a Castle token; the real test is the holder's own Change
  PIN on their token, started by them, then a login and a signature with the new
  PIN, and a login in the CA's own software.

## Left to the builder

- Exact names of the Castle-mode flag and helpers in the patch.
- How OVNP reads "module is bundled" at the gate (it already tracks
  `ModuleSource::Bundled`).
