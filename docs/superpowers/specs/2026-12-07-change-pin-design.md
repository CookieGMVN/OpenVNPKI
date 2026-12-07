# Change PIN design

Status: builder's design, 2026-12-07. The user asked for the pending milestone 2 work to go ahead without questions, so the calls below are the builder's.

## Why

The Tokens page has shown a disabled "Change PIN…" button since milestone 1; the design doc moved the feature to milestone 2. Users get a token with a PIN chosen by the CA or reseller and are told to change it. Today they need the CA's own tool for that.

## Goals

- Change the user PIN of a plugged-in token from the Tokens page.
- Never burn a try that cannot succeed, never touch a locked token, and say clearly how many tries are left.
- After a change, OVNP holds nothing that still matches the old PIN.

## Non-goals

- Unblocking a locked PIN with the SO PIN / PUK (needs the CA; a wrong SO PIN can destroy the token).
- PIN pads (protected authentication path).
- Any HTTP API for it. Websites can never change a PIN.

## Anti-goals

- A PIN change the user did not start. Only the button starts it.
- Guessing: OVNP never retries a PIN by itself.

## Approaches

1. **`C_SetPIN` in a public R/W session, without logging in (chosen).** PKCS#11 changes the user PIN when no one is logged in. One call checks the old PIN and sets the new one, so a wrong old PIN costs exactly one try, as a login would.
2. Log in with the old PIN, then `C_SetPIN`. Two PIN checks for one change, and some drivers refuse `C_SetPIN` in a logged-in session.
3. Shell out to the CA's tool. Not available for most tokens, and not ours to drive.

## The design

- **Token worker:** `TokenHandle::change_pin(serial, old, new) -> Result<(), OvnpError>`. Like sign: find the token by serial, re-read its flags, refuse when the user PIN is not initialized or locked, or the token is write-protected (`CKF_WRITE_PROTECTED`, as the Castle adapter reports; no call to the token), open a R/W session, `C_SetPIN`, close. Failures before `C_SetPIN` (reading the token, opening the session) are reported as failures, not as unclear. A wrong PIN or lock refreshes the snapshot so the page shows the new state at once. New errors: `OvnpError::PinNotAccepted` for `CKR_PIN_LEN_RANGE` / `CKR_PIN_INVALID`; `CKR_FUNCTION_NOT_SUPPORTED` becomes `Unsupported`. PINs are `Zeroizing` and never logged.
- **Dialog** (`app/src/pages/change_pin.rs`, a modal like Add site): the certificate holder and token, the PIN state when it is not OK, three password fields (current, new, new again), Cancel and Change. Checked before anything is sent: all filled, the two new ones match, the new one differs from the current one, printable ASCII without spaces (an accented letter can be different bytes on another machine), and 4 to 64 characters; the worker also checks the token's own minimum and maximum length. If the outcome is unclear (no answer, unplugged or an unexpected error during the change), the dialog says so, shows the details (the driver's answer or a timeout), and offers only OK, so the old PIN is not sent again. On a write-protected token the Tokens page disables Change PIN and says to use the CA's tool. Enter submits only while the PIN state is OK, as in the approval dialog. While the worker runs: "Changing…", fields disabled. Wrong current PIN: the message, the fresh PIN state, fields kept except the current PIN. Success: a short "PIN changed" line and the dialog closes on OK.
- **App:** the button is enabled unless the PIN is locked or the token is write-protected (the tooltip says which). Refusing on `CKF_WRITE_PROTECTED` is a builder's call: OpenSC does not block `C_SetPIN` on such tokens, and some of its other emulators set the flag yet can change the PIN, but the refusal sends nothing and points to the CA's tool, while sending a change the token cannot complete costs a PIN check. The call runs on a thread; the result comes back over a channel. Once the token has answered, OVNP forgets the token's remembered PIN and its silent grants. That includes failures, because the token may already have taken the new PIN; a remembered old PIN would then cost a try. (Builder's call while building; the first draft said "on success".)
- **Tests:** worker logic against SoftHSM in its own test binary with its own throwaway token (the shared fixture token must keep its PIN for the tests running beside it); dialog behaviour with egui_kittest.

## Left to the builder

Wording, layout details, internal structure.
