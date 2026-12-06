# M2 backlog (carried over from milestone 1)

Internal working list, English only. These came out of the per-task and whole-branch reviews of milestone 1 and were deferred. The final review triaged some ledger items as won't fix; those are left out.

## Before re-enabling silent grants

- A person must confirm that a macOS notification appears for every silent signature, including when notifications are denied or Focus is on. Then set `SILENT_GRANTS_ENABLED` back to true in `app/src/approval.rs`.
- Another OS account on a shared machine can spoof Origin and use a silent grant. Fix with a peer-UID check on the loopback connection, or local HTTPS plus pairing.

## Gateway and protocol

- No header-read timeout or connection limit: `axum::serve` runs without a hyper timer.
- `Sites.blocked` grows without a cap on disk (a page can mint wildcard subdomains). Coalesced Blocked attempts don't save `last_attempt` until the next save.
- Connect-prompt flood: wildcard-subdomain iframes get one prompt and one window raise each. Rate-limit prompts and raises.
- A submitted dialog is closed by matching origin, document and certificate label. Carry the request id instead.
- Pausing during a token sign throws the signature away but logs Cancelled (fails safe; only the log entry is wrong).
- A dead UI channel blocks an origin permanently (only during teardown). `expect` on the log mutex inside `Drop`.

## Tokens

- Duplicate certificate ids when two modules expose the same token (OpenSC plus a vendor driver). Deduplicate by serial.
- An until-unplug PIN survives a re-plug that happens within one 2 s poll. Also forget the PIN on any `TokenRemoved` from a sign.
- No tests for subscribe or the scan diff (clearing the PIN on unplug depends on them). Poisoned-lock `expect` panics. The fixture hard-codes `/opt/homebrew` (Intel Macs).

## App

- Resume calls `block_on` on the UI thread (up to 3 s).
- Settings scans for drivers on every repaint. Cache the result until a rescan.
- Tray "Resume gateway" does nothing when no gateway exists. Disable it in that case.
- The input guard drops only keyboard events; a click already in flight can land on Connect "Allow".
- Changing Remember PIN to a shorter mode does not shorten PINs already held.
- egui undo history may hold copies of the PIN (accepted residual risk). Check whether AccessKit exposes the password field's value.
- `app.rs` is about 1800 lines. Move the action handlers into their own module.
- Cosmetics: table striping starts on row 1; the VI nav label "Trang web được phép" wraps; "thêm ngày 02/11/2…" is cut off in the Sites table.

## Store

- Store files use the default umask. Set the directory to 0700 and files to 0600 (matters on Linux).
- Origins loaded from disk are not normalized. Relative `.ovnp` fallback for the config dir. No guard against a torn last line in the log.

## Tests

- `settings_change_persists_and_applies` (app.rs) expects FiveMinutes, but the combo is disabled off macOS. It will fail on the first Linux/Windows run.
- Vacuous `assert!(!plist.exists())` in the start-at-login test. Add a raw-socket disconnect test for hyper handler cancellation.
- In e2e, an approver panic shows up only as a 60 s timeout.

## M3

- Lock, sleep and user-switch PIN clearing on Windows and Linux. Then allow Remember PIN there again.
- Linux tray needs GTK initialised. Start at login on Windows and Linux. Installers, with onboarding for start at login.
