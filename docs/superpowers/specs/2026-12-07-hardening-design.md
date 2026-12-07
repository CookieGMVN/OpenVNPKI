# Hardening pass — Design

Internal working document, English only. Approved by the user on 2026-12-07.

## Intent

Close holes found in the milestone-1 reviews (`docs/superpowers/plans/m2-backlog.md`) before anyone else installs OVNP. None of this changes what a user sees, except that a token visible through two drivers is shown once.

## Goals

1. **Gateway limits.** A client that takes more than **10 s** to send its request headers is dropped. At most **64** connections are open at once; further connections wait in the OS accept queue until one closes. The approval wait inside `POST /v1/sign` is unaffected (the protocol tells clients to allow at least 5 minutes).
2. **File permissions (Unix).** The config directory is `0700`. `settings.json`, `sites.json`, the request log and their temporary files are `0600`. Existing directories and files are tightened when OVNP writes or opens them.
3. **Blocked-sites cap.** `Sites.blocked` holds at most **200** entries. When a new one would exceed that, the entry with the oldest `last_attempt` is dropped. A dropped origin becomes unknown, so it is still refused when "ask about unknown sites" is off, and can prompt once more when it is on.
4. **One entry per token.** When two modules expose a token with the same serial, only one is kept. Preference: a library the user added (`ModuleSource::Custom`), then other non-OpenSC modules (CA drivers), then OpenSC. Signing and export use the kept module.
5. **Quick re-plug forgets the PIN.**
   - Each poll asks every module for slot events (`get_slot_event`, non-blocking) until it reports none. An event on a slot whose token is in the snapshot counts as a removal of that token's serial, even if the token is back by the time of the scan. Modules that do not support slot events (SoftHSM) fall back to today's serial diff.
   - A sign that fails with `TokenRemoved` also forgets that token's remembered PIN.
6. **Split `app/src/app.rs`.** Move the action handlers into their own module. No change in behaviour; all existing tests pass unchanged.

## Non-goals

- Other backlog items (prompt-flood rate limiting, request ids for dialog close, store normalization, lock poisoning). They stay in the backlog.
- Windows ACLs. Permissions apply on Unix only; Windows keeps the per-user default of the profile directory.

## Anti-goals

- No limit that could cut off a user who is still reading the approval dialog or looking for the token.
- No change to what the protocol returns to websites.
- Removing a blocked entry must never make an origin allowed.

## Approaches

- **Gateway limits:** (a) keep `axum::serve` and add tower layers. Tower has no header-read timeout, because headers are read before any layer runs, so this does not fix the problem. (b) Own accept loop with `hyper-util`'s connection builder, `header_read_timeout` and a timer, and a semaphore for the connection cap. **Chosen: (b).**
- **Re-plug:** (a) poll faster. This only narrows the window. (b) Slot events where the driver supports them, plus forgetting on `TokenRemoved`. **Chosen: (b).**
- **Dedupe:** (a) dedupe certificates by `CertId` in the UI only. Signing could still pick the less preferred module. (b) Dedupe tokens in the worker's scan, by serial, with the preference order above. **Chosen: (b).**

## Left to the builder

- The exact module layout of the `app.rs` split.
- Whether the connection cap waits on the semaphore before or after `accept`. Before is fine.
- The test technique for header timeouts: a raw TCP client that sends a partial request.
