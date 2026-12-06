# Milestone 1 notes (internal)

## Hidden-window spike (Task 8, step 4)

Question: can a sign request bring up the approval dialog while the window
is hidden, given that eframe may pause its update loop for hidden windows?

**Result: `ViewportCommand::Visible(false)` works. No fallback to
`Minimized(true)` is needed.**

Why it works (eframe 0.38): while the root window is invisible, eframe runs
no egui pass, but it still calls `App::logic` whenever
`Context::request_repaint` is called (it throttles invisible windows to one
pass per 100 ms at most). The app drains gateway events in `logic`, and on a
new Approval or Connect it sends `Visible(true)`, `Minimized(false)` and
`Focus`. The gateway forwarder calls `request_repaint` after every event, so
`logic` runs as soon as the request arrives.

What the app does on close: if the gateway is running, a close request is
cancelled (`CancelClose`) and the window is hidden (`Visible(false)`). If the
gateway failed to start, closing quits, because nothing could bring the
window back. Cmd+Q (the app menu's `terminate:`) still quits: winit handles
it through `applicationWillTerminate:`, not through a close request, and
eframe calls `App::on_exit` there, which forgets every remembered PIN.

### How it was verified (2026-12-07, macOS, debug build, unattended)

- SoftHSM fixture (`scripts/softhsm-fixture.sh`) and a throwaway config dir
  (`OVNP_CONFIG_DIR`, debug builds only) whose `settings.json` lists
  `/opt/homebrew/lib/softhsm/libsofthsm2.so` as a custom module.
- The debug screenshot hook ran with `OVNP_SHOT_HIDE=1` (sends
  `ViewportCommand::Close` after 10 frames, which goes through the real
  close-to-hide path) and `OVNP_SHOT_ON_PROMPT=1` (saves a frame once a
  prompt has been painted for 20 frames).
- A small Swift probe (`CGWindowListCopyWindowInfo`, layer 0, owner `ovnp`)
  reported the window's on-screen state.
- Sign run (`http://localhost:8000` pre-allowed in `sites.json`):
  - 3 s after start the probe reported `onscreen=0` (hidden).
  - `GET /v1/certificates` returned the SoftHSM certs; then
    `curl -s -XPOST http://127.0.0.1:52080/v1/sign -H 'Origin: http://localhost:8000' -H 'Host: 127.0.0.1:52080' -H 'content-type: application/json' -d …`
    was sent.
  - The probe saw the window on screen 145 ms after the request. The hook
    logged the first painted frame with the dialog 205 ms after the request.
    The saved frame shows the approval dialog for the SoftHSM certificate.
  - When the hook quit the app, the request's reply was dropped and curl got
    `{"error":"cancelled"}`.
- Connect run (fresh config, origin unknown): the window came on screen
  148 ms after `GET /v1/certificates`, the Connect prompt was painted after
  166 ms, and quitting answered curl with `origin_not_allowed` (a dropped
  Connect reply blocks the origin, as the gateway specifies).

### Still needs a human

- Typing a PIN into the real window and getting a signature that verifies
  (unattended runs cannot type into the window; the dialog logic is covered
  by kittest tests, the sign path by the gateway and SoftHSM tests).
- Clicking the red close button by hand, then Cmd+Q, to confirm the same
  behaviour as the scripted close and the code reading above.
- Screen lock, sleep and fast user switching clearing remembered PINs.
  The observer (`OVNPLockObserver` in `app/src/wiring.rs`) listens for
  `NSWorkspaceWillSleepNotification`, `NSWorkspaceScreensDidSleepNotification`
  and `NSWorkspaceSessionDidResignActiveNotification` on the workspace
  centre, and for `com.apple.screenIsLocked` on the distributed centre with
  `NSNotificationSuspensionBehaviorDeliverImmediately`, so the lock is
  delivered while OVNP is in the background. A unit test covers the
  callback for a posted workspace notification and for the lock selector,
  and removal on drop. The real lock was not exercised: an unattended run
  cannot lock the screen without locking the developer's session.
  Remembered PINs are only used by silent signing: the gateway reads a
  stored PIN (`SessionPolicy::pin_for`) only on the silent path, when a live
  grant exists for that origin and certificate; the dialog always asks for
  the PIN. Checked against `crates/gateway/src/routes.rs` in Task 9, which
  turned silent signing on. Clearing a PIN also ends its grants, so after a
  lock the next request from the site shows the dialog. The observer prints
  one stderr line per notification as well. Check by hand:
  1. Run `cargo run -p ovnp` from Terminal.
  2. Click another app (the browser), so OVNP is not the active app.
  3. Lock the screen (Ctrl+Cmd+Q), wait 5 s, unlock. Terminal must show
     `ovnp: com.apple.screenIsLocked: remembered PINs cleared`.
  4. Fast user switch (switch to another account from the menu bar, then
     back). Terminal must show
     `ovnp: NSWorkspaceSessionDidResignActiveNotification: remembered PINs cleared`.
  5. Sleep (Apple menu > Sleep, then wake). Terminal must show
     `ovnp: NSWorkspaceWillSleepNotification: remembered PINs cleared`.
  6. Sign with Remember PIN set to 5 minutes and "Don't ask again" ticked,
     sign once more from the same site (no dialog, a system notification
     "Signed without asking"), lock and unlock as in step 3, then sign again
     from the same site: the dialog must appear and ask for the PIN.
- A hidden window comes back from the tray menu (Open OpenVNPKI, or
  Review request… while a sign request waits) or when a site sends a
  request (Task 9). Closing the window quits only when there is no tray
  icon and the gateway is not listening.
