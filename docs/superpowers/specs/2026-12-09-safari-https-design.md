# Safari support over local HTTPS (M2) — Design

Internal working document, English only. 2026-12-09.

## Why

Safari won't let an HTTPS page call `http://127.0.0.1`, so websites in Safari can't reach OVNP at all today. Chrome, Edge and Firefox treat `http://127.0.0.1` as trustworthy and work fine. The goal is to let Safari users sign, as an optional extra step.

We still recommend Chrome, Edge or Firefox for signing. Most Vietnamese government sites talk to signing helpers over plain HTTP, so plain HTTP stays the main way OVNP connects. HTTPS is an add-on that only Safari users need and only they ever see.

## Goals

- A user who signs in Safari can turn on "Safari support" in OVNP's Settings, type their Mac password once, and from then on HTTPS pages in Safari can reach OVNP.
- Nothing changes for anyone who doesn't turn it on: no prompt, no certificate, no new behaviour.
- Websites using the JS SDK find OVNP in Safari without changing their code. When Safari can't reach OVNP, the SDK's message says to use another browser or to turn on Safari support.

## Non-goals

- HTTPS as the default, or for other browsers.
- Closing the port-squatting and spoofed-Origin gaps in the spec's security section. Those need HTTPS to be required, and it isn't.
- Pairing for desktop programs.
- Windows and Linux (milestone 3). The Settings item is macOS-only.
- Offering Safari support during first setup. The user decided: Settings only.

## Anti-goals

These would make it a failure even if Safari worked:

- Anything a leaked key could use to impersonate a website other than OVNP. That's why there's no local certificate authority (see Approaches).
- A password prompt, keychain change or certificate for users who never turn it on.
- Breaking or slowing plain-HTTP clients, including existing integrations that don't use the SDK.

## Approaches

1. **One self-signed certificate, trusted only for 127.0.0.1 and localhost. (Chosen by the user.)** OVNP generates a certificate and key, and asks macOS to trust that certificate for TLS server use. If the key leaked, the worst anyone could do is pretend to be OVNP. The cost is a password prompt each time the certificate is renewed, which is roughly every two years, because macOS caps TLS certificates at 825 days.
2. **A local CA that issues certificates in the background** (what mkcert does, and what the original design doc said). The password prompt happens once and renewals are silent. But the CA key has to stay on disk to sign renewals. We couldn't confirm that macOS enforces name constraints on a CA the user installs, so a leaked CA key might let someone impersonate any website to that user. That's too much risk for a signing tool. Rejected.
3. **A publicly trusted certificate for a domain that resolves to 127.0.0.1.** The private key would ship inside the app, and public CAs revoke certificates whose keys are public. Rejected.

## Design

### The certificate

- ECDSA P-256 key, SHA-256 signature, generated with `rcgen` (already a dependency).
- Self-signed, with Basic Constraints `CA:FALSE`, so even a trusted copy can't sign other certificates.
- Subject Alternative Names: `IP:127.0.0.1` and `DNS:localhost`, and nothing else. Extended Key Usage `serverAuth`. Key Usage `digitalSignature`.
- Subject CN `OpenVNPKI local connection`, so users recognise it in Keychain Access.
- Valid for 820 days, starting one day in the past to absorb clock skew. That's under Apple's 825-day cap.
- Stored in the config directory (`store::default_config_dir()`), as `https-cert.pem` and `https-key.pem`. They're owner-only, like OVNP's other files, and written through the store crate's existing atomic, owner-only helpers. Malware running as the same user can already read OVNP's files and is out of scope, as in the rest of the design.

### Trusting it

- On "Turn on…", OVNP generates the certificate and key, then adds a **user-domain** trust setting for the certificate. The trust is limited to the SSL policy, and, if macOS accepts it, further limited to the host names `127.0.0.1` and `localhost`. macOS shows its own password dialog for the change; OVNP never sees the password.
- The trust is added with `/usr/bin/security add-trusted-cert -r trustRoot -p ssl [-s <host>] -k <login keychain> <cert>`, or the equivalent Security.framework call (`SecTrustSettingsSetTrustSettings`). That's the builder's call; whichever is used, the result must be checked afterwards (below).
- The host-name restriction is defense in depth. The certificate's SANs and `CA:FALSE` already limit it to 127.0.0.1 and localhost. If the spike (below) shows macOS can't restrict trust to both names, trust it for the SSL policy without a host name rather than for only one of them.
- If the user cancels the password dialog, nothing is kept. The key and certificate files are deleted and the setting stays off.

**Spike first.** Before building the rest, check on a real Mac:

- whether Safari, on an HTTPS page, can `fetch` `https://127.0.0.1:<port>/v1/status` and `https://localhost:<port>/v1/status` with each form of trust setting;
- whether a self-signed `CA:FALSE` certificate is accepted as its own trust anchor;
- whether a second user-domain trust change from the same app needs the password again;
- whether deleting the certificate from the keychain needs the password, and what happens to its trust setting.

Record the results in this document before going on.

For the HTTPS page, use any public HTTPS site (for example `https://example.com`) and run `fetch` from Safari's Web Inspector console. That's a real remote HTTPS origin calling loopback, and it needs no hosting. The spike can use a throwaway server on a test port, not the gateway.

If the spike fails:

- **`CA:FALSE` isn't accepted as its own anchor:** use a single-use CA instead. Generate a CA restricted to these two names, use it to sign the server certificate, and delete the CA's private key straight away. Only the CA certificate is trusted. A leaked server key can still only impersonate OVNP, and there's no CA key left to leak, so the anti-goals still hold. Never make the served certificate itself `CA:TRUE`: its key would then be able to sign other certificates.
- **Safari still refuses the loopback HTTPS fetch with trust in place:** stop, record what was tried, and take it back to the user before building anything else.

### Spike results (2026-12-09, macOS 27.2, Safari, run by the user)

- A self-signed `CA:FALSE` certificate with the fields above is accepted as its own trust anchor. The single-use CA fallback isn't needed.
- `security add-trusted-cert -r trustRoot -p ssl -s 127.0.0.1 -s localhost -k ~/Library/Keychains/login.keychain-db cert.pem` works. It asks for Touch ID or the password and stores two user-domain trust settings, both SSL policy, one per host name. It also adds the certificate to the login keychain.
- With that trust in place, Safari on `https://example.com` can `fetch` both `https://127.0.0.1:52099/v1/status` and `https://localhost:52099/v1/status`.
- `security verify-cert -c cert.pem -p ssl -s <host> -L -q` reads the trust back without a prompt: exit 0 when trusted for that host, 1 when not (also 1 for the same certificate checked as `example.com`).
- Every trust change asks again: a second `add-trusted-cert` for another certificate, and each `remove-trusted-cert`.
- Cancelling the dialog: exit 1, with `SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.` on stderr when adding, and `SecTrustSettingsRemoveTrustSettings: …` with the same text when removing.
- `security delete-certificate -Z <sha1>` doesn't ask for anything, and it **leaves the trust in place**. Afterwards `dump-trust-settings` lists nothing, but `verify-cert` still passes and Safari still connects. Hence the rule above: remove trust first, then delete.

### Serving HTTPS on the same ports

- The gateway keeps listening on `127.0.0.1`, ports 52080 to 52089, as now.
- When Safari support is on, each accepted connection is peeked at, not read. A first byte of `0x16` (a TLS handshake record) goes to a TLS acceptor (`tokio-rustls`, which is already in `Cargo.lock` through reqwest); anything else goes to the existing HTTP/1.1 path. When it's off, connections aren't peeked and nothing changes.
- The peek happens inside the existing header-read timeout and connection cap (`ServeLimits`), so a client that connects and sends nothing still times out and still uses a slot.
- TLS 1.2 and 1.3, rustls defaults, no client certificates, ALPN `http/1.1` only.
- After TLS, requests go through exactly the same router as plain HTTP: the Host check (127.0.0.1 or localhost with the bound port), the Origin and CORS rules, the approvals. HTTPS changes how bytes arrive, not who may do what.
- Turning Safari support on or off takes effect for new connections without restarting the gateway. The TLS config sits behind something swappable, such as an `ArcSwap` or a `RwLock<Option<Arc<ServerConfig>>>`. It must survive the gateway being paused and resumed (`app/src/wiring.rs`).
- The peek and the TLS handshake need their own timeout. Hyper's header-read timeout only starts once `serve_connection` begins, so without one a client could hold a slot by stopping halfway through a handshake. Use the same 10 s budget as the header read.
- `rcgen` becomes a runtime dependency (it's dev-only today), and `tokio-rustls` is added. Both use the `ring` backend the workspace already uses. Writing the files needs `store::atomic_write`, or a small public wrapper around it, since it's `pub(crate)` today.

### Settings

There's a new row in the Gateway section, shown on macOS only:

```
Safari support                                          [ Turn on… ]
  Lets websites in Safari reach OVNP over a local secure connection.
  macOS asks for your password or Touch ID when you turn this on,
  renew it or turn it off. Other browsers don't need this.

  Safari support is not recommended and not compatible with Vietnamese
  government websites. Consider using Chrome or another browser for the
  best experience.
```

The last paragraph is a reminder the user asked for. It's always shown, in every state below, including while Safari support is on. In Vietnamese: "Không khuyến khích dùng Safari, và Safari không tương thích với các trang web của cơ quan nhà nước Việt Nam. Bạn nên dùng Chrome hoặc trình duyệt khác để có trải nghiệm tốt nhất."

The row shows one of these states:

- **Off:** as above.
- **On:** "On. Certificate valid until 03/03/2029." with a **Turn off** button.
- **Expiring:** within 30 days of expiry, "Renew…" replaces the date line. Renewing generates a new certificate and key, trusts the new one (one password prompt), and deletes the old key and certificate files. The old certificate's trust setting may be left in the keychain if removing it would cost a second password prompt. Once its key is deleted, nobody can use it, and it expires on its own. Turn off cleans up any such leftovers.
- **Not trusted:** the files exist, but the trust is gone (for example, the user removed it in Keychain Access) or the certificate has expired. The row says so and offers "Turn on again…". HTTPS is not served in this state.

**Turn off** stops serving HTTPS and deletes both files first (the certificate is kept in memory, and is in the keychain anyway, for the next step), so the feature is off even if the rest is cancelled. It then removes OVNP's certificates and their trust settings from the keychain, including leftovers from renewals, using as few password prompts as macOS allows. A certificate's trust is always removed before the certificate is deleted from the keychain, never the other way round: the spike showed that deleting it leaves the trust behind, with nothing in Keychain Access to remove it by. If the user cancels the keychain cleanup, HTTPS is still off and the key is still gone. The row then offers "Remove from keychain…" so they can finish the cleanup later.

The help text matches what the spike found: turning on, renewing and turning off each ask for the password or Touch ID.

The state is worked out from the files and the trust setting when the app starts and when Settings opens. It's not stored as a separate flag that could drift.

As expiry approaches, OVNP sends one macOS notification at 30 days and one at 7 days ("Safari support needs renewing. Open Settings to renew."). It never renews by itself, because renewing needs the password. Which notices have been sent is saved with the settings, so a restart doesn't repeat them. The tray app checks expiry at start and then about once a day.

All strings go into `app/locales/en.yml` and `vi.yml`.

### The JS SDK

- `connect()` tries `http://127.0.0.1:<port>` first, as now. If no port answers and the page is HTTPS, it tries `https://127.0.0.1:<port>` on the same ports before giving up. Chrome, Edge and Firefox never reach the second pass when OVNP is running, so they behave exactly as today.
- The returned client uses whichever base answered.
- `not_found` gets a Safari-specific `helpText`, in English and Vietnamese, when the browser is Safari. It recommends another browser first, then Safari support:
  > Safari can't reach OVNP. Open this page in Chrome, Edge or Firefox to sign, or turn on Safari support in OVNP → Settings.
- How Safari is detected (user agent, or a feature check) is the builder's call. A wrong guess only changes the wording of a message.

### The protocol spec (EN + VI)

- Section 3.1 now says a helper MAY also serve HTTPS (TLS 1.2+) on the same ports. Clients SHOULD try plain HTTP first and MAY try HTTPS when HTTP is unreachable. Everything else (Host, Origin, CORS, approvals) applies the same way over HTTPS.
- Section 3.1 item 4 and Appendix B are updated, since local HTTPS is no longer only planned.
- The security section notes that this optional HTTPS does not authenticate the helper to the client, so the port-squatting gap remains.
- `/v1/status` doesn't change.

### Docs

The Safari lines in the README, `sdk/js/README.md`, the design doc and the Vietnamese twins change to: Safari works once Safari support is on in Settings, but another browser is recommended.

## Testing

- **Unit:**
  - The certificate's fields: SANs, `CA:FALSE`, EKU, validity of 825 days or less, P-256.
  - The state logic: off, on, expiring, not trusted.
  - The SDK's second pass and Safari message, with a fake `fetch`.
- **Gateway:** in the same test, a rustls client that trusts the generated certificate and a plain HTTP client both talk to one port. Also check that:
  - Host and Origin checks apply over TLS;
  - a silent connection still times out;
  - switching TLS off makes TLS handshakes fail while HTTP keeps working.
- **Not automated:** the trust step, since it opens a password dialog. The user checks it by hand on their Mac:
  1. Turn Safari support on.
  2. On `https://example.com` in Safari, use the Web Inspector console to call `/v1/status`, then a `/v1/sign` with the SoftHSM test token, never the real Castle token.
  3. Turn it off, and confirm Safari can't connect any more and Keychain Access no longer shows the certificate.

## Left to the builder

- `security` CLI or Security.framework for the trust change, and how to read the trust state back.
- The swappable TLS config type.
- How the SDK detects Safari.
- Whether the "Not trusted" state is re-checked on a timer or only on app start and when Settings opens. Opening Settings is enough.
- Exact wording of the strings, in the README's plain voice, with the Vietnamese written as natural Vietnamese.
