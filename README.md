<p align="center">
  <img src="app/assets/icon-256.png" width="104" alt="OpenVNPKI icon">
</p>

<h1 align="center">OpenVNPKI</h1>

<p align="center">
  Sign with your Vietnamese USB token from the websites you allow, through one open-source app.
</p>

<p align="center">
  <b>English</b> · <a href="README.VI.md">Tiếng Việt</a>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/code-MIT-3d6fb6" alt="Code license: MIT"></a>
  <a href="docs/protocol/LICENSE.md"><img src="https://img.shields.io/badge/protocol-CC%20BY%204.0-3d6fb6" alt="Protocol license: CC BY 4.0"></a>
  <img src="https://img.shields.io/badge/status-early%20development-b0413e" alt="Status: early development">
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-dark-en.png">
    <img src="docs/images/approval-light-en.png" width="760" alt="OVNP asking the user to approve a signature request from einvoice.example.vn">
  </picture>
</p>

OpenVNPKI (**OVNP** for short) is a desktop app for the USB signing tokens issued by Vietnamese CAs such as VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA and Nacencomm. Today each CA ships its own browser plugin. OVNP aims to be one app that works with all of them.

OVNP talks to the token through PKCS#11, the standard interface every token driver provides. It runs a small gateway on `127.0.0.1` that websites you allow can call. A website can list your certificates and ask for a signature, but **nothing is signed until you approve it in OVNP's own window and enter your PIN.**

> [!WARNING]
> OVNP is in early development. The first milestone works end to end, but it has not been audited, and it is only tested on macOS. Don't rely on it for legal signatures yet.

## How it works

```mermaid
sequenceDiagram
    participant W as Website you allowed
    participant O as OVNP (127.0.0.1:52080)
    participant U as You
    participant T as USB token
    W->>O: POST /v1/sign (digest, document name)
    O->>U: Approval dialog: which site, which document
    U->>O: Approve and enter PIN
    O->>T: Sign the digest (PKCS#11)
    T-->>O: Signature
    O-->>W: Signature and certificate
```

- **Sites must be allowed first.** An unknown site gets one prompt asking whether it may connect. Sites you block stay blocked.
- **Every signature is approved by you.** The dialog shows the site, the document and the certificate. The PIN is typed into OVNP, never into the website, and goes only to the token.
- **A remembered PIN is held in memory only, per token.** It is forgotten when you unplug the token, lock the screen, put the computer to sleep, or quit.
- **Signing without a dialog is off.** "Don't ask again for 10 minutes" stays disabled until notifications for every silent signature have been checked.
- **Every request is logged** on the Requests page: the site, the document and the result.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/images/tokens-dark-en.png">
    <img src="docs/images/tokens-light-en.png" width="760" alt="The Tokens page listing a test certificate with its tax code, issuer, serial, validity and PIN state">
  </picture>
</p>

## What works today

- Finds plugged-in tokens through its built-in OpenSC (which also reads MATBAO-CA's "Castle" tokens), through vendor drivers installed in known locations, or through any PKCS#11 library you add in Settings.
- Shows each certificate: holder, tax code (MST) or ID number, issuer, validity and PIN state. You can export it.
- Serves the [OVNP Local Signing Protocol](docs/protocol/ovnp-local-signing-protocol-v1.md) on `127.0.0.1:52080`: `GET /v1/status`, `GET /v1/certificates`, `POST /v1/sign` (RSA, or ECDSA P-256, over a SHA-256 digest), `POST /v1/sign/xml` and `POST /v1/sign/pdf`.
- Signs e-invoices in the Tax Department's XML format as the seller. The website sends the whole invoice; OVNP reads it, shows the invoice number, buyer and total in the approval dialog, warns when the seller's tax code is not the certificate's, and returns the invoice signed. This is new and has not yet been checked against a real Tax Department invoice.
- Signs PDF files as PAdES (B-B, or B-T with a timestamp from the Government CA's TSA), with an optional visible box. The website sends the whole file; OVNP reads it, shows the name, title, pages and a SHA-256 in the approval dialog, and returns it signed as an incremental update, so earlier signatures stay valid. It checks its own result before returning it. Encrypted, XFA and certified (DocMDP) files are refused.
- Runs from the menu bar, in Vietnamese or English, with light and dark themes. It can open when you log in; that is off until you turn it on.

## Tokens

| Token | How OVNP reaches it | Tested |
|---|---|---|
| Feitian ePass2003 from MATBAO-CA ("Castle" layout) | OVNP's built-in OpenSC, with its [Castle adapter](adapters/opensc-castle/) | Signing works on a real token |
| SoftHSM 2 (software test token) | its PKCS#11 library | Automated tests, including end-to-end signing |
| Tokens supported by OpenSC | OVNP's built-in OpenSC | Should work; not yet tested by us |
| Tokens with a CA's own driver (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, …) | the CA's PKCS#11 library, found automatically or added in Settings | Not yet tested |

Tried OVNP with a token that is not in this table? Please [report it](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose), whether it worked or not.

## Install

Signed releases go on the [Releases page](https://github.com/CookieGMVN/OpenVNPKI/releases): a notarized `.dmg` for Macs with Apple Silicon, and Windows once milestone 3 lands. They are signed by StickUpz LLC; see [Who makes OpenVNPKI](#who-makes-openvnpki) to check a download. Until the first release is out, build from source on macOS with Rust 1.88 or newer:

```sh
git clone https://github.com/CookieGMVN/OpenVNPKI.git
cd OpenVNPKI
scripts/make-dev-app.sh
open target/debug/OpenVNPKI.app
```

The script builds OVNP and its own OpenSC, and puts both in one app. Building OpenSC needs a few more tools; [adapters/opensc-castle](adapters/opensc-castle/README.md#build) lists them. `cargo run --release -p ovnp` also works, but without the built-in OpenSC: it uses the OpenSC installed on your Mac, if there is one, and cannot read Castle tokens.

OVNP appears in the menu bar. If your token is not listed, add its PKCS#11 library in **Settings → Drivers**.

## For website developers

A website calls OVNP with `fetch`. It finds OVNP's port, hashes the document in the browser, and sends only the digest:

```js
// base: the first of http://127.0.0.1:52080 … 52089 whose GET /v1/status answers
const res = await fetch(`${base}/v1/sign`, {
  method: "POST",
  headers: { "content-type": "application/json" },
  body: JSON.stringify({
    certId,                  // an id from GET /v1/certificates
    digestAlg: "SHA-256",
    digest,                  // base64 of the 32-byte SHA-256 digest
    document: { name: "To khai 01-GTGT.xml", kind: "xml", summary: "Tờ khai thuế GTGT tháng 11/2026" },
  }),
});
const { signature, certificate } = await res.json();
```

For e-invoices, send the invoice itself to `POST /v1/sign/xml` with `profile: "vn-einvoice"`. OVNP shows the user what the invoice says, not what the website says about it, and returns the signed XML. See [Section 6.4](docs/protocol/ovnp-local-signing-protocol-v1.md#64-post-v1signxml) of the specification.

- Specification: [docs/protocol/ovnp-local-signing-protocol-v1.md](docs/protocol/ovnp-local-signing-protocol-v1.md) ([Tiếng Việt](docs/protocol/ovnp-local-signing-protocol-v1.vi.md))
- OpenAPI 3.1: [docs/protocol/openapi.yaml](docs/protocol/openapi.yaml)
- The [JavaScript SDK](sdk/js/) wraps all of this in one file, including Chrome's Local Network Access prompt.
- A complete example client is in the specification's Appendix A, and a working test page is in [tools/testpage/](tools/testpage/).

## Roadmap

- **Milestone 2:** XML signing for e-invoices (done; to be checked against real invoices) and tax filings, PDF signing with timestamps from the Government CA's TSA (done; to be checked against the real TSA), a local HTTPS certificate (for Safari), a JS SDK, and Change PIN (done).
- **Milestone 3:** Windows and Linux, installers, code signing and auto-update.
- **Later:** adapters for the local protocols of existing CA plugins, so that sites built for those plugins work with OVNP unchanged.

## An invitation to CAs and signing-plugin vendors

Every Vietnamese CA and plugin vendor ships its own signing plugin with its own local API. A website that accepts tokens from five providers integrates five plugins. Users install several plugins that do the same job. Each plugin solves the same security problems (origin checks, PIN handling, user approval) in its own way.

We would like to agree on one open protocol instead. A website would integrate once and work with whichever compliant helper the user has, whether that is OVNP or a vendor's own.

We invite CAs, plugin vendors, and the developers of e-government, tax and e-invoice systems to review the draft and shape it with us:

- **Comment on the draft.** [Open an issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). Breaking changes are still possible while version 1 is a draft.
- **Implement it in your own helper.** The specification is published under [CC BY 4.0](docs/protocol/LICENSE.md), so you can adopt, adapt and translate it without asking, as long as you give attribution.
- **Tell us what your current protocol needs.** Until a common protocol exists, OVNP plans compatibility adapters for existing plugin protocols. If you describe yours, the adapter can match it exactly.

OVNP is an independent open-source project. It is not affiliated with or endorsed by any of the organizations named here.

## How this project is written

**This project is mainly written by AI, with human reviewers.** The code, tests and documents are mostly produced by an AI coding assistant. People direct and review the work, but it does not get the line-by-line scrutiny that fully hand-written security software usually gets.

Decide for yourself whether that fits your needs. You are free to use it, fork it, audit it, or not use it at all. If you rely on it for legal signatures, review the code and test it with your own tokens first.

## Contributing

Bug reports, token reports and protocol feedback are very welcome. Please use the [issue forms](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). For a security problem, don't open a public issue: see [SECURITY.md](SECURITY.md).

You may use AI tools for code and commits, but a person must open and handle every issue and pull request. Ones opened by a bot or an AI agent are closed automatically. See [CONTRIBUTING.md](CONTRIBUTING.md).

To build, test and run OVNP with a software test token, see [docs/development.md](docs/development.md). The design is in [docs/superpowers/specs/2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md).

## Who makes OpenVNPKI

OpenVNPKI is part of [Maby](https://maby.vn)'s open-source projects. Release builds are signed with certificates issued to **StickUpz LLC**. If a download says it is OpenVNPKI but is signed by anyone else, don't run it. To check:

- **macOS:** `codesign -dv --verbose=2 /Applications/OpenVNPKI.app` shows `Authority=Developer ID Application: StickUpz LLC (…)`, and `spctl -a -vv /Applications/OpenVNPKI.app` shows `source=Notarized Developer ID`.
- **Windows:** in the file's **Properties → Digital Signatures**, the signer is StickUpz LLC.

## License

- Code: [MIT](LICENSE).
- Protocol specification (`docs/protocol/`): [CC BY 4.0](docs/protocol/LICENSE.md).
- The OpenSC adapter in [`adapters/opensc-castle/`](adapters/opensc-castle/): LGPL-2.1-or-later, like OpenSC.

The app bundle includes OVNP's OpenSC build (LGPL-2.1-or-later), with OpenSSL (Apache-2.0) linked into it. Their licenses, and where to get the source, are in `OpenVNPKI.app/Contents/Resources/licenses/`. Vendor PKCS#11 drivers keep their own licenses. OVNP does not bundle proprietary vendor drivers.
