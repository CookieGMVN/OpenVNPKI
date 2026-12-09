# OpenVNPKI

[Tiếng Việt](README.VI.md)

OpenVNPKI (OVNP for short) is a desktop app that lets websites ask your Vietnamese USB signing token for a signature, and lets you decide whether they get one.

If you've filed taxes or issued e-invoices in Vietnam, you've probably installed your CA's signing plugin. Then another one when you changed CAs, and maybe a third because some portal only worked with that one. OVNP is meant to replace all of them with one open-source app. It talks to the token over PKCS#11, the standard interface that every token driver ships, so it should work with tokens from VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, Nacencomm and the rest. So far we've only tested a few of them; the [token list](#tokens) says which.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/approval-dark-en.png">
  <img src="docs/images/approval-light-en.png" width="760" alt="OVNP asking the user to approve a signature request from einvoice.example.vn">
</picture>

> [!WARNING]
> OVNP is early. It works end to end on macOS, but nobody has audited it and it hasn't been tested on Windows or Linux. Please don't use it for signatures that matter legally yet.

## How it works

OVNP sits in the menu bar and runs a small HTTP server on `127.0.0.1:52080`. A website you've allowed can ask it for the certificates on your token and for signatures. When a signature request comes in, OVNP opens its own window showing which site is asking, what the document is and which certificate will sign it. You type your PIN there, never on the website, and only then does the token sign.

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

Some details worth knowing:

- The first time a site tries to connect, OVNP asks you. If you block it, it stays blocked.
- If you tick "remember the PIN", OVNP keeps it in memory for that one token. It forgets it when you unplug the token, lock the screen, put the Mac to sleep or quit.
- There's a "don't ask again for 10 minutes" checkbox, but it's greyed out for now. We don't want signatures happening without a dialog until each of them at least shows a notification, and that part isn't checked yet.
- Every request ends up on the Requests page: the site, the document and what happened.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/tokens-dark-en.png">
  <img src="docs/images/tokens-light-en.png" width="760" alt="The Tokens page listing a test certificate with its tax code, issuer, serial, validity and PIN state">
</picture>

## What it can do today

OVNP finds plugged-in tokens through the OpenSC build it ships with (which also reads MATBAO-CA's "Castle" tokens), through vendor drivers installed in the usual places, or through any PKCS#11 library you point it at in Settings. For each certificate it shows the holder, the tax code (MST) or ID number, the issuer, the validity and the PIN state, and you can export it.

Websites talk to it with the [OVNP Local Signing Protocol](docs/protocol/ovnp-local-signing-protocol-v1.md): `GET /v1/status`, `GET /v1/certificates`, `POST /v1/sign` (RSA or ECDSA P-256 over a SHA-256 digest), `POST /v1/sign/xml` and `POST /v1/sign/pdf`.

E-invoices in the Tax Department's XML format can be signed as the seller. The website sends the whole invoice, and the approval dialog shows the invoice number, buyer and total that OVNP read from the file itself, not what the website claims. If the seller's tax code doesn't match your certificate, you get a warning. This is new and hasn't been tried against a real Tax Department invoice yet.

PDFs are signed as PAdES, either B-B or B-T with a timestamp from the Government CA's TSA, with an optional visible signature box. OVNP adds the signature as an incremental update, so earlier signatures stay valid, and it checks its own output before handing it back. It refuses encrypted PDFs, XFA forms and certified (DocMDP) files.

The app runs in Vietnamese or English, in light or dark. It can start when you log in, but that's off until you turn it on.

## Tokens

| Token | How OVNP reaches it | Tested |
|---|---|---|
| Feitian ePass2003 from MATBAO-CA ("Castle" layout) | OVNP's built-in OpenSC, with its [Castle adapter](adapters/opensc-castle/) | Signing works on a real token |
| SoftHSM 2 (software test token) | its PKCS#11 library | Automated tests, including end-to-end signing |
| Tokens supported by OpenSC | OVNP's built-in OpenSC | Should work; not yet tested by us |
| Tokens with a CA's own driver (VNPT-CA, Viettel-CA, FPT-CA, BKAV-CA, …) | the CA's PKCS#11 library, found automatically or added in Settings | Not yet tested |

If you try OVNP with a token that isn't in this table, please [tell us how it went](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). A report that it didn't work is just as useful.

## Installing

Signed builds for Macs with Apple Silicon will be on [opensource.maby.vn/ovnp](https://opensource.maby.vn/ovnp), not on GitHub. Windows comes with milestone 3. Until the first build is up, you can build it yourself on macOS with Rust 1.88 or newer:

```sh
git clone https://github.com/CookieGMVN/OpenVNPKI.git
cd OpenVNPKI
scripts/make-dev-app.sh
open target/debug/OpenVNPKI.app
```

The script builds OVNP and its own copy of OpenSC and puts them in one app. OpenSC needs a few extra tools to build; [adapters/opensc-castle](adapters/opensc-castle/README.md#build) lists them. `cargo run --release -p ovnp` works too, but then OVNP falls back to whatever OpenSC is installed on your Mac and can't read Castle tokens.

Once it's running, OVNP appears in the menu bar. If your token doesn't show up, add its PKCS#11 library under **Settings → Drivers**.

## For website developers

Your page finds OVNP's port, hashes the document in the browser and sends only the digest:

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

For e-invoices, send the invoice itself to `POST /v1/sign/xml` with `profile: "vn-einvoice"` and you get the signed XML back. [Section 6.4](docs/protocol/ovnp-local-signing-protocol-v1.md#64-post-v1signxml) of the spec has the details.

The [JavaScript SDK](sdk/js/) wraps all of this in one file, including Chrome's Local Network Access prompt. There's also the [spec](docs/protocol/ovnp-local-signing-protocol-v1.md) ([Tiếng Việt](docs/protocol/ovnp-local-signing-protocol-v1.vi.md)), an [OpenAPI 3.1 file](docs/protocol/openapi.yaml), a complete example client in the spec's Appendix A, and a test page in [tools/testpage/](tools/testpage/).

## What's next

- **Milestone 2**, mostly done: XML signing for e-invoices (still needs checking against real invoices) and for tax filings, PDF signing with Government CA timestamps, the JS SDK and Change PIN. Safari support (a local HTTPS certificate you turn on in Settings) is in too; pairing is still to do.
- **Milestone 3:** Windows, Linux, installers and auto-update.
- **Later:** adapters that speak the local protocols of the existing CA plugins, so sites built for those plugins work with OVNP without changes.

## If you're a CA or plugin vendor

Today every CA and plugin vendor in Vietnam has its own plugin with its own local API. A website that accepts tokens from five CAs integrates five plugins, users install several programs that all do the same thing, and each one solves origin checks, PIN handling and user approval in its own way.

We'd like one open protocol instead, so a website integrates once and works with whatever compliant helper the user has, whether that's OVNP or your own plugin. The [draft](docs/protocol/ovnp-local-signing-protocol-v1.md) is CC BY 4.0, so you can implement, adapt or translate it without asking us. Version 1 is still a draft and can still change, so if something in it doesn't work for you, [open an issue](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose). And if you tell us how your current plugin's protocol works, OVNP's compatibility adapter can match it exactly.

OVNP is independent. None of the organizations named here are affiliated with it or endorse it.

## How this project is written

Most of the code, tests and docs here were written by an AI coding assistant. People decide what gets built and review the work, but it doesn't get the line-by-line scrutiny that hand-written security software usually gets. That's an unusual way to make software that handles signatures, and you should take it into account. Use it, fork it, audit it or skip it. If you plan to sign anything legally binding with it, read the code and test it with your own token first.

## Contributing

Bug reports, token reports and feedback on the protocol are all welcome; the [issue forms](https://github.com/CookieGMVN/OpenVNPKI/issues/new/choose) will ask you the right questions. Security problems go through [SECURITY.md](SECURITY.md), not public issues.

It's fine to use AI tools for code and commits, but a person has to open and follow up on every issue and pull request. Ones opened by a bot or an AI agent get closed automatically. [CONTRIBUTING.md](CONTRIBUTING.md) has the rest.

[docs/development.md](docs/development.md) covers building, testing and running OVNP with a software token. The design is in [docs/superpowers/specs/2026-12-07-openvnpki-design.md](docs/superpowers/specs/2026-12-07-openvnpki-design.md).

## Who makes it

OpenVNPKI is one of [Maby](https://maby.vn)'s open-source projects. Release builds are signed with certificates issued to **StickUpz LLC**. If something claims to be OpenVNPKI but is signed by anyone else, don't run it. To check a Mac build:

```sh
codesign -dv --verbose=2 /Applications/OpenVNPKI.app   # Authority=Developer ID Application: StickUpz LLC (…)
spctl -a -vv /Applications/OpenVNPKI.app               # source=Notarized Developer ID
```

On Windows, the signer under the file's **Properties → Digital Signatures** should be StickUpz LLC.

## License

The code is [MIT](LICENSE). The protocol spec in `docs/protocol/` is [CC BY 4.0](docs/protocol/LICENSE.md). The OpenSC adapter in [`adapters/opensc-castle/`](adapters/opensc-castle/) is LGPL-2.1-or-later, like OpenSC itself.

The app bundle includes OVNP's build of OpenSC (LGPL-2.1-or-later) with OpenSSL (Apache-2.0) linked in. Their licenses, and where to get their source, are in `OpenVNPKI.app/Contents/Resources/licenses/`. Vendor PKCS#11 drivers keep their own licenses, and OVNP doesn't bundle any proprietary ones.
