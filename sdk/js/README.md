# OVNP JavaScript SDK

**English** · [Tiếng Việt](README.vi.md)

Call [OVNP](../../README.md), the open-source signing helper for Vietnamese USB tokens, from a web page. One file, no dependencies, no build step. It implements the [OVNP Local Signing Protocol v1](../../docs/protocol/ovnp-local-signing-protocol-v1.md).

> [!NOTE]
> The package is not on npm yet. Copy `ovnp.js` (and `ovnp.d.ts` for TypeScript) into your site, or import it from this folder.

## Quick start

```js
import { connect, helpText, OvnpError } from "./ovnp.js";

try {
  const ovnp = await connect();               // finds OVNP on 127.0.0.1:52080…52089
  const [cert] = await ovnp.certificates();   // the user's certificates

  // Sign anything: the SDK hashes it with SHA-256 and sends only the digest.
  const { signature, certificate } = await ovnp.sign({
    certId: cert.id,
    data: "Nội dung cần ký",                   // string, bytes or a Blob
    document: { name: "hop-dong.txt", kind: "text", summary: "Hợp đồng số 12/2026" },
  });

  // Or an e-invoice: OVNP reads it, shows the user what it says, signs it
  // as the seller and returns it signed.
  const signed = await ovnp.signXml({ certId: cert.id, profile: "vn-einvoice", xml: invoiceXml });
  upload(signed.xml);

  // Or a PDF: OVNP reads it, shows what it found, signs it (PAdES, with a
  // timestamp) and returns it signed. Without `appearance` the signature is invisible.
  const pdf = await ovnp.signPdf({
    certId: cert.id,
    pdf: fileInput.files[0],                   // a Blob, an ArrayBuffer or a Uint8Array
    fileName: fileInput.files[0].name,
    appearance: { page: 1, x: 360, y: 730, width: 200, height: 70 },
  });
  upload(pdf.pdf, pdf.timestamp);              // pdf.timestamp is { time: Date, tsa } or null
} catch (e) {
  if (e instanceof OvnpError) showMessage(helpText(e, "vi"));
  else throw e;
}
```

Every signature waits for the user to approve it in OVNP's own window and type the PIN there. Calls that sign have no timeout; pass `signal` (an `AbortSignal`) if the page needs to stop waiting.

## API

| Call | What it does |
|---|---|
| `connect({ ports?, timeoutMs?, promptTimeoutMs? })` | Tries `GET /v1/status` on each port (default 52080 to 52089, 1 s each; 60 s for the first port while the browser may be asking the user) and returns a client for the first one that answers. Rejects with `not_found`, or `origin_not_allowed` when OVNP is running but has refused your site. |
| `client.status()` | `{ version, tokens?, certificates? }`. The counts are given to allowed sites only. |
| `client.certificates()` | The certificates on plugged-in tokens. `certificate` is DER bytes, `notBefore`/`notAfter` are `Date`, `taxCode` and `personalId` come from the subject. |
| `client.sign({ certId, data, document, signal? })` | Hashes `data` with SHA-256 and calls `signDigest`. |
| `client.signDigest({ certId, digest, document, signal? })` | `POST /v1/sign` with a 32-byte digest. Returns `{ signature, certificate, publicKey }` as bytes. |
| `client.signXml({ certId, profile, xml, signal? })` | `POST /v1/sign/xml`. Returns `{ xml, certificate }`. OVNP verifies the signature before returning it. |
| `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? })` | `POST /v1/sign/pdf`. `pdf` is a `Blob`, an `ArrayBuffer` or a `Uint8Array`, up to 16 MiB. `appearance` is `{ page, x, y, width, height }` in points from the top-left of the page as viewed, at least 120 × 36. `timestamp` is `true` (default), `false` or `{ url }`. Returns `{ pdf, certificate, timestamp }` with `pdf` and `certificate` as bytes and `timestamp` as `{ time: Date, tsa }`, or `null` when `timestamp` was `false`. The original bytes are unchanged, so signatures already in the file stay valid. |
| `localNetworkPermission()` | The browser's Local Network Access decision: `granted`, `prompt`, `denied` or `unknown`. |
| `helpText(error, "en" \| "vi")` | One sentence to show the user. |

Signatures from `sign` and `signDigest` verify directly with WebCrypto: `RSASSA-PKCS1-v1_5` or `ECDSA` (P-256) with SHA-256, using `publicKey`. EC signatures are 64-byte `r‖s`, which is what WebCrypto expects.

## Chrome's Local Network Access prompt

Since Chrome 142, a public site that calls `127.0.0.1` makes Chrome ask the user whether the site may reach devices on their computer. Other Chromium browsers follow. What this means for your site:

- **The first call shows the prompt.** `connect()` waits while the user decides. If they block it, every later call fails, and the browser reports it the same way as "nothing is listening".
- **The SDK tells the two apart where it can.** When no port answers, `connect()` rejects with `not_found`, and sets `error.blocked = true` if the browser reports the `loopback-network` permission as `denied`. `helpText` then tells the user how to allow the site again instead of telling them to start OVNP.
- **Every request carries `targetAddressSpace: "loopback"`**, which Chrome needs for an HTTPS page to call `http://127.0.0.1`. Browsers that don't know the option ignore it.
- **In an iframe**, the embedding page must delegate the permission: `<iframe src="…" allow="local-network; loopback-network">`.
- **Your site must use HTTPS.** Chrome denies the permission to plain `http://` pages (except `localhost` during development).

OVNP also asks the user, in its own window, whether your site may connect the first time it calls. Both answers are needed.

## Errors

Every failure is an `OvnpError` with `code` and `status` (the HTTP status, or 0 when there was no response).

| `code` | Meaning |
|---|---|
| `not_found` | OVNP did not answer on any port. Check `error.blocked`. |
| `blocked` | The browser blocked a call after OVNP had been found. |
| `network` | The connection failed after OVNP had been found. |
| `origin_not_allowed` | The user has not allowed your site in OVNP, or has blocked it. |
| `denied`, `cancelled` | The user declined, or closed the request. |
| `no_such_certificate`, `token_removed` | The certificate's token is not plugged in, or was unplugged. |
| `pin_locked` | The PIN is locked. OVNP refuses without trying it. |
| `bad_digest`, `bad_request` | The request was malformed (`bad_digest` is also raised by the SDK before sending). |
| `unknown_profile`, `bad_document` | `signXml`, `signPdf`: this OVNP cannot sign this kind of document, or refused this one. |
| `timestamp_failed` | `signPdf`: no timestamp could be obtained, so nothing was signed. Try again, or sign with `timestamp: false`. |
| `too_large` | Over the request body limit: 64 KiB for `sign`, 4 MiB for `signXml`, 22 MiB for `signPdf`. The `signXml` document travels as base64 inside that body, so it can be about 3 MiB. A PDF can be up to 16 MiB. |
| `bad_response` | Something answered that is not OVNP. |
| `internal` | OVNP failed; for `signXml` and `signPdf` this includes a signature that did not verify. |

Codes from a newer OVNP pass through unchanged, so handle unknown codes as failures.

## Browsers

Chrome, Edge and Firefox on macOS. Safari does not let HTTPS pages call `http://127.0.0.1`; it will work once OVNP serves local HTTPS (milestone 2). Windows and Linux come with milestone 3.

## Try it

`example/index.html` lists your certificates and signs a text, the sample e-invoice or a PDF you choose:

```sh
python3 -m http.server 8000 -d sdk/js
# open http://localhost:8000/example/
```

## Tests

```sh
cd sdk/js && npm test     # Node 20 or newer, no dependencies
```

## Licence

MIT, like the rest of OVNP's code.
