# OVNP JavaScript SDK

[Tiếng Việt](README.vi.md)

This is a small library for calling [OVNP](../../README.md), the open-source signing helper for Vietnamese USB tokens, from a web page. It's one file with no dependencies and no build step, and it speaks the [OVNP Local Signing Protocol v1](../../docs/protocol/ovnp-local-signing-protocol-v1.md).

It isn't on npm yet. Copy `ovnp.js` into your site, plus `ovnp.d.ts` if you use TypeScript, or import it from this folder.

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

Nothing gets signed until the user approves the request in OVNP's own window and types the PIN there. That can take a while, so calls that sign have no timeout. If your page needs to stop waiting, pass an `AbortSignal` as `signal`.

## API

### `connect({ ports?, timeoutMs?, promptTimeoutMs? })`

Tries `GET /v1/status` on each port and returns a client for the first one that answers. By default it tries 52080 to 52089 and gives each port 1 s. The first port gets 60 s instead, because the browser may be asking the user for permission at that point.

It rejects with `not_found` if nothing answers, or with `origin_not_allowed` if OVNP is running but has refused your site.

### `client.status()`

Returns `{ version, tokens?, certificates? }`. OVNP only gives the counts to sites the user has allowed.

### `client.certificates()`

Returns the certificates on the tokens that are plugged in. `certificate` is the DER bytes, `notBefore` and `notAfter` are `Date`s, and `taxCode` and `personalId` are read from the subject.

### `client.sign({ certId, data, document, signal? })` and `client.signDigest({ certId, digest, document, signal? })`

`signDigest` sends a 32-byte digest to `POST /v1/sign` and returns `{ signature, certificate, publicKey }`, all as bytes. `sign` hashes `data` with SHA-256 for you and then calls `signDigest`.

You can verify these signatures directly with WebCrypto, using `publicKey`. They're `RSASSA-PKCS1-v1_5` or `ECDSA` (P-256), with SHA-256. EC signatures come back as 64-byte `r‖s`, which is the form WebCrypto expects.

### `client.signXml({ certId, profile, xml, signal? })`

Sends the document to `POST /v1/sign/xml` and returns `{ xml, certificate }`. OVNP verifies the signature before it returns anything.

### `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? })`

Sends the file to `POST /v1/sign/pdf`. `pdf` can be a `Blob`, an `ArrayBuffer` or a `Uint8Array`, up to 16 MiB.

`appearance` adds a visible signature box: `{ page, x, y, width, height }`, in points from the top-left of the page as viewed, at least 120 × 36. `timestamp` is `true` (the default), `false` or `{ url }`.

You get back `{ pdf, certificate, timestamp }`. `pdf` and `certificate` are bytes, and `timestamp` is `{ time: Date, tsa }`, or `null` when you passed `timestamp: false`. OVNP leaves the original bytes alone, so signatures already in the file stay valid.

### `localNetworkPermission()`

Returns the browser's Local Network Access decision: `granted`, `prompt`, `denied` or `unknown`.

### `helpText(error, "en" | "vi")`

Returns one sentence you can show the user.

## Chrome's Local Network Access prompt

Since Chrome 142, when a public site calls `127.0.0.1`, Chrome asks the user whether that site may reach devices on their computer. Other Chromium browsers are following.

The first call shows the prompt, and `connect()` waits while the user decides. If they block your site, every later call fails, and the browser reports it exactly the way it reports "nothing is listening". The SDK tells the two apart where it can. When no port answers, `connect()` rejects with `not_found`, and sets `error.blocked = true` if the browser reports the `loopback-network` permission as `denied`. `helpText` then tells the user how to allow your site again, instead of telling them to start OVNP.

Your site has to use HTTPS. Chrome denies the permission to plain `http://` pages, except `localhost` during development. Every request the SDK makes carries `targetAddressSpace: "loopback"`, which Chrome needs before an HTTPS page can call `http://127.0.0.1`. Browsers that don't know the option ignore it.

In an iframe, the embedding page has to delegate the permission: `<iframe src="…" allow="local-network; loopback-network">`.

This is separate from OVNP's own question. The first time your site calls, OVNP asks the user in its own window whether your site may connect, and you need a yes from both.

## Errors

Every failure is an `OvnpError` with a `code` and a `status`. `status` is the HTTP status, or 0 if there was no response.

| `code` | Meaning |
|---|---|
| `not_found` | OVNP didn't answer on any port. Check `error.blocked`. |
| `blocked` | The browser blocked a call after OVNP had been found. |
| `network` | The connection failed after OVNP had been found. |
| `origin_not_allowed` | The user hasn't allowed your site in OVNP, or has blocked it. |
| `denied`, `cancelled` | The user declined, or closed the request. |
| `no_such_certificate`, `token_removed` | The certificate's token isn't plugged in, or was unplugged. |
| `pin_locked` | The PIN is locked. OVNP refuses without trying it. |
| `bad_digest`, `bad_request` | The request was malformed. The SDK also raises `bad_digest` itself, before sending. |
| `unknown_profile`, `bad_document` | `signXml`, `signPdf`: this OVNP can't sign this kind of document, or refused this one. |
| `timestamp_failed` | `signPdf`: no timestamp could be obtained, so nothing was signed. Try again, or sign with `timestamp: false`. |
| `too_large` | Over the request body limit: 64 KiB for `sign`, 4 MiB for `signXml`, 22 MiB for `signPdf`. The `signXml` document travels as base64 inside that body, so it can be about 3 MiB. A PDF can be up to 16 MiB. |
| `bad_response` | Something answered, but it isn't OVNP. |
| `internal` | OVNP failed. For `signXml` and `signPdf` this includes a signature that didn't verify. |

A newer OVNP may send codes that aren't in this table. They pass through unchanged, so treat any code you don't recognize as a failure.

## Browsers

It works in Chrome, Edge and Firefox on macOS. Safari doesn't let HTTPS pages call `http://127.0.0.1`, so it only works after you turn on Safari support in the OVNP app's Settings. We still recommend Chrome, Edge or Firefox, because most Vietnamese government sites talk to signing helpers over plain HTTP. Windows and Linux come with milestone 3.

## Trying it

`example/index.html` lists your certificates and signs some text, the sample e-invoice or a PDF you pick. From the repo root:

```sh
python3 -m http.server 8000 -d sdk/js
# open http://localhost:8000/example/
```

To run the tests:

```sh
cd sdk/js && npm test     # Node 20 or newer, no dependencies
```

## License

MIT, like the rest of OVNP's code.
