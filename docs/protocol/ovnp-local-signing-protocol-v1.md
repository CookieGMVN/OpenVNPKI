# OVNP Local Signing Protocol, version 1

| | |
|---|---|
| Status | Draft, open for comment |
| Date | 2026-12-07 |
| Editors | OpenVNPKI contributors |
| Machine-readable form | [openapi.yaml](openapi.yaml) (OpenAPI 3.1) |
| Reference implementation | OVNP (this repository), milestone 1 |
| License | [CC BY 4.0](LICENSE.md) |
| Translations | [Tiếng Việt](ovnp-local-signing-protocol-v1.vi.md) (informative; this English text is normative) |

## Abstract

This document defines an HTTP protocol that lets a web page or desktop program ask a signing helper on the same computer to list the user's certificates and sign a SHA-256 digest with a private key held on a PKCS#11 device, such as a USB token issued by a Vietnamese certification authority. The helper listens only on the loopback interface. Nothing is signed until the user approves the request in the helper's own window.

The protocol is not tied to OVNP. Any signing helper, from any vendor, may implement it so that a website integrates once and works with every compliant helper.

## Status of this document

This is a draft. Version 1 describes what the OVNP reference implementation does in milestone 1, plus format-aware XML signing ([Section 6.4](#64-post-v1signxml)) and PDF signing ([Section 6.5](#65-post-v1signpdf)), added in milestone 2 as extensions under [Section 10](#10-versioning-and-extensions). PDF signing is a minor revision: a new endpoint and a new error code, `timestamp_failed`. Changes are discussed in the repository's issue tracker. Breaking changes will go to a new major version (`/v2`); version 1 will stay as written once it leaves draft.

## Copyright and license

Copyright (c) 2026 OpenVNPKI contributors. This specification, including [openapi.yaml](openapi.yaml), is licensed under the Creative Commons Attribution 4.0 International License (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/. You may copy, adapt, translate and implement it, including in commercial products, as long as you give attribution. Code in this repository is licensed separately under MIT.

## Translations

A Vietnamese translation is kept in [ovnp-local-signing-protocol-v1.vi.md](ovnp-local-signing-protocol-v1.vi.md). The translation is informative. If the two differ, this English text governs. Changes to this document must be made to the translation in the same commit.

## Table of contents

1. [Conventions and terminology](#1-conventions-and-terminology)
2. [Overview](#2-overview)
3. [Transport and discovery](#3-transport-and-discovery)
4. [Origins, consent and CORS](#4-origins-consent-and-cors)
5. [Data types](#5-data-types)
6. [Endpoints](#6-endpoints)
7. [Signature formats](#7-signature-formats)
8. [Errors](#8-errors)
9. [Approval semantics](#9-approval-semantics)
10. [Versioning and extensions](#10-versioning-and-extensions)
11. [Security considerations](#11-security-considerations)
12. [Privacy considerations](#12-privacy-considerations)
13. [IANA considerations](#13-iana-considerations)
14. [References](#14-references)
- [Appendix A. Example client](#appendix-a-example-client)
- [Appendix B. Planned for later versions](#appendix-b-planned-for-later-versions)

## 1. Conventions and terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

- **Helper:** the program on the user's computer that implements the server side of this protocol and talks to the token.
- **Client:** a web page (running in a browser) or a desktop program that sends requests to the helper.
- **Origin:** the web origin of the client, as defined in [RFC6454], serialized as `scheme://host[:port]`.
- **Token:** a PKCS#11 [PKCS11] device or software module holding private keys and certificates.
- **Approval:** an explicit decision by the user, made in the helper's own user interface, to allow one signing request.
- **Silent grant:** an optional, user-enabled, time-limited permission described in [Section 9.3](#93-silent-grant).

## 2. Overview

A typical exchange:

```
Client (https://site.example)            Helper (127.0.0.1:52080)              User
  |  GET /v1/status                          |                                     |
  |----------------------------------------->|                                     |
  |  200 {"version":"0.1.0",...}             |                                     |
  |<-----------------------------------------|                                     |
  |  GET /v1/certificates                    |                                     |
  |----------------------------------------->|-- first visit: "site.example wants  |
  |                                          |   to connect"  ------------------->|
  |                                          |<------------------------- Allow ----|
  |  200 [ {id, subjectCn, taxCode,...} ]    |                                     |
  |<-----------------------------------------|                                     |
  |  POST /v1/sign {certId, digest,...}      |                                     |
  |----------------------------------------->|-- approval dialog: document, -----> |
  |                                          |   certificate, PIN                  |
  |                                          |<------------------ PIN + Sign ------|
  |  200 {signature, certificate, publicKey} |                                     |
  |<-----------------------------------------|                                     |
```

With `POST /v1/sign` the client computes the digest itself, and the helper never receives the document, only its SHA-256 digest and a short description for the user. With `POST /v1/sign/xml` ([Section 6.4](#64-post-v1signxml)) the client sends a whole XML document instead. The helper shows the user what the document says, signs it and returns the signed document.

## 3. Transport and discovery

### 3.1 Transport

1. The helper MUST serve HTTP/1.1 [RFC9112] on the IPv4 loopback address `127.0.0.1`.
2. The helper MUST NOT listen on any other interface, including `0.0.0.0`, `::` and non-loopback addresses.
3. Version 1 uses plain HTTP. Browsers treat `http://127.0.0.1` as a potentially trustworthy origin [SECURE-CONTEXTS], so pages served over HTTPS can call it without mixed-content blocking in browsers that follow that rule.
4. Some browsers, notably Safari, do not. For them the helper can offer HTTPS as well (item 6).
5. Request and response bodies are JSON [RFC8259] encoded as UTF-8, with media type `application/json`.
6. A helper MAY also accept TLS 1.2 or later on the same ports, next to plain HTTP. Everything in this document, including the Host, Origin, CORS and approval rules, applies unchanged over TLS, and `GET /v1/status` does not change. A client SHOULD try plain HTTP first, and MAY try `https://127.0.0.1:<port>` when HTTP cannot be reached. The helper's certificate is its own concern; a self-signed one that the user has chosen to trust is enough.

### 3.2 Ports and discovery

1. The helper SHOULD listen on port `52080`. If that port is taken, it MUST try `52081` through `52089`, in order, and listen on the first free one.
2. To find a helper, a client SHOULD send `GET /v1/status` to ports `52080` through `52089`, in order, and use the first port that returns a valid status response (see [Section 6.1](#61-get-v1status)). Discovery works before the user has allowed the client's origin: the helper sends CORS headers on `/v1/status` to every origin that is not refused ([Section 4.3](#43-cors)).
3. A client MAY remember the port that worked and try it first next time.
4. A client SHOULD use a short timeout per port (RECOMMENDED: 1 second) so that discovery finishes quickly when no helper is running.

## 4. Origins, consent and CORS

### 4.1 Origin check

1. For `GET /v1/certificates` and `POST /v1/sign`, the helper MUST read the `Origin` request header [RFC6454] and normalize it as follows:
   - accept only the `http` and `https` schemes;
   - lowercase the scheme and host;
   - drop the default port (80 for `http`, 443 for `https`).
2. The helper MUST answer `403` with error `origin_not_allowed` (see [Section 8](#8-errors)) when any of these holds:
   - the header is missing;
   - its value is `null`;
   - it cannot be normalized;
   - the origin is blocked, or the user declines it ([Section 4.2](#42-allowed-unknown-and-blocked-origins)).
3. `GET /v1/status` MAY be answered for any caller, with or without an `Origin` header. It MUST NOT ask the user anything and MUST NOT add an origin to either list. Which origins get CORS headers on it is defined in [Section 4.3](#43-cors). Only allowed origins get the token and certificate counts ([Section 6.1](#61-get-v1status)).

Desktop programs that cannot send an `Origin` header are out of scope for version 1. A pairing method for them is planned (see [Appendix B](#appendix-b-planned-for-later-versions)).

### 4.2 Allowed, unknown and blocked origins

The helper keeps a list of allowed origins and a list of blocked origins.

1. An implementation MAY ship built-in allowed origins. The reference implementation allows `https://thuedientu.gdt.gov.vn` and `https://dichvucong.gov.vn` by default.
2. When a request comes from an origin that is neither allowed nor blocked, the helper either asks or refuses, depending on its configuration:
   - **Ask:** it MUST ask the user, in its own window, whether that origin may connect. If the user agrees, the origin is added to the allowed list. If the user refuses, the helper adds it to the blocked list and the request gets `403 origin_not_allowed`.
   - **Refuse:** it MUST add the origin to the blocked list and answer `403 origin_not_allowed`.
3. A request from a blocked origin MUST get `403 origin_not_allowed` without prompting the user.
4. Allowing an origin to connect only lets it list certificates and *ask* for signatures. Every signature still needs an approval ([Section 9](#9-approval-semantics)).

### 4.3 CORS

The helper implements the CORS protocol of the Fetch standard [FETCH] itself. It MUST NOT use a wildcard `Access-Control-Allow-Origin`.

**Responses to an allowed origin** MUST include:

```
Access-Control-Allow-Origin: <the request's Origin value>
Vary: Origin
```

**Responses to `GET /v1/status`** MUST include the same two headers for every origin whose preflight would pass (item 1 below): an allowed origin, or an unknown one while the helper is set to ask. This lets a page find the helper before the user has allowed it. Every successful `/v1/status` response MUST include `Vary: Origin`, whatever the origin, because its headers and body depend on it.

Other responses to an origin that is not allowed MUST NOT include `Access-Control-Allow-Origin`.

**Preflight requests** (`OPTIONS` with `Access-Control-Request-Method`) are handled as follows:

1. If the origin is allowed, or is unknown and the helper is set to ask, the helper MUST answer `204 No Content` with:

   ```
   Access-Control-Allow-Origin: <origin>
   Vary: Origin
   Access-Control-Allow-Methods: GET, POST, OPTIONS
   Access-Control-Allow-Headers: content-type
   Access-Control-Max-Age: 600
   ```

2. If the preflight carries `Access-Control-Request-Private-Network: true` [PNA], the response MUST also carry `Access-Control-Allow-Private-Network: true`.
3. Browsers that implement Local Network Access [LNA] instead ask the user for permission before the first request. The helper needs no extra header for that.
4. If the origin is blocked, or is unknown and the helper is set to refuse, the helper MUST answer `403`.

## 5. Data types

| Type | Encoding |
|---|---|
| Binary data (digest, signature, DER) | Base64 with padding, standard alphabet, [RFC4648] Section 4. No line breaks. |
| Timestamp | RFC 3339 [RFC3339] date-time, e.g. `2027-03-01T00:00:00Z`. |
| Certificate | DER-encoded X.509 v3 certificate [RFC5280], then base64. |
| Public key | DER-encoded `SubjectPublicKeyInfo` [RFC5280] Section 4.1.2.7, then base64. Can be imported directly with WebCrypto `importKey("spki", ...)`. |
| Certificate ID (`certId`) | Opaque string chosen by the helper. Clients MUST NOT parse it. It stays stable for as long as the same token is plugged in and SHOULD stay stable across re-insertions. |

JSON member names use lowerCamelCase. Helpers MUST ignore unknown members in requests. Clients MUST ignore unknown members in responses.

## 6. Endpoints

### 6.1 `GET /v1/status`

Reports that a helper is running and, to allowed origins, how many tokens and certificates it can see.

**Response `200`** to an allowed origin:

```json
{ "version": "0.1.0", "tokens": 1, "certificates": 2 }
```

To any other caller, including a request without an `Origin` header:

```json
{ "version": "0.1.0" }
```

| Member | Type | Meaning |
|---|---|---|
| `version` | string | Version of the helper software (not of this protocol). Informational. Always present. |
| `tokens` | integer | Number of tokens currently present. Present only for an allowed origin. |
| `certificates` | integer | Number of certificates across those tokens. Present only for an allowed origin. |

A valid status response is a `200` whose body has a string `version`. Clients MUST NOT depend on `tokens` or `certificates` to discover the helper, because an origin that is not yet allowed does not get them ([Section 12](#12-privacy-considerations)).

### 6.2 `GET /v1/certificates`

Lists the certificates on all present tokens. Requires an allowed origin ([Section 4](#4-origins-consent-and-cors)).

**Response `200`:** a JSON array. Each element:

```json
{
  "id": "A1B2C3D4E5:01",
  "subjectCn": "CÔNG TY TNHH GIẢI PHÁP ABC",
  "organization": "CÔNG TY TNHH GIẢI PHÁP ABC",
  "taxCode": "0101234567",
  "personalId": null,
  "issuerCn": "VNPT Certification Authority",
  "serialHex": "5403a1f2c0de",
  "notBefore": "2025-03-01T00:00:00Z",
  "notAfter": "2027-03-01T00:00:00Z",
  "key": "RSA-2048",
  "pinState": "ok",
  "certificate": "MIIE..."
}
```

| Member | Type | Meaning |
|---|---|---|
| `id` | string | Certificate ID to pass to `/v1/sign`. |
| `subjectCn` | string | Subject common name, as Unicode text. Subjects encoded as UTF8String and as BMPString MUST both be decoded. |
| `organization` | string or null | Subject `O`. |
| `taxCode` | string or null | Vietnamese tax code (MST) taken from a subject `UID` (OID 0.9.2342.19200300.100.1.1) of the form `MST:<code>`. Branch codes such as `0101234567-001` are kept whole. |
| `personalId` | string or null | Citizen ID taken from a subject `UID` of the form `CCCD:<number>` or `CMND:<number>`. |
| `issuerCn` | string | Issuer common name. |
| `serialHex` | string | Certificate serial number, lowercase hexadecimal. |
| `notBefore`, `notAfter` | timestamp | Validity period. |
| `key` | string | `RSA-<bits>` (for example `RSA-2048`) or `EC-P256`. In version 1, certificates whose key is of any other type are left out of the list. |
| `pinState` | string | `ok`, `count_low`, `final_try` or `locked`, from the token's PKCS#11 flags (`CKF_USER_PIN_COUNT_LOW`, `CKF_USER_PIN_FINAL_TRY`, `CKF_USER_PIN_LOCKED`). Helpers MUST NOT report retry counts they cannot read from the token. |
| `certificate` | string | The certificate, base64 DER. |

An empty array means no token with a usable certificate is present.

### 6.3 `POST /v1/sign`

Asks the user to approve one signature over a SHA-256 digest. Requires an allowed origin. The request body MUST NOT exceed 64 KiB. Larger bodies get `413 Content Too Large` [RFC9110].

**Request:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "digestAlg": "SHA-256",
  "digest": "LPJNul+wow4m6DsqxbninhsWHlwfp0JecwQzYpOLmCQ=",
  "document": {
    "name": "To khai 01/GTGT thang 11-2026.xml",
    "kind": "xml",
    "summary": "Tờ khai thuế GTGT tháng 11/2026"
  }
}
```

| Member | Type | Required | Meaning |
|---|---|---|---|
| `certId` | string | yes | An `id` from `/v1/certificates`. |
| `digestAlg` | string | yes | MUST be `SHA-256` in version 1. |
| `digest` | string | yes | Base64 of the SHA-256 digest [FIPS180-4]. MUST decode to exactly 32 bytes. |
| `document.name` | string | yes | File or document name shown to the user. |
| `document.kind` | string | yes | Short label for the kind of document, such as `xml`, `pdf` or `invoice`. Shown to the user. |
| `document.summary` | string | no | One line describing what is being signed, in the user's language. Shown to the user. |

**Response `200`:**

```json
{
  "signature": "kZ3n...",
  "certificate": "MIIE...",
  "publicKey": "MIIBIjAN..."
}
```

| Member | Type | Meaning |
|---|---|---|
| `signature` | string | The signature, base64. Format in [Section 7](#7-signature-formats). |
| `certificate` | string | The signing certificate, base64 DER. |
| `publicKey` | string | The certificate's `SubjectPublicKeyInfo`, base64 DER. |

**Processing order.** The helper MUST validate the request (JSON shape, `digestAlg`, digest length, certificate ID) before it shows the approval dialog. A malformed request never reaches the approval dialog. The origin check of [Section 4.1](#41-origin-check) comes first, so for an unknown origin the helper MAY ask the user whether that origin may connect ([Section 4.2](#42-allowed-unknown-and-blocked-origins)) before it validates the body. That prompt is not the approval dialog: it asks about the origin and shows nothing from the request body.

### 6.4 `POST /v1/sign/xml`

Asks the user to approve a signature on a whole XML document, which the helper reads itself. Requires an allowed origin. The request body MUST NOT exceed 4 MiB. Larger bodies get `413 Content Too Large` [RFC9110].

Unlike `/v1/sign`, the client sends the document, not a digest, and no description. Everything the approval dialog shows about the document comes from the document itself. The helper computes the digests, asks the user, signs, and returns the signed document.

**Request:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "profile": "vn-einvoice",
  "xml": "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4K..."
}
```

| Member | Type | Required | Meaning |
|---|---|---|---|
| `certId` | string | yes | An `id` from `/v1/certificates`. |
| `profile` | string | yes | What kind of document this is and how it is signed. One of the profiles below. |
| `xml` | string | yes | Base64 of the document, encoded as UTF-8. A leading byte order mark is ignored. |

| Profile | Document |
|---|---|
| `vn-einvoice` | An e-invoice in the format of the Vietnamese General Department of Taxation [TCT-1450], signed by the seller ([Section 6.4.1](#641-profile-vn-einvoice)). |

**Response `200`:**

```json
{
  "xml": "PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4K...",
  "certificate": "MIIE..."
}
```

| Member | Type | Meaning |
|---|---|---|
| `xml` | string | Base64 of the signed document, UTF-8: the document as the client sent it, with the signature inserted. The only other changes are that a leading byte order mark is removed and an empty `NBan` written as `<NBan/>` becomes `<NBan>…</NBan>`. |
| `certificate` | string | The signing certificate, base64 DER. |

**Processing order.** As for `/v1/sign`, nothing reaches the approval dialog or the token until the request is checked: the JSON shape and base64 (`bad_request`), the profile (`unknown_profile`), the certificate (`no_such_certificate`), and then the document (`bad_document`). Before it returns a signed document, the helper MUST verify it: both digests and the signature value, against the certificate. If that fails, it returns `500 internal` and no document.

#### 6.4.1 Profile `vn-einvoice`

1. **Document.** The document element MUST be `HDon` in no namespace, with exactly one child `DLHDon`. `DLHDon` MUST have an `Id` attribute made of letters, digits, `_`, `-` and `.`, and no other `Id`, `ID`, `id` or `xml:id` attribute in the document may have the same value.
2. **What the user sees.** The helper shows, read from inside `DLHDon`: the invoice name, series and number (`TTChung/THDon`, `TTChung/KHMSHDon` with `TTChung/KHHDon`, `TTChung/SHDon`), the buyer (`NDHDon/NMua/Ten`, or `NDHDon/NMua/HVTNMHang` when there is no name), and the total (`NDHDon/TToan/TgTTTBSo` in the currency `TTChung/DVTTe`, VND when absent). The helper warns the user when the seller's tax code (`NDHDon/NBan/MST`) is not the tax code in the signing certificate.
3. **Placement.** The signature goes into `HDon/DSCKS/NBan`, which MUST be empty. If `HDon` has no `DSCKS`, the helper appends `<DSCKS><NBan>…</NBan></DSCKS>` as its last child.
4. **Signature.** An XML signature [XMLDSIG] with `Id="seller"`, made of:
   - `CanonicalizationMethod` Canonical XML 1.0 without comments [C14N] (`http://www.w3.org/TR/2001/REC-xml-c14n-20010315`);
   - `SignatureMethod` `http://www.w3.org/2001/04/xmldsig-more#rsa-sha256` for RSA keys or `…#ecdsa-sha256` for P-256 keys [RFC6931]. An ECDSA `SignatureValue` is `r ‖ s`, as [XMLDSIG] specifies;
   - a `Reference` with `URI="#"` followed by the `DLHDon` `Id`, the enveloped-signature transform and SHA-256 (`http://www.w3.org/2001/04/xmlenc#sha256`);
   - a `Reference` with `URI="#SigningTime"` and SHA-256, to an `Object` with `Id="SigningTime"` holding `SignatureProperties/SignatureProperty` with `Target="#seller"` and a `SigningTime` element: the time the helper received the request, in Vietnam time (UTC+07:00), written `YYYY-MM-DDThh:mm:ss`;
   - `KeyInfo/X509Data` with `X509SubjectName` (the subject as an [RFC4514] string) and `X509Certificate`.

   Digests are computed with the signature in place, so that namespace declarations inherited from the document are canonicalized as a verifier will see them.
5. **Refusals.** The helper MUST answer `400 bad_document`, before showing anything, when the document:
   - is not well-formed UTF-8 XML, has a document type declaration (DTDs and entities are never processed), or has an XML declaration that names a version other than `1.0` or an encoding other than `UTF-8`. Verifiers decode by the declared encoding, so any other declaration would make them see different text from the helper;
   - nests elements more than 64 deep, has an element with more than 64 attributes (namespace declarations included), has more than 16 namespace declarations in scope on one element, or uses a namespace URI that is not absolute. These bounds are far beyond real invoices and keep reading cheap;
   - does not meet items 1 and 3, or its `NBan` already has content;
   - has more than one element of the same local name on the path to any value the helper shows, or has elements, comments or processing instructions inside such a value;
   - has, anywhere inside `DLHDon`, an element whose local name is one the helper reads (`TTChung`, `NDHDon`, `THDon`, `KHMSHDon`, `KHHDon`, `SHDon`, `DVTTe`, `NBan`, `NMua`, `TToan`, `TgTTTBSo`, `HVTNMHang`, and `Ten` and `MST`, which belong under `NBan` and `NMua`) somewhere other than its place in item 2, or an element named `HDon`, `DLHDon` or `DSCKS`. A program that searches by name rather than by path could otherwise show such a decoy, which the signature also covers;
   - has a shown value with control characters, default-ignorable characters (such as zero-width or bidirectional controls), or other characters outside letters, digits, combining marks, printable ASCII and common punctuation;
   - has a total that is not a plain decimal number, a seller tax code that is not digits with an optional `-` and branch number, or a currency that is not three capital letters;
   - already uses the `Id` values `seller` or `SigningTime` (as `Id`, `ID`, `id` or `xml:id`);
   - has an `xml:` attribute on `HDon`, `DSCKS` or `NBan`. Implementations of Canonical XML 1.0 disagree on how such attributes are inherited, so a signature under them might not verify everywhere.

### 6.5 `POST /v1/sign/pdf`

Asks the user to approve a signature on a whole PDF file, which the helper reads itself. Requires an allowed origin. The file MUST NOT exceed 16 MiB once decoded, and the request body MUST NOT exceed 22 MiB. Larger bodies get `413 Content Too Large` [RFC9110].

As with `/v1/sign/xml`, the client sends the document, not a digest. The helper reads the PDF, shows the user what it read, signs it, obtains a timestamp, checks its own result and returns the signed file. The site controls nothing the dialog or the visible box shows, apart from the file name, which the dialog marks as named by the site.

**Request:**

```json
{
  "certId": "A1B2C3D4E5:01",
  "pdf": "JVBERi0xLjcK...",
  "fileName": "hop-dong-12.pdf",
  "appearance": { "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 },
  "timestamp": true
}
```

| Member | Type | Required | Meaning |
|---|---|---|---|
| `certId` | string | yes | An `id` from `/v1/certificates`. |
| `pdf` | string | yes | Base64 of the file, at most 16 MiB decoded. |
| `fileName` | string | no | The file's name, shown to the user as named by the site. At most 255 characters after control characters are removed, and without invisible or bidirectional-override characters (default-ignorable code points). It is not put into the PDF. |
| `appearance` | object | no | A visible signature box. Without it the signature is invisible. |
| `timestamp` | boolean or object | no | `true` (the default): a timestamp from the server chosen as below. `false`: no timestamp. `{ "url": "http://…" }` or `{ "url": "https://…" }`: this timestamp server first. |

`appearance` has these members, all numbers except where noted:

| Member | Meaning |
|---|---|
| `page` | The page, counted from 1. |
| `x`, `y` | The box's top-left corner, in PDF points (1/72 inch), measured **as the page is viewed**: the origin is the top-left corner of the visible page (the CropBox, or the MediaBox when there is no CropBox), after `/Rotate` is applied, with x to the right and y down. A site that draws the page with pdf.js at scale 1 can pass the coordinates of its own overlay unchanged. |
| `width`, `height` | The box's size in points, as viewed. At least 120 × 36. |

The box MUST lie inside the visible page. The helper converts it to the page's own coordinate system, taking the CropBox origin and `/Rotate` (0, 90, 180 or 270) into account; the text always reads upright as the page is viewed. The helper chooses the box's text and layout: a green check mark on the left; on the right, `Signature valid` in bold, then the signer's name (`Ký bởi: …`), the organization when the certificate has one (`Tổ chức: …`), and the signing time on the helper's clock with its UTC offset (`Ngày ký: dd/MM/yyyy HH:mm`); all inside a thin border. The site cannot change them.

**Response `200`:**

```json
{
  "pdf": "JVBERi0xLjcK...",
  "certificate": "MIIE...",
  "timestamp": { "time": "2026-12-07T05:01:02Z", "tsa": "tsa.ca.gov.vn" }
}
```

| Member | Type | Meaning |
|---|---|---|
| `pdf` | string | Base64 of the signed file. |
| `certificate` | string | The signing certificate, base64 DER. |
| `timestamp` | object or null | `null` when the request said `timestamp: false`. Otherwise `time` is the time in the timestamp token, `YYYY-MM-DDTHH:MM:SSZ`, and `tsa` is the host of the server that actually answered. |

**Signature format.** PAdES baseline [PADES]: B-B, or B-T when timestamped. The signature is a CMS SignedData [RFC5652] with `SubFilter` `ETSI.CAdES.detached`, over a SHA-256 digest of the file's `ByteRange`, signed with RSA PKCS#1 v1.5 or ECDSA P-256 (as ECDSA, a DER `ECDSA-Sig-Value`, not `r ‖ s`). It is added as an incremental update: the original bytes are unchanged and followed by the new objects, so signatures already in the file stay valid. The helper only adds objects and replaces the catalog, the page that gets the box and its `/Annots`, as PDF allows for adding a signature. Only the signer's certificate is embedded.

**Timestamps.** The helper sends an RFC 3161 request [RFC3161] after the token has signed, so the user has already typed the PIN. It uses the first of these that exists:

1. the `url` in the request;
2. the timestamp server the user has set in the helper's settings;
3. the default, `http://tsa.ca.gov.vn`, then `http://ca.gov.vn/tsa` if the default fails to connect (name lookup, refusal, or no connection within 5 seconds). The fallback is not tried for any other failure.

Only one of these is used for a request; the fallback applies to the default alone. For every server:

- the URL MUST be `http` or `https`, with a host and no user information;
- the host is resolved once, and every address MUST be a public one (no loopback, private, link-local, shared-address, multicast, unspecified or documentation address, including IPv4-mapped IPv6); the connection goes to the address that was checked;
- no proxy is used, and redirects are not followed;
- one attempt takes at most 15 seconds, and the answer MUST NOT exceed 64 KiB.

The helper checks the answer: the status is granted, the nonce and the message imprint match, the token's signature verifies with the certificate it carries, that certificate has the time-stamping extended key usage, and the token's time is within 10 minutes of the helper's clock. It does not check the timestamp server's chain of trust; verifiers do, and the approval dialog names the server. If no timestamp can be obtained, the helper discards the signature made on the token, returns `502 timestamp_failed` and no file. A client that can do without a timestamp MAY retry with `timestamp: false`.

**Concurrency.** The helper handles at most 2 PDF requests at a time. Others wait for a slot before their body is read.

**Processing order.** As for the other signing endpoints, nothing reaches the approval dialog or the token until the request is checked: the JSON shape, base64, `fileName`, `appearance` and `timestamp.url` (`bad_request`); the certificate (`no_such_certificate`); then the file and the box (`bad_document`, or `bad_request` for the box). The helper answers `400 bad_request` when the box is smaller than 120 × 36 points or not inside the visible page, when `timestamp.url` is not an `http` or `https` URL with a host and no user information, when `fileName` is too long or has invisible characters, and when the signer's name has a character that the box's font cannot show (the site can retry without `appearance`).

The helper MUST answer `400 bad_document`, before showing anything, when the file:

- does not start with `%PDF-1.` or `%PDF-2.`, cannot be read, or has a broken cross-reference chain;
- is encrypted;
- has an XFA form;
- is certified with a DocMDP signature that permits no change or only form filling (`/P 1` or `/P 2`), because the signature the helper adds would be a forbidden change; `/P 3` is accepted;
- has more than 2,000 pages or 500,000 objects.

**What the user sees.** The approval dialog shows the file name (as named by the site), the title, the number of pages, the size, the PDF version, where the box goes (in words), the timestamp server (marked as the default when it is) or that there is no timestamp, and a shortened SHA-256 of the file. On macOS it has a button to open the exact file in Preview. It warns when the file already has signatures, which stay valid, or when the box covers one. If the timestamp fails after the user has approved, the user is told that nothing was signed.

**Self-check.** Before it returns the file, the helper MUST re-read it, check that the `ByteRange` covers the whole file except the signature's `/Contents`, recompute the digest, verify the signature against the certificate and, when timestamped, verify the timestamp token. If that fails, it returns `500 internal` and no file.

## 7. Signature formats

This section applies to `POST /v1/sign`; signatures made by `POST /v1/sign/xml` are described in [Section 6.4.1](#641-profile-vn-einvoice), and those made by `POST /v1/sign/pdf` in [Section 6.5](#65-post-v1signpdf). The helper signs the digest it receives. It does not hash again.

| `key` | Algorithm | `signature` contents |
|---|---|---|
| `RSA-<bits>` | RSASSA-PKCS1-v1_5 [RFC8017] Section 8.2, with SHA-256. | The `<bits>/8`-byte signature. The helper builds the DER `DigestInfo` for SHA-256 (prefix `30 31 30 0d 06 09 60 86 48 01 65 03 04 02 01 05 00 04 20`, then the 32-byte digest) and signs it with PKCS#11 `CKM_RSA_PKCS`. |
| `EC-P256` | ECDSA on NIST P-256 [FIPS186-5] over the given digest (PKCS#11 `CKM_ECDSA`). | The 64-byte concatenation `r ‖ s`, each a 32-byte unsigned big-endian integer, as used by WebCrypto [WEBCRYPTO] and IEEE 1363. Clients that need the ASN.1 DER `ECDSA-Sig-Value` form ([RFC5480]) MUST convert it themselves. |

Both forms verify directly with WebCrypto: `RSASSA-PKCS1-v1_5` with `hash: "SHA-256"`, or `ECDSA` with `namedCurve: "P-256"` and `hash: "SHA-256"`, using the public key imported from `publicKey`. Note that WebCrypto hashes the data it is given, so a client verifying in the browser passes the original document bytes, not the digest.

## 8. Errors

Every error response listed below, except `413`, has the body:

```json
{ "error": "<code>" }
```

| HTTP status | `error` | When |
|---|---|---|
| 400 Bad Request | `bad_request` | The body is not valid JSON or a required member is missing or has the wrong type. For `/v1/sign/pdf` also a box that is too small or outside the page, a `timestamp.url` that is not acceptable, a `fileName` that is too long or has invisible characters, or a signer's name the box's font cannot show ([Section 6.5](#65-post-v1signpdf)). |
| 400 Bad Request | `bad_digest` | `digestAlg` is not `SHA-256`, or `digest` is not valid base64 or does not decode to exactly 32 bytes. |
| 400 Bad Request | `unknown_profile` | `/v1/sign/xml`: the helper does not support the requested `profile`. |
| 400 Bad Request | `bad_document` | `/v1/sign/xml`: the document cannot be signed under the profile ([Section 6.4.1](#641-profile-vn-einvoice)). `/v1/sign/pdf`: the file cannot be read or signed ([Section 6.5](#65-post-v1signpdf)). |
| 403 Forbidden | `origin_not_allowed` | See [Section 4.1](#41-origin-check). |
| 403 Forbidden | `denied` | The user refused the signature. |
| 403 Forbidden | `cancelled` | The request was abandoned before the user decided, for example because the helper is closing. |
| 404 Not Found | `no_such_certificate` | `certId` does not match a certificate on a present token. |
| 409 Conflict | `token_removed` | The token was unplugged between listing and signing, or during the approval. |
| 413 Content Too Large | (no body defined) | The request body exceeds 64 KiB (`/v1/sign`), 4 MiB (`/v1/sign/xml`) or 22 MiB (`/v1/sign/pdf`), or the PDF exceeds 16 MiB decoded. |
| 423 Locked [RFC4918] | `pin_locked` | The token's user PIN is locked. The helper MUST refuse without attempting a login, so no try is used. |
| 502 Bad Gateway | `timestamp_failed` | `/v1/sign/pdf`: no timestamp could be obtained. The timestamp server was unreachable, refused, timed out, answered with something that does not check out, or was at a non-public address. Nothing is returned; the signature made on the token is discarded. |
| 500 Internal Server Error | `internal` | Any other failure. The helper MUST NOT include a PIN or other secret in any response. |

Responses to paths or methods that this specification does not define, such as `404 Not Found` for an unknown path or `405 Method Not Allowed`, are not defined by this specification and MAY have no body.

A wrong PIN is never returned to the client. The helper tells the user and asks again within the same request ([Section 9.2](#92-pin-entry)).

Clients MUST treat any `error` value they do not recognize as a failure. Helpers MAY add new codes in later minor revisions ([Section 10](#10-versioning-and-extensions)).

## 9. Approval semantics

### 9.1 One request at a time

1. The helper MUST show at most one approval dialog at a time.
2. Concurrent sign requests, from the same client or from different ones, MUST be queued and shown in arrival order. None may be dropped.
3. A sign request can wait a long time while the user reads, finds the token or types the PIN. Clients SHOULD NOT time out a `POST /v1/sign` in less than 5 minutes.
4. If the client closes the connection while its request is waiting, the helper MUST withdraw that request from the user and record it as cancelled.

### 9.2 PIN entry

1. The PIN is entered only in the helper's own window. It MUST NOT be sent by the client, and the protocol has no member for it.
2. If the token reports an incorrect PIN, the helper MUST tell the user and MAY let them try again inside the same request. It MUST NOT retry automatically.
3. The helper MUST NOT write a PIN to disk or to logs.
4. A helper MAY keep a PIN in memory, if the user asks it to, for a limited time. When it does, it MUST forget the PIN when any of these happens:
   - the time limit passes;
   - the token is removed;
   - the screen locks or the computer sleeps;
   - the helper quits.

### 9.3 Silent grant

1. A helper MAY offer the user a silent grant. A silent grant lets one origin sign with one certificate without a dialog, for at most 10 minutes.
2. A silent grant MUST be:
   - opted into explicitly by the user;
   - valid only while the PIN of the token holding that certificate is held in memory under [Section 9.2](#92-pin-entry);
   - ended when that PIN is forgotten or replaced.
3. Every signature made under a silent grant MUST produce a visible system notification.
4. Clients cannot tell, and MUST NOT depend on, whether a signature was approved by dialog or by silent grant.

## 10. Versioning and extensions

1. The major protocol version is the first path segment (`/v1`). A helper MAY serve several major versions at once.
2. Within a major version, new endpoints, new optional request members, new response members and new `error` codes MAY be added. Existing members MUST NOT change meaning or type, and none may be removed.
3. Vendor-specific endpoints MUST NOT be placed under `/v1/`. They SHOULD use a path such as `/x-<vendor>/...`.

## 11. Security considerations

- **Local attackers.** A program already running as the user can talk to the helper like any client, and can also read the screen and keyboard. This protocol does not defend against it. The approval dialog and the PIN prompt are the user's protection against unwanted remote requests, not against local malware.
- **Origin checks and DNS rebinding.** Because the helper accepts requests only from allowed origins ([Section 4](#4-origins-consent-and-cors)), a page that rebinds its own host name to `127.0.0.1` still sends its own origin and is refused. Helpers MUST NOT trust the `Host` header or the request path in place of the `Origin` check. As a second layer, helpers SHOULD reject any request whose `Host` header is not `127.0.0.1:<port>` or `localhost:<port>` with `403 origin_not_allowed`.
- **The `Origin` header is not authentication.** Browsers set `Origin` and pages cannot forge it, but any local program can. The origin check protects the user from websites, not from programs on the same computer. On a computer shared by several OS accounts, every account shares the loopback interface, so a program in another account can impersonate an allowed origin. For requests that need an approval this gains nothing, because the user still sees the dialog. A silent grant ([Section 9.3](#93-silent-grant)), however, could be used by such a program while it lasts. The notification would still appear. Helpers SHOULD offer silent grants only where this risk is acceptable. Checking which OS user owns the connecting process, and local HTTPS with pairing, are planned to close this gap.
- **Port squatting.** Any local program, including one run by another OS account on a shared computer, can listen on `127.0.0.1:52080` before the helper starts and answer as if it were the helper. Clients try that port first ([Section 3.2](#32-ports-and-discovery)), so they would talk to the impostor. It would learn which sites the user signs on and the document descriptions and digests they send, and it could return false results. Version 1 gives clients no way to authenticate the helper, and clients and users need to be aware of this. The optional HTTPS of [Section 3.1](#31-transport) does not close it: a program that squats the port can serve TLS too, and the client has no way to tell it from the helper. Pairing is planned to close this gap ([Appendix B](#appendix-b-planned-for-later-versions)).
- **What you see is what you sign.** The helper sees only a digest and the description supplied by the client. A malicious but allowed origin could describe one document and send the digest of another. This is why a site should be allowed only if the user trusts it, and why built-in allowed origins should be few. With format-aware signing ([Section 6.4](#64-post-v1signxml)) the helper reads the document itself and shows what it says, which closes this gap for the document types it supports. Clients SHOULD use it where a profile exists, and `POST /v1/sign/pdf` for PDF files. For a PDF a residual remains: a crafted PDF can look different in different readers, and incremental updates already in the file are signed as they are.
- **Reading documents.** A helper that reads documents MUST NOT process DTDs or expand entities. It SHOULD refuse documents whose shown values could be read in more than one way, such as repeated elements, decoys elsewhere in the signed part, values split by comments, or invisible characters ([Section 6.4.1](#641-profile-vn-einvoice)), because another program could display such a document differently from the helper. It SHOULD bound the depth, width and size of what it reads, since documents arrive from websites.
- **Timestamp servers.** A site can name the timestamp server, so the helper would otherwise make requests to addresses the site chooses. It refuses any server that resolves to a non-public address, connects to the address it checked, follows no redirect, uses no proxy, and bounds the time and the size of the answer ([Section 6.5](#65-post-v1signpdf)).
- **Who wrote the description.** A site using `POST /v1/sign` can word its description to look like a document the helper read. The approval dialog SHOULD say which it shows: details the helper read from the document, or a description written by the site that the helper cannot check.
- **Exactly 32 bytes.** Rejecting digests of any other length stops a client from using the RSA path to sign arbitrary `DigestInfo` structures or other data.
- **Loopback only.** Listening on other interfaces would expose the token to the local network. Helpers MUST NOT do so, even as an option.
- **No wildcard CORS.** A wildcard `Access-Control-Allow-Origin` would let every website read certificate lists.
- **PIN retry exhaustion.** Refusing locked tokens before login, and never retrying automatically, keeps a client from burning the user's PIN tries.

## 12. Privacy considerations

The certificate list includes the holder's name, organization, tax code and citizen ID. This is personal data. It is returned only to origins the user has allowed. `GET /v1/status` is readable by pages the user has not allowed ([Section 4.3](#43-cors)), so that they can find the helper. Those pages get only the helper version. The token and certificate counts go only to allowed origins, because they would tell any website whether the user has a token plugged in at that moment, and how many certificates are on it, which helps to fingerprint and target the user. The version alone still reveals that a helper is installed. That is the cost of discovery. Helpers SHOULD keep their request log on the local computer only, and SHOULD prune it. The reference implementation keeps 90 days.

## 13. IANA considerations

This document has no IANA actions.

## 14. References

### Normative

- [RFC2119] Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119.
- [RFC8174] Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174.
- [RFC3339] Klyne, G. and C. Newman, "Date and Time on the Internet: Timestamps", RFC 3339.
- [RFC4648] Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648.
- [RFC4918] Dusseault, L., "HTTP Extensions for Web Distributed Authoring and Versioning (WebDAV)", RFC 4918 (status code 423).
- [RFC5280] Cooper, D., et al., "Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile", RFC 5280.
- [RFC6454] Barth, A., "The Web Origin Concept", RFC 6454.
- [RFC8017] Moriarty, K., et al., "PKCS #1: RSA Cryptography Specifications Version 2.2", RFC 8017.
- [RFC8259] Bray, T., "The JavaScript Object Notation (JSON) Data Interchange Format", RFC 8259.
- [RFC9110] Fielding, R., et al., "HTTP Semantics", RFC 9110.
- [RFC9112] Fielding, R., et al., "HTTP/1.1", RFC 9112.
- [FETCH] WHATWG, "Fetch Standard", https://fetch.spec.whatwg.org/ (CORS protocol).
- [FIPS180-4] NIST, "Secure Hash Standard (SHS)", FIPS 180-4.
- [FIPS186-5] NIST, "Digital Signature Standard (DSS)", FIPS 186-5.
- [PKCS11] OASIS, "PKCS #11 Specification Version 3.1".
- [XMLDSIG] W3C, "XML Signature Syntax and Processing Version 1.1", https://www.w3.org/TR/xmldsig-core1/.
- [C14N] W3C, "Canonical XML Version 1.0", https://www.w3.org/TR/2001/REC-xml-c14n-20010315.
- [RFC4514] Zeilenga, K., "Lightweight Directory Access Protocol (LDAP): String Representation of Distinguished Names", RFC 4514.
- [RFC6931] Eastlake 3rd, D., "Additional XML Security Uniform Resource Identifiers (URIs)", RFC 6931.
- [RFC3161] Adams, C., et al., "Internet X.509 Public Key Infrastructure Time-Stamp Protocol (TSP)", RFC 3161.
- [RFC5652] Housley, R., "Cryptographic Message Syntax (CMS)", RFC 5652.
- [PADES] ETSI, "PAdES digital signatures", ETSI EN 319 142-1.

### Informative

- [RFC5480] Turner, S., et al., "Elliptic Curve Cryptography Subject Public Key Information", RFC 5480.
- [SECURE-CONTEXTS] W3C, "Secure Contexts", https://www.w3.org/TR/secure-contexts/.
- [PNA] WICG, "Private Network Access", https://wicg.github.io/private-network-access/.
- [LNA] WICG, "Local Network Access", https://wicg.github.io/local-network-access/.
- [WEBCRYPTO] W3C, "Web Cryptography Level 2", https://w3c.github.io/webcrypto/.
- [OPENAPI] OpenAPI Initiative, "OpenAPI Specification 3.1.0".
- [TCT-1450] General Department of Taxation, Decision 1450/QĐ-TCT (2021) on the data of e-invoices, amended by Decision 1510/QĐ-TCT (2022).

## Appendix A. Example client

A minimal browser client, with no library:

```js
async function findHelper() {
  for (let port = 52080; port <= 52089; port++) {
    const base = `http://127.0.0.1:${port}`;
    try {
      const r = await fetch(`${base}/v1/status`, { signal: AbortSignal.timeout(1000) });
      if (r.ok && typeof (await r.json()).version === "string") return base;
    } catch { /* try the next port */ }
  }
  throw new Error("No signing helper found");
}

const b64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)));

async function signText(text) {
  const base = await findHelper();
  const certs = await (await fetch(`${base}/v1/certificates`)).json();
  const cert = certs[0];
  const data = new TextEncoder().encode(text);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const res = await fetch(`${base}/v1/sign`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({
      certId: cert.id,
      digestAlg: "SHA-256",
      digest: b64(digest),
      document: { name: "note.txt", kind: "text", summary: text.slice(0, 80) },
    }),
  });
  const body = await res.json();
  if (!res.ok) throw new Error(body.error);
  return body; // { signature, certificate, publicKey }
}
```

## Appendix B. Planned for later versions

These items are not part of version 1. They are listed so that implementers can avoid choices that would conflict with them.

- Pairing, so that a client can authenticate the helper, and for desktop programs that cannot send an `Origin` header.
- Format-aware signing for more document types, such as XML-DSig for tax filings. E-invoices are covered by [Section 6.4](#64-post-v1signxml) and PDF by [Section 6.5](#65-post-v1signpdf).
- PAdES B-LT and B-LTA for PDF: embedded revocation data and document timestamps.
- Timestamps (RFC 3161) for `POST /v1/sign/xml`. PDF signing ([Section 6.5](#65-post-v1signpdf)) already obtains a timestamp itself, from the server named in the request, the one the user configured, or the helper's default, and fails with `timestamp_failed` if none can be had. XML signing does not yet; a client that needs a timestamp there obtains it itself.
- Hash algorithms other than SHA-256, and key types other than RSA and P-256, if Vietnamese CAs require them.
- Compatibility adapters that let OVNP answer existing vendor plugin protocols. These sit beside this protocol, not inside it.
