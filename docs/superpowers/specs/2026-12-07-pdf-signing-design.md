# PDF signing (M2) — Design

Internal working document, English only. 2026-12-07.

The user decided two things: PDF signing comes next, with timestamps from the Government CA's TSA, and the signature shows on the page as a visible box. They left the rest to the builder ("visible box, go ahead"). Everything below that is not one of those two decisions, or an earlier recorded decision (D2 in `2026-12-07-openvnpki-design.md`), is the builder's call.

## Intent

PDF is the format most Vietnamese contracts, letters and reports are signed in. Today a site can only send OVNP a SHA-256 digest with a description it wrote itself, and has to build the PDF signature on its own server. With PDF signing, the site sends the whole file. OVNP reads it and shows the user what it is. It signs the file in a form Adobe Acrobat, Foxit and other PAdES verifiers accept, adds a trusted timestamp, checks its own result, and returns the signed PDF.

The visible box matters because Vietnamese readers expect to see a signature on the page, and it survives printing. Invisible signatures only show in a reader's signature panel.

## Goals

1. A new endpoint, `POST /v1/sign/pdf`. It takes a whole PDF and returns it signed, as an incremental update that leaves the original bytes unchanged.
2. PAdES baseline signatures: B-B, and B-T when timestamped. CMS SignedData, `SubFilter /ETSI.CAdES.detached`, SHA-256, RSA PKCS#1 v1.5 or ECDSA P-256 (the key kinds the token worker supports).
3. A signature timestamp (RFC 3161) by default, from the Government CA's TSA. The order of precedence follows D2: the TSA named in the request, then the one in the user's Settings, then the default.
4. A visible box when the request gives a page and a rectangle, with text only:
   - `Ký bởi: <certificate CN>`
   - `Tổ chức: <certificate O>`, when the certificate has one
   - `Ngày ký: dd/MM/yyyy HH:mm` in the signer's local time, with the UTC offset
   Without a rectangle, the signature is invisible.
5. The approval dialog shows what OVNP read: the file name (marked as written by the site), the PDF's title, the page count, the size, the number of signatures already in it, where the box goes, which TSA is used, and the SHA-256 of the file. An "Open in Preview" button opens the exact bytes that will be signed.
6. OVNP checks its own result before returning it. It re-reads the output, checks that the ByteRange covers the whole file except the signature contents, recomputes the digest, and verifies the CMS signature against the certificate. It also verifies the timestamp token.
7. A Settings entry for the user's own TSA URL.
8. Protocol docs (EN, VI, OpenAPI), the JS SDK (`signPdf`), the SDK README (EN, VI), the test page and the main READMEs (EN, VI).

## Non-goals

- PAdES B-LT and B-LTA: embedding revocation data (a DSS dictionary with OCSP or CRL) and document timestamps. These come later, alongside XAdES for e-invoices (Decision 1233/QĐ-CT).
- Seal or handwritten-signature images in the box. Text only for now.
- Certification signatures (DocMDP), and filling an existing empty signature field the document already has. OVNP always adds its own field.
- Encrypted (password-protected) PDFs, and XFA forms.
- Rendering pages inside OVNP's window.
- The site setting `/Reason`, `/Location` or the box text. The site controls nothing the box or the dialog shows, apart from the file name, which is labelled as the site's.
- Windows and Linux "Open in Preview". That is M3; on those systems the button is hidden for now.

## Anti-goals

- OVNP never changes or rewrites the original bytes. The output is the input followed by one incremental update.
- OVNP never returns a signature it has not verified itself. If verification fails, the request fails.
- A request that needs a timestamp never returns without one. If the TSA cannot be reached, or its answer does not check out, the request fails with `timestamp_failed`.
- OVNP never contacts a TSA at a loopback, private, link-local or otherwise non-public address, whatever the URL says.
- A malformed PDF never crashes or hangs OVNP. Parsing runs off the async threads, under size limits and `catch_unwind`, a few documents at a time.
- OVNP never breaks an existing signature. The update only adds objects and replaces the catalog, the page that gets the box and its `/Annots`, as PAdES allows for adding a signature.

## Approaches

- **Reading the PDF.**
  - (a) `lopdf` (pure Rust, MIT, widely used) to read, and OVNP writes the incremental update itself, byte by byte.
  - (b) `lopdf` for both reading and writing: less code, but OVNP does not control the exact bytes, and it must find the placeholder offsets afterwards.
  - (c) Bind PDFium or qpdf: robust, but it adds a C or C++ library to build and ship on every OS.
  **Chosen: (a).** OVNP writes only a handful of objects, so its own writer stays small, and it knows every offset.
- **CMS and timestamps.**
  - (a) RustCrypto `cms` 0.3: a release candidate, and it has no RFC 3161 support.
  - (b) `cms` 0.2: stable, but it depends on `der` 0.7, while the tree already uses `der` 0.8 through `rsa` and `p256`.
  - (c) OVNP's own SignedData, ESS and TSP structures with `der` 0.8 derives, plus `x509-cert` 0.3 for certificates.
  **Chosen: (c).** The few structures OVNP needs are small and fully specified by RFC 5652, RFC 5035 and RFC 3161, and (c) adds no pre-release dependency.
- **Visible box text.**
  - (a) A standard PDF font (Helvetica). It has no Vietnamese letters with stacked diacritics, so it cannot be used.
  - (b) Embed a subset of Be Vietnam Pro Regular, which OVNP already ships under the SIL OFL (embedding is allowed). It goes in as a CIDFontType2 with `Identity-H` and a ToUnicode CMap, so copied text stays readable.
  **Chosen: (b),** with `ttf-parser` for metrics and `subsetter` for the subset.
- **Where the code lives.**
  - New crate `ovnp-cms` (`crates/cms`): DER structures, the SignedData builder, CMS and timestamp-token verification, and the RFC 3161 request and response. There is no networking in it. XAdES will reuse it.
  - New crate `ovnp-pdfsign` (`crates/pdfsign`): parse, inspect, the appearance, the incremental update, the placeholder and finish, and the self-check.
  - The gateway: the route, the TSA HTTP call, and the address filter.
  - The token worker is unchanged. It signs a digest, as it does for XML.

## Design

### Protocol: `POST /v1/sign/pdf`

Request (JSON):

```json
{
  "certId": "…",
  "pdf": "<base64>",
  "fileName": "hop-dong-12.pdf",
  "appearance": { "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 },
  "timestamp": true
}
```

- `pdf`: the file, up to 16 MiB decoded. The body limit is 22 MiB. The read deadline scales with it, as for `/v1/sign/xml`.
- `fileName`: optional, at most 255 characters after removing control characters. It is shown in the dialog as written by the site, and it is not put into the PDF.
- `appearance`: optional.
  - `page` is 1-based.
  - `x`, `y`, `width`, `height` are in PDF points (1/72 inch), **as the page is viewed**: the origin is the top-left corner of the visible page (the CropBox, or the MediaBox when there is no CropBox), after `/Rotate` is applied, with x to the right and y down. A site that draws the page with pdf.js at scale 1 can pass the coordinates of its own overlay unchanged.
  - The box must lie inside the visible page, and be at least 120 × 36 pt (width × height as viewed). Otherwise the request fails with `bad_request`.
  - OVNP converts the box to the page's default user space for the widget's `/Rect`, taking the CropBox origin (which need not be 0,0) and `/Rotate` (0, 90, 180, 270) into account. The text always reads upright as the page is viewed.
- `timestamp`:
  - `true` (the default) uses the precedence in D2.
  - `false` means no timestamp (PAdES B-B). The site takes responsibility; the dialog says "No timestamp".
  - `{ "url": "http://…" | "https://…" }` names a TSA, which comes first in the precedence.

Response:

```json
{ "pdf": "<base64>", "certificate": "<base64 DER>", "timestamp": { "time": "2026-12-07T05:01:02Z", "tsa": "tsa.ca.gov.vn" } }
```

`timestamp` is `null` when none was requested.

Errors use existing codes where they fit: `bad_request`, `bad_document`, `too_large`, `no_such_certificate`, `denied`, `cancelled`, `pin_locked`, `token_removed` and `internal`. There is one new code:
- `timestamp_failed` (HTTP 502): the TSA could not be reached, refused, or its answer did not check out. The signature made on the token is discarded.

This is a backward-compatible minor revision (§10 of the protocol allows new endpoints and error codes). The protocol's TSA paragraph (line 531) is updated to describe what now exists.

### Reading and refusing (`ovnp-pdfsign::inspect`)

**Refused with `bad_document`:**
- The file does not start with `%PDF-1.` or `%PDF-2.`.
- lopdf cannot parse it, or the cross-reference chain is not intact. OVNP checks this itself rather than relying on lopdf: it reads the last `startxref` from the file's tail, follows every `/Prev` (and `/XRefStm`) offset, and requires each to land on an `xref` keyword or an xref stream object. OVNP's update chains to that last `startxref` exactly.
- `/Encrypt` is present.
- `/AcroForm /XFA` is present.
- A DocMDP certification signature with `/P 1` or `/P 2` is present. `/P 1` allows no change; `/P 2` allows signing only existing empty fields, and OVNP always adds its own field and widget, which a verifier would report as a forbidden change. `/P 3` (annotations allowed) is accepted. FieldMDP locks (`/Lock`) cover only the fields they name; OVNP's new field is not one of them, so they do not cause a refusal.
- The file has more than 2,000 pages or 500,000 objects.

**Read and shown:**
- The page count.
- The title, from `/Info /Title`, decoded from PDFDocEncoding or UTF-16BE, cut to 200 characters, with control characters removed. If there is none, the dialog shows "—".
- The number of existing signature fields that hold a signature.
- The PDF version.
- The SHA-256 of the received file.

**Warnings:**
- The file already has signatures. They stay valid, and the dialog says so.
- The box overlaps an existing signature widget on that page.

### The incremental update (`ovnp-pdfsign::prepare`)

The update appends these objects after the original bytes, numbered from the original `/Size`:

1. **Signature dictionary:**
   - `/Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached`
   - `/M (D:…)`: the signing time from the local clock
   - `/ByteRange [0 a b c]`: a fixed-width placeholder, patched in place
   - `/Contents <00…>`: a placeholder of 32,768 bytes (65,536 hex digits). A CMS that does not fit is an internal error. Signer certificate plus timestamp token is about 6–10 KiB, so this leaves room for chains later.
2. **Signature field and widget, merged into one object:**
   - `/FT /Sig /T (OVNP Signature N)`, where N is the first free number
   - `/V <sig>`, `/P <page>`, `/Rect`, `/F 132` (Print + Locked)
   - `/AP << /N <form> >>` for a visible box; for an invisible one, `/Rect [0 0 0 0]` and an empty form
3. **Appearance form XObject.** `/BBox` is `[0 0 w h]` with w and h the box's size **as viewed**. For `/Rotate` 90 and 270 that is the `/Rect` with width and height swapped; `/Matrix` rotates the BBox onto the `/Rect` (PDF 12.5.5 maps the transformed BBox to `/Rect`, so unswapped sizes would squash the text). For 0 and 180 the sizes are not swapped.
   - a 0.75 pt border in dark grey
   - the text lines, shrunk to fit; very long names break at spaces
   - its resources name the embedded font
4. **Font objects:** the Type0 font, the CIDFontType2 descendant with `/W` widths, the FontDescriptor, the FontFile2 subset (Flate-compressed), and the ToUnicode CMap.
5. **A new version of the catalog** with `/AcroForm`. The existing AcroForm, if any, is kept with this field added to `/Fields` and `/SigFlags 3`. If AcroForm is an indirect object, that object is rewritten instead.
6. **A new version of the page,** with the widget added to `/Annots`. If `/Annots` is an indirect array, that array object is rewritten instead.

**The cross-reference section:**
- If the original's last section is a classic xref table, OVNP writes a classic table and a trailer with `/Prev`, `/Root`, `/Size`, and `/Info` carried over.
- If it is an xref stream, OVNP writes an uncompressed xref stream with the same entries.
- A hybrid file is updated with a classic table and `/Prev` only. Its own `/XRefStm` stays in the original trailer, which readers reach through `/Prev`; OVNP does not copy it.
- `/ID`: the first string is kept; the second is replaced with a new random 16-byte value, as ISO 32000 asks for an updated file. Without an `/ID`, OVNP adds one.

The ByteRange digest is SHA-256 over `[0, a)` and `[b, b+c)`, where `[a, b)` spans `<…>` of `/Contents`.

### CMS (`ovnp-cms`)

**SignedData:**
- version 1
- digestAlgorithms {sha256}
- encapContentInfo id-data with no content (detached)
- the signer certificate only (the token's intermediate certificates come with B-LT)
- one SignerInfo

**SignerInfo:**
- version 1, `issuerAndSerialNumber`
- signed attributes, in DER SET order:
  - contentType
  - messageDigest (the ByteRange digest)
  - signingCertificateV2 (ESS, SHA-256 of the certificate)
  There is no signingTime attribute: PAdES baseline puts the time in `/M`.
- signatureAlgorithm:
  - `sha256WithRSAEncryption` for RSA
  - `ecdsa-with-SHA256` for P-256, with the token's raw `r‖s` converted to a DER `Ecdsa-Sig-Value`
- unsigned attributes: `id-aa-signatureTimeStampToken` with the TimeStampToken, when timestamped

The digest of the DER-encoded signed attributes (as a SET, tag 0x31) goes to the existing approval-and-sign flow, just as `SignedInfo`'s digest does for XML.

### Timestamps

**The request:** a `TimeStampReq` with these fields:
- version 1
- messageImprint: SHA-256 of the SignerInfo's signature value
- a random 64-bit nonce
- `certReq true`

It is sent with HTTP POST, `Content-Type: application/timestamp-query`. The timeout is 15 s, and the response is limited to 64 KiB.

**HTTP client:** reqwest with rustls, and certificates checked by the operating system's verifier (`rustls-platform-verifier`), so Vietnamese CAs the system trusts also work. Proxies are switched off for TSA calls: a proxy would make the connection, and the address filter could not hold. On a network that only allows the web through a proxy, timestamps fail with `timestamp_failed`, and the site can retry with `timestamp: false`.

**The default TSA:** `http://tsa.ca.gov.vn`, with `http://ca.gov.vn/tsa` tried if the first fails to connect. These are the addresses from D2. Checked on 2026-12-07: `http://tsa.ca.gov.vn` answered over plain http on the first request (one request in all; the fallback was not needed and was not tried, and https was not tried). The signer certificate's common name is "Máy chủ cấp dấu thời gian 02". The answer is saved as `crates/cms/tests/vectors/tsa-ca-gov-vn.tsr`.

**Address filter:**
- Allowed schemes: `http` and `https` only.
- The host is resolved once.
- Every resolved address must be globally routable: no loopback, private, link-local, CGNAT, multicast, unspecified or documentation ranges, for IPv4 or IPv6, including IPv4-mapped addresses.
- The connection goes to the checked address (reqwest `resolve`), so DNS cannot change between the check and the connection.
- Redirects are not followed.

**Checks on the response:**
- `PKIStatus` is granted or grantedWithMods.
- The token is SignedData with eContentType id-ct-TSTInfo.
- The nonce and the messageImprint match.
- The token's signature verifies with the TSA certificate it carries.
- That certificate has the critical extended key usage `id-kp-timeStamping`.
- genTime is within 10 minutes of the local clock.

OVNP does not check the TSA's chain of trust. Verifiers do that, and the dialog names the TSA.

**What the user sees:** the timestamp request goes out after the token has signed, so the PIN has already been typed. If it fails, the dialog has already closed, so the app shows a failure message saying that the timestamp could not be obtained and nothing was signed. The site gets `timestamp_failed`.

**Settings:** a "Timestamp server" field on the Settings page. Empty means the Government CA (the default). A non-empty value must be an http(s) URL; it is checked when saved, and the address filter applies when it is used. It is stored in the existing settings file.

### Approval dialog

The same window as for XML, with `DocumentKind::Pdf` and these rows:

```
Ký tài liệu PDF
Tệp (trang web đặt tên)   hop-dong-12.pdf
Tiêu đề                   Hợp đồng mua bán số 12/2026
Số trang                  4 trang · 312 KB · PDF 1.7
Chữ ký hiển thị           Trang 1, góc dưới bên phải
Dấu thời gian             tsa.ca.gov.vn (mặc định)
Mã băm SHA-256            9F2C…41AB
[ Mở bằng Preview ]
⚠ Tệp đã có 1 chữ ký. Chữ ký đó vẫn còn hiệu lực.
```

- The box position is described in words (page, and the nearest of nine regions), not as numbers.
- "Open in Preview":
  - writes the received bytes to a new file `<random>.pdf` inside a fresh directory under the user's temporary folder, created with mode 0700;
  - runs `open -a Preview <file>` (Preview runs no PDF JavaScript);
  - deletes the file when the dialog closes.
- A note that stays residual: a crafted PDF can look different in different readers. Preview shows what Preview draws, and incremental updates already in the file are signed as they are. This is the known limit of signing a format OVNP does not render itself.

### Self-check (`ovnp-pdfsign::finish`)

1. Patch the hex CMS into `/Contents`, padded with zeros.
2. Re-read the output with lopdf, without repair.
3. Find OVNP's signature dictionary through the new catalog.
4. Check that `/ByteRange` starts at 0, ends at the end of the file, and that the gap is exactly the `/Contents` string.
5. Recompute the digest and match it to messageDigest.
6. Verify the SignerInfo signature with the certificate's public key, using the existing `rsa` and `p256` crates.
7. Re-verify the timestamp token as above.

Any failure fails the request with `internal`, and the output is dropped.

### Gateway

- A new route with its own body limit (22 MiB) and read deadline.
- A semaphore of 2 for PDF work, separate from the XML one.
- The flow: decode → inspect and prepare (blocking thread) → approval and sign (`run_sign`) → build the CMS → timestamp (async, with the filter) → finish and self-check (blocking thread) → respond.
- The request log records the file name, the title, the page count and the TSA host. It never records the file or its digest beyond what XML logs.

### JS SDK

- `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? })`. `pdf` is a `Blob`, an `ArrayBuffer` or a `Uint8Array`.
- It returns `{ pdf: Uint8Array, certificate, timestamp }`.
- `helpText` gains `timestamp_failed` in EN and VI.
- Types go in `ovnp.d.ts`, with tests.

### Tests

- Unit tests in both crates:
  - DER encodings against known vectors
  - RFC 3161 parsing of recorded TSA responses
  - the address filter table
  - refusal cases
  - classic, xref-stream and hybrid files
  - an existing signature staying valid
  - every `/Rotate` value
- Fixtures are generated, never real documents: small PDFs written by test code, plus PDFs made on this machine by macOS's own tools (`cupsfilter` text to PDF, or `textutil`), which hold only made-up text.
- An independent verifier, as `scripts/verify-pdf.sh`:
  - pyHanko in an isolated virtualenv validates the signature, the timestamp and the incremental-update integrity;
  - `openssl cms -verify` and `openssl ts -verify` check the extracted parts.
  pyHanko is a test tool only, never a dependency.
- End-to-end through the gateway with SoftHSM, plus a local fake TSA in tests (a real TSA only in a manual check).
- A screenshot of the dialog with SoftHSM only, in EN and VI.

## Builder's calls (for the user to check)

1. The box text and layout, in Vietnamese only, since the documents are Vietnamese: "Ký bởi", "Tổ chức", "Ngày ký", with a thin border.
2. Timestamps are on by default. A site can turn them off. If the TSA fails, the whole request fails rather than returning an untimestamped signature.
3. The box shows the signer's clock. When timestamped, the trusted time is in the timestamp token, which readers show in their signature panel.
4. `ETSI.CAdES.detached`, not the older `adbe.pkcs7.detached`. Acrobat and Foxit accept both. PAdES is the ETSI standard the Vietnamese signature regulations point to.
5. 16 MiB maximum PDF.
6. Only the signer's certificate goes into the CMS, for now.
7. The box position is given as the page is viewed, from its top-left corner, so web developers can pass the coordinates of an overlay drawn on a pdf.js canvas.
8. Documents certified with DocMDP `/P 1` or `/P 2` are refused; `/P 3` is accepted.
9. TSA calls never use a proxy, and HTTPS TSAs are checked with the operating system's certificate store.

## Left to the builder

Exact crate versions, the module layout inside the crates, the text-fitting algorithm, the error message wording, the fixture generation, and the test page layout.
