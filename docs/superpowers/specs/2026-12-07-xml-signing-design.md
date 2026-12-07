# XML signing (M2, first part) — Design

Internal working document, English only. 2026-12-07. The user asked for XML signing first among the M2 items and said "go" instead of answering design questions, so every decision below is the builder's call unless marked otherwise.

## Intent

Today a site sends OVNP a SHA-256 digest and a description it wrote itself. The user approves a hash. The protocol's security section names the gap: an allowed site could describe one document and sign another. With format-aware signing OVNP reads the document itself, shows the user what is in it, computes the digests and returns the signed document.

E-invoices are the most common XML a Vietnamese business signs, so they come first.

## Goals

1. A new endpoint, `POST /v1/sign/xml`, that takes a whole XML document and a profile name and returns the signed document.
2. Profile `vn-einvoice`: the seller's signature on an e-invoice in the General Department of Taxation format (Decision 1450/QĐ-TCT as amended by 1510/QĐ-TCT).
3. The approval dialog shows the invoice as OVNP read it: document (invoice name, series and number), buyer, amount, format and size, digest. This is the layout already drawn in `docs/design/canvas/SignRequest.dc.html`.
4. OVNP checks its own result before returning it: it re-parses the signed XML, recomputes both digests and verifies the signature with the certificate's public key.
5. Protocol docs (EN, VI, OpenAPI) and the test page cover the new endpoint.

## Non-goals

- Tax returns (HTKK/eTax). Public descriptions disagree on the signed node's id (`_NODE_TO_SIGN` or `NODETOSIGN`). That profile waits for a real sample file. The engine is shared, so it should be a small addition.
- Buyer and tax-authority signatures (`DSCKS/NMua`, `CQT`).
- Timestamps. The e-invoice format has no place for an RFC 3161 token; it carries a `SigningTime` the signer states. TSA support lands with PDF (PAdES).
- A generic "sign any XML" endpoint. Only named profiles, so OVNP always knows what it is showing.
- Plugins for custom protocols (the user set this aside).

## Anti-goals

- OVNP must never sign XML it cannot show. Every shown field comes from the same parsed document whose digest is signed.
- The site cannot add text to the dialog for this endpoint. There is no `document` member; the name is built from the invoice.
- No signature that independent verifiers might reject. Where XML canonicalization implementations are known to disagree, OVNP refuses the document instead of guessing.
- No DTDs or entity expansion (XXE, billion laughs).

## Approaches

- **Canonicalization (C14N) library.** (a) Bind libxml2/xmlsec1: battle-tested, but adds a C dependency to install and bundle on every OS. (b) A young pure-Rust XML-security crate: unknown authors and review history, in a signing app. (c) Our own inclusive C14N 1.0 on `roxmltree`, about 200 lines, tested against libxml2's output (lxml) and an independent XML-DSig verifier (signxml). **Chosen: (c).**
- **Endpoint.** (a) Add `format` to `/v1/sign`. That mixes two bodies and two responses in one route. (b) A new route `/v1/sign/xml` with its own body limit. **Chosen: (b).** It is a minor, backward-compatible protocol revision (§10 allows new endpoints and error codes).
- **Where the signing happens.** The gateway prepares the signature (digests, the `SignedInfo` to sign), runs the existing approval-and-sign flow on the `SignedInfo` digest, then assembles the document. The token worker is unchanged.

## Design

### Crate `ovnp-xmldsig` (new, `crates/xmldsig`)

- `c14n`: inclusive Canonical XML 1.0 without comments for one element subtree of a `roxmltree` document. The apex element gets every in-scope namespace declaration. Qualified names and prefixes come from the source text. Escaping, attribute order and namespace order follow the W3C recommendation.
- `einvoice`: the profile.
  - **Parse.** No DTD. Root must be `HDon` (no namespace). Exactly one `DLHDon` child with an `Id` attribute, and that `Id` value occurs once in the document.
  - **Show.** `THDon` (invoice name), `KHMSHDon`+`KHHDon` (series), `SHDon` (number), `NLap` (date), seller `Ten`/`MST`, buyer `Ten` (else `HVTNMHang`) and `MST`, `TToan/TgTTTBSo` (total) and `DVTTe` (currency, default VND). All are read from inside `DLHDon`. Missing optional fields show as "—".
  - **Warn** when the seller's tax code (`NBan/MST`) differs from the tax code in the signing certificate. The user can still sign: a mistake is likely, but an agent signing for a branch is possible.
  - **Place.** The signature goes into `HDon/DSCKS/NBan`, which must have no element children (already signed means refused). Without `DSCKS`, OVNP appends `<DSCKS><NBan>…</NBan></DSCKS>` as the last child of `HDon`.
  - **Refuse** when an ancestor of `DLHDon` or `NBan` carries an `xml:` attribute (implementations disagree on C14N 1.0 inheritance), or when the ids OVNP adds (`seller`, `SigningTime`) already exist.
- **Signature layout** (no whitespace between elements):

  ```xml
  <Signature xmlns="http://www.w3.org/2000/09/xmldsig#" Id="seller">
    <SignedInfo>
      <CanonicalizationMethod Algorithm="http://www.w3.org/TR/2001/REC-xml-c14n-20010315"/>
      <SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>  (ecdsa-sha256 for P-256)
      <Reference URI="#<DLHDon Id>">
        <Transforms><Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/></Transforms>
        <DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/><DigestValue>…</DigestValue>
      </Reference>
      <Reference URI="#SigningTime"><DigestMethod …sha256/><DigestValue>…</DigestValue></Reference>
    </SignedInfo>
    <SignatureValue>…</SignatureValue>
    <KeyInfo><X509Data><X509SubjectName>…</X509SubjectName><X509Certificate>…</X509Certificate></X509Data></KeyInfo>
    <Object Id="SigningTime"><SignatureProperties><SignatureProperty Target="#seller"><SigningTime>2026-12-07T10:15:00</SigningTime></SignatureProperty></SignatureProperties></Object>
  </Signature>
  ```

  `SigningTime` is Vietnam time (UTC+7, no daylight saving), written without an offset, as in published samples. Digests are computed in the context of the final document: the signature skeleton is spliced in, the document is re-parsed, `DLHDon` and `Object` are canonicalized, the digests are filled in, then `SignedInfo` is canonicalized and hashed. The original bytes outside the inserted signature are kept exactly as sent.
- `prepare(xml, cert_der, key, signing_time) -> Prepared { digest, summary, … }` and `Prepared::finish(signature) -> Result<String>`. `finish` runs the self-check (goal 4) using the `rsa` and `p256` crates already in the workspace.

### Gateway

- `POST /v1/sign/xml`, body `{ "certId", "profile": "vn-einvoice", "xml": "<base64 of UTF-8 XML>" }`. Body limit **4 MiB** for this route (invoices with many lines exceed the 64 KiB of `/v1/sign`).
- Errors: the existing ones, plus `400 bad_document` (not UTF-8, not well-formed, has a DTD, does not match the profile, or one of the refusals above) and `400 unknown_profile`.
- Success `200 { "xml": "<base64 signed XML>", "certificate": "<base64 DER>" }`.
- The request goes through the same origin gate, sign lock, silent-grant rules, approval dialog, PIN handling and request log as `/v1/sign`. The logged document name is the one built from the invoice.

### Core and app

- `DocumentMeta` gains `details: Option<DocumentDetails>`: rows of (label key, value) and warnings, filled only by format-aware profiles. With details present the dialog shows those rows instead of the site's summary, plus "Format: XML invoice, 4.1 KB" and the warning line.
- New EN and VI strings.

## Testing

- C14N vectors whose expected output was produced by libxml2 (lxml 6.2.1) and committed as literals.
- Profile tests: field extraction, each refusal, placement in all three `NBan` shapes (missing `DSCKS`, `<NBan/>`, `<NBan></NBan>`).
- An end-to-end gateway test that signs a sample invoice with a software key and verifies the result.
- During development, signed output from SoftHSM is checked with signxml (Python) as an independent verifier. This is not part of `cargo test`.

## Left to the builder

Module layout inside the crate, string keys, the exact sample invoice used in tests (invented data only).
