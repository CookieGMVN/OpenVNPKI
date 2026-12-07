# PDF Signing Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** `POST /v1/sign/pdf` takes a whole PDF and returns it signed (PAdES B-B or B-T), with a visible text box when asked, after the user approves it in OVNP's dialog.

**Architecture:**
- `ovnp-cms` (new) builds and verifies CMS SignedData and RFC 3161 timestamp tokens, with no networking.
- `ovnp-pdfsign` (new) reads a PDF with lopdf, refuses what it can't sign safely, and draws the box. It writes its own incremental update with a placeholder, then patches in the CMS and checks the result.
- The gateway runs the flow: prepare → existing approval-and-sign → CMS → TSA (through an injectable `Timestamper`) → finish.
- The app shows the PDF's details and opens the bytes in Preview.

**Tech Stack:** Rust 2024 workspace, lopdf 0.48, der 0.8 (derive, oid), x509-cert 0.3, ttf-parser 0.25, subsetter 0.2, flate2, reqwest 0.12 with rustls and rustls-platform-verifier, egui 0.38, plain JS SDK (node:test).

**Spec:** `docs/superpowers/specs/2026-12-07-pdf-signing-design.md`

## Global Constraints

- Work in worktree `/private/tmp/claude-501/s/635087314322/scratchpad/wt-pdf` on branch `pdf-signing`, with `CARGO_TARGET_DIR=/private/tmp/claude-501/s/635087314322/scratchpad/target-pdf`. Never share a target dir with another worktree.
- Never touch the user's real token. Tests use SoftHSM or the gateway's fake backend. Never sign or log in on a real token. Take screenshots only after `ioreg -p IOUSB -w0` shows no token, and only with SoftHSM or made-up data.
- Fixtures are generated or made-up. Never commit real documents.
- PDF up to 16 MiB decoded; body limit 22 MiB; at most 2 PDFs prepared at once.
- `/Contents` placeholder: 32,768 bytes (65,536 hex digits).
- The default TSA is `http://tsa.ca.gov.vn`, with fallback `http://ca.gov.vn/tsa`. Timeout 15 s; response at most 64 KiB; genTime within 10 minutes; no proxy, no redirects, public addresses only.
- Box: at least 120 × 36 pt as viewed, inside the visible page. Coordinates are in points, from the top-left of the page as viewed, after `/Rotate`. Text: `Ký bởi: <CN>`, `Tổ chức: <O>` (only when the certificate has an O), `Ngày ký: dd/MM/yyyy HH:mm` plus the UTC offset; a 0.75 pt dark-grey border; Be Vietnam Pro Regular.
- **Refusals (`bad_document`):** the file does not start with `%PDF-1.`/`%PDF-2.`; lopdf fails; the xref chain is broken; `/Encrypt`; `/AcroForm /XFA`; DocMDP `/P 1` or `/P 2`; more than 2,000 pages or 500,000 objects.
- **New error code:** `timestamp_failed`, HTTP 502.
- **User-facing docs are EN + VI**, and English governs. Internal docs under `docs/superpowers` are English only.
- **Formatting:**
  - Don't run whole-file `cargo fmt` on `worker.rs`, `approval.rs`, `softhsm.rs` or `app.rs` (not fmt-clean on main). Format only your own hunks there.
  - New files must be `rustfmt --edition 2024` clean.
- **Commits:**
  - End each message with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`.
  - No merge or push without asking the user.
- Every task ends with `cargo test --workspace` green and `cargo clippy --workspace --all-targets -- -D warnings` clean.

## Review Focus

1. **PDFs from ordinary tools.** PDFs from macOS Quartz (Print to PDF), LibreOffice and Word, with object streams, xref streams, or linearization, must sign and validate. Pinned by `signs_quartz_pdf` and `signs_object_stream_pdf` in Task 5, and by the pyHanko run in Task 12.
2. **Signing twice.** Signing an OVNP-signed PDF again must keep the first signature valid. Pinned by `second_signature_keeps_first_valid` in Task 5.
3. **Odd page geometry.** On a page with a CropBox not at 0,0 and `/Rotate 90`, the box lands where the site pointed as the page is viewed, with the text upright. Pinned by `viewed_box_maps_to_rect` (Task 4), and checked by eye in Task 12.
4. **Text that's hard to fit.** A Vietnamese name with stacked diacritics, or one of 64+ characters, must render with the right glyphs and fit the box. Pinned by `long_vietnamese_name_fits` (Task 4) and `tounicode_round_trips` (Task 4).
5. **A TSA that answers badly.** A wrong nonce or imprint, an HTML error page, or a slow server must end in `timestamp_failed`, a logged error, and no PDF returned. Pinned by `tsa_bad_answers_fail_request` (Task 9).

---

### Task 1: `ovnp-cms`: SignedData build and verify

**Files:**
- Create: `crates/cms/Cargo.toml`, `crates/cms/src/lib.rs`, `crates/cms/src/asn1.rs` (der structs and OIDs), `crates/cms/src/signed_data.rs`
- Modify: root `Cargo.toml` (members; workspace deps `der = { version = "0.8", features = ["derive", "oid", "alloc"] }`, `x509-cert = "0.3"`, `const-oid = "0.10"`)

**Interfaces:**
- Produces:
  - `pub enum KeyAlg { Rsa, P256 }`
  - `pub struct SignedAttrs { pub der: Vec<u8>, pub digest: [u8; 32] }`: `der` is the SET (tag 0x31) encoding; `digest` is its SHA-256.
  - `pub fn signed_attrs(content_digest: &[u8; 32], cert_der: &[u8]) -> Result<SignedAttrs, CmsError>`: contentType id-data, messageDigest, signingCertificateV2 (SHA-256 of the cert), in DER SET order. No signingTime.
  - `pub fn ecdsa_raw_to_der(rs: &[u8]) -> Result<Vec<u8>, CmsError>`: 64-byte r‖s to `Ecdsa-Sig-Value`.
  - `pub fn signed_data(attrs: &SignedAttrs, signature: &[u8], cert_der: &[u8], alg: KeyAlg, unsigned_tst: Option<&[u8]>) -> Result<Vec<u8>, CmsError>`: ContentInfo(SignedData v1, detached, the signer cert only, SignerInfo v1 issuerAndSerialNumber). `signature` is the token's raw output: PKCS#1 v1.5 for RSA, r‖s for P-256 (converted inside). `unsigned_tst` is a TimeStampToken ContentInfo DER, added as `id-aa-signatureTimeStampToken`.
  - `pub struct Verified { pub cert_der: Vec<u8>, pub signature_value: Vec<u8>, pub tst: Option<Vec<u8>> }`
  - `pub fn verify_detached(cms_der: &[u8], content_digest: &[u8; 32]) -> Result<Verified, CmsError>`: checks messageDigest, the signed-attrs signature with the embedded cert's key (via `rsa` and `p256`), and the signingCertificateV2 hash.
  - `pub fn signature_value(cms_der: &[u8]) -> Result<Vec<u8>, CmsError>`: the SignerInfo signature octets (DER form for ECDSA).
  - `pub enum CmsError` (thiserror)

- [ ] **Step 1: Write the failing tests** in `signed_data.rs` `#[cfg(test)]`.
  - Generate an RSA-2048 and a P-256 key, with certs from `rcgen` (dev-dependency).
  - `signs_and_verifies_rsa` / `signs_and_verifies_p256`: build attrs over `[7u8; 32]` and sign `attrs.digest` in-test (RSA PKCS#1 v1.5 with the SHA-256 DigestInfo; P-256 prehash giving r‖s). Then `verify_detached(&signed_data(..), &[7u8;32])` returns `Ok`, with `cert_der` equal to the input.
  - `wrong_content_digest_fails`: verify with `[8u8;32]` → `Err`.
  - `signed_attrs_have_no_signing_time`: the `attrs.der` OIDs are exactly contentType, messageDigest, signingCertificateV2, in that order.
  - `ecdsa_raw_to_der_strips_and_pads`: `r = 0x00…01`, `s = 0x80…` → INTEGERs `02 01 01` and `02 21 00 80…`.
  - `openssl_accepts_detached_cms` (`#[ignore]`, runs `openssl cms -verify -binary -noverify -inform DER -content <file>` when `openssl` is on PATH): sign a real content file's SHA-256 and expect exit 0.
- [ ] **Step 2: Run** `cargo test -p ovnp-cms`. Expected: compile failure, because the functions are not defined.
- [ ] **Step 3: Implement** the structs with `der` derives in `asn1.rs` (ContentInfo, SignedData, SignerInfo, IssuerAndSerialNumber, Attribute, EssCertIdV2, SigningCertificateV2) and the functions above. Take the issuer and serial from `x509_cert::Certificate::from_der`.
- [ ] **Step 4: Run** `cargo test -p ovnp-cms`, then `cargo test -p ovnp-cms -- --ignored`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(cms): CMS SignedData for PAdES, with verification`.

### Task 2: `ovnp-cms`: RFC 3161 request and response

**Files:**
- Create: `crates/cms/src/tsp.rs`, `crates/cms/src/test_tsa.rs` (behind feature `test-tsa`)

**Interfaces:**
- Consumes: Task 1's `asn1` types and `verify_*` helpers.
- Produces:
  - `pub struct TsRequest { pub der: Vec<u8>, pub nonce: u64, pub imprint: [u8; 32] }`
  - `pub fn ts_request(signature_value: &[u8]) -> TsRequest`: version 1, SHA-256 imprint of `signature_value`, a random nonce (`getrandom`), `certReq true`.
  - `pub struct TimeStamp { pub token_der: Vec<u8>, pub gen_time: time::OffsetDateTime, pub tsa_subject: String }`
  - `pub fn check_ts_response(resp_der: &[u8], req: &TsRequest, now: OffsetDateTime) -> Result<TimeStamp, TspError>`: status granted/grantedWithMods; eContentType id-ct-TSTInfo; nonce and imprint match; the token's signature verifies with its embedded cert; that cert has critical EKU id-kp-timeStamping; |genTime − now| ≤ 10 min.
  - `pub fn verify_token(token_der: &[u8], signature_value: &[u8]) -> Result<TimeStamp, TspError>`: the same checks without nonce or time, for the self-check.
  - `pub mod test_tsa` (feature `test-tsa`): `pub struct FakeTsa { … }` with `FakeTsa::new() -> FakeTsa` (rcgen RSA key, cert with critical timeStamping EKU) and `fn respond(&self, req_der: &[u8], tweak: Tweak) -> Vec<u8>`. `pub enum Tweak { None, WrongNonce, WrongImprint, Rejected, NoEku, OldTime }`.

- [ ] **Step 1: Write the failing tests.** For each `Tweak` variant: `None` → `Ok`, with `gen_time` within 1 s of now. Each other variant → `Err`, with the matching `TspError` variant (`NonceMismatch`, `ImprintMismatch`, `Rejected`, `NotTimestampingCert`, `TimeOutOfRange`). Also `garbage_response_fails` (input `b"<html>"`) and `request_der_round_trips` (decode `der` back and compare nonce and imprint).
- [ ] **Step 2: Run** `cargo test -p ovnp-cms --features test-tsa`. Expected: compile failure.
- [ ] **Step 3: Implement** `tsp.rs` (TimeStampReq, TimeStampResp, PKIStatusInfo, TSTInfo, MessageImprint) and `test_tsa.rs`, reusing Task 1's builder for the TSA's SignedData with encapsulated TSTInfo.
- [ ] **Step 4: Run** the same command. Expected: all pass.
- [ ] **Step 5: Commit** `feat(cms): RFC 3161 timestamp request and checked response`.

### Task 3: `ovnp-pdfsign`: reading and refusing

**Files:**
- Create: `crates/pdfsign/Cargo.toml` (lopdf 0.48, sha2, flate2, thiserror, time), `crates/pdfsign/src/lib.rs`, `crates/pdfsign/src/inspect.rs`, `crates/pdfsign/src/xref.rs`, `crates/pdfsign/src/testpdf.rs` (`#[cfg(any(test, feature = "testpdf"))]`)

**Interfaces:**
- Produces:
  - `pub struct Inspected { pub pages: u32, pub title: Option<String>, pub version: String, pub signatures: u32, pub sha256: [u8; 32], pub xref: XrefKind, pub last_startxref: u64 }`
  - `pub enum XrefKind { Table, Stream, Hybrid }`
  - `pub fn inspect(pdf: &[u8]) -> Result<(lopdf::Document, Inspected), PdfError>`
  - `pub enum PdfError { NotPdf, Unreadable, BrokenXref, Encrypted, Xfa, Certified(u8), TooBig, BadBox(&'static str), Internal(String) }`
  - `xref::chain(pdf: &[u8]) -> Result<(XrefKind, u64), PdfError>`: reads the last `startxref` itself, and follows `/Prev` and `/XRefStm`; each must land on `xref` or an `N G obj` holding `/Type /XRef`.
  - `testpdf` builders, returning `Vec<u8>`:
    - `simple(pages: u32)`
    - `with_xref_stream()`
    - `hybrid()`
    - `encrypted()`
    - `xfa()`
    - `certified(p: u8)`
    - `rotated(rotate: i64, cropbox: [f32; 4])`
    - `titled(title_utf16: &str)`
    - `broken_prev()`

- [ ] **Step 1: Write the failing tests:**
  - `inspect_simple`: pages 3, version "1.7", signatures 0, Table, `sha256` = SHA-256 of the input.
  - `title_utf16_decoded`: `titled("Hợp đồng\u{0007}")` gives "Hợp đồng" (control character removed).
  - `refuses_each`: `encrypted` → Encrypted; `xfa` → Xfa; `certified(1)` → Certified(1); `certified(2)` → Certified(2); `broken_prev` → BrokenXref; `b"hello"` → NotPdf.
  - `accepts_certified_p3`.
  - `xref_kinds`: Stream, Hybrid.
  - `unwinds_are_caught`: a truncated `simple(1)[..200]` returns `Err`, without a panic, through `catch_unwind` inside `inspect`.
- [ ] **Step 2: Run** `cargo test -p ovnp-pdfsign`. Expected: compile failure.
- [ ] **Step 3: Implement.** Check the page and object limits (2,000 / 500,000) before walking the pages. Decode the title from PDFDocEncoding or UTF-16BE, cut it to 200 chars, and drop control characters. Count `/FT /Sig` fields that have a `/V`.
- [ ] **Step 4: Run** the tests. Expected: all pass.
- [ ] **Step 5: Commit** `feat(pdfsign): read PDFs and refuse what cannot be signed safely`.

### Task 4: `ovnp-pdfsign`: geometry, font and appearance

**Files:**
- Create: `crates/pdfsign/src/geometry.rs`, `crates/pdfsign/src/font.rs`, `crates/pdfsign/src/appearance.rs`
- Modify: `crates/pdfsign/Cargo.toml` (ttf-parser 0.25, subsetter 0.2). The font bytes come from `include_bytes!("../../../app/assets/fonts/BeVietnamPro-Regular.ttf")`. Copy `OFL.txt` reference into the crate docs comment.

**Interfaces:**
- Produces:
  - `pub struct ViewedBox { pub page: u32, pub x: f32, pub y: f32, pub width: f32, pub height: f32 }`
  - `pub struct Placement { pub rect: [f32; 4], pub bbox: [f32; 4], pub matrix: [f32; 6] }`
  - `geometry::place(b: &ViewedBox, visible: [f32; 4], rotate: i64) -> Result<Placement, PdfError>`. `visible` is the CropBox (or MediaBox) in default user space. It enforces "inside the visible page" and the 120 × 36 minimum, and returns `BadBox` otherwise. `bbox = [0,0,width,height]` as viewed, with `rect` and `matrix` per `/Rotate` (spec: for 90 and 270, `rect` has the sizes swapped).
  - `pub struct BoxText { pub signer: String, pub org: Option<String>, pub when: time::OffsetDateTime }`
  - `appearance::lines(t: &BoxText) -> Vec<String>`: exact copy `Ký bởi: {signer}`, `Tổ chức: {org}`, `Ngày ký: {dd/MM/yyyy HH:mm} (UTC{+hh:mm})`.
  - `pub struct FontObjects { pub type0: lopdf::Dictionary, pub descendant: lopdf::Dictionary, pub descriptor: lopdf::Dictionary, pub file2: lopdf::Stream, pub to_unicode: lopdf::Stream }`
  - `font::subset(text: &str) -> Result<(FontObjects, impl Fn(&str) -> Vec<u8>), PdfError>`: the subset font and a glyph-id encoder for `Identity-H`.
  - `appearance::form(t: &BoxText, p: &Placement) -> Result<(lopdf::Stream, FontObjects), PdfError>`: content stream and resources (the font as `/F1`, a placeholder reference that Task 5 renumbers).

- [ ] **Step 1: Write the failing tests:**
  - `viewed_box_maps_to_rect`: for each rotate in 0, 90, 180, 270, with visible `[10, 20, 622, 812]`, the viewed box `(x 400, y 700, w 180, h 60)` maps the four viewed corners through the rotation to `rect`'s corners (±0.01). For 90 and 270, `rect` width = 60 and height = 180.
  - `box_outside_page_refused` / `box_too_small_refused`: give `BadBox`.
  - `lines_exact`: signer "NGUYỄN VĂN A", org "CÔNG TY TNHH B", `when` 2026-12-07 14:05 at +07:00 gives `["Ký bởi: NGUYỄN VĂN A", "Tổ chức: CÔNG TY TNHH B", "Ngày ký: 07/12/2026 14:05 (UTC+07:00)"]`. Without an org, there are 2 lines.
  - `tounicode_round_trips`: parse the ToUnicode CMap back and map the encoded glyph ids of "Ký bởi: Đặng Thị Ngọc Hưởng" to the same string.
  - `long_vietnamese_name_fits`: a 70-char name in a 120 × 36 box: every text line's advance width × font size ≤ box width − 2 × padding, and line count × leading ≤ height.
  - `subset_is_smaller`: the subset's FontFile2 is under 30 % of the full font.
- [ ] **Step 2: Run** `cargo test -p ovnp-pdfsign`. Expected: compile failure.
- [ ] **Step 3: Implement.**
  - Text fitting: start at 10 pt. Wrap at spaces to the inner width. Shrink by 0.5 pt until the lines fit, with a floor of 4 pt. Below the floor, cut the last line with "…".
  - Border: 0.75 pt, RGB 0.3 0.3 0.3.
  - Padding: 4 pt.
- [ ] **Step 4: Run** the tests. Expected: all pass.
- [ ] **Step 5: Commit** `feat(pdfsign): visible box geometry, embedded font and appearance`.

### Task 5: `ovnp-pdfsign`: incremental update, prepare and finish

**Files:**
- Create: `crates/pdfsign/src/update.rs` (object serialisation, xref table or stream), `crates/pdfsign/src/sign.rs`
- Modify: `crates/pdfsign/Cargo.toml` (`ovnp-cms`, `getrandom`)

**Interfaces:**
- Consumes: `inspect` (Task 3); `place`, `form` (Task 4); `ovnp_cms::{signed_attrs, signed_data, verify_detached, tsp::verify_token, KeyAlg}`.
- Produces:
  - `pub struct SignOptions { pub appearance: Option<ViewedBox>, pub text: BoxText }`
  - `pub struct Prepared { pub inspected: Inspected, pub content_digest: [u8; 32], pub attrs: ovnp_cms::SignedAttrs, pub alg: KeyAlg, pub warnings: Vec<PdfWarning>, … }`
  - `pub enum PdfWarning { AlreadySigned(u32), BoxOverlapsSignature }`
  - `pub fn prepare(pdf: &[u8], cert_der: &[u8], opts: &SignOptions, now: OffsetDateTime) -> Result<Prepared, PdfError>`: the original bytes plus one update holding the sig dict (`/Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /M`, fixed-width `/ByteRange`, a 32,768-byte `/Contents`), the merged field and widget (`/FT /Sig /T (OVNP Signature N) /F 132`), the appearance and font objects, the new catalog/AcroForm (`/SigFlags 3`), and the new page or `/Annots`. The xref follows `Inspected.xref` (hybrid: classic table and `/Prev` only). `/ID`: keep the first string, put a new random 16-byte value second, and add an `/ID` if there is none.
  - `impl Prepared { pub fn finish(&self, signature: &[u8], tst: Option<&[u8]>) -> Result<Vec<u8>, PdfError> }`: patch the CMS hex, then self-check (re-read without repair; the ByteRange starts at 0, ends at EOF, and its gap is exactly `<…>`; recompute the digest; `verify_detached`; `verify_token` when a token is present).
  - `impl Prepared { pub fn signature_value_for_tsa(&self, signature: &[u8]) -> Result<Vec<u8>, PdfError> }`: the SignerInfo signature octets the TSA imprint is taken over (DER for ECDSA).

- [ ] **Step 1: Write the failing tests.** Sign in-test with an RSA test key, as in Task 1, through `prepare` → sign `attrs.digest` → `finish`.
  - `output_starts_with_original`: `out[..pdf.len()] == pdf`.
  - `byte_range_covers_all_but_contents`.
  - `invisible_has_zero_rect`.
  - `visible_has_ap_and_font`: the page's `/Annots` includes the widget, and `/AP /N` refers to a form with `/F1` Type0.
  - `xref_stream_file_gets_xref_stream`, `hybrid_gets_table_without_xrefstm`.
  - `id_second_string_changes`.
  - `second_signature_keeps_first_valid`: sign, then sign the output again; re-verify the first signature's ByteRange and CMS against the final file.
  - `signs_quartz_pdf`: a fixture made at test-write time with macOS `cupsfilter` from made-up text, committed under `crates/pdfsign/tests/fixtures/quartz.pdf`. Its source text and the command go in `fixtures/README.md`.
  - `signs_object_stream_pdf`: a `testpdf::with_object_streams()` builder, added to Task 3's module.
  - `tampered_output_fails_self_check`: flip one byte in the signed range before verifying → `Err`.
  - `p256_signs`.
  - `cms_too_big_is_internal`: a fake `tst` of 40,000 bytes → `PdfError::Internal`.
- [ ] **Step 2: Run** `cargo test -p ovnp-pdfsign`. Expected: compile failure.
- [ ] **Step 3: Implement.** Number new objects from the original `/Size`. Write `/ByteRange [0 0000000000 0000000000 0000000000]` with fixed widths, and patch it in place after laying out the bytes. Write offsets as 10-digit numbers in classic tables.
- [ ] **Step 4: Run** the tests. Expected: all pass.
- [ ] **Step 5: Commit** `feat(pdfsign): PAdES incremental update with self-check`.

### Task 6: Core types for PDF documents

**Files:**
- Modify: `crates/core/src/types.rs`

**Interfaces:**
- Produces:
  - `DocumentKind::Pdf`
  - `DetailLabel::{FileName, Title, Pages, Appearance, Timestamp, Sha256}`
  - `DetailWarning::{AlreadySigned { count: u32 }, BoxOverlapsSignature}`
  - `DocumentMeta.preview: Option<Arc<[u8]>>` with `#[serde(skip)]`: the bytes "Open in Preview" writes out. It stays `None` for every other request.

- [ ] **Step 1: Write the failing test** `preview_is_never_serialized`: a `DocumentMeta` with `preview: Some(..)` serialises without a `preview` key, and deserialises back to `None`.
- [ ] **Step 2: Run** `cargo test -p ovnp-core`. Expected: compile failure.
- [ ] **Step 3: Implement.** Then fix every `DocumentMeta { .. }` literal in the workspace by adding `preview: None`.
- [ ] **Step 4: Run** `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(core): PDF document details`.

### Task 7: TSA setting

**Files:**
- Modify: `crates/store/src/settings.rs` (`pub tsa_url: Option<String>`, default `None`, `#[serde(default)]`), `crates/gateway/src/server.rs` (`GatewayState.timestamper: Arc<dyn Timestamper>`), `app/src/wiring.rs`, `app/src/pages/settings.rs`, `app/locales/en.yml`, `app/locales/vi.yml`
- Create: `crates/gateway/src/tsa.rs` (trait only in this task)

**Interfaces:**
- Produces:
  - `pub fn valid_tsa_url(s: &str) -> bool` in `ovnp-store`: http or https, has a host, and no userinfo.
  - `#[async_trait]`-free trait: `pub trait Timestamper: Send + Sync { fn stamp(&self, req: TsaCall) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>>; }`
  - `pub struct TsaCall { pub request_der: Vec<u8>, pub url: Option<String> }`: `url` is the site's URL, or `None` to use settings, then the default.
  - `pub enum TsaError { Blocked, Unreachable, Http(u16), TooLarge, Timeout }`
  - The settings UI: a "Timestamp server" text field (VI "Máy chủ dấu thời gian"), with the hint "Empty: Government CA (tsa.ca.gov.vn)" / "Để trống: CA Chính phủ (tsa.ca.gov.vn)". An invalid value shows "Not an http(s) address" / "Không phải địa chỉ http(s)" and is not saved.

- [ ] **Step 1: Write the failing tests:**
  - `valid_tsa_url` table: `http://tsa.ca.gov.vn` true; `https://x.vn/tsa` true; `ftp://x` false; `http://u:p@x` false; `tsa.ca.gov.vn` false.
  - `old_settings_file_loads`: JSON without `tsa_url` loads as `None`.
  - App: `invalid_tsa_url_not_saved` (kittest, like the existing settings tests).
- [ ] **Step 2: Run** the tests. Expected: compile failure.
- [ ] **Step 3: Implement.** In `wiring.rs`, build an `HttpTimestamper` (Task 8) reading the setting through a shared `Arc<RwLock<Option<String>>>`. Until Task 8 lands, use a placeholder that returns `TsaError::Unreachable`.
- [ ] **Step 4: Run** `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5: Commit** `feat: timestamp server setting`.

### Task 8: HTTP timestamper with the address filter

**Files:**
- Modify: `crates/gateway/src/tsa.rs`, `crates/gateway/Cargo.toml` (reqwest with `rustls-tls-*` and `rustls-platform-verifier`), root `Cargo.toml` (reqwest features)

**Interfaces:**
- Consumes: the `Timestamper` trait and `TsaCall` from Task 7.
- Produces:
  - `pub fn is_public(ip: IpAddr) -> bool`
  - `pub struct HttpTimestamper { setting: Arc<RwLock<Option<String>>> }`, `impl Timestamper`. The URL order is `call.url` → setting → `http://tsa.ca.gov.vn`. The fallback `http://ca.gov.vn/tsa` is tried only on a connect failure of the default.
  - `pub(crate) fn tsa_host(call: &TsaCall, setting: Option<&str>) -> String`: for the dialog.

- [ ] **Step 1: Write the failing tests:**
  - `is_public` table: false for 127.0.0.1, 10.1.2.3, 172.16.0.1, 192.168.1.1, 169.254.1.1, 100.64.0.1, 0.0.0.0, 224.0.0.1, 192.0.2.1, ::1, fe80::1, fc00::1, ::ffff:127.0.0.1, ::ffff:10.0.0.1. True for 8.8.8.8, 2001:4860:4860::8888.
  - `loopback_url_blocked`: `stamp` with `http://127.0.0.1:9/` → `TsaError::Blocked`, with no connection made (bind a listener and assert it accepts nothing).
  - `localhost_name_blocked`: `http://localhost/` → Blocked.
  - `precedence`: `tsa_host` gives the site URL's host over the setting, and the setting over the default.
- [ ] **Step 2: Run** `cargo test -p ovnp-gateway tsa`. Expected: compile failure.
- [ ] **Step 3: Implement.**
  - Resolve with `tokio::net::lookup_host`. Require every address to be public. Pin the addresses with `ClientBuilder::resolve_to_addrs`.
  - Client settings: `.no_proxy()`, `redirect(Policy::none())`, a 15 s timeout, and TLS through rustls-platform-verifier.
  - POST with `Content-Type: application/timestamp-query`. Read the body in chunks, stopping at 64 KiB (TooLarge).
- [ ] **Step 4: Run** the tests. Expected: all pass.
- [ ] **Step 5: Commit** `feat(gateway): RFC 3161 client limited to public addresses`.

### Task 9: `POST /v1/sign/pdf`

**Files:**
- Modify: `crates/gateway/src/routes.rs`, `crates/gateway/src/server.rs` (`pdf_readers: Arc<Semaphore>` with 2), `crates/gateway/Cargo.toml` (`ovnp-pdfsign`, `ovnp-cms`; dev: `ovnp-cms/test-tsa`, `ovnp-pdfsign/testpdf`)
- Create: `crates/gateway/tests/pdf.rs`

**Interfaces:**
- Consumes: Tasks 3–8.
- Produces:
  - Route `/v1/sign/pdf`, added to `PATHS`. `DefaultBodyLimit::max(22 MiB)`, `deadline(22 MiB)`.
  - Body `PdfBody { cert_id, pdf, file_name: Option<String>, appearance: Option<{page,x,y,width,height}>, timestamp: Option<TimestampOpt> }`. `TimestampOpt` is untagged: `bool` or `{ url }`.
  - Response `{ pdf, certificate, timestamp: { time (RFC 3339 UTC), tsa (host) } | null }`.
  - `ApiError::TIMESTAMP_FAILED = (502, "timestamp_failed")`.
  - The dialog rows, in order:
    - FileName: the sanitised name, ≤255 chars, control characters removed; omitted when absent
    - Title: or "—"
    - Pages: `"{n} · {size} · PDF {version}"`, with `size` formatted by the app
    - Appearance: `"page {p}, {region}"`, with region one of nine (`top-left` … `bottom-right`) as keys the app translates; omitted for an invisible signature
    - Timestamp: `"{host} (default)"`, `"{host}"`, or `"none"`
    - Sha256: uppercase hex, shown as the first 4 and last 4 characters by the app
  - The request log records `DocumentMeta.name` and the TSA host only, never the file or more of its digest than XML logs.
  - Warnings come from `PdfWarning`. `DocumentMeta.name` is the title, or else the file name, or else "PDF". `preview` is the received bytes.
  - The flow: decode → size check (16 MiB → `too_large`) → `find_cert` → `pdf_readers` + `spawn_blocking(prepare)` (`PdfError::BadBox` → `bad_request`, others → `bad_document`) → `run_sign` with a post-closure that builds the CMS, calls the timestamper when requested, checks the response (`check_ts_response`; any failure → `OvnpError` mapped to `timestamp_failed`), and runs `spawn_blocking(finish)`.

- [ ] **Step 1: Write the failing tests** in `tests/pdf.rs`, with the same fake backend setup as `tests/xml.rs` and a `FakeTimestamper` wrapping `FakeTsa`:
  - `signs_pdf_invisible_with_timestamp`: 200; the returned PDF passes `ovnp_cms::verify_detached` over its ByteRange; `timestamp.tsa` is the fake's host.
  - `signs_pdf_visible`: the page has a widget.
  - `timestamp_false_gives_null`.
  - `encrypted_is_bad_document`, `small_box_is_bad_request`, `over_16_mib_is_too_large`.
  - `dialog_rows_for_pdf`: the approver sees `DocumentKind::Pdf` with the rows above, in order, and `preview` = the input bytes.
  - `tsa_bad_answers_fail_request`: for `Tweak::WrongNonce`, `WrongImprint` and `Rejected`, and for a timestamper returning `TsaError::Timeout`, the response is 502 `timestamp_failed`, and the log's last outcome is `Error`.
  - `site_tsa_url_passed_through`: `timestamp: {url: "https://tsa.example/"}` reaches the timestamper as `call.url`.
- [ ] **Step 2: Run** `cargo test -p ovnp-gateway --test pdf`. Expected: compile failure.
- [ ] **Step 3: Implement** as above.
- [ ] **Step 4: Run** `cargo test --workspace`. Expected: all pass.
- [ ] **Step 5: Commit** `feat(gateway): POST /v1/sign/pdf`.

### Task 10: The approval dialog for PDFs

**Files:**
- Modify: `app/src/approval.rs` (only your own hunks formatted), `app/src/debug_shot.rs` (`OVNP_SHOT_PROMPT=pdf`), `app/locales/en.yml`, `app/locales/vi.yml`
- Create: `app/src/preview.rs`

**Interfaces:**
- Consumes: the Task 6 types and Task 9 row values.
- Produces:
  - `preview::open(bytes: &[u8]) -> io::Result<PreviewFile>`: makes a fresh `tempfile::Builder` dir with mode 0700, writes `<random>.pdf`, and runs `open -a Preview <path>`. `PreviewFile` deletes the dir on `Drop`. On non-macOS the button is not shown.
  - Locale keys (EN / VI):
    - `sign.format_pdf`: "Sign a PDF document" / "Ký tài liệu PDF"
    - `sign.file_name`: "File (named by the site)" / "Tệp (trang web đặt tên)"
    - `sign.title`: "Title" / "Tiêu đề"
    - `sign.pages`: "Pages" / "Số trang"
    - `sign.appearance`: "Visible signature" / "Chữ ký hiển thị"
    - `sign.timestamp`: "Timestamp" / "Dấu thời gian"
    - `sign.sha256`: "SHA-256" / "Mã băm SHA-256"
    - `sign.open_preview`: "Open in Preview" / "Mở bằng Preview"
    - `sign.already_signed`: "The file already has %{count} signature(s). They stay valid." / "Tệp đã có %{count} chữ ký. Các chữ ký đó vẫn còn hiệu lực."
    - `sign.box_overlaps`: "The box covers an existing signature on that page." / "Ô chữ ký đè lên một chữ ký đã có trên trang đó."
    - `sign.timestamp_default`: "(default)" / "(mặc định)"
    - `sign.timestamp_none`: "No timestamp" / "Không có dấu thời gian"
    - `sign.timestamp_failed`: "The timestamp server did not answer correctly. Nothing was signed." / "Máy chủ dấu thời gian không trả lời đúng. Chưa có gì được ký."
    - nine `sign.region.*` keys (e.g. `bottom-right`: "bottom right" / "góc dưới bên phải")
    - `sign.page_n`: "page %{n}" / "trang %{n}"

- [ ] **Step 1: Write the failing kittest tests:**
  - `pdf_dialog_shows_rows`: the labels appear in order, with the SHA-256 shortened to `9F2C…41AB`.
  - `preview_button_only_with_bytes`.
  - `preview_file_removed_on_drop`: unit test on `PreviewFile` with the `open` command stubbed by a `cfg(test)` hook.
  - `timestamp_failed_status_line`.
- [ ] **Step 2: Run** `cargo test -p ovnp approval`. Expected: fail.
- [ ] **Step 3: Implement.** Follow the existing rows and the provenance line ("Read by OVNP from the file"). Use the Human-UI rules: no extra cards or badges, and the same row style as invoices.
- [ ] **Step 4: Run** the tests, then check USB with `ioreg -p IOUSB -w0 | grep -i -E 'feitian|epass|token'`. If nothing is there, run `OVNP_SHOT_PROMPT=pdf` screenshots in EN and VI with SoftHSM, and look at them.
- [ ] **Step 5: Commit** `feat(app): PDF approval dialog with Open in Preview`.

### Task 11: JS SDK, protocol docs, test page, READMEs

**Files:**
- Modify:
  - `sdk/js/ovnp.js`, `sdk/js/ovnp.d.ts`, `sdk/js/test/*.test.js`
  - `sdk/js/README.md`, `sdk/js/README.vi.md`, `sdk/js/example/index.html`
  - `docs/protocol/ovnp-local-signing-protocol-v1.md` and `.vi.md` (new §6.5 `POST /v1/sign/pdf`; the error table gains `timestamp_failed`; the TSA paragraph near line 531 now describes what exists)
  - `docs/protocol/openapi.yaml`
  - `tools/testpage/index.html`
  - `README.md`, `README.VI.md` (features line; milestone line marks PDF signing done)
  - `docs/development.md`, `docs/development.vi.md` (how to run `scripts/verify-pdf.sh`)

**Interfaces:**
- Produces:
  - `client.signPdf({ certId, pdf, fileName?, appearance?, timestamp?, signal? }) → Promise<{ pdf: Uint8Array, certificate: Uint8Array, timestamp: { time: Date, tsa: string } | null }>`.
  - `pdf` accepts a `Blob`, an `ArrayBuffer` or a `Uint8Array`, and is base64-encoded without a call-stack-sized spread.
  - `helpText` has `timestamp_failed`, EN: "The timestamp server did not answer. Try again, or ask the site to sign without a timestamp." VI: "Máy chủ dấu thời gian không trả lời. Hãy thử lại, hoặc đề nghị trang web ký không kèm dấu thời gian."
  - `too_large` text updated to mention 16 MiB for `signPdf`.

- [ ] **Step 1: Write the failing SDK tests:**
  - `signPdf posts base64 and decodes the result` (fake fetch).
  - `signPdf accepts Blob`.
  - `timestamp time is a Date`.
  - `helpText timestamp_failed en/vi`.
- [ ] **Step 2: Run** `cd sdk/js && npm test`. Expected: the new tests fail.
- [ ] **Step 3: Implement** the SDK. Then write the docs EN first and VI second, with the same structure. Add a PDF section to the test page and the example: file input, page/x/y/width/height inputs, timestamp checkbox, and download of the result.
- [ ] **Step 4: Run** `npm test`. Expected: all pass. Check `openapi.yaml` parses: `python3 -I -c 'import yaml,sys; yaml.safe_load(open(sys.argv[1]))' docs/protocol/openapi.yaml`, or ruby's Psych if PyYAML is missing.
- [ ] **Step 5: Commit** `feat(sdk,docs): PDF signing`.

### Task 12: Independent verification and the real TSA

**Files:**
- Create: `scripts/verify-pdf.sh`
- Modify: the spec (record which scheme `tsa.ca.gov.vn` and `ca.gov.vn/tsa` answer on)

**Interfaces:**
- Produces: `scripts/verify-pdf.sh <signed.pdf>`.
  - It creates or reuses a virtualenv under `target/verify-pdf-venv`, installs a pinned `pyHanko` and `pyhanko-certvalidator` there, and runs pyHanko's signature validation with trust disabled (the integrity, coverage and timestamp-token checks only).
  - It extracts the CMS and runs `openssl cms -verify -noverify -binary -inform DER -content <signed ranges>`.
  - It exits non-zero on any failure.

- [ ] **Step 1: Make samples** with SoftHSM through the dev app or a gateway test binary:
  - invisible, no timestamp
  - visible on a rotated page
  - signed twice
  - the Quartz fixture
- [ ] **Step 2: Run** `scripts/verify-pdf.sh` on each. Expected: pyHanko reports intact, valid, and coverage `ENTIRE_REVISION` (or `ENTIRE_FILE` for the last); openssl prints "Verification successful".
- [ ] **Step 3: Real TSA.**
  - Send one timestamp request for a random 32-byte value to `http://tsa.ca.gov.vn`, then to `http://ca.gov.vn/tsa`, and then over https if http fails.
  - This sends only a hash, which carries no user data.
  - Expected: `check_ts_response` returns `Ok`. Record the working URLs and the TSA subject in the spec, and save one response as a test vector under `crates/cms/tests/vectors/`. It is a public timestamp over random bytes, with no user data.
- [ ] **Step 4: Check the screenshots by eye:** open the rotated-page sample in Preview and confirm the box is upright, at the requested corner, with the Vietnamese text correct. Take the screenshot only with no real token on USB.
- [ ] **Step 5: Commit** `test: independent PDF signature verification; real TSA recorded`.
