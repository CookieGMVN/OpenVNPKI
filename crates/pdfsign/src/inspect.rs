//! `inspect`: parse a PDF, refuse what OVNP cannot sign safely, report what the dialog shows.

use crate::{MAX_DECOMPRESSED, PdfError, XrefKind, xref};
use lopdf::{Dictionary, Document, Object};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

pub const MAX_PAGES: usize = 2_000;
pub const MAX_OBJECTS: usize = 500_000;
const MAX_TITLE_CHARS: usize = 200;
const MAX_FIELD_NODES: usize = 100_000;

/// What `inspect` learned about an accepted file.
#[derive(Debug, Clone)]
pub struct Inspected {
    pub pages: u32,
    pub title: Option<String>,
    /// The header version, like "1.7".
    pub version: String,
    /// Signature fields that hold a signature.
    pub signatures: u32,
    pub sha256: [u8; 32],
    pub xref: XrefKind,
    /// Offset in the file of the last `startxref` target; an update chains to it.
    pub last_startxref: u64,
}

/// Parses `pdf` and refuses what cannot be signed safely. Never panics.
pub fn inspect(pdf: &[u8]) -> Result<(Document, Inspected), PdfError> {
    if !(pdf.starts_with(b"%PDF-1.") || pdf.starts_with(b"%PDF-2.")) {
        return Err(PdfError::NotPdf);
    }
    // Our own scan comes first: lopdf may decrypt an empty-password file.
    let scan = xref::scan(pdf)?;
    if scan.encrypted {
        return Err(PdfError::Encrypted);
    }
    let sha256: [u8; 32] = Sha256::digest(pdf).into();
    let (doc, details) = catch_unwind(AssertUnwindSafe(|| read(pdf)))
        .map_err(|_| PdfError::Internal("the PDF parser panicked".into()))??;
    Ok((
        doc,
        Inspected {
            pages: details.pages,
            title: details.title,
            version: details.version,
            signatures: details.signatures,
            sha256,
            xref: scan.kind,
            last_startxref: scan.startxref,
        },
    ))
}

struct Details {
    pages: u32,
    title: Option<String>,
    version: String,
    signatures: u32,
}

fn read(pdf: &[u8]) -> Result<(Document, Details), PdfError> {
    #[cfg(test)]
    if tests::FORCE_PANIC.with(|c| c.get()) {
        panic!("forced panic");
    }
    // lopdf decrypts empty-password files on load and drops /Encrypt from the
    // trailer, so only `was_encrypted` tells. The xref scan has refused the rest.
    let opts = lopdf::LoadOptions {
        max_decompressed_size: Some(MAX_DECOMPRESSED),
        strict: true,
        ..Default::default()
    };
    let doc = Document::load_mem_with_options(pdf, opts).map_err(|_| PdfError::Unreadable)?;
    if doc.was_encrypted() || doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PdfError::Encrypted);
    }
    // A file whose xref lopdf had to repair is not the structure we checked.
    if doc.xref_recovery.is_some() {
        return Err(PdfError::Unreadable);
    }
    if doc.objects.len() > MAX_OBJECTS {
        return Err(PdfError::TooBig);
    }
    let catalog = doc.catalog().map_err(|_| PdfError::Unreadable)?;

    // Limits come before the page walk, which a hostile tree could make slow.
    if let Some(count) = dict_of(&doc, catalog.get(b"Pages").ok())
        .and_then(|p| p.get(b"Count").ok())
        .and_then(|c| c.as_i64().ok())
        && count > MAX_PAGES as i64
    {
        return Err(PdfError::TooBig);
    }
    let pages = doc.get_pages().len();
    if pages > MAX_PAGES {
        return Err(PdfError::TooBig);
    }

    let acroform = dict_of(&doc, catalog.get(b"AcroForm").ok());
    if acroform.is_some_and(|a| a.has(b"XFA")) {
        return Err(PdfError::Xfa);
    }
    if let Some(p) = docmdp_p(&doc, catalog)
        && (p == 1 || p == 2)
    {
        return Err(PdfError::Certified(p as u8));
    }

    let signatures = acroform.map_or(0, |a| count_signatures(&doc, a));
    let title = title(&doc);
    let version = doc.version.clone();
    Ok((
        doc,
        Details {
            pages: pages as u32,
            title,
            version,
            signatures,
        },
    ))
}

/// Resolves a dictionary, whether direct or referenced.
fn dict_of<'a>(doc: &'a Document, obj: Option<&'a Object>) -> Option<&'a Dictionary> {
    let (_, o) = doc.dereference(obj?).ok()?;
    match o {
        Object::Dictionary(d) => Some(d),
        Object::Stream(s) => Some(&s.dict),
        _ => None,
    }
}

/// The `/P` of the document's DocMDP certification, if there is one. Fails
/// closed: anything unreadable, missing or out of range is 2.
fn docmdp_p(doc: &Document, catalog: &Dictionary) -> Option<i64> {
    let perms = catalog.get(b"Perms").ok()?;
    let Some(perms) = dict_of(doc, Some(perms)) else {
        return Some(2);
    };
    let docmdp = perms.get(b"DocMDP").ok()?;
    let Some(sig) = dict_of(doc, Some(docmdp)) else {
        return Some(2);
    };
    let refs = sig
        .get(b"Reference")
        .ok()
        .and_then(|r| doc.dereference(r).ok())
        .and_then(|(_, o)| o.as_array().ok());
    for r in refs.into_iter().flatten() {
        let Some(r) = dict_of(doc, Some(r)) else {
            continue;
        };
        let is_docmdp = r
            .get(b"TransformMethod")
            .ok()
            .and_then(|m| m.as_name().ok())
            .is_some_and(|n| n == b"DocMDP");
        if is_docmdp {
            let p = dict_of(doc, r.get(b"TransformParams").ok())
                .and_then(|t| t.get(b"P").ok())
                .and_then(|p| p.as_i64().ok());
            return Some(match p {
                Some(3) => 3,
                Some(1) => 1,
                _ => 2,
            });
        }
    }
    Some(2)
}

/// Counts `/FT /Sig` fields, `/Kids` included, that have a `/V`.
fn count_signatures(doc: &Document, acroform: &Dictionary) -> u32 {
    let Some(Object::Array(roots)) = acroform
        .get(b"Fields")
        .ok()
        .and_then(|f| doc.dereference(f).ok())
        .map(|(_, o)| o)
    else {
        return 0;
    };
    let mut seen = HashSet::new();
    let mut count = 0;
    // (field, inherited /FT is /Sig)
    let mut stack: Vec<(&Object, bool)> = roots.iter().map(|r| (r, false)).collect();
    while let Some((obj, inherited)) = stack.pop() {
        if seen.len() > MAX_FIELD_NODES {
            break;
        }
        if let Object::Reference(id) = obj
            && !seen.insert(*id)
        {
            continue;
        }
        let Some(field) = dict_of(doc, Some(obj)) else {
            continue;
        };
        let is_sig = match field.get(b"FT").ok().and_then(|o| o.as_name().ok()) {
            Some(n) => n == b"Sig",
            None => inherited,
        };
        if is_sig && field.get(b"V").is_ok_and(|v| !matches!(v, Object::Null)) {
            count += 1;
        }
        if let Some((_, Object::Array(kids))) = field
            .get(b"Kids")
            .ok()
            .and_then(|k| doc.dereference(k).ok())
        {
            stack.extend(kids.iter().map(|k| (k, is_sig)));
        }
    }
    count
}

fn title(doc: &Document) -> Option<String> {
    let info = dict_of(doc, doc.trailer.get(b"Info").ok())?;
    let (_, t) = doc.dereference(info.get(b"Title").ok()?).ok()?;
    let raw = t.as_str().ok()?;
    let decoded: String = decode_text(raw)
        .chars()
        .filter(|c| !c.is_control())
        .take(MAX_TITLE_CHARS)
        .collect();
    let decoded = decoded.trim().to_string();
    (!decoded.is_empty()).then_some(decoded)
}

/// PDF text string: UTF-16BE with BOM, UTF-8 with BOM (PDF 2.0), else PDFDocEncoding.
fn decode_text(raw: &[u8]) -> String {
    if let Some(be) = raw.strip_prefix(&[0xFE, 0xFF]) {
        let units = be.as_chunks::<2>().0.iter().map(|c| u16::from_be_bytes(*c));
        return char::decode_utf16(units)
            .map(|r| r.unwrap_or('\u{FFFD}'))
            .collect();
    }
    if let Some(u) = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]) {
        return String::from_utf8_lossy(u).into_owned();
    }
    raw.iter().map(|&b| pdfdoc_char(b)).collect()
}

fn pdfdoc_char(b: u8) -> char {
    let cp = match b {
        0x18 => 0x02D8,
        0x19 => 0x02C7,
        0x1A => 0x02C6,
        0x1B => 0x02D9,
        0x1C => 0x02DD,
        0x1D => 0x02DB,
        0x1E => 0x02DA,
        0x1F => 0x02DC,
        0x80 => 0x2022,
        0x81 => 0x2020,
        0x82 => 0x2021,
        0x83 => 0x2026,
        0x84 => 0x2014,
        0x85 => 0x2013,
        0x86 => 0x0192,
        0x87 => 0x2044,
        0x88 => 0x2039,
        0x89 => 0x203A,
        0x8A => 0x2212,
        0x8B => 0x2030,
        0x8C => 0x201E,
        0x8D => 0x201C,
        0x8E => 0x201D,
        0x8F => 0x2018,
        0x90 => 0x2019,
        0x91 => 0x201A,
        0x92 => 0x2122,
        0x93 => 0xFB01,
        0x94 => 0xFB02,
        0x95 => 0x0141,
        0x96 => 0x0152,
        0x97 => 0x0160,
        0x98 => 0x0178,
        0x99 => 0x017D,
        0x9A => 0x0131,
        0x9B => 0x0142,
        0x9C => 0x0153,
        0x9D => 0x0161,
        0x9E => 0x017E,
        0xA0 => 0x20AC,
        // 0x9F and 0xAD are undefined.
        0x9F | 0xAD => 0xFFFD,
        other => other as u32,
    };
    char::from_u32(cp).unwrap_or('\u{FFFD}')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testpdf;

    #[test]
    fn inspect_simple() {
        let pdf = testpdf::simple(3);
        let (_, i) = inspect(&pdf).unwrap();
        assert_eq!(i.pages, 3);
        assert_eq!(i.version, "1.7");
        assert_eq!(i.signatures, 0);
        assert_eq!(i.xref, XrefKind::Table);
        assert_eq!(i.title, None);
        let want: [u8; 32] = Sha256::digest(&pdf).into();
        assert_eq!(i.sha256, want);
        assert!(pdf[i.last_startxref as usize..].starts_with(b"xref"));
    }

    #[test]
    fn title_utf16_decoded() {
        let (_, i) = inspect(&testpdf::titled("Hợp đồng\u{0007}")).unwrap();
        assert_eq!(i.title.as_deref(), Some("Hợp đồng"));
    }

    #[test]
    fn title_is_cut_to_200_chars() {
        let (_, i) = inspect(&testpdf::titled(&"a".repeat(500))).unwrap();
        assert_eq!(i.title.unwrap().chars().count(), 200);
    }

    #[test]
    fn pdfdoc_encoding_decoded() {
        assert_eq!(decode_text(b"caf\xE9 \x80 \xA0"), "café • €");
    }

    #[test]
    fn refuses_each() {
        let err = |pdf: Vec<u8>| inspect(&pdf).err().unwrap();
        assert_eq!(err(testpdf::encrypted()), PdfError::Encrypted);
        assert_eq!(err(testpdf::xfa()), PdfError::Xfa);
        assert_eq!(err(testpdf::certified(1)), PdfError::Certified(1));
        assert_eq!(err(testpdf::certified(2)), PdfError::Certified(2));
        assert_eq!(err(testpdf::broken_prev()), PdfError::BrokenXref);
        assert_eq!(err(b"hello".to_vec()), PdfError::NotPdf);
    }

    #[test]
    fn accepts_certified_p3() {
        let (_, i) = inspect(&testpdf::certified(3)).unwrap();
        assert_eq!(i.signatures, 1);
    }

    #[test]
    fn xref_kinds() {
        assert_eq!(
            inspect(&testpdf::with_xref_stream()).unwrap().1.xref,
            XrefKind::Stream
        );
        assert_eq!(
            inspect(&testpdf::hybrid()).unwrap().1.xref,
            XrefKind::Hybrid
        );
    }

    thread_local! {
        pub(super) static FORCE_PANIC: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    #[test]
    fn panics_inside_the_parser_are_caught() {
        FORCE_PANIC.with(|c| c.set(true));
        let r = inspect(&testpdf::simple(1));
        FORCE_PANIC.with(|c| c.set(false));
        assert!(matches!(r, Err(PdfError::Internal(_))));
    }

    #[test]
    fn hostile_inputs_never_panic() {
        let pdf = testpdf::simple(1);
        assert!(inspect(&pdf[..200]).is_err());
        for n in (0..pdf.len()).step_by(7) {
            let _ = inspect(&pdf[..n]);
        }
        let mut bad = pdf.clone();
        for i in (20..bad.len()).step_by(11) {
            bad[i] = b'#';
            let _ = inspect(&bad);
        }
        for pdf in [testpdf::hybrid(), testpdf::with_xref_stream()] {
            for n in (0..pdf.len()).step_by(5) {
                let _ = inspect(&pdf[..n]);
            }
        }
    }

    #[test]
    fn empty_password_encryption_is_refused() {
        // Control: lopdf really does open these (the review's finding).
        let pdf = testpdf::encrypted_empty_password("", "/Encrypt");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::Encrypted));
        // The same file with /Encrypt hidden from our scan must still be caught
        // by lopdf's `was_encrypted`. Spelt with #xx our scan decodes it too, so
        // call `read` directly to prove the second layer.
        assert_eq!(read(&pdf).err(), Some(PdfError::Encrypted));
    }

    #[test]
    fn hidden_encrypt_spellings_are_refused() {
        for pdf in [
            testpdf::encrypted_empty_password("", "/Encr#79pt"),
            testpdf::encrypted_empty_password("/Z (startxref)", "/Encrypt"),
            testpdf::encrypted_empty_password("/Z (a (nested) \\) b)", "/Encrypt"),
        ] {
            assert_eq!(inspect(&pdf).err(), Some(PdfError::Encrypted));
        }
    }

    #[test]
    fn nested_encrypt_in_a_string_is_accepted() {
        let pdf = testpdf::with_trailer("/Meta << /Encrypt (x) /Prev (9) /Note (/Encrypt) >>");
        assert!(inspect(&pdf).is_ok());
    }

    #[test]
    fn hidden_prev_is_followed() {
        for t in ["/Pr#65v 99999999", "/Z (startxref) /Prev 99999999"] {
            let pdf = testpdf::with_update_trailer(t);
            assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref), "{t}");
        }
        // A good /Prev chains.
        let first = crate::xref::chain(&testpdf::simple(1)).unwrap().1;
        let pdf = testpdf::with_update_trailer(&format!("/Pr#65v {first}"));
        assert!(crate::xref::chain(&pdf).is_ok());
    }

    #[test]
    fn oversized_xref_is_refused_before_lopdf() {
        let pdf = testpdf::with_update_trailer("/Size 600000");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig));
        let mut big = testpdf::simple(1);
        let at = big.windows(6).position(|w| w == b"xref\n0").unwrap();
        big.splice(at..at + 8, b"xref\n0 600000\n".iter().copied());
        assert_eq!(inspect(&big).err(), Some(PdfError::TooBig));
    }

    #[test]
    fn docmdp_fails_closed() {
        for body in [
            "<< /Type /Sig >>",
            "<< /Type /Sig /Reference 5 >>",
            "<< /Type /Sig /Reference [] >>",
            "<< /Type /Sig /Reference [<< /TransformMethod /DocMDP /TransformParams << /P 9 >> >>] >>",
        ] {
            let pdf = testpdf::docmdp_raw(body);
            assert_eq!(inspect(&pdf).err(), Some(PdfError::Certified(2)), "{body}");
        }
        // Perms pointing at a non-dictionary.
        let pdf = testpdf::docmdp_raw("42");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::Certified(2)));
    }

    #[test]
    fn xref_loop_is_refused() {
        // /Prev in the trailer only, pointing back at the same (valid) table.
        // Following it lands on a good section, so only the loop guard can refuse.
        let (_, x) = crate::xref::chain(&testpdf::simple(1)).unwrap();
        let pdf = testpdf::with_trailer(&format!("/Prev {x}"));
        assert_eq!(crate::xref::chain(&pdf), Err(PdfError::BrokenXref));
        // The section it points at is fine on its own.
        assert!(crate::xref::chain(&testpdf::simple(1)).is_ok());
    }

    #[test]
    fn index_bomb_is_refused_quickly() {
        let t = std::time::Instant::now();
        for n in [20_000_000u64, 400_000] {
            let r = inspect(&testpdf::xref_stream_index(&format!("[0 5 100 {n}]")));
            if n > 500_000 {
                assert_eq!(r.err(), Some(PdfError::TooBig));
            }
        }
        // Two sections that each fit but not together.
        let pdf = testpdf::xref_stream_index("[0 5 100 300000 1000000 300000]");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig));
        assert!(t.elapsed().as_secs() < 5);
    }

    #[test]
    fn malformed_xref_stream_keys_are_refused() {
        for idx in ["[0 5 100]", "[0 x]", "5"] {
            let pdf = testpdf::xref_stream_index(idx);
            assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref), "{idx}");
        }
        let pdf = testpdf::xref_stream_with("/W [1 9 0]", "[0 5]");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref));
        let pdf = testpdf::xref_stream_with("/W [1 2]", "[0 5]");
        assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref));
    }

    #[test]
    fn duplicate_keys_are_refused() {
        let (_, x) = crate::xref::chain(&testpdf::simple(1)).unwrap();
        let pdf = testpdf::with_update_trailer(&format!("/Prev {x} /Prev 99999999"));
        assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref));
    }

    #[test]
    fn non_plain_integers_are_refused() {
        let (_, x) = crate::xref::chain(&testpdf::simple(1)).unwrap();
        for t in [
            format!("/Prev +{x}"),
            "/Prev 1.5".into(),
            "/Size +600000".into(),
            "/Prev -1".into(),
            format!("/Prev {x} 0 R"),
        ] {
            let pdf = testpdf::with_update_trailer(&t);
            assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref), "{t}");
        }
    }

    #[test]
    fn xref_entries_are_strict() {
        let good = testpdf::simple(1);
        let at = good.windows(9).position(|w| w == b"00000 n \n").unwrap();
        let mut bad = good.clone();
        bad.splice(at..at + 9, b"00000 n\n".iter().copied());
        assert_eq!(inspect(&bad).err(), Some(PdfError::BrokenXref));
        let mut bad = good.clone();
        bad[at - 1] = b'x';
        assert_eq!(inspect(&bad).err(), Some(PdfError::BrokenXref));
        // Header count that disagrees with the entries.
        let mut bad = good.clone();
        let h = bad.windows(7).position(|w| w == b"xref\n0 ").unwrap();
        bad[h + 7] += 1;
        assert_eq!(inspect(&bad).err(), Some(PdfError::BrokenXref));
    }

    #[test]
    fn repaired_xref_is_refused() {
        // Object 1's entry points a few bytes off: lopdf (lenient) would repair it.
        let good = testpdf::simple(1);
        let at = good.windows(9).position(|w| w == b"00000 n \n").unwrap();
        let mut bad = good.clone();
        let digit = at - 7; // last digit of the first object offset
        bad[digit] = if bad[digit] < b'6' {
            bad[digit] + 3
        } else {
            bad[digit] - 3
        };
        assert_eq!(inspect(&bad).err(), Some(PdfError::Unreadable));
    }

    #[test]
    fn objstm_members_are_counted_from_the_index() {
        // The header spellings of the review's q2 and q3, a lying /N, and the
        // plain one: lopdf parses the pairs of the index, whatever /N says.
        let t = std::time::Instant::now();
        for (header, n) in [
            ("4 0obj", 600_000),
            ("4 0%c\nobj", 600_000),
            ("4 0 obj", 1),
            ("4%c\n0 obj", 600_000),
        ] {
            let pdf = testpdf::objstm_bomb(header, 600_000, n);
            assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig), "{header:?}");
        }
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        // A few members are fine.
        let (doc, _) = inspect(&testpdf::objstm_bomb("4 0obj", 3, 3)).unwrap();
        assert!(doc.objects.contains_key(&(10, 0)));
    }

    #[test]
    fn real_style_object_streams_load() {
        let (doc, i) = inspect(&testpdf::object_streams()).unwrap();
        assert_eq!(i.pages, 1);
        assert_eq!(i.xref, XrefKind::Stream);
        assert!(doc.objects.contains_key(&(3, 0)));
    }

    #[test]
    fn pdf_syntax_in_streams_is_never_scanned() {
        // About 1 MB of `1 0 obj <</A <`: the round-4 scan took 9 s on this.
        let pdf = testpdf::quadratic_content(1 << 20);
        let t = std::time::Instant::now();
        assert!(xref::scan(&pdf).is_ok());
        assert!(t.elapsed().as_millis() < 500, "{:?}", t.elapsed());
        assert!(inspect(&pdf).is_ok());
    }

    #[test]
    fn ordinary_objects_are_accepted() {
        for (what, pdf) in [
            (
                "text showing PDF syntax",
                testpdf::with_content(
                    b"BT /F1 12 Tf 72 720 Td (Example: 1 0 obj << /Type /Catalog) Tj ET",
                ),
            ),
            (
                "content with stray syntax",
                testpdf::with_content(b"q 1 0 0 1 0 0 cm 5 0 obj << /X ] Q"),
            ),
            (
                "duplicate key",
                testpdf::with_object(
                    b"<< /Type /Annot /Subtype /Text /Rect [0 0 1 1] /Rect [0 0 2 2] >>",
                ),
            ),
            (
                "nesting 41 deep",
                testpdf::with_object(
                    format!("<< /A {}1{} >>", "<< /A ".repeat(40), " >>".repeat(40)).as_bytes(),
                ),
            ),
            ("not a dictionary", testpdf::with_object(b"[1 2 3]")),
        ] {
            assert!(inspect(&pdf).is_ok(), "{what}: {:?}", inspect(&pdf).err());
        }
    }

    #[test]
    fn overlapping_objects_are_refused_quickly() {
        let t = std::time::Instant::now();
        // lopdf would parse 20,000 objects that each run to the end of the file.
        assert_eq!(
            inspect(&testpdf::overlapping_objects(20_000)).err(),
            Some(PdfError::TooBig)
        );
        // 50 streams that would each copy 200 KB.
        assert_eq!(
            inspect(&testpdf::overlapping_streams(50, 200_000)).err(),
            Some(PdfError::TooBig)
        );
        // 100 object-stream members that would each parse 1 MB.
        assert_eq!(
            inspect(&testpdf::overlapping_members(100, 1 << 20)).err(),
            Some(PdfError::TooBig)
        );
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        // Small versions of the same shapes are fine.
        assert!(inspect(&testpdf::overlapping_streams(1, 1000)).is_ok());
        assert_ne!(
            inspect(&testpdf::overlapping_members(2, 1000)).err(),
            Some(PdfError::TooBig)
        );
    }

    #[test]
    fn a_length_that_is_a_stream_is_refused() {
        assert_eq!(
            inspect(&testpdf::length_is_a_stream()).err(),
            Some(PdfError::BrokenXref)
        );
    }

    #[test]
    fn every_place_lopdf_parses_is_checked() {
        // A section reached only through an xref stream's /XRefStm.
        let pdf = testpdf::objstm_behind_xrefstm(600_000);
        assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig));
        let (doc, _) = inspect(&testpdf::objstm_behind_xrefstm(2)).unwrap();
        assert!(doc.objects.contains_key(&(10, 0)));
        // The first object of the file, listed nowhere.
        let pdf = testpdf::unlisted_first_object(600_000);
        assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig));
        assert!(inspect(&testpdf::unlisted_first_object(2)).is_ok());
    }

    #[test]
    fn overlapping_trailers_are_refused_quickly() {
        let t = std::time::Instant::now();
        let pdf = testpdf::overlapping_trailers(1000, 4 << 20);
        assert_eq!(xref::chain(&pdf).err(), Some(PdfError::TooBig));
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        // A few are fine (the chain is good; the trailers just span lines).
        assert!(xref::chain(&testpdf::overlapping_trailers(3, 1000)).is_ok());
    }

    #[test]
    fn object_streams_need_a_direct_length_and_a_clean_decode() {
        use testpdf::LengthKind::*;
        let t = std::time::Instant::now();
        // The review's u_pred_ref: predictor plus an indirect /Length.
        let pdf = testpdf::objstm_predicted(600_000, Ref);
        assert_eq!(inspect(&pdf).err(), Some(PdfError::BrokenXref));
        assert_eq!(
            inspect(&testpdf::objstm_predicted(3, Ref)).err(),
            Some(PdfError::BrokenXref)
        );
        // A predictor row that does not decode is refused, not skipped.
        assert_eq!(
            inspect(&testpdf::objstm_predicted(3, Short)).err(),
            Some(PdfError::BrokenXref)
        );
        // With a direct length the members are counted through the predictor.
        let pdf = testpdf::objstm_predicted(600_000, Direct);
        assert_eq!(inspect(&pdf).err(), Some(PdfError::TooBig));
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
        let (doc, _) = inspect(&testpdf::objstm_predicted(3, Direct)).unwrap();
        assert!(doc.objects.contains_key(&(10, 0)));
    }

    #[test]
    fn a_length_reference_is_one_hop_to_an_integer() {
        assert_eq!(
            inspect(&testpdf::length_chain(true)).err(),
            Some(PdfError::BrokenXref)
        );
        assert!(inspect(&testpdf::length_chain(false)).is_ok());
    }

    #[test]
    fn many_candidates_for_one_number_are_cheap() {
        let pdf = testpdf::objstm_same_number(490_000);
        let t = std::time::Instant::now();
        assert!(xref::scan(&pdf).is_ok());
        // Was 8.6 s in release; debug, with a generous bound.
        assert!(t.elapsed().as_secs() < 5, "{:?}", t.elapsed());
    }
}
