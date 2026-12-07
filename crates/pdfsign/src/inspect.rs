//! `inspect`: parse a PDF, refuse what OVNP cannot sign safely, report what the dialog shows.

use crate::{PdfError, XrefKind, xref};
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
    let doc = Document::load_mem(pdf).map_err(|_| PdfError::Unreadable)?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PdfError::Encrypted);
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

/// The `/P` of the document's DocMDP certification, if there is one (default 2).
fn docmdp_p(doc: &Document, catalog: &Dictionary) -> Option<i64> {
    let perms = dict_of(doc, catalog.get(b"Perms").ok())?;
    let sig = dict_of(doc, perms.get(b"DocMDP").ok())?;
    let refs = doc.dereference(sig.get(b"Reference").ok()?).ok()?.1;
    for r in refs.as_array().ok()? {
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
            return Some(p.unwrap_or(2));
        }
    }
    // A DocMDP entry without a readable reference: treat as the strictest.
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

    #[test]
    fn unwinds_are_caught() {
        let pdf = testpdf::simple(1);
        assert!(inspect(&pdf[..200]).is_err());
        // Every prefix and a few corruptions: an error or a value, never a panic.
        for n in (0..pdf.len()).step_by(7) {
            let _ = inspect(&pdf[..n]);
        }
        let mut bad = pdf.clone();
        for i in (20..bad.len()).step_by(11) {
            bad[i] = b'#';
            let _ = inspect(&bad);
        }
    }

    #[test]
    fn xref_loop_is_refused() {
        let mut pdf = testpdf::simple(1);
        let at = pdf.len() - 30;
        let s = String::from_utf8_lossy(&pdf[at..]).to_string();
        let off = pdf.len() - s.len() + s.find("startxref").unwrap();
        pdf.truncate(off);
        // Point /Prev of the (only) trailer at the same table: a loop.
        let (_, x) = crate::xref::chain(&testpdf::simple(1)).unwrap();
        let text = String::from_utf8_lossy(&pdf).replace(">>\n", &format!("/Prev {x} >>\n"));
        let mut pdf = text.into_bytes();
        pdf.extend_from_slice(format!("startxref\n{x}\n%%EOF\n").as_bytes());
        assert_eq!(crate::xref::chain(&pdf), Err(PdfError::BrokenXref));
    }
}
