//! PAdES signing: `prepare` appends one incremental update with a placeholder
//! `/Contents`, and `Prepared::finish` patches the CMS in and checks the result.
//!
//! The update holds the signature dictionary, the merged field and widget, its
//! appearance (and font, for a visible box), and new versions of only what must
//! change: the catalog or the AcroForm (or its `/Fields` array), and the page or
//! its `/Annots` array. Replaced objects keep their numbers; a type-1 entry in
//! the new section overrides an older one, even one in an object stream.

use std::collections::{BTreeMap, HashSet};
use std::io::Write as _;

use lopdf::{Dictionary, Document, Object, ObjectId, Stream, StringFormat, dictionary};
use ovnp_cms::{KeyAlg, SignedAttrs};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;

use crate::appearance::{self, BoxText};
use crate::font::FontObjects;
use crate::geometry::{self, ViewedBox};
use crate::update::{self, Entry};
use crate::{Inspected, PdfError, XrefKind, inspect};

/// Bytes the `/Contents` placeholder holds (65,536 hex digits).
pub const CONTENTS_BYTES: usize = 32_768;
/// `/F 132`: Print and Locked.
const WIDGET_FLAGS: i64 = 132;
/// How far `/Parent` chains and field trees are followed.
const MAX_DEPTH: usize = 64;
const MAX_FIELD_NODES: usize = 100_000;

/// What the site asked for, and what the box says.
#[derive(Debug, Clone)]
pub struct SignOptions {
    /// The visible box; `None` signs invisibly.
    pub appearance: Option<ViewedBox>,
    /// The box text; its `when` is replaced by `prepare`'s `now`.
    pub text: BoxText,
}

/// Things the approval dialog tells the user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PdfWarning {
    /// The file already holds this many signatures; they stay valid.
    AlreadySigned(u32),
    /// The box overlaps an existing signature widget on its page.
    BoxOverlapsSignature,
}

/// A prepared update, waiting for the token's signature.
#[derive(Clone)]
pub struct Prepared {
    pub inspected: Inspected,
    /// SHA-256 over the ByteRange: what messageDigest says.
    pub content_digest: [u8; 32],
    /// The signed attributes; the token signs `attrs.digest`.
    pub attrs: SignedAttrs,
    pub alg: KeyAlg,
    pub warnings: Vec<PdfWarning>,
    /// Width and height, as viewed, of the page the box was placed on;
    /// `None` for an invisible signature.
    pub viewed_size: Option<(f32, f32)>,
    /// The original followed by the update, `/Contents` still zeros.
    out: Vec<u8>,
    original_len: usize,
    /// `[a, b)`: the `<…>` of `/Contents`, angle brackets included.
    gap: (usize, usize),
    cert_der: Vec<u8>,
    field_name: Vec<u8>,
}

impl std::fmt::Debug for Prepared {
    // Without the bytes, which may be megabytes.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("inspected", &self.inspected)
            .field("alg", &self.alg)
            .field("warnings", &self.warnings)
            .field("len", &self.out.len())
            .field("gap", &self.gap)
            .finish_non_exhaustive()
    }
}

fn internal(what: impl std::fmt::Display) -> PdfError {
    PdfError::Internal(what.to_string())
}

/// The key kind of the signer certificate: RSA or P-256.
fn key_alg(cert_der: &[u8]) -> Result<KeyAlg, PdfError> {
    use x509_cert::Certificate;
    use x509_cert::der::Decode;
    use x509_cert::der::asn1::ObjectIdentifier as Oid;
    const RSA: Oid = Oid::new_unwrap("1.2.840.113549.1.1.1");
    const EC: Oid = Oid::new_unwrap("1.2.840.10045.2.1");
    const P256: Oid = Oid::new_unwrap("1.2.840.10045.3.1.7");
    let cert = Certificate::from_der(cert_der)
        .map_err(|e| internal(format!("signer certificate: {e}")))?;
    let alg = &cert.tbs_certificate().subject_public_key_info().algorithm;
    if alg.oid == RSA {
        return Ok(KeyAlg::Rsa);
    }
    let curve = alg
        .parameters
        .as_ref()
        .and_then(|p| p.decode_as::<Oid>().ok());
    if alg.oid == EC && curve == Some(P256) {
        return Ok(KeyAlg::P256);
    }
    Err(internal(
        "the signer certificate's key is neither RSA nor P-256",
    ))
}

/// `D:YYYYMMDDHHmmSS+HH'mm'`.
fn pdf_date(t: OffsetDateTime) -> String {
    let off = t.offset();
    let (h, m, _) = off.as_hms();
    let sign = if off.is_negative() { '-' } else { '+' };
    format!(
        "D:{:04}{:02}{:02}{:02}{:02}{:02}{sign}{:02}'{:02}'",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        h.unsigned_abs(),
        m.unsigned_abs()
    )
}

/// The text the box shows: the caller's, at `now`.
fn box_text(t: &BoxText, now: OffsetDateTime) -> BoxText {
    BoxText {
        when: now,
        ..t.clone()
    }
}

/// Length of the DER element at the start of `b`, if it fits.
fn der_extent(b: &[u8]) -> Option<usize> {
    let first = *b.get(1)?;
    let (head, len) = if first < 0x80 {
        (2, first as usize)
    } else {
        let n = (first & 0x7F) as usize;
        if n == 0 || n > 4 {
            return None;
        }
        let len = b
            .get(2..2 + n)?
            .iter()
            .fold(0usize, |v, x| (v << 8) | *x as usize);
        (2 + n, len)
    };
    let total = head.checked_add(len)?;
    (total <= b.len()).then_some(total)
}

fn random16() -> Vec<u8> {
    let mut b = [0u8; 16];
    getrandom::fill(&mut b).expect("the operating system provides random bytes");
    b.to_vec()
}

/// Objects as the update will leave them: replaced ones over the original.
struct Edits<'a> {
    doc: &'a Document,
    replaced: BTreeMap<ObjectId, Object>,
}

impl Edits<'_> {
    fn get(&self, id: ObjectId) -> Result<Object, PdfError> {
        match self.replaced.get(&id) {
            Some(o) => Ok(o.clone()),
            None => self
                .doc
                .get_object(id)
                .cloned()
                .map_err(|_| PdfError::Unreadable),
        }
    }

    fn dict(&self, id: ObjectId) -> Result<Dictionary, PdfError> {
        match self.get(id)? {
            Object::Dictionary(d) => Ok(d),
            _ => Err(PdfError::Unreadable),
        }
    }

    /// `holder[key]` with `item` appended: in place for a direct array, or as
    /// a new version of the array object it refers to. A missing or null entry
    /// becomes `[item]`.
    fn append(
        &mut self,
        holder: &mut Dictionary,
        key: &[u8],
        item: Object,
    ) -> Result<(), PdfError> {
        match holder.get(key).ok().cloned() {
            None | Some(Object::Null) => holder.set(key, vec![item]),
            Some(Object::Array(mut a)) => {
                a.push(item);
                holder.set(key, a);
            }
            Some(Object::Reference(id)) => match self.get(id)? {
                Object::Array(mut a) => {
                    a.push(item);
                    self.replaced.insert(id, Object::Array(a));
                }
                _ => return Err(PdfError::Unreadable),
            },
            Some(_) => return Err(PdfError::Unreadable),
        }
        Ok(())
    }
}

/// Resolves a reference (one hop is all PDF allows here).
fn resolve<'a>(doc: &'a Document, o: &'a Object) -> Option<&'a Object> {
    doc.dereference(o).ok().map(|(_, o)| o)
}

fn dict_of<'a>(doc: &'a Document, o: &'a Object) -> Option<&'a Dictionary> {
    match resolve(doc, o)? {
        Object::Dictionary(d) => Some(d),
        _ => None,
    }
}

/// A page attribute, inherited through `/Parent` if the page lacks it.
fn inherited<'a>(doc: &'a Document, page: &'a Dictionary, key: &[u8]) -> Option<&'a Object> {
    let mut node = page;
    for _ in 0..MAX_DEPTH {
        if let Ok(v) = node.get(key) {
            return resolve(doc, v);
        }
        node = dict_of(doc, node.get(b"Parent").ok()?)?;
    }
    None
}

/// A rectangle `[a b c d]`, normalised to `[llx lly urx ury]`.
fn rect_of(doc: &Document, o: &Object) -> Option<[f32; 4]> {
    let a = o.as_array().ok()?;
    if a.len() != 4 {
        return None;
    }
    let mut v = [0f32; 4];
    for (slot, item) in v.iter_mut().zip(a) {
        *slot = resolve(doc, item)?.as_float().ok()?;
    }
    Some([
        v[0].min(v[2]),
        v[1].min(v[3]),
        v[0].max(v[2]),
        v[1].max(v[3]),
    ])
}

/// Whether a field (or a field it inherits `/FT` from) is a signature field.
fn is_sig_field(doc: &Document, field: &Dictionary) -> bool {
    let mut node = field;
    for _ in 0..MAX_DEPTH {
        if let Ok(ft) = node.get(b"FT") {
            return resolve(doc, ft)
                .and_then(|o| o.as_name().ok())
                .is_some_and(|n| n == b"Sig");
        }
        match node.get(b"Parent").ok().and_then(|p| dict_of(doc, p)) {
            Some(p) => node = p,
            None => return false,
        }
    }
    false
}

/// Whether `rect` overlaps a signature widget already on `page`.
fn overlaps_signature(doc: &Document, page: &Dictionary, rect: [f32; 4]) -> bool {
    let Some(Object::Array(annots)) = page.get(b"Annots").ok().and_then(|a| resolve(doc, a)) else {
        return false;
    };
    annots.iter().filter_map(|a| dict_of(doc, a)).any(|w| {
        let Some(r) = w
            .get(b"Rect")
            .ok()
            .and_then(|r| resolve(doc, r))
            .and_then(|r| rect_of(doc, r))
        else {
            return false;
        };
        is_sig_field(doc, w)
            && r[0].max(rect[0]) < r[2].min(rect[2])
            && r[1].max(rect[1]) < r[3].min(rect[3])
    })
}

/// Every `/T` in the field tree, `/Kids` included.
fn field_names(doc: &Document, acroform: Option<&Dictionary>) -> HashSet<Vec<u8>> {
    let mut names = HashSet::new();
    let Some(Object::Array(roots)) = acroform
        .and_then(|a| a.get(b"Fields").ok())
        .and_then(|f| resolve(doc, f))
    else {
        return names;
    };
    let mut seen = HashSet::new();
    let mut stack: Vec<&Object> = roots.iter().collect();
    while let Some(o) = stack.pop() {
        if seen.len() > MAX_FIELD_NODES {
            break;
        }
        if let Object::Reference(id) = o
            && !seen.insert(*id)
        {
            continue;
        }
        let Some(f) = dict_of(doc, o) else { continue };
        if let Some(t) = f.get(b"T").ok().and_then(|t| resolve(doc, t))
            && let Ok(s) = t.as_str()
        {
            names.insert(s.to_vec());
        }
        if let Some(Object::Array(kids)) = f.get(b"Kids").ok().and_then(|k| resolve(doc, k)) {
            stack.extend(kids.iter());
        }
    }
    names
}

/// The first `OVNP Signature N` not already used.
fn free_name(taken: &HashSet<Vec<u8>>) -> Vec<u8> {
    (1u32..)
        .map(|n| format!("OVNP Signature {n}").into_bytes())
        .find(|name| !taken.contains(name))
        .expect("a free number")
}

/// Hands out object numbers from the original `/Size`.
struct Numbers(u32);

impl Numbers {
    fn next(&mut self) -> ObjectId {
        self.0 += 1;
        (self.0 - 1, 0)
    }
}

/// New objects with their numbers.
type Numbered = Vec<(ObjectId, Object)>;

/// The widget rectangle, the appearance form and the font objects, numbered.
fn visible_objects(
    doc: &Document,
    page: &Dictionary,
    b: &ViewedBox,
    text: &BoxText,
    nums: &mut Numbers,
) -> Result<(geometry::Placement, Stream, Numbered), PdfError> {
    let visible = inherited(doc, page, b"CropBox")
        .and_then(|o| rect_of(doc, o))
        .or_else(|| inherited(doc, page, b"MediaBox").and_then(|o| rect_of(doc, o)))
        .ok_or(PdfError::BadBox("the page has no usable MediaBox"))?;
    let rotate = match inherited(doc, page, b"Rotate") {
        None => 0,
        Some(o) => o
            .as_i64()
            .map_err(|_| PdfError::BadBox("the page's /Rotate is not an integer"))?,
    };
    let placement = geometry::place(b, visible, rotate)?;
    let (mut form, fonts) = appearance::form(text, &placement)?;
    let mut objs = number_font(
        &mut form,
        b"F1",
        appearance::PLACEHOLDER,
        fonts.regular,
        nums,
    )?;
    objs.extend(number_font(
        &mut form,
        b"F2",
        appearance::PLACEHOLDER_BOLD,
        fonts.bold,
        nums,
    )?);
    Ok((placement, form, objs))
}

/// Numbers one font's objects and points the form's `/<key>` at its Type0 dict,
/// in place of `placeholder`.
fn number_font(
    form: &mut Stream,
    key: &[u8],
    placeholder: ObjectId,
    fonts: FontObjects,
    nums: &mut Numbers,
) -> Result<Numbered, PdfError> {
    let [type0, cid, descriptor, file2, to_unicode] = [(); 5].map(|_| nums.next());
    let slot = form
        .dict
        .get_mut(b"Resources")
        .and_then(Object::as_dict_mut)
        .and_then(|r| r.get_mut(b"Font"))
        .and_then(Object::as_dict_mut)
        .and_then(|f| f.get_mut(key))
        .map_err(|_| internal("the appearance form lacks a font it uses"))?;
    if *slot != Object::Reference(placeholder) {
        return Err(internal("an appearance form font is not its placeholder"));
    }
    *slot = Object::Reference(type0);

    let mut t0 = fonts.type0;
    t0.set("DescendantFonts", vec![Object::Reference(cid)]);
    t0.set("ToUnicode", Object::Reference(to_unicode));
    let mut d = fonts.descendant;
    d.set("FontDescriptor", Object::Reference(descriptor));
    let mut fd = fonts.descriptor;
    fd.set("FontFile2", Object::Reference(file2));
    Ok(vec![
        (type0, Object::Dictionary(t0)),
        (cid, Object::Dictionary(d)),
        (descriptor, Object::Dictionary(fd)),
        (file2, Object::Stream(fonts.file2)),
        (to_unicode, Object::Stream(fonts.to_unicode)),
    ])
}

fn rect_obj(r: [f32; 4]) -> Object {
    Object::Array(
        r.iter()
            .map(|&v| {
                let rounded = (f64::from(v) * 1000.0).round() / 1000.0;
                if rounded.fract() == 0.0 {
                    Object::Integer(rounded as i64)
                } else {
                    Object::Real(rounded)
                }
            })
            .collect(),
    )
}

/// Builds the update for `pdf`: everything but the signature.
pub fn prepare(
    pdf: &[u8],
    cert_der: &[u8],
    opts: &SignOptions,
    now: OffsetDateTime,
) -> Result<Prepared, PdfError> {
    let alg = key_alg(cert_der)?;
    let (doc, inspected) = inspect(pdf)?;
    let text = box_text(&opts.text, now);

    // Numbers start at the original /Size (or past the highest object, if
    // the file understates it).
    let size = doc
        .trailer
        .get(b"Size")
        .and_then(Object::as_i64)
        .ok()
        .and_then(|n| u32::try_from(n).ok())
        .unwrap_or(0);
    let mut nums = Numbers(size.max(doc.max_id.saturating_add(1)));
    let root = doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
        .map_err(|_| PdfError::Unreadable)?;

    let page_no = opts.appearance.map_or(1, |b| b.page);
    let page_id = *doc
        .get_pages()
        .get(&page_no)
        .ok_or(PdfError::BadBox("no such page"))?;
    let page = doc
        .get_dictionary(page_id)
        .map_err(|_| PdfError::Unreadable)?;

    let sig_id = nums.next();
    let widget_id = nums.next();
    let form_id = nums.next();
    let mut new_objs: Numbered = Vec::new();
    let mut warnings = Vec::new();
    if inspected.signatures > 0 {
        warnings.push(PdfWarning::AlreadySigned(inspected.signatures));
    }
    let mut viewed_size = None;
    let rect = match &opts.appearance {
        Some(b) => {
            let (placed, form, fonts) = visible_objects(&doc, page, b, &text, &mut nums)?;
            let rect = placed.rect;
            if overlaps_signature(&doc, page, rect) {
                warnings.push(PdfWarning::BoxOverlapsSignature);
            }
            new_objs.push((form_id, Object::Stream(form)));
            new_objs.extend(fonts);
            viewed_size = Some(placed.viewed);
            rect
        }
        None => {
            let form = Stream::new(
                dictionary! {
                    "Type" => "XObject",
                    "Subtype" => "Form",
                    "BBox" => vec![0.into(), 0.into(), 0.into(), 0.into()],
                },
                Vec::new(),
            );
            new_objs.push((form_id, Object::Stream(form)));
            [0.0; 4]
        }
    };

    // The AcroForm: the catalog's direct one, an indirect one, or a new one.
    let mut edits = Edits {
        doc: &doc,
        replaced: BTreeMap::new(),
    };
    let catalog = edits.dict(root)?;
    let acroform_ref = catalog.get(b"AcroForm").ok().cloned();
    let acroform = match &acroform_ref {
        Some(Object::Reference(id)) => Some(edits.dict(*id)?),
        Some(Object::Dictionary(d)) => Some(d.clone()),
        None | Some(Object::Null) => None,
        Some(_) => return Err(PdfError::Unreadable),
    };
    let field_name = free_name(&field_names(&doc, acroform.as_ref()));
    let widget = Object::Reference(widget_id);
    let mut af = acroform.unwrap_or_default();
    edits.append(&mut af, b"Fields", widget.clone())?;
    af.set("SigFlags", 3);
    match acroform_ref {
        Some(Object::Reference(id)) => {
            edits.replaced.insert(id, Object::Dictionary(af));
        }
        Some(Object::Dictionary(_)) => {
            let mut c = catalog;
            c.set("AcroForm", af);
            edits.replaced.insert(root, Object::Dictionary(c));
        }
        _ => {
            let id = nums.next();
            new_objs.push((id, Object::Dictionary(af)));
            let mut c = catalog;
            c.set("AcroForm", Object::Reference(id));
            edits.replaced.insert(root, Object::Dictionary(c));
        }
    }

    // The page's /Annots (after the AcroForm: the page may be edited too).
    let mut page_dict = edits.dict(page_id)?;
    let direct = !matches!(page_dict.get(b"Annots"), Ok(Object::Reference(_)));
    edits.append(&mut page_dict, b"Annots", widget)?;
    if direct {
        edits
            .replaced
            .insert(page_id, Object::Dictionary(page_dict));
    }

    let widget_dict = dictionary! {
        "Type" => "Annot",
        "Subtype" => "Widget",
        "FT" => "Sig",
        "T" => Object::String(field_name.clone(), StringFormat::Literal),
        "V" => Object::Reference(sig_id),
        "P" => Object::Reference(page_id),
        "Rect" => rect_obj(rect),
        "F" => WIDGET_FLAGS,
        "AP" => dictionary! { "N" => Object::Reference(form_id) },
    };
    new_objs.push((widget_id, Object::Dictionary(widget_dict)));

    // Lay out the bytes.
    let mut out = pdf.to_vec();
    if !matches!(out.last(), Some(b'\n' | b'\r')) {
        out.push(b'\n');
    }
    let mut entries: Vec<Entry> = Vec::new();
    for (id, o) in edits
        .replaced
        .iter()
        .chain(new_objs.iter().map(|(i, o)| (i, o)))
    {
        entries.push(update::write_indirect(&mut out, *id, o));
    }
    entries.push((sig_id.0, 0, out.len() as u64));
    let _ = write!(
        out,
        "{} 0 obj\n<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached /M ({}) /ByteRange [0 ",
        sig_id.0,
        pdf_date(now)
    );
    let br_at = out.len();
    out.extend_from_slice(b"0000000000 0000000000 0000000000] /Contents ");
    let a = out.len();
    out.push(b'<');
    out.resize(out.len() + 2 * CONTENTS_BYTES, b'0');
    out.push(b'>');
    let b = out.len();
    out.extend_from_slice(b" >>\nendobj\n");

    write_xref(&mut out, &doc, &inspected, &mut nums, entries)?;

    // Patch the ByteRange in place; its width does not change.
    let c = out.len() - b;
    let br = format!("{a:010} {b:010} {c:010}");
    if br.len() != 32 {
        return Err(internal("the file is too large for the ByteRange"));
    }
    out[br_at..br_at + 32].copy_from_slice(br.as_bytes());

    let mut h = Sha256::new();
    h.update(&out[..a]);
    h.update(&out[b..]);
    let content_digest: [u8; 32] = h.finalize().into();
    let attrs = ovnp_cms::signed_attrs(&content_digest, cert_der).map_err(internal)?;
    Ok(Prepared {
        inspected,
        content_digest,
        attrs,
        alg,
        warnings,
        viewed_size,
        out,
        original_len: pdf.len(),
        gap: (a, b),
        cert_der: cert_der.to_vec(),
        field_name,
    })
}

/// The new cross-reference section, of the same kind as the file's last one
/// (a hybrid file gets a plain table), then `startxref` and `%%EOF`.
fn write_xref(
    out: &mut Vec<u8>,
    doc: &Document,
    inspected: &Inspected,
    nums: &mut Numbers,
    mut entries: Vec<Entry>,
) -> Result<(), PdfError> {
    let original_id = doc
        .trailer
        .get(b"ID")
        .and_then(Object::as_array)
        .ok()
        .and_then(|a| a.first())
        .and_then(|s| s.as_str().ok())
        .map(<[u8]>::to_vec);
    let second = random16();
    let first = original_id.unwrap_or_else(|| second.clone());
    let mut t = Dictionary::new();
    if inspected.xref == XrefKind::Stream {
        t.set("Type", "XRef");
    }
    t.set("Size", 0); // set below, once every number is known
    if inspected.xref == XrefKind::Stream {
        t.set(
            "W",
            update::XREF_W
                .iter()
                .map(|&w| Object::Integer(w))
                .collect::<Vec<_>>(),
        );
    }
    t.set("Prev", inspected.last_startxref as i64);
    t.set(
        "Root",
        doc.trailer
            .get(b"Root")
            .map_err(|_| PdfError::Unreadable)?
            .clone(),
    );
    if let Ok(info) = doc.trailer.get(b"Info") {
        t.set("Info", info.clone());
    }
    t.set(
        "ID",
        vec![
            Object::String(first, StringFormat::Hexadecimal),
            Object::String(second, StringFormat::Hexadecimal),
        ],
    );

    let xref_at = out.len();
    if inspected.xref == XrefKind::Stream {
        let id = nums.next();
        entries.push((id.0, 0, xref_at as u64));
        if u32::try_from(xref_at).is_err() {
            return Err(internal("the file is too large for a 4-byte xref offset"));
        }
        let (data, index) = update::xref_stream_rows(&entries);
        t.set("Size", nums.0 as i64);
        t.set(
            "Index",
            index
                .into_iter()
                .map(|n| Object::Integer(n.into()))
                .collect::<Vec<_>>(),
        );
        update::write_indirect(out, id, &Object::Stream(Stream::new(t, data)));
    } else {
        t.set("Size", nums.0 as i64);
        update::write_table(out, &entries);
        out.extend_from_slice(b"trailer\n");
        update::write_object(out, &Object::Dictionary(t));
        out.push(b'\n');
    }
    let _ = write!(out, "startxref\n{xref_at}\n%%EOF\n");
    Ok(())
}

impl Prepared {
    /// The SignerInfo signature octets the TSA imprint is taken over: the
    /// token's signature for RSA, its DER `Ecdsa-Sig-Value` for P-256.
    pub fn signature_value_for_tsa(&self, signature: &[u8]) -> Result<Vec<u8>, PdfError> {
        match self.alg {
            KeyAlg::Rsa => Ok(signature.to_vec()),
            KeyAlg::P256 => ovnp_cms::ecdsa_raw_to_der(signature).map_err(internal),
        }
    }

    /// Builds the CMS, patches it into `/Contents`, and returns the signed PDF
    /// only if the self-check passes.
    pub fn finish(&self, signature: &[u8], tst: Option<&[u8]>) -> Result<Vec<u8>, PdfError> {
        let cms = ovnp_cms::signed_data(&self.attrs, signature, &self.cert_der, self.alg, tst)
            .map_err(internal)?;
        let (a, b) = self.gap;
        let room = (b - a - 2) / 2;
        if cms.len() > room {
            return Err(internal(format!(
                "the CMS is {} bytes; the placeholder holds {room}",
                cms.len()
            )));
        }
        let mut out = self.out.clone();
        let mut hex = Vec::with_capacity(cms.len() * 2);
        for byte in &cms {
            let _ = write!(hex, "{byte:02X}");
        }
        out[a + 1..a + 1 + hex.len()].copy_from_slice(&hex);
        self.self_check(&out, tst)?;
        Ok(out)
    }

    /// Re-reads `out` strictly and checks OVNP's signature in it.
    fn self_check(&self, out: &[u8], tst: Option<&[u8]>) -> Result<(), PdfError> {
        let fail = |what: &str| internal(format!("self-check: {what}"));
        if out.get(..self.original_len) != self.out.get(..self.original_len) {
            return Err(fail("the original bytes changed"));
        }
        let (doc, _) = inspect(out).map_err(|e| fail(&format!("re-read: {e}")))?;
        let sig = find_signature(&doc, &self.field_name).ok_or_else(|| fail("no signature"))?;

        let br: Vec<usize> = sig
            .get(b"ByteRange")
            .and_then(Object::as_array)
            .map_err(|_| fail("no /ByteRange"))?
            .iter()
            .map(|n| n.as_i64().ok().and_then(|n| usize::try_from(n).ok()))
            .collect::<Option<_>>()
            .ok_or_else(|| fail("bad /ByteRange"))?;
        let [zero, a, b, c] = br[..] else {
            return Err(fail("bad /ByteRange"));
        };
        if zero != 0 || a >= b || b.checked_add(c) != Some(out.len()) {
            return Err(fail("the ByteRange does not cover the file"));
        }
        if (a, b) != self.gap
            || out[a] != b'<'
            || out[b - 1] != b'>'
            || !out[a + 1..b - 1].iter().all(u8::is_ascii_hexdigit)
        {
            return Err(fail("the ByteRange gap is not the /Contents string"));
        }
        let contents = sig
            .get(b"Contents")
            .and_then(Object::as_str)
            .map_err(|_| fail("no /Contents"))?;
        if contents.len() * 2 != b - a - 2 {
            return Err(fail("the /Contents string is not the gap"));
        }

        let mut h = Sha256::new();
        h.update(&out[..a]);
        h.update(&out[b..]);
        let digest: [u8; 32] = h.finalize().into();
        if digest != self.content_digest {
            return Err(fail("the ByteRange digest changed"));
        }
        let len = der_extent(contents).ok_or_else(|| fail("the CMS is not DER"))?;
        if contents[len..].iter().any(|&x| x != 0) {
            return Err(fail("bytes after the CMS"));
        }
        let v = ovnp_cms::verify_detached(&contents[..len], &digest)
            .map_err(|e| fail(&e.to_string()))?;
        if v.cert_der != self.cert_der {
            return Err(fail("the CMS carries another certificate"));
        }
        match (tst, &v.tst) {
            (None, None) => {}
            (Some(t), Some(got)) if t == got.as_slice() => {
                ovnp_cms::verify_token(got, &v.signature_value)
                    .map_err(|e| fail(&format!("timestamp: {e}")))?;
            }
            _ => return Err(fail("the timestamp token is not the one given")),
        }
        Ok(())
    }
}

/// The signature dictionary of the top-level field named `name`, found
/// through the catalog's AcroForm.
fn find_signature<'a>(doc: &'a Document, name: &[u8]) -> Option<&'a Dictionary> {
    let catalog = doc.catalog().ok()?;
    let form = dict_of(doc, catalog.get(b"AcroForm").ok()?)?;
    let Object::Array(fields) = resolve(doc, form.get(b"Fields").ok()?)? else {
        return None;
    };
    let mut found = fields.iter().filter_map(|f| dict_of(doc, f)).filter(|f| {
        f.get(b"T")
            .ok()
            .and_then(|t| t.as_str().ok())
            .is_some_and(|t| t == name)
    });
    let field = found.next()?;
    if found.next().is_some() {
        return None;
    }
    // The value must be an indirect reference: a direct dictionary would sit
    // inside the signed bytes in a way verifiers do not expect.
    let Object::Reference(id) = field.get(b"V").ok()? else {
        return None;
    };
    match doc.get_object(*id).ok()? {
        Object::Dictionary(d) => Some(d),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testpdf;
    use lopdf::{Dictionary, Document, Object};
    use ovnp_cms::KeyAlg;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::SignatureEncoding;
    use rsa::signature::hazmat::PrehashSigner;
    use sha2::{Digest, Sha256};
    use time::macros::datetime;

    // A made-up RSA-2048 test key (the same one `ovnp-cms`'s tests use). It protects nothing.
    const RSA_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----\n\
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDWJtuqKQYrANbw\n\
qQHVZf3feoT0aP9mwZFoIk9me1al5sl41wHp46/hVzXzwQi8Zpelj3OG/k5zt3jE\n\
ty/X0rOs9vdxN/CcFcooit2YAiOXarXk8byf1cBpNQ9biNYl5w7NlunH3o8hhySB\n\
/k633jqYb2IK66QTlFcfVY5Et25Hg4Ob4wQiYOHSZ3PZfIa79W8QErUeBPnH6Jxq\n\
R72FQEx24Iai1nRaTrb3zM0si2eN3c70H1XAzuGXqUU97WMn6GC6H6a5WbveGRBT\n\
HmKRMXOXAl+JYwTwYjyWKeFHxq0MVjyw3uW3cAdDZeJegj+r+C13poAABwWB20pN\n\
/4iAuBplAgMBAAECggEADRXnmcnzHR5qbomxOZLcygf7RvusfDZV63+fNkNRRoa9\n\
PF5M+Qz8jV/YxYnVKL1PGmLTMRuUe83T+hc50UMIJMicKEWotOzq7a0bQG4vB7ym\n\
8TP+mI4FOW3bKqFy+R1u4jaiFzWyWB7hJvVSZjn/fsWIP45pt/g6QPP8zcD0ouIZ\n\
0Rc3VjCHDfLSflLmgDv6iLYTVR8Scwcy/5zYfMjIfaTe2rCC70zw1ERm/S3Cl7Vn\n\
9sGsBtlB3ddga4pyH1QOj2sEO9Yi0a23Mb/sSj5h3OCxKHhJgt2t/EQXIgcMHY/c\n\
/39p923yUa0YqXkoc9jywSigOqvE+JBQonHvPmLiwQKBgQD1UEsBI/bcmWlqRU0R\n\
qF83eFEuh5lBXYBC3phcviRCUFOnRNU7pYsFG6Nv+Tu4velo0Q00Vz/YkypkksLN\n\
xa8kSpiJaK5why9zLtwjSkeiG4cZYD0lmEFYWL/Tv114Zi4IAGBNUyEMWoplrrTU\n\
vp/wdwA+770/PNCVFJD9mEjzwQKBgQDfew1OUk+KBBhyvVsM89k0tZN8KmQDPwS7\n\
9lXj4htKz9OXc3tqNUU+o9qcejd8N19M09y6biuA5S1hhKzO0KPnrPuuOaMeIkLm\n\
p3+LiUpPFPCEzc4xWjyMpHWXwD1M1p1pY9NI1vS/Ys2VKo2jtwzyhr+uz+y4VA6W\n\
5VIzSVa/pQKBgQDH8HxhXpWqsOMJOZiaBrgsdsT7/or7iqCqX9Cg7lyRK/UyhNii\n\
t8c6D4/DCMkTRr5BrvlrKp2gADpyJGff3PplwuLWQ9rBXn1fDNdhb/44cuVG2nib\n\
9p9zyUn35KXjJqzn2p6jB1kNP5JDVASQzRmAnQ03PqDpNMDwcQXHm2ICQQKBgAih\n\
dPMYZK/81oDf5TtL05CgjpCWBoTFk0Y7DjgdzFYITrCjqhmA8yqnI1M1uRzX+ps5\n\
92VPyehRcX45pH7cOehBmvqwiScpxZGo2FkoNTF2qo9Gb3cieAIqe8wfhX6JL00Z\n\
qNhATPVzOGNRYGT5NcvL/m0e5JJ91I5pTtJiO7JtAoGBAJENMu7DaxyHuDoU+wBC\n\
uuF5LlmFsB1MJLL3H32ZyKECmJde/f/J+L1daDTgNliQmXAXs+YZPzeFdGDrm3UX\n\
eKc9mVAtN6SO0KDQLYCqmFLlBUs1bWb0BPFeHXmePoLLEQ8UiMR9VGADA0/rEoPj\n\
OKtsows015YYVFPt3XXNBOzS\n\
-----END PRIVATE KEY-----\n\
";

    type SignFn = Box<dyn Fn(&[u8; 32]) -> Vec<u8>>;

    struct Signer {
        cert: Vec<u8>,
        sign: SignFn,
    }

    fn cert_for(key: &rcgen::KeyPair) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Nguyễn Văn A");
        params.self_signed(key).unwrap().der().to_vec()
    }

    fn rsa_signer() -> Signer {
        let key =
            rcgen::KeyPair::from_pem_and_sign_algo(RSA_KEY_PEM, &rcgen::PKCS_RSA_SHA256).unwrap();
        let sk = rsa::PrivateKey::from_pkcs8_pem(RSA_KEY_PEM).unwrap();
        let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new(sk);
        Signer {
            cert: cert_for(&key),
            sign: Box::new(move |d| sk.sign_prehash(d).unwrap().to_vec()),
        }
    }

    fn p256_signer() -> Signer {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let sk = p256::ecdsa::SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
        Signer {
            cert: cert_for(&key),
            sign: Box::new(move |d| {
                let s: p256::ecdsa::Signature = sk.sign_prehash(d).unwrap();
                s.to_bytes().to_vec()
            }),
        }
    }

    fn now() -> time::OffsetDateTime {
        datetime!(2026-12-07 14:05:09 +07:00)
    }

    fn text() -> BoxText {
        BoxText {
            signer: "Nguyễn Văn A".into(),
            org: Some("Công ty Thử nghiệm".into()),
            // `prepare` replaces this with `now`.
            when: datetime!(2000-01-01 00:00 UTC),
        }
    }

    fn invisible() -> SignOptions {
        SignOptions {
            appearance: None,
            text: text(),
        }
    }

    fn visible(page: u32) -> SignOptions {
        SignOptions {
            appearance: Some(ViewedBox {
                page,
                x: 300.0,
                y: 700.0,
                width: 200.0,
                height: 60.0,
            }),
            text: text(),
        }
    }

    /// prepare → sign the attributes' digest → finish.
    fn sign_with(pdf: &[u8], s: &Signer, opts: &SignOptions) -> (Prepared, Vec<u8>) {
        let p = prepare(pdf, &s.cert, opts, now()).unwrap();
        let sig = (s.sign)(&p.attrs.digest);
        let out = p.finish(&sig, None).unwrap();
        (p, out)
    }

    fn sign(pdf: &[u8], opts: &SignOptions) -> Vec<u8> {
        sign_with(pdf, &rsa_signer(), opts).1
    }

    fn dict<'a>(doc: &'a Document, o: &'a Object) -> &'a Dictionary {
        match doc.dereference(o).unwrap().1 {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            other => panic!("not a dictionary: {other:?}"),
        }
    }

    fn array<'a>(doc: &'a Document, o: &'a Object) -> &'a Vec<Object> {
        doc.dereference(o).unwrap().1.as_array().unwrap()
    }

    /// A top-level signature field of the output, as a strict re-read sees it.
    struct Field {
        name: String,
        widget: Dictionary,
        byte_range: Vec<i64>,
        contents: Vec<u8>,
    }

    fn fields(out: &[u8]) -> (Document, Vec<Field>) {
        let (doc, _) = crate::inspect(out).unwrap();
        let catalog = doc.catalog().unwrap();
        let form = dict(&doc, catalog.get(b"AcroForm").unwrap());
        let mut v = Vec::new();
        for f in array(&doc, form.get(b"Fields").unwrap()) {
            let w = dict(&doc, f);
            let Ok(sig) = w.get(b"V") else { continue };
            let sig = dict(&doc, sig);
            v.push(Field {
                name: String::from_utf8(w.get(b"T").unwrap().as_str().unwrap().to_vec()).unwrap(),
                widget: w.clone(),
                byte_range: sig
                    .get(b"ByteRange")
                    .unwrap()
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|n| n.as_i64().unwrap())
                    .collect(),
                contents: sig.get(b"Contents").unwrap().as_str().unwrap().to_vec(),
            });
        }
        (doc, v)
    }

    fn ours(out: &[u8], name: &str) -> Field {
        fields(out)
            .1
            .into_iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no field {name}"))
    }

    /// The ByteRange digest and CMS of `f` in `out` verify, independently of `finish`.
    fn verify_field(out: &[u8], f: &Field) -> ovnp_cms::Verified {
        let br = &f.byte_range;
        assert_eq!(br[0], 0);
        let (a, b, c) = (br[1] as usize, br[2] as usize, br[3] as usize);
        let mut h = Sha256::new();
        h.update(&out[..a]);
        h.update(&out[b..b + c]);
        let digest: [u8; 32] = h.finalize().into();
        let cms = &f.contents[..der_extent(&f.contents).unwrap()];
        ovnp_cms::verify_detached(cms, &digest).unwrap()
    }

    fn page_annots(doc: &Document, page: u32) -> Vec<Object> {
        let id = doc.get_pages()[&page];
        let p = doc.get_dictionary(id).unwrap();
        array(doc, p.get(b"Annots").unwrap()).clone()
    }

    /// The update, after a newline so every object header is at a line start.
    fn update_part(pdf: &[u8], out: &[u8]) -> String {
        format!("\n{}", String::from_utf8_lossy(&out[pdf.len()..]))
    }

    #[test]
    fn output_starts_with_original() {
        for pdf in [
            testpdf::simple(2),
            testpdf::with_xref_stream(),
            testpdf::hybrid(),
        ] {
            let out = sign(&pdf, &visible(1));
            assert!(out.len() > pdf.len());
            assert_eq!(out[..pdf.len()], pdf[..]);
            assert!(out.ends_with(b"%%EOF\n"));
        }
    }

    #[test]
    fn byte_range_covers_all_but_contents() {
        let pdf = testpdf::simple(1);
        let (p, out) = sign_with(&pdf, &rsa_signer(), &invisible());
        let f = ours(&out, "OVNP Signature 1");
        let br = &f.byte_range;
        assert_eq!(br[0], 0);
        let (a, b, c) = (br[1] as usize, br[2] as usize, br[3] as usize);
        assert_eq!(b + c, out.len());
        assert_eq!(out[a], b'<');
        assert_eq!(out[b - 1], b'>');
        assert_eq!(b - a, 2 + 65_536);
        assert!(out[a + 1..b - 1].iter().all(u8::is_ascii_hexdigit));
        assert_eq!(f.contents.len(), 32_768);
        // The digest `prepare` reported is the one over these ranges.
        let mut h = Sha256::new();
        h.update(&out[..a]);
        h.update(&out[b..]);
        let digest: [u8; 32] = h.finalize().into();
        assert_eq!(digest, p.content_digest);
        let v = verify_field(&out, &f);
        assert_eq!(v.cert_der, rsa_signer().cert);
        // Fixed-width placeholder, patched in place.
        let s = update_part(&pdf, &out);
        assert!(s.contains(&format!("/ByteRange [0 {a:010} {b:010} {c:010}]")));
        assert!(s.contains("/Type /Sig /Filter /Adobe.PPKLite /SubFilter /ETSI.CAdES.detached"));
        assert!(s.contains("/M (D:20261207140509+07'00')"));
    }

    #[test]
    fn invisible_has_zero_rect() {
        let pdf = testpdf::simple(2);
        let out = sign(&pdf, &invisible());
        let (doc, _) = fields(&out);
        let f = ours(&out, "OVNP Signature 1");
        let rect: Vec<f32> = f
            .widget
            .get(b"Rect")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_float().unwrap())
            .collect();
        assert_eq!(rect, [0.0; 4]);
        assert_eq!(f.widget.get(b"F").unwrap().as_i64().unwrap(), 132);
        assert_eq!(f.widget.get(b"FT").unwrap().as_name().unwrap(), b"Sig");
        assert_eq!(
            f.widget.get(b"Subtype").unwrap().as_name().unwrap(),
            b"Widget"
        );
        // On page 1, and in its /Annots.
        let page1 = doc.get_pages()[&1];
        assert_eq!(f.widget.get(b"P").unwrap().as_reference().unwrap(), page1);
        let annots = page_annots(&doc, 1);
        assert_eq!(annots.len(), 1);
        assert_eq!(
            dict(&doc, &annots[0]).get(b"T").unwrap(),
            f.widget.get(b"T").unwrap()
        );
        // An empty appearance.
        let ap = dict(&doc, f.widget.get(b"AP").unwrap());
        let (_, n) = doc.dereference(ap.get(b"N").unwrap()).unwrap();
        let n = n.as_stream().unwrap();
        assert!(n.content.is_empty());
        let form = dict(&doc, doc.catalog().unwrap().get(b"AcroForm").unwrap());
        assert_eq!(form.get(b"SigFlags").unwrap().as_i64().unwrap(), 3);
    }

    /// Checks the widget's appearance and its font objects.
    fn assert_visible(doc: &Document, f: &Field, page: u32) {
        let annots = page_annots(doc, page);
        assert!(
            annots
                .iter()
                .any(|a| dict(doc, a).get(b"T").ok() == f.widget.get(b"T").ok())
        );
        let rect: Vec<f32> = f
            .widget
            .get(b"Rect")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_float().unwrap())
            .collect();
        assert!(rect[2] - rect[0] > 0.0 && rect[3] - rect[1] > 0.0);
        let ap = dict(doc, f.widget.get(b"AP").unwrap());
        let (_, n) = doc.dereference(ap.get(b"N").unwrap()).unwrap();
        let n = n.as_stream().unwrap();
        assert!(!n.content.is_empty());
        assert_eq!(n.dict.get(b"Subtype").unwrap().as_name().unwrap(), b"Form");
        let res = dict(doc, n.dict.get(b"Resources").unwrap());
        let fonts = dict(doc, res.get(b"Font").unwrap());
        let f1 = dict(doc, fonts.get(b"F1").unwrap());
        assert_eq!(f1.get(b"Subtype").unwrap().as_name().unwrap(), b"Type0");
        let to_unicode = doc.dereference(f1.get(b"ToUnicode").unwrap()).unwrap().1;
        assert!(to_unicode.as_stream().is_ok());
        let desc = array(doc, f1.get(b"DescendantFonts").unwrap());
        let cid = dict(doc, &desc[0]);
        assert_eq!(
            cid.get(b"Subtype").unwrap().as_name().unwrap(),
            b"CIDFontType2"
        );
        let fd = dict(doc, cid.get(b"FontDescriptor").unwrap());
        let (_, file2) = doc.dereference(fd.get(b"FontFile2").unwrap()).unwrap();
        let file2 = file2.as_stream().unwrap();
        assert!(file2.dict.get(b"Length1").unwrap().as_i64().unwrap() > 0);
        // lopdf decodes the subset: it is a TrueType file.
        let data = file2.decompressed_content().unwrap();
        assert_eq!(data[..4], [0, 1, 0, 0]);
    }

    #[test]
    fn visible_has_ap_and_font() {
        let pdf = testpdf::simple(3);
        let out = sign(&pdf, &visible(2));
        let (doc, _) = fields(&out);
        let f = ours(&out, "OVNP Signature 1");
        assert_visible(&doc, &f, 2);
        assert_eq!(
            f.widget.get(b"P").unwrap().as_reference().unwrap(),
            doc.get_pages()[&2]
        );
        // The box is where geometry puts it on an A4 page.
        let want =
            crate::geometry::place(&visible(2).appearance.unwrap(), [0.0, 0.0, 595.0, 842.0], 0)
                .unwrap();
        let rect: Vec<f32> = f
            .widget
            .get(b"Rect")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_float().unwrap())
            .collect();
        assert_eq!(rect, want.rect);
    }

    #[test]
    fn visible_box_uses_inherited_cropbox_and_rotate() {
        let pdf = testpdf::inherited_boxes();
        // Viewed, the page is 760 x 580.
        let mut opts = visible(1);
        opts.appearance.as_mut().unwrap().y = 400.0;
        let out = sign(&pdf, &opts);
        let f = ours(&out, "OVNP Signature 1");
        let want =
            crate::geometry::place(&opts.appearance.unwrap(), [10.0, 20.0, 590.0, 780.0], 90)
                .unwrap();
        let rect: Vec<f32> = f
            .widget
            .get(b"Rect")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|n| n.as_float().unwrap())
            .collect();
        assert_eq!(rect, want.rect);
    }

    #[test]
    fn viewed_size_is_the_page_as_viewed() {
        let s = rsa_signer();
        let p = prepare(&testpdf::simple(1), &s.cert, &visible(1), now()).unwrap();
        let (w, h) = p.viewed_size.unwrap();
        assert!(w > 300.0 && h > 700.0, "{w} x {h}");
        let p = prepare(&testpdf::simple(1), &s.cert, &invisible(), now()).unwrap();
        assert_eq!(p.viewed_size, None);
        // Rotated 90: width and height swap.
        let opts = SignOptions {
            appearance: Some(ViewedBox {
                page: 1,
                x: 10.0,
                y: 10.0,
                width: 200.0,
                height: 60.0,
            }),
            text: text(),
        };
        let r0 = prepare(
            &testpdf::rotated(0, [0.0, 0.0, 612.0, 792.0]),
            &s.cert,
            &opts,
            now(),
        )
        .unwrap();
        let r90 = prepare(
            &testpdf::rotated(90, [0.0, 0.0, 612.0, 792.0]),
            &s.cert,
            &opts,
            now(),
        )
        .unwrap();
        assert_eq!(r0.viewed_size, Some((612.0, 792.0)));
        assert_eq!(r90.viewed_size, Some((792.0, 612.0)));
    }

    #[test]
    fn box_page_out_of_range_is_refused() {
        let r = prepare(&testpdf::simple(1), &rsa_signer().cert, &visible(2), now());
        assert!(matches!(r, Err(PdfError::BadBox(_))));
    }

    #[test]
    fn xref_stream_file_gets_xref_stream() {
        let pdf = testpdf::with_xref_stream();
        let out = sign(&pdf, &visible(1));
        let (_, i) = crate::inspect(&out).unwrap();
        assert_eq!(i.xref, XrefKind::Stream);
        let s = update_part(&pdf, &out);
        assert!(!s.contains("trailer"));
        assert!(!s.contains("\nxref"));
        let at = i.last_startxref as usize;
        let head = String::from_utf8_lossy(&out[at..at + 200]).into_owned();
        assert!(head.contains("/Type /XRef"), "{head}");
        assert!(!head.contains("/Filter"), "{head}");
        let (_, x) = crate::xref::chain(&pdf).unwrap();
        assert!(head.contains(&format!("/Prev {x}")), "{head}");
        verify_field(&out, &ours(&out, "OVNP Signature 1"));
    }

    #[test]
    fn table_file_gets_table() {
        let pdf = testpdf::simple(1);
        let out = sign(&pdf, &invisible());
        let (_, i) = crate::inspect(&out).unwrap();
        assert_eq!(i.xref, XrefKind::Table);
        let s = update_part(&pdf, &out);
        let (_, x) = crate::xref::chain(&pdf).unwrap();
        assert!(s.contains(&format!("/Prev {x}")));
        // Every entry is exactly 20 bytes ending in CR LF.
        let table = &s[s.find("\nxref\n").unwrap() + 6..s.find("trailer").unwrap()];
        for line in table.split_inclusive('\n') {
            if line.len() != 20 {
                // A subsection header.
                assert!(line.trim_end().split(' ').count() == 2, "{line:?}");
                continue;
            }
            assert!(line.ends_with(" n\r\n"), "{line:?}");
        }
    }

    #[test]
    fn hybrid_gets_table_without_xrefstm() {
        let pdf = testpdf::hybrid();
        let out = sign(&pdf, &visible(1));
        let (_, i) = crate::inspect(&out).unwrap();
        assert_eq!(i.xref, XrefKind::Table);
        let s = update_part(&pdf, &out);
        assert!(s.contains("trailer"));
        assert!(!s.contains("XRefStm"));
        assert!(!s.contains("/Type /XRef"));
        verify_field(&out, &ours(&out, "OVNP Signature 1"));
    }

    fn ids(out: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
        let (doc, _) = crate::inspect(out).unwrap();
        let id = doc.trailer.get(b"ID").ok()?.as_array().unwrap();
        Some((
            id[0].as_str().unwrap().to_vec(),
            id[1].as_str().unwrap().to_vec(),
        ))
    }

    #[test]
    fn id_second_string_changes() {
        let quartz = include_bytes!("../tests/fixtures/quartz.pdf");
        let (first, second) = ids(quartz).unwrap();
        let out = sign(quartz, &invisible());
        let (f2, s2) = ids(&out).unwrap();
        assert_eq!(f2, first);
        assert_ne!(s2, second);
        assert_eq!(s2.len(), 16);
        // Two signings get different second strings.
        let (_, s3) = ids(&sign(quartz, &invisible())).unwrap();
        assert_ne!(s2, s3);
        // A file without /ID gets one, in a table or an xref stream.
        for pdf in [testpdf::simple(1), testpdf::with_xref_stream()] {
            assert!(ids(&pdf).is_none());
            let (a, b) = ids(&sign(&pdf, &invisible())).unwrap();
            assert_eq!((a.len(), b.len()), (16, 16));
        }
    }

    #[test]
    fn info_and_root_carry_over() {
        let pdf = testpdf::titled("Hợp đồng");
        let out = sign(&pdf, &invisible());
        let (_, i) = crate::inspect(&out).unwrap();
        assert_eq!(i.title.as_deref(), Some("Hợp đồng"));
    }

    #[test]
    fn second_signature_keeps_first_valid() {
        for pdf in [
            testpdf::simple(1),
            testpdf::with_xref_stream(),
            testpdf::hybrid(),
            testpdf::with_object_streams(),
        ] {
            let once = sign(&pdf, &visible(1));
            let (p, twice) = sign_with(&once, &p256_signer(), &visible(1));
            assert_eq!(twice[..once.len()], once[..]);
            assert!(p.warnings.contains(&PdfWarning::AlreadySigned(1)));
            assert!(p.warnings.contains(&PdfWarning::BoxOverlapsSignature));
            let (doc, all) = fields(&twice);
            let names: Vec<&str> = all.iter().map(|f| f.name.as_str()).collect();
            assert_eq!(names, ["OVNP Signature 1", "OVNP Signature 2"]);
            // The first signature still covers its whole revision.
            let first = &all[0];
            assert_eq!(
                (first.byte_range[2] + first.byte_range[3]) as usize,
                once.len()
            );
            verify_field(&twice, first);
            verify_field(&twice, &all[1]);
            let (_, i) = crate::inspect(&twice).unwrap();
            assert_eq!(i.signatures, 2);
            assert_eq!(page_annots(&doc, 1).len(), 2);
        }
    }

    #[test]
    fn existing_acroform_is_kept() {
        let pdf = testpdf::acroform_indirect();
        let (p, out) = sign_with(&pdf, &rsa_signer(), &visible(1));
        assert!(p.warnings.is_empty());
        let (doc, _) = fields(&out);
        // The AcroForm, /Fields and /Annots objects are rewritten in place.
        let catalog = doc.catalog().unwrap();
        assert_eq!(
            catalog.get(b"AcroForm").unwrap().as_reference().unwrap(),
            (4, 0)
        );
        let form = doc.get_dictionary((4, 0)).unwrap();
        assert_eq!(
            form.get(b"DA").unwrap().as_str().unwrap(),
            b"/Helv 0 Tf 0 g"
        );
        assert!(form.has(b"DR"));
        assert_eq!(form.get(b"SigFlags").unwrap().as_i64().unwrap(), 3);
        assert_eq!(form.get(b"Fields").unwrap().as_reference().unwrap(), (5, 0));
        let fields = doc.get_object((5, 0)).unwrap().as_array().unwrap();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].as_reference().unwrap(), (6, 0));
        // A kid already uses N = 1.
        let f = ours(&out, "OVNP Signature 2");
        let annots = doc.get_object((8, 0)).unwrap().as_array().unwrap();
        assert_eq!(annots.len(), 2);
        assert_visible(&doc, &f, 1);
        // Neither the catalog nor the page needed a new version.
        let s = update_part(&pdf, &out);
        assert!(!s.contains("\n1 0 obj"));
        assert!(!s.contains("\n3 0 obj"));
    }

    #[test]
    fn signs_quartz_pdf() {
        let quartz = include_bytes!("../tests/fixtures/quartz.pdf");
        let (p, out) = sign_with(quartz, &rsa_signer(), &visible(1));
        assert_eq!(p.inspected.xref, XrefKind::Table);
        assert!(p.warnings.is_empty());
        let (doc, _) = fields(&out);
        let f = ours(&out, "OVNP Signature 1");
        assert_visible(&doc, &f, 1);
        verify_field(&out, &f);
        if let Ok(dir) = std::env::var("OVNP_PDF_OUT") {
            std::fs::write(format!("{dir}/quartz-signed.pdf"), &out).unwrap();
        }
    }

    #[test]
    fn signs_object_stream_pdf() {
        let pdf = testpdf::with_object_streams();
        let out = sign(&pdf, &visible(1));
        let (doc, i) = crate::inspect(&out).unwrap();
        assert_eq!(i.xref, XrefKind::Stream);
        // The catalog and page, which lived in object 4, are now plain objects.
        let s = update_part(&pdf, &out);
        assert!(s.contains("\n1 0 obj"));
        assert!(s.contains("\n3 0 obj"));
        let f = ours(&out, "OVNP Signature 1");
        assert_visible(&doc, &f, 1);
        verify_field(&out, &f);
    }

    #[test]
    fn tampered_output_fails_self_check() {
        let pdf = testpdf::simple(1);
        let s = rsa_signer();
        let p = prepare(&pdf, &s.cert, &visible(1), now()).unwrap();
        let sig = (s.sign)(&p.attrs.digest);
        let out = p.finish(&sig, None).unwrap();
        assert!(p.self_check(&out, None).is_ok());
        // A comment byte in the original, and a byte of the new /M.
        let m = out.windows(4).position(|w| w == b"/M (").unwrap() + 8;
        for (at, why) in [(10, "original bytes"), (m, "digest")] {
            let mut bad = out.clone();
            bad[at] ^= 1;
            match p.self_check(&bad, None) {
                Err(PdfError::Internal(e)) => assert!(e.contains(why), "byte {at}: {e}"),
                other => panic!("byte {at}: {other:?}"),
            }
        }
        // A wrong signature never comes out of finish.
        let mut wrong = sig.clone();
        wrong[5] ^= 1;
        assert!(matches!(p.finish(&wrong, None), Err(PdfError::Internal(_))));
    }

    #[test]
    fn p256_signs() {
        let pdf = testpdf::simple(1);
        let s = p256_signer();
        let (p, out) = sign_with(&pdf, &s, &visible(1));
        assert_eq!(p.alg, KeyAlg::P256);
        let v = verify_field(&out, &ours(&out, "OVNP Signature 1"));
        assert_eq!(v.cert_der, s.cert);
        // The TSA imprint is over the DER signature, as in the SignerInfo.
        let raw = (s.sign)(&p.attrs.digest);
        let tsa = p.signature_value_for_tsa(&raw).unwrap();
        assert_eq!(tsa[0], 0x30);
        assert_eq!(tsa, ovnp_cms::ecdsa_raw_to_der(&raw).unwrap());
        let (p, _) = sign_with(&pdf, &rsa_signer(), &visible(1));
        assert_eq!(p.alg, KeyAlg::Rsa);
        assert_eq!(p.signature_value_for_tsa(b"abc").unwrap(), b"abc");
    }

    #[test]
    fn timestamped_round_trip() {
        use ovnp_cms::test_tsa::{FakeTsa, Tweak};
        let pdf = testpdf::simple(1);
        let s = rsa_signer();
        let p = prepare(&pdf, &s.cert, &visible(1), now()).unwrap();
        let sig = (s.sign)(&p.attrs.digest);
        let sv = p.signature_value_for_tsa(&sig).unwrap();
        let tsa = FakeTsa::new();
        let req = ovnp_cms::ts_request(&sv);
        let resp = tsa.respond(&req.der, Tweak::None);
        let ts = ovnp_cms::check_ts_response(&resp, &req, time::OffsetDateTime::now_utc()).unwrap();
        let out = p.finish(&sig, Some(&ts.token_der)).unwrap();
        let v = verify_field(&out, &ours(&out, "OVNP Signature 1"));
        assert_eq!(v.tst.as_deref(), Some(&ts.token_der[..]));
        // A token over another signature value does not pass the self-check.
        let other = ovnp_cms::ts_request(b"another signature");
        let resp = tsa.respond(&other.der, Tweak::None);
        let wrong =
            ovnp_cms::check_ts_response(&resp, &other, time::OffsetDateTime::now_utc()).unwrap();
        assert!(matches!(
            p.finish(&sig, Some(&wrong.token_der)),
            Err(PdfError::Internal(_))
        ));
    }

    #[test]
    fn cms_too_big_is_internal() {
        let pdf = testpdf::simple(1);
        let s = rsa_signer();
        let p = prepare(&pdf, &s.cert, &invisible(), now()).unwrap();
        let sig = (s.sign)(&p.attrs.digest);
        // A DER SEQUENCE of 40,000 bytes in all.
        let n = 40_000 - 4;
        let mut tst = vec![0x30, 0x82, (n >> 8) as u8, n as u8];
        tst.resize(40_000, 0);
        assert!(matches!(
            p.finish(&sig, Some(&tst)),
            Err(PdfError::Internal(_))
        ));
    }

    #[test]
    fn unsupported_certificate_key_is_refused() {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let r = prepare(&testpdf::simple(1), &cert_for(&key), &invisible(), now());
        assert!(matches!(r, Err(PdfError::Internal(_))));
    }

    #[test]
    fn sig_time_formats() {
        assert_eq!(pdf_date(now()), "D:20261207140509+07'00'");
        assert_eq!(
            pdf_date(datetime!(2026-01-02 03:04:05 -03:30)),
            "D:20260102030405-03'30'"
        );
        assert_eq!(
            pdf_date(datetime!(2026-01-02 03:04:05 UTC)),
            "D:20260102030405+00'00'"
        );
    }

    #[test]
    fn box_shows_now() {
        let p = prepare(&testpdf::simple(1), &rsa_signer().cert, &visible(1), now()).unwrap();
        let s = String::from_utf8_lossy(&p.out).into_owned();
        assert!(s.contains("/M (D:20261207140509+07'00')"));
        let t = box_text(&visible(1).text, now());
        assert_eq!(t.when, now());
        assert_eq!(t.signer, "Nguyễn Văn A");
    }
}
