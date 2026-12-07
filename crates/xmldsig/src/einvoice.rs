//! Profile `vn-einvoice`: the seller's signature on an e-invoice in the
//! General Department of Taxation format (Decision 1450/QĐ-TCT, amended by
//! 1510/QĐ-TCT).
//!
//! The signature goes into `HDon/DSCKS/NBan` and covers `HDon/DLHDon` (by
//! its `Id`) and a `SigningTime` object, as that format requires. Digests
//! are computed with the signature already in place, so inherited namespace
//! declarations are canonicalized exactly as a verifier will see them.

use std::ops::Range;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ovnp_core::{
    CertInfo, DetailLabel, DetailRow, DetailWarning, DocumentDetails, DocumentKind, KeyKind,
};
use roxmltree::{Document, Node};
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, UtcOffset};

use crate::XmlError;
use crate::c14n::canonicalize;

/// The profile name a client sends.
pub const PROFILE: &str = "vn-einvoice";

const DSIG_NS: &str = "http://www.w3.org/2000/09/xmldsig#";
const XML_NS: &str = "http://www.w3.org/XML/1998/namespace";
const C14N: &str = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
const ENVELOPED: &str = "http://www.w3.org/2000/09/xmldsig#enveloped-signature";
const SHA256: &str = "http://www.w3.org/2001/04/xmlenc#sha256";
const RSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256";
const ECDSA_SHA256: &str = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256";
/// Bounds that keep reading a document cheap. Real invoices nest about 8
/// deep, carry a handful of attributes per element and use at most a few
/// namespaces; anything far beyond that is refused before it is parsed
/// (depth, attributes) or canonicalized (namespaces, nodes).
const MAX_DEPTH: usize = 64;
const MAX_ATTRIBUTES: usize = 64;
const MAX_NAMESPACES: usize = 16;
const MAX_NODES: u32 = 1_000_000;
/// Ids OVNP adds; a document that already uses them is refused.
const SIGNATURE_ID: &str = "seller";
const TIME_ID: &str = "SigningTime";

/// A signature ready for the token: everything is computed except the
/// signature value.
pub struct Prepared {
    /// SHA-256 of the canonical `SignedInfo`: what the token signs.
    pub digest: [u8; 32],
    /// Short name built from the invoice, for the dialog and the log.
    pub name: String,
    pub details: DocumentDetails,
    original: String,
    splice: Splice,
    parts: Parts,
    cert_der: Vec<u8>,
    key: KeyKind,
}

/// Shows what the dialog shows, not the whole document.
impl std::fmt::Debug for Prepared {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Prepared")
            .field("digest", &self.digest)
            .field("name", &self.name)
            .field("details", &self.details)
            .finish_non_exhaustive()
    }
}

/// Reads and checks `xml`, and computes the digest to sign with `cert`.
pub fn prepare(
    xml: &str,
    cert: &CertInfo,
    signing_time: OffsetDateTime,
) -> Result<Prepared, XmlError> {
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    check_declaration(xml)?;
    check_shape(xml)?;
    // Each pass parses in its own block, so only one tree is alive at once.
    let (reference_id, splice, name, details) = {
        let doc = parse(xml).map_err(|e| refused(format!("not well-formed: {e}")))?;
        check_namespaces(&doc)?;
        let root = doc.root_element();
        if root.tag_name().namespace().is_some() || root.tag_name().name() != "HDon" {
            return Err(refused("not an e-invoice: the root element must be HDon"));
        }
        let data = only_child(root, "DLHDon", "more than one DLHDon element")?
            .ok_or_else(|| refused("no DLHDon element"))?;
        let reference_id = data
            .attribute("Id")
            .ok_or_else(|| refused("DLHDon has no Id attribute"))?;
        if !plain_id(reference_id) {
            return Err(refused(format!(
                "the DLHDon Id {reference_id:?} is not a plain name"
            )));
        }
        let ids = all_ids(&doc);
        if ids.iter().filter(|v| **v == reference_id).count() > 1 {
            return Err(refused(format!(
                "the Id {reference_id:?} occurs more than once"
            )));
        }
        for ours in [SIGNATURE_ID, TIME_ID] {
            if ids.contains(&ours) {
                return Err(refused(format!(
                    "the document already uses the Id {ours:?}"
                )));
            }
        }
        no_decoys(data)?;
        let splice = seller_slot(xml, root)?;
        let (name, details) = read_invoice(data, cert, xml.len())?;
        (reference_id.to_owned(), splice, name, details)
    };

    let (_, x509) = x509_parser::parse_x509_certificate(&cert.der)
        .map_err(|_| refused("the certificate cannot be read"))?;
    let mut parts = Parts {
        reference_id,
        method: match cert.key {
            KeyKind::Rsa { .. } => RSA_SHA256,
            KeyKind::EcP256 => ECDSA_SHA256,
        },
        subject: rfc4514(x509.subject()),
        cert_b64: B64.encode(&cert.der),
        signing_time: vietnam_time(signing_time),
        data_digest: String::new(),
        time_digest: String::new(),
    };

    // Pass 1: digests of DLHDon and the SigningTime object, in place.
    {
        let with_skeleton = splice.apply(xml, &parts.signature(""));
        let doc = parse(&with_skeleton).map_err(|e| refused(format!("not well-formed: {e}")))?;
        let placed =
            Placed::find(&doc).ok_or_else(|| refused("the signature could not be placed"))?;
        parts.data_digest = digest_b64(placed.data);
        parts.time_digest = digest_b64(placed.object);
    }

    // Pass 2: SignedInfo with both digests filled in.
    let digest: [u8; 32] = {
        let with_digests = splice.apply(xml, &parts.signature(""));
        let doc = parse(&with_digests).map_err(|e| refused(format!("not well-formed: {e}")))?;
        let placed =
            Placed::find(&doc).ok_or_else(|| refused("the signature could not be placed"))?;
        Sha256::digest(canonicalize(placed.signed_info).as_bytes()).into()
    };

    Ok(Prepared {
        digest,
        name,
        details,
        original: xml.to_owned(),
        splice,
        parts,
        cert_der: cert.der.clone(),
        key: cert.key.clone(),
    })
}

impl Prepared {
    /// The signed document. Fails unless the signature verifies against the
    /// certificate's public key and both digests check out again.
    pub fn finish(&self, signature: &[u8]) -> Result<String, XmlError> {
        let out = self.splice.apply(
            &self.original,
            &self.parts.signature(&B64.encode(signature)),
        );
        let doc = parse(&out).map_err(|_| XmlError::SignatureInvalid)?;
        let placed = Placed::find(&doc).ok_or(XmlError::SignatureInvalid)?;
        let digest: [u8; 32] = Sha256::digest(canonicalize(placed.signed_info).as_bytes()).into();
        if digest != self.digest
            || digest_b64(placed.data) != self.parts.data_digest
            || digest_b64(placed.object) != self.parts.time_digest
        {
            return Err(XmlError::SignatureInvalid);
        }
        verify(&self.cert_der, &self.key, &digest, signature)?;
        Ok(out)
    }
}

fn refused(why: impl Into<String>) -> XmlError {
    XmlError::Refused(why.into())
}

/// No DTD (roxmltree refuses one by default), so no entity expansion.
fn parse(xml: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        xml,
        roxmltree::ParsingOptions {
            nodes_limit: MAX_NODES,
            ..Default::default()
        },
    )
}

/// The XML declaration, if any, must say version 1.0 and UTF-8. The text is
/// read as UTF-8 whatever it declares, but libxml2 and other verifiers
/// decode by the declaration, so any other encoding would make them see,
/// and digest, different text. XML 1.1 changes line-end handling, which
/// Canonical XML 1.0 does not cover.
fn check_declaration(xml: &str) -> Result<(), XmlError> {
    let Some(rest) = xml.strip_prefix("<?xml") else {
        return Ok(());
    };
    if !rest.starts_with(|c: char| c.is_ascii_whitespace()) {
        return Ok(());
    }
    let decl = &rest[..rest.find("?>").unwrap_or(rest.len())];
    let pseudo = |name: &str| -> Option<&str> {
        let at = decl.find(name)?;
        let after = decl[at + name.len()..]
            .trim_start()
            .strip_prefix('=')?
            .trim_start();
        let quote = after.chars().next().filter(|q| *q == '"' || *q == '\'')?;
        let value = &after[1..];
        Some(&value[..value.find(quote)?])
    };
    if let Some(version) = pseudo("version")
        && version != "1.0"
    {
        return Err(refused(format!(
            "XML version {version:?} is not supported; only 1.0 is"
        )));
    }
    if let Some(encoding) = pseudo("encoding")
        && !encoding.eq_ignore_ascii_case("UTF-8")
    {
        return Err(refused(format!(
            "the document declares the encoding {encoding:?}; only UTF-8 is accepted"
        )));
    }
    Ok(())
}

/// Refuses nesting deeper than [`MAX_DEPTH`], elements with more than
/// [`MAX_ATTRIBUTES`] attributes (namespace declarations included) and more
/// than [`MAX_NAMESPACES`] namespace declarations in scope, with a single
/// pass over the text before it is parsed. The scan only needs to
/// count tags correctly in well-formed XML; anything else is refused by the
/// parser afterwards.
fn check_shape(xml: &str) -> Result<(), XmlError> {
    let b = xml.as_bytes();
    let skip_past = |from: usize, end: &[u8]| -> usize {
        b[from..]
            .windows(end.len())
            .position(|w| w == end)
            .map_or(b.len(), |p| from + p + end.len())
    };
    // Namespace declarations made by each open element, innermost last, and
    // their sum: an upper bound on the namespaces in scope.
    let (mut i, mut open, mut in_scope) = (0, Vec::<usize>::new(), 0usize);
    while i < b.len() {
        if b[i] != b'<' {
            i += 1;
            continue;
        }
        let rest = &b[i..];
        if rest.starts_with(b"<!--") {
            i = skip_past(i, b"-->");
        } else if rest.starts_with(b"<![CDATA[") {
            i = skip_past(i, b"]]>");
        } else if rest.starts_with(b"<?") {
            i = skip_past(i, b"?>");
        } else if rest.starts_with(b"<!") {
            i = skip_past(i, b">");
        } else if rest.starts_with(b"</") {
            in_scope -= open.pop().unwrap_or(0);
            i = skip_past(i, b">");
        } else {
            let (mut j, mut quote) = (i + 1, None);
            let (mut attributes, mut declared) = (0usize, 0usize);
            while j < b.len() {
                match (quote, b[j]) {
                    (None, b'>') => break,
                    (None, q @ (b'"' | b'\'')) => quote = Some(q),
                    (None, b'=') => attributes += 1,
                    (None, c) if c.is_ascii_whitespace() && b[j + 1..].starts_with(b"xmlns") => {
                        if matches!(
                            b.get(j + 6),
                            Some(b'=' | b':') | Some(b' ' | b'\t' | b'\r' | b'\n')
                        ) {
                            declared += 1;
                        }
                    }
                    (Some(q), c) if c == q => quote = None,
                    _ => {}
                }
                j += 1;
            }
            if attributes > MAX_ATTRIBUTES {
                return Err(refused(format!(
                    "an element has more than {MAX_ATTRIBUTES} attributes"
                )));
            }
            if in_scope + declared > MAX_NAMESPACES {
                return Err(refused(format!(
                    "more than {MAX_NAMESPACES} namespaces are in scope on one element"
                )));
            }
            if b.get(j.wrapping_sub(1)) != Some(&b'/') {
                open.push(declared);
                in_scope += declared;
                if open.len() > MAX_DEPTH {
                    return Err(refused(format!(
                        "elements are nested more than {MAX_DEPTH} deep"
                    )));
                }
            }
            i = j + 1;
        }
    }
    Ok(())
}

/// At most [`MAX_NAMESPACES`] namespaces in scope on any element, which
/// keeps canonicalization linear, and only absolute namespace URIs, which
/// libxml2 requires to canonicalize at all.
fn check_namespaces(doc: &Document<'_>) -> Result<(), XmlError> {
    for el in doc.descendants().filter(|n| n.is_element()) {
        let namespaces = el.namespaces();
        if namespaces.len() > MAX_NAMESPACES {
            return Err(refused(format!(
                "more than {MAX_NAMESPACES} namespaces are in scope on one element"
            )));
        }
        for ns in namespaces {
            if !absolute_uri(ns.uri()) {
                return Err(refused(format!(
                    "the namespace URI {:?} is not absolute",
                    ns.uri()
                )));
            }
        }
    }
    Ok(())
}

/// RFC 3986 `scheme ":" ...`.
fn absolute_uri(uri: &str) -> bool {
    let Some((scheme, _)) = uri.split_once(':') else {
        return false;
    };
    let mut chars = scheme.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// Where each name the dialog reads, or that frames what it reads, may
/// appear inside `DLHDon`: the local names of its ancestors below
/// `DLHDon`. A name in this table found anywhere else is a decoy that a
/// reader searching by descendant (`.//TgTTTBSo`) might show instead of
/// the value OVNP showed, and is refused. Names with no places may not
/// appear inside `DLHDon` at all.
const PLACES: &[(&str, &[&[&str]])] = &[
    ("TTChung", &[&[]]),
    ("NDHDon", &[&[]]),
    ("THDon", &[&["TTChung"]]),
    ("KHMSHDon", &[&["TTChung"]]),
    ("KHHDon", &[&["TTChung"]]),
    ("SHDon", &[&["TTChung"]]),
    ("DVTTe", &[&["TTChung"]]),
    ("NBan", &[&["NDHDon"]]),
    ("NMua", &[&["NDHDon"]]),
    ("TToan", &[&["NDHDon"]]),
    ("TgTTTBSo", &[&["NDHDon", "TToan"]]),
    ("HVTNMHang", &[&["NDHDon", "NMua"]]),
    ("Ten", &[&["NDHDon", "NBan"], &["NDHDon", "NMua"]]),
    ("MST", &[&["NDHDon", "NBan"], &["NDHDon", "NMua"]]),
    ("HDon", &[]),
    ("DLHDon", &[]),
    ("DSCKS", &[]),
];

fn no_decoys(data: Node<'_, '_>) -> Result<(), XmlError> {
    for el in data.descendants().skip(1).filter(|n| n.is_element()) {
        let name = el.tag_name().name();
        let Some((_, places)) = PLACES.iter().find(|(n, _)| *n == name) else {
            continue;
        };
        let mut path: Vec<&str> = el
            .ancestors()
            .skip(1)
            .take_while(|a| *a != data)
            .map(|a| a.tag_name().name())
            .collect();
        path.reverse();
        if !places.contains(&path.as_slice()) {
            return Err(refused(format!(
                "{name} appears outside its place in DLHDon"
            )));
        }
    }
    Ok(())
}

fn is_plain(n: Node<'_, '_>, name: &str) -> bool {
    n.is_element() && n.tag_name().namespace().is_none() && n.tag_name().name() == name
}

/// The single child element `name` of `n`, if any. Children are counted by
/// local name, so a namespaced twin that another reader might pick is not
/// silently ignored.
fn only_child<'a, 'i>(
    n: Node<'a, 'i>,
    name: &str,
    too_many: &str,
) -> Result<Option<Node<'a, 'i>>, XmlError> {
    let mut found = n
        .children()
        .filter(|c| c.is_element() && c.tag_name().name() == name);
    let first = found.next();
    if found.next().is_some() {
        return Err(refused(too_many));
    }
    match first {
        Some(c) if c.tag_name().namespace().is_some() => {
            Err(refused(format!("{name} is in an unexpected namespace")))
        }
        other => Ok(other),
    }
}

fn plain_id(id: &str) -> bool {
    !id.is_empty()
        && id
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// Values of every attribute a verifier may treat as an id, including
/// `xml:id`, which libxml2 always does.
fn all_ids<'a>(doc: &'a Document<'_>) -> Vec<&'a str> {
    doc.descendants()
        .flat_map(|n| n.attributes())
        .filter(|a| match a.namespace() {
            None => matches!(a.name(), "Id" | "ID" | "id"),
            Some(ns) => ns == XML_NS && a.name() == "id",
        })
        .map(|a| a.value())
        .collect()
}

/// C14N 1.0 implementations disagree on inheriting `xml:` attributes, so a
/// signature under such an ancestor might not verify everywhere.
fn no_xml_attributes(n: Node<'_, '_>) -> Result<(), XmlError> {
    if n.attributes().any(|a| a.namespace() == Some(XML_NS)) {
        return Err(refused(format!(
            "{} carries an xml: attribute, which verifiers canonicalize differently",
            n.tag_name().name()
        )));
    }
    Ok(())
}

/// Where the signature goes: the output is the original with
/// `before + signature + after` in place of `range`.
#[derive(Debug, Clone)]
struct Splice {
    range: Range<usize>,
    before: String,
    after: String,
}

impl Splice {
    fn apply(&self, original: &str, signature: &str) -> String {
        let mut out = String::with_capacity(original.len() + signature.len() + 64);
        out.push_str(&original[..self.range.start]);
        out.push_str(&self.before);
        out.push_str(signature);
        out.push_str(&self.after);
        out.push_str(&original[self.range.end..]);
        out
    }

    fn insert_at(at: usize, before: &str, after: &str) -> Splice {
        Splice {
            range: at..at,
            before: before.to_owned(),
            after: after.to_owned(),
        }
    }
}

/// `HDon/DSCKS/NBan`, which must be empty. Without `DSCKS`, one is added as
/// the last child of `HDon`.
fn seller_slot(xml: &str, root: Node<'_, '_>) -> Result<Splice, XmlError> {
    no_xml_attributes(root)?;
    let Some(dscks) = only_child(root, "DSCKS", "more than one DSCKS element")? else {
        let r = root.range();
        let end_tag = r.start + xml[r].rfind("</").expect("HDon has children");
        return Ok(Splice::insert_at(
            end_tag,
            "<DSCKS><NBan>",
            "</NBan></DSCKS>",
        ));
    };
    no_xml_attributes(dscks)?;
    let nban = only_child(dscks, "NBan", "more than one NBan element")?
        .ok_or_else(|| refused("DSCKS has no NBan element"))?;
    no_xml_attributes(nban)?;
    let has_content = nban.children().any(|c| {
        c.is_element() || c.is_pi() || (c.is_text() && !c.text().unwrap_or("").trim().is_empty())
    });
    if has_content {
        return Err(refused("the seller has already signed (NBan is not empty)"));
    }
    let r = nban.range();
    let text = &xml[r.clone()];
    if let Some(open) = text.strip_suffix("/>") {
        Ok(Splice {
            range: r,
            before: format!("{}>", open.trim_end()),
            after: "</NBan>".to_owned(),
        })
    } else {
        let end_tag = r.start + text.rfind("</").expect("NBan has an end tag");
        Ok(Splice::insert_at(end_tag, "", ""))
    }
}

/// The parts of the placed document the digests cover.
struct Placed<'a, 'i> {
    data: Node<'a, 'i>,
    signed_info: Node<'a, 'i>,
    object: Node<'a, 'i>,
}

impl<'a, 'i> Placed<'a, 'i> {
    fn find(doc: &'a Document<'i>) -> Option<Self> {
        let root = doc.root_element();
        let data = root.children().find(|n| is_plain(*n, "DLHDon"))?;
        let signature = root
            .children()
            .find(|n| is_plain(*n, "DSCKS"))?
            .children()
            .find(|n| is_plain(*n, "NBan"))?
            .children()
            .find(|n| n.is_element())?;
        let dsig = |n: &Node<'_, '_>, name: &str| {
            n.is_element()
                && n.tag_name().namespace() == Some(DSIG_NS)
                && n.tag_name().name() == name
        };
        if !dsig(&signature, "Signature") {
            return None;
        }
        Some(Placed {
            data,
            signed_info: signature.children().find(|n| dsig(n, "SignedInfo"))?,
            object: signature.children().find(|n| dsig(n, "Object"))?,
        })
    }
}

fn digest_b64(n: Node<'_, '_>) -> String {
    B64.encode(Sha256::digest(canonicalize(n).as_bytes()))
}

/// The variable parts of the signature element.
#[derive(Debug, Clone)]
struct Parts {
    reference_id: String,
    method: &'static str,
    subject: String,
    cert_b64: String,
    signing_time: String,
    data_digest: String,
    time_digest: String,
}

impl Parts {
    /// The whole `Signature` element, without whitespace between elements.
    fn signature(&self, value: &str) -> String {
        let Parts {
            reference_id,
            method,
            subject,
            cert_b64,
            signing_time,
            data_digest,
            time_digest,
        } = self;
        let subject = escape_text(subject);
        format!(
            "<Signature xmlns=\"{DSIG_NS}\" Id=\"{SIGNATURE_ID}\">\
             <SignedInfo>\
             <CanonicalizationMethod Algorithm=\"{C14N}\"/>\
             <SignatureMethod Algorithm=\"{method}\"/>\
             <Reference URI=\"#{reference_id}\">\
             <Transforms><Transform Algorithm=\"{ENVELOPED}\"/></Transforms>\
             <DigestMethod Algorithm=\"{SHA256}\"/><DigestValue>{data_digest}</DigestValue>\
             </Reference>\
             <Reference URI=\"#{TIME_ID}\">\
             <DigestMethod Algorithm=\"{SHA256}\"/><DigestValue>{time_digest}</DigestValue>\
             </Reference>\
             </SignedInfo>\
             <SignatureValue>{value}</SignatureValue>\
             <KeyInfo><X509Data>\
             <X509SubjectName>{subject}</X509SubjectName>\
             <X509Certificate>{cert_b64}</X509Certificate>\
             </X509Data></KeyInfo>\
             <Object Id=\"{TIME_ID}\"><SignatureProperties>\
             <SignatureProperty Target=\"#{SIGNATURE_ID}\"><SigningTime>{signing_time}</SigningTime></SignatureProperty>\
             </SignatureProperties></Object>\
             </Signature>"
        )
    }
}

fn escape_text(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Vietnam time (UTC+7, no daylight saving) without an offset, as the
/// published samples write `SigningTime`.
fn vietnam_time(t: OffsetDateTime) -> String {
    let t = t.to_offset(UtcOffset::from_hms(7, 0, 0).expect("valid offset"));
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second()
    )
}

/// The subject as an RFC 4514 string (last RDN first), as XML-DSig asks for
/// `X509SubjectName`.
fn rfc4514(name: &x509_parser::x509::X509Name<'_>) -> String {
    let rdns: Vec<String> = name
        .iter_rdn()
        .map(|rdn| {
            rdn.iter()
                .map(|atv| {
                    let oid = atv.attr_type().to_id_string();
                    let key = match oid.as_str() {
                        "2.5.4.3" => "CN",
                        "2.5.4.6" => "C",
                        "2.5.4.7" => "L",
                        "2.5.4.8" => "ST",
                        "2.5.4.9" => "STREET",
                        "2.5.4.10" => "O",
                        "2.5.4.11" => "OU",
                        "0.9.2342.19200300.100.1.1" => "UID",
                        "0.9.2342.19200300.100.1.25" => "DC",
                        other => other,
                    }
                    .to_owned();
                    let value = atv.as_str().map(escape_dn_value).unwrap_or_else(|_| {
                        let hex: String = atv
                            .attr_value()
                            .data
                            .iter()
                            .map(|b| format!("{b:02x}"))
                            .collect();
                        format!("#{hex}")
                    });
                    format!("{key}={value}")
                })
                .collect::<Vec<_>>()
                .join("+")
        })
        .collect();
    rdns.into_iter().rev().collect::<Vec<_>>().join(", ")
}

fn escape_dn_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len());
    let last = v.chars().count().saturating_sub(1);
    for (i, c) in v.chars().enumerate() {
        let edge = (i == 0 && (c == ' ' || c == '#')) || (i == last && c == ' ');
        if edge || matches!(c, ',' | '+' | '"' | '\\' | '<' | '>' | ';') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// The text of the element at `path` under `n`, as the dialog shows it, or
/// `None` when the element is missing or empty.
///
/// What is shown must be all of what is signed, and not open to another
/// reading: each step must name a single element (counted by local name,
/// so a namespaced twin is not ignored), the leaf must hold plain text
/// only, and it may hold only characters the dialog can show honestly
/// ([`showable`]). Runs of whitespace are shown as one space.
fn field(n: Node<'_, '_>, path: &[&str]) -> Result<Option<String>, XmlError> {
    let mut cur = n;
    for name in path {
        let mut found = cur
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == *name);
        let Some(next) = found.next() else {
            return Ok(None);
        };
        if found.next().is_some() {
            return Err(refused(format!("more than one {name} element")));
        }
        if next.tag_name().namespace().is_some() {
            return Err(refused(format!("{name} is in an unexpected namespace")));
        }
        cur = next;
    }
    let name = path.last().copied().unwrap_or_default();
    if cur.children().any(|c| !c.is_text()) {
        return Err(refused(format!("{name} must hold plain text only")));
    }
    let text: String = cur.children().filter_map(|c| c.text()).collect();
    let shown = text.split_whitespace().collect::<Vec<_>>().join(" ");
    if !shown.chars().all(showable) {
        return Err(refused(format!(
            "{name} contains characters OVNP will not show (control, invisible or direction characters)"
        )));
    }
    Ok(Some(shown).filter(|t| !t.is_empty()))
}

/// An allowlist: letters and digits of any script, the combining marks
/// Vietnamese uses when written decomposed, printable ASCII, the space and
/// a few common punctuation marks. Default-ignorable code points are
/// refused even where those classes include them.
fn showable(c: char) -> bool {
    if default_ignorable(c) {
        return false;
    }
    c == ' '
        || c.is_ascii_graphic()
        || c.is_alphanumeric()
        || ('\u{0300}'..='\u{036f}').contains(&c)
        || "–—‘’“”…·•°№₫€£¥".contains(c)
}

/// Unicode's Default_Ignorable_Code_Point property (DerivedCoreProperties):
/// characters a renderer may draw as nothing. Shared with the gateway, which
/// applies the same anti-spoofing rule to PDF file names.
pub fn default_ignorable(c: char) -> bool {
    matches!(u32::from(c),
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5
        | 0x180B..=0x180F | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F
        | 0x3164 | 0xFE00..=0xFE0F | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFF8
        | 0x1BCA0..=0x1BCA3 | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// `-?digits(.digits)?`, ASCII only.
fn is_decimal(s: &str) -> bool {
    let s = s.strip_prefix('-').unwrap_or(s);
    let (int, frac) = s.split_once('.').map_or((s, None), |(i, f)| (i, Some(f)));
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    digits(int) && frac.is_none_or(digits)
}

/// A tax code: ASCII digits, optionally `-` and a branch number.
fn is_tax_code(s: &str) -> bool {
    let (main, branch) = s.split_once('-').map_or((s, None), |(m, b)| (m, Some(b)));
    let digits = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    digits(main) && branch.is_none_or(digits)
}

/// The dialog's view of the invoice, all read from `DLHDon`.
fn read_invoice(
    data: Node<'_, '_>,
    cert: &CertInfo,
    size: usize,
) -> Result<(String, DocumentDetails), XmlError> {
    let common = |name: &str| field(data, &["TTChung", name]);
    let series = format!(
        "{}{}",
        common("KHMSHDon")?.unwrap_or_default(),
        common("KHHDon")?.unwrap_or_default()
    );
    let name_parts: Vec<String> = [
        common("THDon")?,
        Some(series).filter(|s| !s.is_empty()),
        common("SHDon")?.map(|n| format!("#{n}")),
    ]
    .into_iter()
    .flatten()
    .collect();
    let name = if name_parts.is_empty() {
        "—".to_owned()
    } else {
        name_parts.join(" ")
    };
    let buyer = match field(data, &["NDHDon", "NMua", "Ten"])? {
        Some(b) => b,
        None => field(data, &["NDHDon", "NMua", "HVTNMHang"])?.unwrap_or_else(|| "—".to_owned()),
    };
    let currency = common("DVTTe")?.unwrap_or_else(|| "VND".to_owned());
    if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(refused(format!(
            "DVTTe {currency:?} is not a currency code"
        )));
    }
    let amount = match field(data, &["NDHDon", "TToan", "TgTTTBSo"])? {
        Some(a) if is_decimal(&a) => format_amount(&a, &currency),
        Some(_) => return Err(refused("TgTTTBSo is not a number")),
        None => "—".to_owned(),
    };
    let seller = field(data, &["NDHDon", "NBan", "MST"])?;
    if seller.as_deref().is_some_and(|m| !is_tax_code(m)) {
        return Err(refused("the seller's MST is not a tax code"));
    }

    let mut warnings = Vec::new();
    if let Some(seller) = seller
        && cert.tax_code.as_deref() != Some(seller.as_str())
    {
        warnings.push(DetailWarning::SellerTaxCodeMismatch {
            invoice: seller,
            certificate: cert.tax_code.clone(),
        });
    }
    let row = |label, value: &str| DetailRow {
        label,
        value: value.to_owned(),
    };
    let details = DocumentDetails {
        kind: DocumentKind::EInvoice,
        size_bytes: size,
        rows: vec![
            row(DetailLabel::Document, &name),
            row(DetailLabel::Buyer, &buyer),
            row(DetailLabel::Amount, &amount),
        ],
        warnings,
    };
    Ok((name, details))
}

/// `12540000` VND → `12.540.000 ₫`; `1234.50` USD → `1.234,50 USD`, the
/// way Vietnamese invoices print amounts. `raw` passed [`is_decimal`].
fn format_amount(raw: &str, currency: &str) -> String {
    let unit = if currency == "VND" { "₫" } else { currency };
    let (int, frac) = raw.split_once('.').unwrap_or((raw, ""));
    let (sign, digits) = int.strip_prefix('-').map_or(("", int), |d| ("-", d));
    let mut grouped = String::new();
    for (i, c) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            grouped.push('.');
        }
        grouped.push(c);
    }
    if frac.chars().any(|c| c != '0') {
        grouped.push(',');
        grouped.push_str(frac);
    }
    format!("{sign}{grouped} {unit}")
}

fn verify(cert_der: &[u8], key: &KeyKind, digest: &[u8], sig: &[u8]) -> Result<(), XmlError> {
    let bad = |_| XmlError::SignatureInvalid;
    let (_, cert) =
        x509_parser::parse_x509_certificate(cert_der).map_err(|_| XmlError::SignatureInvalid)?;
    let spki = cert.public_key().raw;
    match key {
        KeyKind::Rsa { .. } => {
            use rsa::pkcs8::DecodePublicKey;
            use rsa::signature::hazmat::PrehashVerifier;
            let pk = rsa::PublicKey::from_public_key_der(spki)
                .map_err(|_| XmlError::SignatureInvalid)?;
            let vk = rsa::pkcs1v15::VerifyingKey::<rsa::sha2::Sha256>::new(pk);
            let s = rsa::pkcs1v15::Signature::try_from(sig).map_err(bad)?;
            vk.verify_prehash(digest, &s).map_err(bad)
        }
        KeyKind::EcP256 => {
            use p256::ecdsa::signature::hazmat::PrehashVerifier;
            use p256::pkcs8::DecodePublicKey;
            let vk = p256::ecdsa::VerifyingKey::from_public_key_der(spki)
                .map_err(|_| XmlError::SignatureInvalid)?;
            let s = p256::ecdsa::Signature::from_slice(sig).map_err(bad)?;
            vk.verify_prehash(digest, &s).map_err(bad)
        }
    }
}
