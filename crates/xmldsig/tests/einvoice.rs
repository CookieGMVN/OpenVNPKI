//! The `vn-einvoice` profile, end to end with software keys standing in for
//! a token. All data is invented (see `tests/data/README.md`).

use ovnp_core::{CertId, CertInfo, DetailLabel, DetailWarning, DocumentKind, KeyKind};
use ovnp_xmldsig::XmlError;
use ovnp_xmldsig::einvoice::{Prepared, prepare};
use time::macros::datetime;

const INVOICE: &str = include_str!("data/einvoice.xml");
const RSA_CERT: &[u8] = include_bytes!("data/test-rsa.cert.der");
const RSA_KEY: &[u8] = include_bytes!("data/test-rsa.key.der");
const EC_CERT: &[u8] = include_bytes!("data/test-ec.cert.der");
const EC_KEY: &[u8] = include_bytes!("data/test-ec.key.der");

fn cert(der: &[u8], key: KeyKind, tax_code: Option<&str>) -> CertInfo {
    CertInfo {
        id: CertId("t:01".into()),
        subject_cn: "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
        organization: None,
        tax_code: tax_code.map(str::to_owned),
        personal_id: None,
        issuer_cn: "Test".into(),
        serial_hex: "01".into(),
        not_before: time::OffsetDateTime::UNIX_EPOCH,
        not_after: time::OffsetDateTime::UNIX_EPOCH,
        key,
        sha256_fingerprint_hex: String::new(),
        der: der.to_vec(),
    }
}

fn rsa_cert() -> CertInfo {
    cert(RSA_CERT, KeyKind::Rsa { bits: 2048 }, Some("0101234567"))
}

fn ec_cert() -> CertInfo {
    cert(EC_CERT, KeyKind::EcP256, None)
}

fn sign_rsa(digest: &[u8]) -> Vec<u8> {
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::SignatureEncoding;
    use rsa::signature::hazmat::PrehashSigner;
    let key = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::from_pkcs8_der(RSA_KEY).unwrap();
    key.sign_prehash(digest).unwrap().to_vec()
}

fn sign_ec(digest: &[u8]) -> Vec<u8> {
    use p256::ecdsa::signature::hazmat::PrehashSigner;
    use p256::pkcs8::DecodePrivateKey;
    let key = p256::ecdsa::SigningKey::from_pkcs8_der(EC_KEY).unwrap();
    let sig: p256::ecdsa::Signature = key.sign_prehash(digest).unwrap();
    sig.to_bytes().to_vec()
}

const AT: time::OffsetDateTime = datetime!(2026-12-07 03:15:00 UTC);

fn prepared(xml: &str) -> Result<Prepared, XmlError> {
    prepare(xml, &rsa_cert(), AT)
}

fn signed(xml: &str) -> String {
    let p = prepared(xml).unwrap();
    p.finish(&sign_rsa(&p.digest)).unwrap()
}

fn refused(xml: &str) -> String {
    match prepared(xml) {
        Err(XmlError::Refused(why)) => why,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn value(p: &Prepared, label: DetailLabel) -> &str {
    &p.details
        .rows
        .iter()
        .find(|r| r.label == label)
        .unwrap()
        .value
}

#[test]
fn shows_what_the_invoice_says() {
    let p = prepared(INVOICE).unwrap();
    assert_eq!(p.name, "Hóa đơn giá trị gia tăng 1C26TAA #185");
    assert_eq!(value(&p, DetailLabel::Document), p.name);
    assert_eq!(value(&p, DetailLabel::Buyer), "CÔNG TY CP XYZ");
    assert_eq!(value(&p, DetailLabel::Amount), "12.540.000 ₫");
    assert_eq!(p.details.kind, DocumentKind::EInvoice);
    assert_eq!(p.details.size_bytes, INVOICE.len());
    assert!(p.details.warnings.is_empty());
}

#[test]
fn amounts_in_other_currencies_keep_their_code_and_decimals() {
    let xml = INVOICE
        .replace("<DVTTe>VND</DVTTe>", "<DVTTe>USD</DVTTe>")
        .replace(
            "<TgTTTBSo>12540000</TgTTTBSo>",
            "<TgTTTBSo>1234.50</TgTTTBSo>",
        );
    assert_eq!(
        value(&prepared(&xml).unwrap(), DetailLabel::Amount),
        "1.234,50 USD"
    );
}

#[test]
fn line_breaks_in_shown_values_become_spaces() {
    let xml = INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP\n      XYZ");
    assert_eq!(
        value(&prepared(&xml).unwrap(), DetailLabel::Buyer),
        "CÔNG TY CP XYZ"
    );
}

#[test]
fn decomposed_vietnamese_text_is_shown() {
    // "CÔNG TY Ả" with combining marks (NFD), as some software writes it.
    let nfd = "CO\u{302}NG TY A\u{309}";
    let xml = INVOICE.replace("CÔNG TY CP XYZ", nfd);
    assert_eq!(value(&prepared(&xml).unwrap(), DetailLabel::Buyer), nfd);
}

#[test]
fn branch_tax_codes_are_accepted() {
    let xml = INVOICE.replace("<MST>0101234567</MST>", "<MST>0101234567-001</MST>");
    assert_eq!(prepared(&xml).unwrap().details.warnings.len(), 1);
}

#[test]
fn buyer_falls_back_to_the_person_named() {
    let xml = INVOICE.replace(
        "<Ten>CÔNG TY CP XYZ</Ten>",
        "<HVTNMHang>Trần Thị Bình</HVTNMHang>",
    );
    assert_eq!(
        value(&prepared(&xml).unwrap(), DetailLabel::Buyer),
        "Trần Thị Bình"
    );
}

#[test]
fn warns_when_the_seller_is_not_the_certificate_holder() {
    let p = prepare(INVOICE, &ec_cert(), AT).unwrap();
    assert_eq!(
        p.details.warnings,
        [DetailWarning::SellerTaxCodeMismatch {
            invoice: "0101234567".into(),
            certificate: None
        }]
    );
}

/// The signature element as inserted, for inspection.
fn signature_of(doc: &roxmltree::Document<'_>) -> roxmltree::NodeId {
    let nban = doc
        .root_element()
        .children()
        .find(|n| n.has_tag_name("DSCKS"))
        .unwrap()
        .children()
        .find(|n| n.has_tag_name("NBan"))
        .unwrap();
    nban.first_element_child().unwrap().id()
}

#[test]
fn signs_into_the_seller_slot_and_keeps_everything_else() {
    let out = signed(INVOICE);
    let doc = roxmltree::Document::parse(&out).unwrap();
    let sig = doc.get_node(signature_of(&doc)).unwrap();
    assert_eq!(
        sig.tag_name().namespace(),
        Some("http://www.w3.org/2000/09/xmldsig#")
    );
    assert_eq!(sig.attribute("Id"), Some("seller"));
    let sig_text = &out[sig.range()];
    assert_eq!(
        out.replacen(&format!("<NBan>{sig_text}</NBan>"), "<NBan/>", 1),
        INVOICE
    );
    let refs: Vec<_> = sig
        .descendants()
        .filter(|n| n.has_tag_name("Reference"))
        .map(|n| n.attribute("URI").unwrap())
        .collect();
    assert_eq!(refs, ["#data", "#SigningTime"]);
    let time = sig
        .descendants()
        .find(|n| n.has_tag_name("SigningTime"))
        .unwrap();
    assert_eq!(time.text(), Some("2026-12-07T10:15:00"));
    assert!(sig_text.contains("<X509Certificate>MII"));
    assert!(sig_text.contains("rsa-sha256"));
}

#[test]
fn signs_with_an_ec_key() {
    let p = prepare(INVOICE, &ec_cert(), AT).unwrap();
    let out = p.finish(&sign_ec(&p.digest)).unwrap();
    assert!(out.contains("xmldsig-more#ecdsa-sha256"));
}

#[test]
fn fills_every_shape_of_the_seller_slot() {
    for (slot, expect) in [
        ("<NBan/>", "<NBan><Signature"),
        ("<NBan></NBan>", "<NBan><Signature"),
        ("<NBan>\n    </NBan>", "<NBan>\n    <Signature"),
    ] {
        let out = signed(&INVOICE.replace("<NBan/>", slot));
        assert!(out.contains(expect), "{slot}: {out}");
    }
    let no_dscks = INVOICE.replace(
        "  <DSCKS>\n    <NBan/>\n    <NMua/>\n    <CCKSKhac/>\n  </DSCKS>\n",
        "",
    );
    let out = signed(&no_dscks);
    assert!(out.contains("<DSCKS><NBan><Signature"), "{out}");
    assert!(
        out.ends_with("</Signature></NBan></DSCKS></HDon>\n"),
        "{out}"
    );
}

#[test]
fn digests_are_taken_in_the_documents_namespace_context() {
    let xml = INVOICE.replace(
        "<HDon>",
        "<HDon xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">",
    );
    let p = prepared(&xml).unwrap();
    assert_ne!(p.digest, prepared(INVOICE).unwrap().digest);
    p.finish(&sign_rsa(&p.digest)).unwrap();
}

#[test]
fn a_wrong_signature_is_never_returned() {
    let p = prepared(INVOICE).unwrap();
    assert_eq!(
        p.finish(&sign_ec(&p.digest)),
        Err(XmlError::SignatureInvalid)
    );
    let mut bad = sign_rsa(&p.digest);
    bad[10] ^= 1;
    assert_eq!(p.finish(&bad), Err(XmlError::SignatureInvalid));
}

#[test]
fn refuses_documents_it_cannot_show_or_sign_safely() {
    let cases = [
        ("<not xml", "not well-formed"),
        (
            "<!DOCTYPE HDon [<!ENTITY e 'x'>]><HDon/>",
            "not well-formed",
        ),
        ("<TDiep><DLHDon Id='data'/></TDiep>", "not an e-invoice"),
        ("<HDon><DSCKS><NBan/></DSCKS></HDon>", "no DLHDon"),
        (
            &INVOICE.replace("<DLHDon Id=\"data\">", "<DLHDon>"),
            "no Id",
        ),
        (
            &INVOICE.replace("<DLHDon Id=\"data\">", "<DLHDon Id=\"da ta\">"),
            "Id",
        ),
        (
            &INVOICE.replace("<PBan>", "<PBan Id=\"data\">"),
            "more than once",
        ),
        (
            &INVOICE.replace("<PBan>", "<PBan ID=\"seller\">"),
            "already uses",
        ),
        (
            &INVOICE.replace("</DLHDon>", "</DLHDon><DLHDon Id=\"x\"/>"),
            "more than one DLHDon",
        ),
        (
            &INVOICE.replace("<NBan/>", "<NBan><Signature/></NBan>"),
            "already signed",
        ),
        (
            &INVOICE.replace("<NBan/>", "<NBan>x</NBan>"),
            "already signed",
        ),
        (&INVOICE.replace("<NBan/>\n", ""), "no NBan"),
        (&INVOICE.replace("<HDon>", "<HDon xml:lang=\"vi\">"), "xml:"),
        (
            &INVOICE.replace("<DSCKS>", "<DSCKS xml:space=\"preserve\">"),
            "xml:",
        ),
        (
            &INVOICE.replace("<HDon>", "<HDon xmlns=\"urn:x\">"),
            "not an e-invoice",
        ),
        // What the dialog shows must be all of what is signed.
        (
            &INVOICE.replace("<TgTTTBSo>12540000", "<TgTTTBSo>12<!-- -->540000"),
            "TgTTTBSo",
        ),
        (
            &INVOICE.replace("<TgTTTBSo>12540000", "<TgTTTBSo><b>12540000</b>"),
            "TgTTTBSo",
        ),
        (
            &INVOICE.replace("</TgTTTBSo>", "</TgTTTBSo><TgTTTBSo>1</TgTTTBSo>"),
            "more than one TgTTTBSo",
        ),
        (
            &INVOICE.replace(
                "</TgTTTBSo>",
                "</TgTTTBSo><x:TgTTTBSo xmlns:x=\"urn:x\">1</x:TgTTTBSo>",
            ),
            "more than one TgTTTBSo",
        ),
        (
            &INVOICE.replace("</NMua>", "</NMua><NMua><Ten>Khác</Ten></NMua>"),
            "more than one NMua",
        ),
        (
            &INVOICE.replace("</TTChung>", "</TTChung><TTChung/>"),
            "more than one TTChung",
        ),
        (
            &INVOICE.replace(
                "</DLHDon>",
                "</DLHDon><x:DLHDon xmlns:x=\"urn:x\" Id=\"y\"/>",
            ),
            "more than one DLHDon",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP \u{202e}ZYX"),
            "control",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY\u{200b} CP XYZ"),
            "control",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP X\u{ad}YZ"),
            "control",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP\u{3164}XYZ"),
            "control",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP XYZ\u{e0041}"),
            "control",
        ),
        (
            &INVOICE.replace("CÔNG TY CP XYZ", "CÔNG TY CP XY\u{fe0f}Z"),
            "control",
        ),
        (
            &INVOICE.replace("<TgTTTBSo>12540000", "<TgTTTBSo>\u{661}\u{662}"),
            "not a number",
        ),
        (
            &INVOICE.replace("<TgTTTBSo>12540000", "<TgTTTBSo>12,540,000"),
            "not a number",
        ),
        (
            &INVOICE.replace("<MST>0101234567</MST>", "<MST>0101234567 hoặc khác</MST>"),
            "tax code",
        ),
        (
            &INVOICE.replace("<DVTTe>VND</DVTTe>", "<DVTTe>VNĐ</DVTTe>"),
            "currency",
        ),
        // A decoy a descendant search (`.//TgTTTBSo`) would find first.
        (
            &INVOICE.replace(
                "<PBan>",
                "<TTKhac><NDHDon><TToan><TgTTTBSo>999</TgTTTBSo></TToan></NDHDon></TTKhac><PBan>",
            ),
            "NDHDon appears outside its place",
        ),
        (
            &INVOICE.replace(
                "<TChat>",
                "<TTKhac><TgTTTBSo>999</TgTTTBSo></TTKhac><TChat>",
            ),
            "TgTTTBSo appears outside its place",
        ),
        (
            &INVOICE.replace("<TChat>", "<NMua><Ten>Khác</Ten></NMua><TChat>"),
            "NMua appears outside its place",
        ),
        (
            &INVOICE.replace("<TChat>", "<x:SHDon xmlns:x=\"urn:x\">9</x:SHDon><TChat>"),
            "SHDon appears outside its place",
        ),
        (
            &INVOICE.replace("<TChat>", "<DSCKS/><TChat>"),
            "DSCKS appears outside its place",
        ),
        (
            &INVOICE.replace("<TChat>", "<Ten>CÔNG TY KHÁC</Ten><TChat>"),
            "Ten appears outside its place",
        ),
        (
            &INVOICE.replace("<PBan>", "<MST>0109998887</MST><PBan>"),
            "MST appears outside its place",
        ),
        // libxml2 treats xml:id as an id whatever the schema says.
        (
            &INVOICE.replace("<PBan>", "<PBan xml:id=\"data\">"),
            "more than once",
        ),
        (
            &INVOICE.replace("<PBan>", "<PBan xml:id=\"SigningTime\">"),
            "already uses",
        ),
        // libxml2 refuses to canonicalize relative namespace URIs.
        (
            &INVOICE.replace("<HDon>", "<HDon xmlns:x=\"rel\">"),
            "namespace",
        ),
        (
            &INVOICE.replace("<PBan>", "<PBan xmlns:x=\"a/b\">"),
            "namespace",
        ),
        // Read as UTF-8 here, but as the declared encoding by libxml2.
        (
            &format!(
                "<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>{}",
                INVOICE.split_once("?>").unwrap().1
            ),
            "encoding",
        ),
        (
            &format!(
                "<?xml version='1.0' encoding='UTF-16'?>{}",
                INVOICE.split_once("?>").unwrap().1
            ),
            "encoding",
        ),
        (
            &format!(
                "<?xml version=\"1.1\" encoding=\"UTF-8\"?>{}",
                INVOICE.split_once("?>").unwrap().1
            ),
            "version",
        ),
        // Bounds that keep reading cheap.
        (
            &INVOICE.replace(
                "<HDon>",
                &format!(
                    "<HDon {}>",
                    (0..40)
                        .map(|i| format!("xmlns:p{i}=\"urn:p{i}\""))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            ),
            "namespaces",
        ),
        // Counted before parsing, so the parser never resolves names
        // against thousands of declarations: this document is also
        // malformed, and the namespace bound is what refuses it.
        (
            &format!(
                "{}<HDon>",
                (0..20)
                    .map(|i| format!("<e{i} xmlns:p{i}=\"urn:p{i}\">"))
                    .collect::<String>()
            ),
            "namespaces",
        ),
        (
            &INVOICE.replace(
                "<PBan>",
                &format!(
                    "<PBan {}>",
                    (0..100)
                        .map(|i| format!("a{i}=\"x\""))
                        .collect::<Vec<_>>()
                        .join(" ")
                ),
            ),
            "attributes",
        ),
    ];
    for (xml, why) in cases {
        let got = refused(xml);
        assert!(got.contains(why), "{xml}\nexpected '{why}', got '{got}'");
    }
}

#[test]
fn accepts_the_usual_xml_declarations() {
    let body = INVOICE.split_once("?>").unwrap().1;
    for decl in [
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>",
        "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>",
        "<?xml version=\"1.0\"?>",
        "",
    ] {
        let xml = format!("{decl}{body}");
        assert!(prepared(xml.trim_start()).is_ok(), "{decl}");
    }
}

/// Deep nesting must be refused, not crash: C14N recursion overflowing a
/// 2 MiB stack (tokio's `spawn_blocking` default) aborts the process.
#[test]
fn deeply_nested_documents_are_refused() {
    let deep = format!("{}{}", "<a>".repeat(100_000), "</a>".repeat(100_000));
    let xml = INVOICE.replace("<PBan>", &format!("{deep}<PBan>"));
    let got = std::thread::Builder::new()
        .stack_size(2 * 1024 * 1024)
        .spawn(move || refused(&xml))
        .unwrap()
        .join()
        .unwrap();
    assert!(got.contains("nested"), "{got}");
}

/// With `OVNP_XMLDSIG_SAMPLES=<dir>`, writes signed samples for checking
/// with an independent verifier (see `docs/development.md`). Otherwise does
/// nothing.
#[test]
fn write_samples_for_external_verifiers() {
    let Some(dir) = std::env::var_os("OVNP_XMLDSIG_SAMPLES") else {
        return;
    };
    let dir = std::path::PathBuf::from(dir);
    let xsi = INVOICE.replace(
        "<HDon>",
        "<HDon xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\">",
    );
    let no_dscks = INVOICE.replace(
        "  <DSCKS>\n    <NBan/>\n    <NMua/>\n    <CCKSKhac/>\n  </DSCKS>\n",
        "",
    );
    std::fs::write(dir.join("rsa.xml"), signed(INVOICE)).unwrap();
    std::fs::write(dir.join("rsa-xsi.xml"), signed(&xsi)).unwrap();
    std::fs::write(dir.join("rsa-no-dscks.xml"), signed(&no_dscks)).unwrap();
    let p = prepare(INVOICE, &ec_cert(), AT).unwrap();
    std::fs::write(dir.join("ec.xml"), p.finish(&sign_ec(&p.digest)).unwrap()).unwrap();
}
