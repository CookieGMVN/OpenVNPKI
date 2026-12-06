use ovnp_core::{CertId, CertInfo, KeyKind, OvnpError, parse_vn_uid};
use sha2::{Digest, Sha256};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;
use x509_parser::x509::AttributeTypeAndValue;

const OID_UID: &str = "0.9.2342.19200300.100.1.1";
const OID_P256: &str = "1.2.840.10045.3.1.7";

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Read a DN attribute as text, decoding BMPString (UTF-16BE) when the
/// generic string accessor refuses it.
fn attr_text(attr: &AttributeTypeAndValue<'_>) -> Option<String> {
    if let Ok(s) = attr.as_str() {
        return Some(s.to_string());
    }
    let any = attr.attr_value();
    if any.header.tag() == x509_parser::der_parser::asn1_rs::Tag::BmpString
        && any.data.len() % 2 == 0
    {
        let units: Vec<u16> = any
            .data
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_be_bytes(*c))
            .collect();
        return String::from_utf16(&units).ok();
    }
    None
}

fn unsupported(msg: impl Into<String>) -> OvnpError {
    OvnpError::Unsupported(msg.into())
}

fn key_kind(cert: &X509Certificate<'_>) -> Result<KeyKind, OvnpError> {
    let spki = cert.public_key();
    match spki.parsed() {
        Ok(PublicKey::RSA(rsa)) => {
            let bits =
                u32::try_from(rsa.key_size()).map_err(|_| unsupported("RSA key too large"))?;
            Ok(KeyKind::Rsa { bits })
        }
        Ok(PublicKey::EC(_)) => {
            let curve = spki
                .algorithm
                .parameters
                .as_ref()
                .and_then(|p| p.as_oid().ok())
                .map(|o| o.to_id_string());
            if curve.as_deref() == Some(OID_P256) {
                Ok(KeyKind::EcP256)
            } else {
                Err(unsupported("only EC P-256 keys are supported"))
            }
        }
        Ok(_) => Err(unsupported("unsupported public key algorithm")),
        Err(e) => Err(unsupported(format!("bad public key: {e}"))),
    }
}

/// Parse a DER certificate into the summary OVNP shows and matches on.
pub fn parse_cert(der: &[u8], id: CertId) -> Result<CertInfo, OvnpError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| unsupported(format!("not a valid X.509 certificate: {e}")))?;

    let subject = cert.subject();
    let subject_cn = subject
        .iter_common_name()
        .find_map(attr_text)
        .unwrap_or_default();
    let organization = subject.iter_organization().find_map(attr_text);

    let (mut tax_code, mut personal_id) = (None, None);
    for attr in subject.iter_attributes() {
        if attr.attr_type().to_id_string() != OID_UID {
            continue;
        }
        if let Some(text) = attr_text(attr) {
            let ids = parse_vn_uid(&text);
            if tax_code.is_none() {
                tax_code = ids.tax_code;
            }
            if personal_id.is_none() {
                personal_id = ids.personal_id;
            }
        }
    }

    let issuer_cn = cert
        .issuer()
        .iter_common_name()
        .find_map(attr_text)
        .unwrap_or_default();
    let validity = cert.validity();

    Ok(CertInfo {
        id,
        subject_cn,
        organization,
        tax_code,
        personal_id,
        issuer_cn,
        serial_hex: hex(&cert.tbs_certificate.serial.to_bytes_be()),
        not_before: validity.not_before.to_datetime(),
        not_after: validity.not_after.to_datetime(),
        key: key_kind(&cert)?,
        sha256_fingerprint_hex: hex(&Sha256::digest(der)),
        der: der.to_vec(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovnp_core::KeyKind;
    use rcgen::{
        CertificateParams, DistinguishedName, DnType, DnValue, KeyPair, PKCS_ECDSA_P256_SHA256,
    };

    const UID_OID: &[u64] = &[0, 9, 2342, 19200300, 100, 1, 1];

    /// Throwaway key used only to build test certificates.
    const RSA_2048_TEST_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQC8i1RmnFvjmKp1
WodpN5lWDBIKK4XMaRz2rHy+75fBUXLN6qv7GVuw/71fD17OZCXjjB9AOFFPNxep
iDlGiFu3YQ0pbHbd7ICZE4wHTccn3PfZD1kBXTTu2MfXBoRXjag1OTsXI6Z8E46t
FRUwDG96DVumaXwt47W7/ALthxghFg1nafAOdAYRGnLTEExxwW7yzM3TIyU5Lqn+
ohCTXaqh8YQcsx5SGI2r9pVc5z5u3vrjFR+5klUfomH8u2hvWUi7Rbr8Xe//YdkY
8Rh/UIvZydTwGe72SZLkEytEa+uiOpAPUj+48+agn/JHbNtxnUtTjQrh7WB7mObU
TIiPgKaJAgMBAAECggEAA7ofW33oxRl9+R7mgVpzggNwEdplZTKIu4mSV7XlwpEJ
G2/xoV+Rc/DCPhBQN/U72IErFvpmBRJaOeQy+aV1Zq0Y9QIrYVys+BmuUXCkqLGS
Bqzqff/pLXWEkcgTsqVet1qfw+fVASvjzKEXj6EXTQrZjnMUXNXdAE/NgQOEIxdD
O8bcNMvBDmyNX/iWiiD4Sgsb3TcM1W9iYrGDRO4PXSNdoql01ubDd/eTA4OS5QL7
RUEJbRwWO0ZEiVqXmevXvM8tup6gytTQVp3SdAY9I7GIUXJufFmxdfy9VkjRzWET
ktiN2PKBeLSg+EgZykqFeV8PbkvsPdcfdLJdqvWKmQKBgQD9BKi1FnqrRY7523wd
QWp+PLsSEGroxHiXrum3EOBwFsqcIwsZC5LFOquitZQRQ5KKpZCppUZa18xsl5Uv
ZczcupFBxe8ixsQWyTSrFH9WbKAlc1yFXX0Lvw6MCRkyps0oAdYDPSL/6F14rUlK
gFeDhKRfs6cNslUxOMnC9JJuZQKBgQC+xCgWk/4gXfNBiKE5a+qRqNmIUZtG7pd6
VhBKzKAlqCekfKbVriWsPOscuftCZR+Gn0WvdIdj1Ig8zlmCvfmRhJ/Q5ChfQsWk
Y0R3U/SllPJaa+TZMG1RjrK/onFu8GKlbM40evSvJoEuO5HqYYz3KAXa1RWBw8Ie
ko4P8KaTVQKBgQCRCdqr8/bdt0H+eJLtMlKZirax5DdktztpuBrBlisSFf6PAoea
E8hOxxMccnoua03VrJMArH1oFcxZc4tRYEnPPiOGULCEfuxpI23NpDJamGo1Daw7
xxunYB42qACJyJRSGrtTn/gwOkNaqfsZefiwq5iOQ62/bDrpvGPsHcbTAQKBgQC5
UfHnzSlI5DwWY9bL46xiiHea2DxSciIxtD3rjFHfgzXPs1CXsK/kXOHCbGJMo9Q2
ga++vSNxtdwLxiJqwocZ+I8Q7TTTJhi+k7jFe4fk+4dclAgjfcoVOt0nEXXE4j3S
mprPnMrrBCrmcPRVjyLUT8swRWS5RSTlclYT4iLQaQKBgA6bR7BiNNHqFnZq+IgG
XqZfbeE6Ovf0GHtxaikiY2UfRsxy7xm0QYqgrLhtlZUtRa92SFEnuZS1No9M3NII
rrmU8QcYnxO8wdpDpQD9eonDuiEqBI64GFf72Vq1fTtGDZEp3TzxC7Np67caGPUX
mhBxqkPVp5Y9axswxVQDu0IC
-----END PRIVATE KEY-----
";

    const MULTI_UID_CERT_HEX: &str = "30820213308201b8a003020102021419203bc13786ae6b030ffb573f8d22546d44406a300a06082a8648ce3d040302306f310a300806035504030c015831153013060a0992268993f22c6401010c05464f4f3a3131173015060a0992268993f22c6401010c074d53543a31313131183016060a0992268993f22c6401010c08434343443a32323231173015060a0992268993f22c6401010c074d53543a333333301e170d3236313230363139313733325a170d3336313230333139313733325a306f310a300806035504030c015831153013060a0992268993f22c6401010c05464f4f3a3131173015060a0992268993f22c6401010c074d53543a31313131183016060a0992268993f22c6401010c08434343443a32323231173015060a0992268993f22c6401010c074d53543a3333333059301306072a8648ce3d020106082a8648ce3d030107034200048e302099c38a1cf206a7d4b7385433857ee68995de8d203e589607609cae7fa93ae091e0c7a6b7ff68bddfc19c8ed9147123cf37e381104ae7979fa8d00713b5a3323030301d0603551d0e04160414e6c2314d4f479bcd7af481c6e517ed23b861afff300f0603551d130101ff040530030101ff300a06082a8648ce3d0403020349003046022100fee2b2924ec2d4a40f8cabf7d97ef534d87c0ffd5ba87c7f1fdb07143b05ad87022100a8025e56697d2242d09aa535354de8caebc37522a3a2672e776ef54a13ab10b1";

    fn id() -> CertId {
        CertId("t:01".into())
    }

    #[test]
    fn parses_vnpt_style_org_cert() {
        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "CÔNG TY TNHH GIẢI PHÁP ABC");
        dn.push(DnType::OrganizationName, "CÔNG TY TNHH GIẢI PHÁP ABC");
        dn.push(
            DnType::CustomDnType(UID_OID.to_vec()),
            DnValue::Utf8String("MST:0101234567".into()),
        );
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = dn;
        let key = KeyPair::from_pem(RSA_2048_TEST_KEY).unwrap();
        let cert = p.self_signed(&key).unwrap();
        let c = parse_cert(cert.der(), id()).unwrap();
        assert_eq!(c.subject_cn, "CÔNG TY TNHH GIẢI PHÁP ABC");
        assert_eq!(
            c.organization.as_deref(),
            Some("CÔNG TY TNHH GIẢI PHÁP ABC")
        );
        assert_eq!(c.tax_code.as_deref(), Some("0101234567"));
        assert_eq!(c.key, KeyKind::Rsa { bits: 2048 });
        assert_eq!(c.sha256_fingerprint_hex.len(), 64);
    }

    #[test]
    fn parses_bmpstring_vietnamese_cn() {
        let mut dn = DistinguishedName::new();
        dn.push(
            DnType::CommonName,
            DnValue::BmpString(
                rcgen::string::BmpString::from_utf16be(
                    "NGUYỄN VĂN AN"
                        .encode_utf16()
                        .flat_map(u16::to_be_bytes)
                        .collect(),
                )
                .unwrap(),
            ),
        );
        dn.push(
            DnType::CustomDnType(UID_OID.to_vec()),
            DnValue::Utf8String("CCCD:001090000789".into()),
        );
        let mut p = CertificateParams::new(vec![]).unwrap();
        p.distinguished_name = dn;
        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
        let cert = p.self_signed(&key).unwrap();
        // The CN must really be BMPString (tag 0x1e) in the DER.
        assert!(cert.der().windows(2).any(|w| w == [0x1e, 26]));
        let c = parse_cert(cert.der(), id()).unwrap();
        assert_eq!(c.subject_cn, "NGUYỄN VĂN AN");
        assert_eq!(c.personal_id.as_deref(), Some("001090000789"));
        assert_eq!(c.key, KeyKind::EcP256);
    }

    #[test]
    fn takes_first_tax_code_and_personal_id_across_uids() {
        // Self-signed P-256 cert (made with openssl) whose subject carries
        // UID=FOO:1, UID=MST:111, UID=CCCD:222, UID=MST:333, in that order;
        // rcgen cannot emit repeated attributes of one type.
        let der: Vec<u8> = (0..MULTI_UID_CERT_HEX.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&MULTI_UID_CERT_HEX[i..i + 2], 16).unwrap())
            .collect();
        let c = parse_cert(&der, id()).unwrap();
        assert_eq!(c.tax_code.as_deref(), Some("111"));
        assert_eq!(c.personal_id.as_deref(), Some("222"));
    }

    #[test]
    fn rejects_garbage_der() {
        assert!(matches!(
            parse_cert(b"nope", id()),
            Err(OvnpError::Unsupported(_))
        ));
    }
}
