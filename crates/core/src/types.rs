use std::path::PathBuf;
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

/// Stable identifier of a certificate on a token:
/// `format!("{token_serial}:{lowercase_hex(cka_id)}")`, e.g. `"t:01"`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct CertId(pub String);

impl CertId {
    /// Builds the id from a token serial (PKCS#11 space padding trimmed) and
    /// the certificate's `CKA_ID`.
    pub fn new(token_serial: &str, cka_id: &[u8]) -> CertId {
        let hex: String = cka_id.iter().map(|b| format!("{b:02x}")).collect();
        CertId(format!("{}:{hex}", token_serial.trim()))
    }

    /// The token serial part (everything before the last `:`), if present.
    pub fn token_serial(&self) -> Option<&str> {
        self.0.rsplit_once(':').map(|(serial, _)| serial)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum KeyKind {
    Rsa { bits: u32 },
    EcP256,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum PinState {
    Ok,
    CountLow,
    FinalTry,
    Locked,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CertInfo {
    pub id: CertId,
    pub subject_cn: String,
    pub organization: Option<String>,
    pub tax_code: Option<String>,
    pub personal_id: Option<String>,
    pub issuer_cn: String,
    pub serial_hex: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    pub key: KeyKind,
    pub sha256_fingerprint_hex: String,
    pub der: Vec<u8>,
}

impl CertInfo {
    /// Whole days until expiry, truncating toward zero; negative once expired.
    pub fn days_left(&self, now: OffsetDateTime) -> i64 {
        (self.not_after - now).whole_days()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TokenInfo {
    pub slot_id: u64,
    pub label: String,
    pub manufacturer: String,
    pub model: String,
    pub serial: String,
    pub module: PathBuf,
    pub pin_state: PinState,
    pub certs: Vec<CertInfo>,
    /// `CKF_WRITE_PROTECTED`: OVNP does not offer to change the PIN, unless
    /// `castle` is set.
    #[serde(default)]
    pub write_protected: bool,
    /// A Castle token served by OVNP's bundled OpenSC: write-protected, but
    /// its user PIN can be changed (8–16 characters).
    #[serde(default)]
    pub castle: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DigestAlg {
    Sha256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentMeta {
    pub name: String,
    pub kind: String,
    pub summary: Option<String>,
    /// What OVNP read from the document itself (format-aware signing). When
    /// present, `name` was built by OVNP too, and the site wrote nothing
    /// that the dialog shows.
    #[serde(default)]
    pub details: Option<DocumentDetails>,
    /// The document's bytes for "Open in Preview" (PDF only; `None` for every
    /// other request). Never serialized.
    #[serde(skip)]
    pub preview: Option<Arc<[u8]>>,
}

/// Values OVNP read from a document it parsed, for the approval dialog.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DocumentDetails {
    pub kind: DocumentKind,
    /// Size of the document as received, in bytes.
    pub size_bytes: usize,
    pub rows: Vec<DetailRow>,
    pub warnings: Vec<DetailWarning>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DocumentKind {
    /// An e-invoice in the General Department of Taxation format.
    EInvoice,
    /// A PDF document (PAdES signature).
    Pdf,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DetailRow {
    pub label: DetailLabel,
    pub value: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetailLabel {
    Document,
    Buyer,
    Amount,
    /// PDF file name. Value: the file name as text.
    FileName,
    /// PDF title. Value: the title as text.
    Title,
    /// PDF page count and version. Value: `"{n}|{version}"`, e.g. `"12|1.7"`
    /// (the size comes from `DocumentDetails::size_bytes`).
    Pages,
    /// Where the signature box goes. Value: `"{page}|{region-key}"`, with
    /// region keys `top-left`, `top`, `top-right`, `left`, `center`, `right`,
    /// `bottom-left`, `bottom`, `bottom-right`.
    Appearance,
    /// Timestamp authority requested by the site. Value: the TSA host; the
    /// empty string means no timestamp.
    Timestamp,
    /// Timestamp authority used by default. Value: the default TSA host.
    TimestampDefault,
    /// SHA-256 of the document. Value: 64 uppercase hex digits.
    Sha256,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetailWarning {
    /// The PDF already carries signatures; this one is added to them.
    AlreadySigned { count: u32 },
    /// The signature box covers an existing signature's box.
    BoxOverlapsSignature,
    /// The seller's tax code in the invoice is not the one in the signing
    /// certificate (`None`: the certificate carries no tax code).
    SellerTaxCodeMismatch {
        invoice: String,
        certificate: Option<String>,
    },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignRequest {
    pub origin: String,
    pub cert_id: CertId,
    pub digest_alg: DigestAlg,
    pub digest: Vec<u8>,
    pub document: DocumentMeta,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignResult {
    pub signature: Vec<u8>,
    pub certificate_der: Vec<u8>,
    pub public_key_spki: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Outcome {
    Signed,
    SignedSilently,
    Denied,
    Blocked,
    WrongPin,
    Cancelled,
    TokenRemoved,
    Error(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Action {
    ListCertificates,
    Sign,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogEntry {
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    pub origin: String,
    pub action: Action,
    pub document: Option<String>,
    pub cert_label: Option<String>,
    pub outcome: Outcome,
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::{Duration, OffsetDateTime};

    #[test]
    fn cert_id_token_serial() {
        assert_eq!(CertId::new("S1", &[0xab, 0x01]).token_serial(), Some("S1"));
        assert_eq!(CertId("a:b:01".into()).token_serial(), Some("a:b"));
        assert_eq!(CertId("nocolon".into()).token_serial(), None);
    }

    fn cert(not_after: OffsetDateTime) -> CertInfo {
        CertInfo {
            id: CertId("t:01".into()),
            subject_cn: "CONG TY A".into(),
            organization: None,
            tax_code: None,
            personal_id: None,
            issuer_cn: "CA".into(),
            serial_hex: "01".into(),
            not_before: not_after - Duration::days(365),
            not_after,
            key: KeyKind::Rsa { bits: 2048 },
            sha256_fingerprint_hex: "00".into(),
            der: vec![],
        }
    }

    #[test]
    fn cert_id_is_serial_and_lowercase_hex() {
        assert_eq!(CertId::new("0A1B  ", &[0x01, 0xAB]).0, "0A1B:01ab");
        assert_eq!(CertId::new("t", &[]).0, "t:");
    }

    #[test]
    fn days_left_counts_whole_days() {
        let now = OffsetDateTime::UNIX_EPOCH + Duration::days(20000);
        assert_eq!(
            cert(now + Duration::days(21) + Duration::hours(3)).days_left(now),
            21
        );
        assert_eq!(cert(now - Duration::days(1)).days_left(now), -1);
    }

    #[test]
    fn cert_info_roundtrips_json_with_rfc3339() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let c = cert(now);
        let s = serde_json::to_string(&c).unwrap();
        assert!(s.contains("1970-01-01T00:00:00Z"), "{s}");
        let back: CertInfo = serde_json::from_str(&s).unwrap();
        assert_eq!(back.not_after, c.not_after);
        assert_eq!(back.id, c.id);
    }

    #[test]
    fn preview_is_never_serialized() {
        let meta = DocumentMeta {
            name: "a.pdf".into(),
            kind: "pdf".into(),
            summary: None,
            details: None,
            preview: Some(std::sync::Arc::from(&b"%PDF-1.7"[..])),
        };
        let s = serde_json::to_string(&meta).unwrap();
        assert!(!s.contains("preview"), "{s}");
        let back: DocumentMeta = serde_json::from_str(&s).unwrap();
        assert_eq!(back.preview, None);
    }
}
