//! RFC 3161 time-stamp requests and checked responses.
//!
//! No networking: the caller sends `TsRequest::der` and passes the body of
//! the reply to [`check_ts_response`]. Tokens from real authorities are
//! accepted as well as OVNP's own test authority, see `signed_data::Mode`.
//! The certificate chain is not validated: the signer certificate only has
//! to carry the critical timeStamping extended key usage, and the signature
//! has to verify with it.

use const_oid::ObjectIdentifier as Oid;
use der::asn1::{Any, BitString, OctetString, Uint};
use der::{Decode, Encode, Sequence};
use sha2::{Digest, Sha256};
use time::{Date, Month, OffsetDateTime, PrimitiveDateTime, Time};
use x509_cert::Certificate;
use x509_cert::ext::pkix::ExtendedKeyUsage;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::CmsError;
use crate::asn1::{ContentInfo, ID_CT_TST_INFO, ID_SHA256};
use crate::signed_data::verify_encapsulated;

const ID_CE_EXT_KEY_USAGE: Oid = Oid::new_unwrap("2.5.29.37");
const ID_KP_TIME_STAMPING: Oid = Oid::new_unwrap("1.3.6.1.5.5.7.3.8");
const ID_AT_COMMON_NAME: Oid = Oid::new_unwrap("2.5.4.3");

/// How far a token's genTime may be from the local clock.
const MAX_SKEW: time::Duration = time::Duration::minutes(10);

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TspError {
    /// The response is not a well formed TimeStampResp or token.
    #[error("malformed timestamp response: {0}")]
    Malformed(String),
    /// The authority refused; the PKIStatus value.
    #[error("timestamp authority refused the request (status {0})")]
    Rejected(u8),
    #[error("timestamp nonce does not match the request")]
    NonceMismatch,
    #[error("timestamp is for different data")]
    ImprintMismatch,
    #[error("timestamp signer certificate is not a critical timeStamping certificate")]
    NotTimestampingCert,
    #[error("timestamp time is too far from the local clock")]
    TimeOutOfRange,
    #[error("timestamp signer certificate was not valid at the timestamp time")]
    CertNotValid,
    /// The token's signature or structure failed the CMS checks.
    #[error("timestamp token: {0}")]
    Cms(#[from] CmsError),
}

impl From<der::Error> for TspError {
    fn from(e: der::Error) -> Self {
        TspError::Malformed(e.to_string())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct MessageImprint {
    pub hash_alg: AlgorithmIdentifierOwned,
    pub hashed_message: OctetString,
}

/// `TimeStampReq`. OVNP asks for no policy and no extensions.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TimeStampReq {
    pub version: u8,
    pub message_imprint: MessageImprint,
    pub nonce: Option<Uint>,
    #[asn1(default = "Default::default")]
    pub cert_req: bool,
}

/// `PKIStatusInfo`. The status string is kept raw.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct PkiStatusInfo {
    pub status: u8,
    pub status_string: Option<Vec<Any>>,
    pub fail_info: Option<BitString>,
}

#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TimeStampResp {
    pub status: PkiStatusInfo,
    pub token: Option<Any>,
}

/// `TSTInfo`. `genTime` stays raw because DER's GeneralizedTime has no
/// fractional seconds and RFC 3161 allows them; `accuracy` and the trailing
/// fields are not used.
#[derive(Clone, Debug, Eq, PartialEq, Sequence)]
pub(crate) struct TstInfo {
    pub version: u8,
    pub policy: Oid,
    pub message_imprint: MessageImprint,
    pub serial_number: Uint,
    pub gen_time: Any,
    pub accuracy: Option<Vec<Any>>,
    pub ordering: Option<bool>,
    pub nonce: Option<Uint>,
    #[asn1(context_specific = "0", tag_mode = "EXPLICIT", optional = "true")]
    pub tsa: Option<Any>,
    #[asn1(
        context_specific = "1",
        tag_mode = "IMPLICIT",
        constructed = "true",
        optional = "true"
    )]
    pub extensions: Option<Vec<Any>>,
}

/// A request for a timestamp over a signature value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsRequest {
    pub der: Vec<u8>,
    pub nonce: u64,
    pub imprint: [u8; 32],
}

/// A checked timestamp.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TimeStamp {
    /// The TimeStampToken, a ContentInfo, to embed as an unsigned attribute.
    pub token_der: Vec<u8>,
    pub gen_time: OffsetDateTime,
    /// The common name of the timestamp signer certificate.
    pub tsa_subject: String,
}

fn uint(v: u64) -> Uint {
    let be = v.to_be_bytes();
    let start = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
    Uint::new(&be[start..]).expect("a short unsigned integer")
}

fn uint_value(u: &Uint) -> Option<u64> {
    let b = u.as_bytes();
    let b = &b[b.iter().position(|x| *x != 0).unwrap_or(b.len())..];
    if b.len() > 8 {
        return None;
    }
    let mut be = [0u8; 8];
    be[8 - b.len()..].copy_from_slice(b);
    Some(u64::from_be_bytes(be))
}

pub(crate) fn sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA256,
        parameters: Some(Any::from(der::asn1::Null)),
    }
}

/// Builds a request: version 1, SHA-256 of `signature_value`, a random
/// nonce, `certReq` true.
pub fn ts_request(signature_value: &[u8]) -> TsRequest {
    let imprint: [u8; 32] = Sha256::digest(signature_value).into();
    let mut n = [0u8; 8];
    getrandom::fill(&mut n).expect("the operating system provides random bytes");
    let nonce = u64::from_be_bytes(n);
    let req = TimeStampReq {
        version: 1,
        message_imprint: MessageImprint {
            hash_alg: sha256_alg(),
            hashed_message: OctetString::new(imprint.to_vec()).expect("32 bytes"),
        },
        nonce: Some(uint(nonce)),
        cert_req: true,
    };
    TsRequest {
        der: req.to_der().expect("a fixed structure encodes"),
        nonce,
        imprint,
    }
}

/// Reads a request back: nonce, SHA-256 imprint and `certReq`.
#[cfg(feature = "test-tsa")]
pub(crate) fn decode_request(der: &[u8]) -> Result<(u64, [u8; 32], bool), TspError> {
    let req = TimeStampReq::from_der(der)?;
    let nonce = req
        .nonce
        .as_ref()
        .and_then(uint_value)
        .ok_or_else(|| TspError::Malformed("no usable nonce".into()))?;
    let imprint: [u8; 32] = req
        .message_imprint
        .hashed_message
        .as_bytes()
        .try_into()
        .map_err(|_| TspError::Malformed("imprint is not 32 bytes".into()))?;
    Ok((nonce, imprint, req.cert_req))
}

/// `YYYYMMDDHHMMSS[.fff]Z`, as a GeneralizedTime value.
fn parse_gen_time(any: &Any) -> Result<OffsetDateTime, TspError> {
    let bad = || TspError::Malformed("genTime is not a GeneralizedTime".into());
    let tlv = any.to_der()?;
    if tlv.first() != Some(&0x18) {
        return Err(bad());
    }
    let v = any.value();
    let body = v.strip_suffix(b"Z").ok_or_else(bad)?;
    let (whole, frac) = match body.iter().position(|b| *b == b'.') {
        Some(i) => (&body[..i], Some(&body[i + 1..])),
        None => (body, None),
    };
    if whole.len() != 14 || !whole.iter().all(u8::is_ascii_digit) {
        return Err(bad());
    }
    let num = |a: usize, b: usize| -> u32 {
        whole[a..b]
            .iter()
            .fold(0, |n, d| n * 10 + u32::from(d - b'0'))
    };
    let nanos = match frac {
        None => 0,
        Some(f) if !f.is_empty() && f.iter().all(u8::is_ascii_digit) => {
            // Digits past nanoseconds are dropped.
            let mut n = 0u32;
            for i in 0..9 {
                n = n * 10 + f.get(i).map_or(0, |d| u32::from(d - b'0'));
            }
            n
        }
        Some(_) => return Err(bad()),
    };
    let date = Month::try_from(num(4, 6) as u8)
        .ok()
        .and_then(|m| Date::from_calendar_date(num(0, 4) as i32, m, num(6, 8) as u8).ok())
        .ok_or_else(bad)?;
    let t = Time::from_hms_nano(
        num(8, 10) as u8,
        num(10, 12) as u8,
        num(12, 14) as u8,
        nanos,
    )
    .map_err(|_| bad())?;
    Ok(PrimitiveDateTime::new(date, t).assume_utc())
}

fn subject_cn(cert: &Certificate) -> String {
    let name = cert.tbs_certificate().subject();
    for rdn in name.iter_rdn() {
        for atv in rdn.iter() {
            if atv.oid == ID_AT_COMMON_NAME {
                return String::from_utf8_lossy(atv.value.value()).into_owned();
            }
        }
    }
    name.to_string()
}

fn require_timestamping_eku(cert: &Certificate) -> Result<(), TspError> {
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id == ID_CE_EXT_KEY_USAGE {
            let eku = ExtendedKeyUsage::from_der(ext.extn_value.as_bytes())?;
            if ext.critical && eku.0.contains(&ID_KP_TIME_STAMPING) {
                return Ok(());
            }
        }
    }
    Err(TspError::NotTimestampingCert)
}

/// Checks a token against `imprint` and returns it with what it says.
/// Returns the TSTInfo too, for the nonce.
fn check_token(token_der: &[u8], imprint: &[u8; 32]) -> Result<(TimeStamp, TstInfo), TspError> {
    let (verified, content_type, content) = verify_encapsulated(token_der)?;
    if content_type != ID_CT_TST_INFO {
        return Err(TspError::Malformed("token content is not TSTInfo".into()));
    }
    let cert = Certificate::from_der(&verified.cert_der)?;
    require_timestamping_eku(&cert)?;
    let info = TstInfo::from_der(&content)?;
    if info.message_imprint.hash_alg.oid != ID_SHA256
        || info.message_imprint.hashed_message.as_bytes() != imprint
    {
        return Err(TspError::ImprintMismatch);
    }
    let gen_time = parse_gen_time(&info.gen_time)?;
    let validity = cert.tbs_certificate().validity();
    let at = |t: &x509_cert::time::Time| {
        OffsetDateTime::from_unix_timestamp(t.to_unix_duration().as_secs() as i64)
            .map_err(|_| TspError::Malformed("certificate time out of range".into()))
    };
    if gen_time < at(&validity.not_before)? || gen_time > at(&validity.not_after)? {
        return Err(TspError::CertNotValid);
    }
    let ts = TimeStamp {
        token_der: token_der.to_vec(),
        gen_time,
        tsa_subject: subject_cn(&cert),
    };
    Ok((ts, info))
}

/// Checks a TimeStampResp for `req`: status, token signature, signer
/// certificate, imprint, nonce, and that genTime is within ten minutes of
/// `now`.
pub fn check_ts_response(
    resp_der: &[u8],
    req: &TsRequest,
    now: OffsetDateTime,
) -> Result<TimeStamp, TspError> {
    let resp = TimeStampResp::from_der(resp_der)?;
    if resp.status.status > 1 {
        return Err(TspError::Rejected(resp.status.status));
    }
    let token = resp
        .token
        .ok_or_else(|| TspError::Malformed("granted but no token".into()))?;
    // The token is a ContentInfo; keep its DER as sent.
    let token_der = token.to_der()?;
    ContentInfo::from_der(&token_der)?;
    let (ts, info) = check_token(&token_der, &req.imprint)?;
    if info.nonce.as_ref().and_then(uint_value) != Some(req.nonce) {
        return Err(TspError::NonceMismatch);
    }
    if (ts.gen_time - now).abs() > MAX_SKEW {
        return Err(TspError::TimeOutOfRange);
    }
    Ok(ts)
}

/// Verifies a token against the signature value it stamps, without nonce or
/// time, for the self-check of a finished signature.
pub fn verify_token(token_der: &[u8], signature_value: &[u8]) -> Result<TimeStamp, TspError> {
    let imprint: [u8; 32] = Sha256::digest(signature_value).into();
    Ok(check_token(token_der, &imprint)?.0)
}

#[cfg(all(test, feature = "test-tsa"))]
mod tests {
    use super::*;
    use crate::test_tsa::{FakeTsa, Tweak};
    use time::OffsetDateTime;

    const SIG: &[u8] = b"pretend signature value";
    /// Just after the vector's genTime.
    const VECTOR_NOW: OffsetDateTime = time::macros::datetime!(2026-12-07 15:26:40 UTC);

    fn run(tweak: Tweak) -> Result<TimeStamp, TspError> {
        let tsa = FakeTsa::new();
        let req = ts_request(SIG);
        let resp = tsa.respond(&req.der, tweak);
        check_ts_response(&resp, &req, OffsetDateTime::now_utc())
    }

    /// RFC 5652 5.1: a SignedData whose content is not id-data says version 3.
    /// pyHanko refuses a timestamp token that says 1, as the real ones never do.
    #[test]
    fn token_signed_data_version_is_3() {
        let ts = run(Tweak::None).unwrap();
        let ci = ContentInfo::from_der(&ts.token_der).unwrap();
        let sd = crate::asn1::SignedData::from_der(&ci.content.to_der().unwrap()).unwrap();
        assert_eq!(sd.version, 3);
    }

    /// A real answer from the default authority, kept so the parser and the
    /// checks run against what a production TSA sends. The request was a
    /// random 32-byte hash, so nothing in either file is private.
    #[test]
    fn real_tsa_vector_passes() {
        let resp = include_bytes!("../tests/vectors/tsa-ca-gov-vn.tsr");
        let req_der = include_bytes!("../tests/vectors/tsa-ca-gov-vn.req");
        let (nonce, imprint, _) = decode_request(req_der).unwrap();
        let req = TsRequest {
            der: req_der.to_vec(),
            nonce,
            imprint,
        };
        let ts = check_ts_response(resp, &req, VECTOR_NOW).unwrap();
        assert!((ts.gen_time - VECTOR_NOW).abs() < time::Duration::minutes(10));
        assert!(!ts.tsa_subject.is_empty());
    }

    #[test]
    fn good_response_is_accepted() {
        let ts = run(Tweak::None).unwrap();
        assert!((ts.gen_time - OffsetDateTime::now_utc()).abs() < time::Duration::seconds(60));
        assert_eq!(ts.tsa_subject, "Fake TSA");
        // The same token passes the self-check.
        verify_token(&ts.token_der, SIG).unwrap();
        assert!(verify_token(&ts.token_der, b"other").is_err());
    }

    #[test]
    fn wrong_nonce_fails() {
        assert!(matches!(
            run(Tweak::WrongNonce),
            Err(TspError::NonceMismatch)
        ));
    }

    #[test]
    fn wrong_imprint_fails() {
        assert!(matches!(
            run(Tweak::WrongImprint),
            Err(TspError::ImprintMismatch)
        ));
    }

    #[test]
    fn rejected_fails() {
        assert!(matches!(run(Tweak::Rejected), Err(TspError::Rejected(_))));
    }

    #[test]
    fn cert_without_timestamping_eku_fails() {
        assert!(matches!(
            run(Tweak::NoEku),
            Err(TspError::NotTimestampingCert)
        ));
    }

    #[test]
    fn old_time_fails() {
        assert!(matches!(run(Tweak::OldTime), Err(TspError::TimeOutOfRange)));
    }

    #[test]
    fn garbage_response_fails() {
        let req = ts_request(SIG);
        assert!(matches!(
            check_ts_response(b"<html>", &req, OffsetDateTime::now_utc()),
            Err(TspError::Malformed(_))
        ));
    }

    #[test]
    fn request_der_round_trips() {
        let req = ts_request(SIG);
        let (nonce, imprint, cert_req) = decode_request(&req.der).unwrap();
        assert_eq!(nonce, req.nonce);
        assert_eq!(imprint, req.imprint);
        assert!(cert_req);
        let again = ts_request(SIG);
        assert_ne!(req.nonce, again.nonce);
    }

    #[test]
    fn fractional_seconds_in_gen_time_are_accepted() {
        let ts = run(Tweak::FractionalTime).unwrap();
        assert!((ts.gen_time - OffsetDateTime::now_utc()).abs() < time::Duration::seconds(2));
    }

    #[test]
    fn v1_ess_with_issuer_serial_and_chain_is_accepted() {
        let ts = run(Tweak::V1EssChain).unwrap();
        verify_token(&ts.token_der, SIG).unwrap();
    }

    #[test]
    fn unsorted_signed_attributes_are_accepted() {
        let ts = run(Tweak::UnsortedAttrs).unwrap();
        verify_token(&ts.token_der, SIG).unwrap();
    }

    #[test]
    fn expired_tsa_certificate_fails() {
        assert!(matches!(
            run(Tweak::ExpiredCert),
            Err(TspError::CertNotValid)
        ));
    }

    #[test]
    fn subject_key_identifier_signer_is_accepted() {
        let ts = run(Tweak::SkiSid).unwrap();
        verify_token(&ts.token_der, SIG).unwrap();
    }

    #[test]
    fn v1_ess_with_wrong_hash_fails() {
        assert!(run(Tweak::V1EssWrongHash).is_err());
    }
}
