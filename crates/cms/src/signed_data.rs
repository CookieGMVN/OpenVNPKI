//! Building and verifying CMS SignedData (RFC 5652) for PAdES.
//!
//! Public path: a detached SignedData over a SHA-256 content digest, one
//! signer, SignerInfo version 1, signed attributes contentType, messageDigest
//! and signingCertificateV2 (no signingTime). The `pub(crate)` building blocks
//! also produce a SignedData with encapsulated content, which a test
//! timestamp authority needs.

use const_oid::ObjectIdentifier as Oid;
use der::asn1::{Any, OctetString, SetOfVec};
use der::{Decode, Encode};
use sha2::{Digest, Sha256};
use x509_cert::Certificate;
use x509_cert::spki::AlgorithmIdentifierOwned;

use crate::CmsError;
use crate::asn1::{
    Attribute, ContentInfo, ECDSA_WITH_SHA256, EncapsulatedContentInfo, EssCertIdV2,
    ID_AA_SIGNATURE_TIMESTAMP, ID_AA_SIGNING_CERT, ID_AA_SIGNING_CERT_V2, ID_CONTENT_TYPE, ID_DATA,
    ID_MESSAGE_DIGEST, ID_SHA1, ID_SHA256, ID_SHA384, ID_SHA512, ID_SIGNED_DATA,
    IssuerAndSerialNumber, RSA_ENCRYPTION, SHA256_WITH_RSA, SHA384_WITH_RSA, SHA512_WITH_RSA,
    SignedData, SignerIdentifier, SignerInfo, SigningCertificate, SigningCertificateV2,
};

/// The key kinds the token worker signs with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAlg {
    Rsa,
    P256,
}

/// The signed attributes: `der` is the SET (tag 0x31) that gets signed,
/// `digest` is its SHA-256, which is what the token signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedAttrs {
    pub der: Vec<u8>,
    pub digest: [u8; 32],
}

/// What a successful verification found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verified {
    pub cert_der: Vec<u8>,
    /// The SignerInfo signature octets (DER form for ECDSA).
    pub signature_value: Vec<u8>,
    /// The TimeStampToken ContentInfo DER, when the signature carries one.
    pub tst: Option<Vec<u8>>,
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

fn sha256_alg() -> AlgorithmIdentifierOwned {
    AlgorithmIdentifierOwned {
        oid: ID_SHA256,
        parameters: None,
    }
}

fn attribute(oid: Oid, value: &impl Encode) -> Result<Attribute, CmsError> {
    let any = Any::from_der(&value.to_der()?)?;
    Ok(Attribute {
        oid,
        values: SetOfVec::try_from(vec![any])?,
    })
}

/// The signed attributes for `content_digest`, with `content_type` as the
/// contentType value.
pub(crate) fn attrs_with_type(
    content_type: Oid,
    content_digest: &[u8; 32],
    cert_der: &[u8],
) -> Result<SignedAttrs, CmsError> {
    let ess = SigningCertificateV2 {
        certs: vec![EssCertIdV2 {
            hash_alg: None,
            cert_hash: OctetString::new(sha256(cert_der).to_vec())?,
            issuer_serial: None,
        }],
        policies: None,
    };
    attrs_with_ess(
        content_type,
        content_digest,
        ID_AA_SIGNING_CERT_V2,
        &ess.to_der()?,
    )
}

/// Like [`attrs_with_type`], with the ESS attribute (`ess_oid` and its DER
/// value) supplied by the caller. A test timestamp authority uses this to
/// imitate other authorities.
pub(crate) fn attrs_with_ess(
    content_type: Oid,
    content_digest: &[u8; 32],
    ess_oid: Oid,
    ess_der: &[u8],
) -> Result<SignedAttrs, CmsError> {
    // SetOfVec sorts into DER order.
    let set = SetOfVec::try_from(vec![
        attribute(ID_CONTENT_TYPE, &content_type)?,
        attribute(
            ID_MESSAGE_DIGEST,
            &OctetString::new(content_digest.to_vec())?,
        )?,
        Attribute {
            oid: ess_oid,
            values: SetOfVec::try_from(vec![Any::from_der(ess_der)?])?,
        },
    ])?;
    let der = set.to_der()?;
    Ok(SignedAttrs {
        digest: sha256(&der),
        der,
    })
}

/// Signed attributes for a detached `id-data` signature.
pub fn signed_attrs(content_digest: &[u8; 32], cert_der: &[u8]) -> Result<SignedAttrs, CmsError> {
    attrs_with_type(ID_DATA, content_digest, cert_der)
}

/// Converts a 64-byte r‖s signature to a DER `Ecdsa-Sig-Value`.
pub fn ecdsa_raw_to_der(rs: &[u8]) -> Result<Vec<u8>, CmsError> {
    if rs.len() != 64 {
        return Err(CmsError::Malformed(format!(
            "ECDSA signature is {} bytes, expected 64",
            rs.len()
        )));
    }
    fn int(out: &mut Vec<u8>, be: &[u8]) {
        let start = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
        let be = &be[start..];
        let pad = be[0] & 0x80 != 0;
        out.push(0x02);
        out.push((be.len() + usize::from(pad)) as u8);
        if pad {
            out.push(0);
        }
        out.extend_from_slice(be);
    }
    let mut body = Vec::with_capacity(72);
    int(&mut body, &rs[..32]);
    int(&mut body, &rs[32..]);
    let mut out = vec![0x30, body.len() as u8];
    out.extend(body);
    Ok(out)
}

/// Builds the ContentInfo(SignedData) around `attrs` and the token's raw
/// `signature`. `econtent` is `None` for a detached signature.
pub(crate) fn build_signed_data(
    content_type: Oid,
    econtent: Option<&[u8]>,
    attrs: &SignedAttrs,
    signature: &[u8],
    cert_der: &[u8],
    alg: KeyAlg,
    unsigned_tst: Option<&[u8]>,
) -> Result<Vec<u8>, CmsError> {
    build_signed_data_with(
        content_type,
        econtent,
        attrs,
        signature,
        cert_der,
        alg,
        unsigned_tst,
        &BuildOptions::default(),
    )
}

/// Variations a test timestamp authority needs: more certificates in the
/// SignedData, and a subjectKeyIdentifier signer identifier.
#[derive(Default)]
pub(crate) struct BuildOptions {
    pub extra_certs: Vec<Vec<u8>>,
    pub ski_sid: Option<Vec<u8>>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn build_signed_data_with(
    content_type: Oid,
    econtent: Option<&[u8]>,
    attrs: &SignedAttrs,
    signature: &[u8],
    cert_der: &[u8],
    alg: KeyAlg,
    unsigned_tst: Option<&[u8]>,
    opts: &BuildOptions,
) -> Result<Vec<u8>, CmsError> {
    let cert = Certificate::from_der(cert_der)?;
    let (sig_oid, sig_params, sig) = match alg {
        KeyAlg::Rsa => (
            SHA256_WITH_RSA,
            Some(Any::from(der::asn1::Null)),
            signature.to_vec(),
        ),
        KeyAlg::P256 => (ECDSA_WITH_SHA256, None, ecdsa_raw_to_der(signature)?),
    };
    let unsigned_attrs = match unsigned_tst {
        Some(tst) => Some(SetOfVec::try_from(vec![Attribute {
            oid: ID_AA_SIGNATURE_TIMESTAMP,
            values: SetOfVec::try_from(vec![Any::from_der(tst)?])?,
        }])?),
        None => None,
    };
    let signer = SignerInfo {
        // RFC 5652 5.3: 3 when the signer is named by key identifier.
        version: if opts.ski_sid.is_some() { 3 } else { 1 },
        sid: match &opts.ski_sid {
            Some(ski) => SignerIdentifier::SubjectKeyIdentifier(OctetString::new(ski.clone())?),
            None => SignerIdentifier::IssuerAndSerial(IssuerAndSerialNumber {
                issuer: cert.tbs_certificate().issuer().clone(),
                serial_number: cert.tbs_certificate().serial_number().clone(),
            }),
        },
        digest_alg: sha256_alg(),
        signed_attrs: Some(SetOfVec::<Attribute>::from_der(&attrs.der)?),
        signature_alg: AlgorithmIdentifierOwned {
            oid: sig_oid,
            parameters: sig_params,
        },
        signature: OctetString::new(sig)?,
        unsigned_attrs,
    };
    let sd = SignedData {
        // RFC 5652 5.1: 3 when the content type is not id-data (a timestamp
        // token's TSTInfo), or a signer uses a key identifier. Strict readers
        // such as pyHanko refuse a token that says 1.
        version: if content_type != crate::asn1::ID_DATA || opts.ski_sid.is_some() {
            3
        } else {
            1
        },
        digest_algs: SetOfVec::try_from(vec![sha256_alg()])?,
        encap_content: EncapsulatedContentInfo {
            econtent_type: content_type,
            econtent: econtent.map(|c| OctetString::new(c.to_vec())).transpose()?,
        },
        certificates: Some(SetOfVec::try_from(
            std::iter::once(cert_der)
                .chain(opts.extra_certs.iter().map(Vec::as_slice))
                .map(Any::from_der)
                .collect::<Result<Vec<_>, _>>()?,
        )?),
        signer_infos: SetOfVec::try_from(vec![signer])?,
    };
    let info = ContentInfo {
        content_type: ID_SIGNED_DATA,
        content: Any::from_der(&sd.to_der()?)?,
    };
    Ok(info.to_der()?)
}

/// A detached CMS SignedData: the signer certificate only, SignerInfo v1 with
/// issuerAndSerialNumber. `signature` is the token's raw output (PKCS#1 v1.5
/// for RSA, r‖s for P-256). `unsigned_tst` is a TimeStampToken ContentInfo.
pub fn signed_data(
    attrs: &SignedAttrs,
    signature: &[u8],
    cert_der: &[u8],
    alg: KeyAlg,
    unsigned_tst: Option<&[u8]>,
) -> Result<Vec<u8>, CmsError> {
    build_signed_data(ID_DATA, None, attrs, signature, cert_der, alg, unsigned_tst)
}

/// Splits one TLV off the front: (tag, content, rest). Definite lengths and
/// single-byte tags only.
pub(crate) fn tlv(b: &[u8]) -> Result<(u8, &[u8], &[u8]), CmsError> {
    let bad = || CmsError::Malformed("unreadable DER element".into());
    let (&tag, b) = b.split_first().ok_or_else(bad)?;
    if tag & 0x1f == 0x1f {
        return Err(bad());
    }
    let (&l0, b) = b.split_first().ok_or_else(bad)?;
    let (len, b) = if l0 < 0x80 {
        (usize::from(l0), b)
    } else {
        let n = usize::from(l0 & 0x7f);
        if n == 0 || n > 4 || b.len() < n {
            return Err(bad());
        }
        let len = b[..n]
            .iter()
            .fold(0usize, |a, x| (a << 8) | usize::from(*x));
        (len, &b[n..])
    };
    if b.len() < len {
        return Err(bad());
    }
    Ok((tag, &b[..len], &b[len..]))
}

pub(crate) fn der_len(n: usize) -> Vec<u8> {
    if n < 0x80 {
        vec![n as u8]
    } else {
        let be = n.to_be_bytes();
        let start = be.iter().position(|b| *b != 0).unwrap_or(be.len() - 1);
        let mut v = vec![0x80 | (be.len() - start) as u8];
        v.extend_from_slice(&be[start..]);
        v
    }
}

/// The signer's `[0]` signedAttrs exactly as encoded, retagged to SET, so the
/// signature is checked over the sender's bytes and not a re-encoding.
fn raw_signed_attrs(cms_der: &[u8]) -> Result<Vec<u8>, CmsError> {
    let (_, ci, _) = tlv(cms_der)?;
    let (_, _oid, rest) = tlv(ci)?;
    let (_, explicit, _) = tlv(rest)?;
    let (_, sd, _) = tlv(explicit)?;
    let (_, _version, rest) = tlv(sd)?;
    let (_, _algs, rest) = tlv(rest)?;
    let (_, _encap, mut rest) = tlv(rest)?;
    loop {
        let (t, _, r) = tlv(rest)?;
        if t == 0xa0 || t == 0xa1 {
            rest = r;
        } else {
            break;
        }
    }
    let (_, signers, _) = tlv(rest)?;
    let (_, si, _) = tlv(signers)?;
    let (_, _v, r) = tlv(si)?;
    let (_, _sid, r) = tlv(r)?;
    let (_, _alg, r) = tlv(r)?;
    let (t, attrs, _) = tlv(r)?;
    if t != 0xa0 {
        return Err(invalid("no signed attributes"));
    }
    let mut out = vec![0x31];
    out.extend(der_len(attrs.len()));
    out.extend_from_slice(attrs);
    Ok(out)
}

fn parse(cms_der: &[u8]) -> Result<(SignedData, SignerInfo), CmsError> {
    let info = ContentInfo::from_der(cms_der)?;
    if info.content_type != ID_SIGNED_DATA {
        return Err(CmsError::Malformed("not a SignedData".into()));
    }
    let sd: SignedData = info.content.decode_as()?;
    let mut signers = sd.signer_infos.iter();
    let signer = match (signers.next(), signers.next()) {
        (Some(s), None) => s.clone(),
        _ => return Err(CmsError::Unsupported("expected exactly one signer".into())),
    };
    Ok((sd, signer))
}

/// The SignerInfo signature octets (DER form for ECDSA).
pub fn signature_value(cms_der: &[u8]) -> Result<Vec<u8>, CmsError> {
    Ok(parse(cms_der)?.1.signature.as_bytes().to_vec())
}

fn invalid(what: &str) -> CmsError {
    CmsError::Invalid(what.to_string())
}

/// The one value of attribute `oid`, if present exactly once.
fn single(attrs: &SetOfVec<Attribute>, oid: Oid) -> Result<Option<&Any>, CmsError> {
    let mut found = attrs.iter().filter(|a| a.oid == oid);
    let Some(attr) = found.next() else {
        return Ok(None);
    };
    if found.next().is_some() {
        return Err(CmsError::Malformed(format!("attribute {oid} repeated")));
    }
    let mut values = attr.values.iter();
    match (values.next(), values.next()) {
        (Some(v), None) => Ok(Some(v)),
        _ => Err(CmsError::Malformed(format!(
            "attribute {oid} needs one value"
        ))),
    }
}

/// Which rules apply. OVNP's own PAdES signatures are held to exactly what
/// OVNP writes; timestamp tokens come from other authorities and may use the
/// v1 ESS attribute, other SHA-2 digests and a subjectKeyIdentifier signer.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    Pades,
    Timestamp,
}

enum Content<'a> {
    Digest(&'a [u8; 32]),
    Bytes(&'a [u8]),
}

fn hash(oid: Oid, data: &[u8]) -> Option<Vec<u8>> {
    use sha2::{Sha384, Sha512};
    Some(if oid == ID_SHA256 {
        Sha256::digest(data).to_vec()
    } else if oid == ID_SHA384 {
        Sha384::digest(data).to_vec()
    } else if oid == ID_SHA512 {
        Sha512::digest(data).to_vec()
    } else if oid == ID_SHA1 {
        sha1::Sha1::digest(data).to_vec()
    } else {
        return None;
    })
}

/// The identifiers a certificate answers to as a subjectKeyIdentifier: the
/// extension value, and the SHA-1 of the key (RFC 5652 method 1).
fn key_ids(cert: &Certificate) -> Vec<Vec<u8>> {
    use x509_cert::ext::pkix::SubjectKeyIdentifier;
    let mut ids = Vec::new();
    for ext in cert.tbs_certificate().extensions().into_iter().flatten() {
        if ext.extn_id == <SubjectKeyIdentifier as const_oid::AssociatedOid>::OID
            && let Ok(ski) = SubjectKeyIdentifier::from_der(ext.extn_value.as_bytes())
        {
            ids.push(ski.0.as_bytes().to_vec());
        }
    }
    let key = cert
        .tbs_certificate()
        .subject_public_key_info()
        .subject_public_key
        .raw_bytes();
    ids.push(sha1::Sha1::digest(key).to_vec());
    ids
}

fn sid_matches(cert: &Certificate, sid: &SignerIdentifier) -> bool {
    match sid {
        SignerIdentifier::IssuerAndSerial(i) => {
            *cert.tbs_certificate().issuer() == i.issuer
                && *cert.tbs_certificate().serial_number() == i.serial_number
        }
        SignerIdentifier::SubjectKeyIdentifier(ski) => {
            key_ids(cert).iter().any(|k| k == ski.as_bytes())
        }
    }
}

/// Checks the first ESSCertID against the signer certificate. The optional
/// `issuerSerial` and `policies` are accepted and ignored.
fn check_ess(attrs: &SetOfVec<Attribute>, cert_der: &[u8], mode: Mode) -> Result<(), CmsError> {
    if let Some(v2) = single(attrs, ID_AA_SIGNING_CERT_V2)? {
        let ess: SigningCertificateV2 = v2.decode_as()?;
        let first = ess
            .certs
            .first()
            .ok_or_else(|| invalid("empty signingCertificateV2"))?;
        let alg = first.hash_alg.as_ref().map_or(ID_SHA256, |a| a.oid);
        let allowed = alg == ID_SHA256 || (mode == Mode::Timestamp && alg != ID_SHA1);
        let expect = hash(alg, cert_der).filter(|_| allowed).ok_or_else(|| {
            CmsError::Unsupported("signingCertificateV2 hash is not SHA-256".into())
        })?;
        if first.cert_hash.as_bytes() != expect {
            return Err(invalid(
                "signingCertificateV2 does not match the certificate",
            ));
        }
        return Ok(());
    }
    if mode == Mode::Timestamp
        && let Some(v1) = single(attrs, ID_AA_SIGNING_CERT)?
    {
        let ess: SigningCertificate = v1.decode_as()?;
        let first = ess
            .certs
            .first()
            .ok_or_else(|| invalid("empty signingCertificate"))?;
        if first.cert_hash.as_bytes() != sha1::Sha1::digest(cert_der).as_slice() {
            return Err(invalid("signingCertificate does not match the certificate"));
        }
        return Ok(());
    }
    Err(invalid("no signingCertificateV2"))
}

/// Verifies the signer against `content`.
fn verify_with(
    sd: &SignedData,
    signer: &SignerInfo,
    content: Content<'_>,
    mode: Mode,
    raw_attrs: &[u8],
) -> Result<Verified, CmsError> {
    if mode == Mode::Pades && !matches!(signer.sid, SignerIdentifier::IssuerAndSerial(_)) {
        return Err(CmsError::Unsupported(
            "signer must be identified by issuer and serial".into(),
        ));
    }
    let digest_oid = signer.digest_alg.oid;
    let digest_ok = digest_oid == ID_SHA256
        || (mode == Mode::Timestamp && (digest_oid == ID_SHA384 || digest_oid == ID_SHA512));
    if !digest_ok {
        return Err(CmsError::Unsupported(
            "digest algorithm is not SHA-256".into(),
        ));
    }
    let attrs = signer
        .signed_attrs
        .as_ref()
        .ok_or_else(|| invalid("no signed attributes"))?;

    // The signer's certificate, matched by its identifier.
    let cert_der = sd
        .certificates
        .iter()
        .flat_map(|set| set.iter())
        .filter_map(|c| c.to_der().ok())
        .find(|der| Certificate::from_der(der).is_ok_and(|c| sid_matches(&c, &signer.sid)))
        .ok_or_else(|| invalid("signer certificate not in the SignedData"))?;
    let cert = Certificate::from_der(&cert_der)?;

    let content_type = single(attrs, ID_CONTENT_TYPE)?.ok_or_else(|| invalid("no contentType"))?;
    if content_type.decode_as::<Oid>()? != sd.encap_content.econtent_type {
        return Err(invalid("contentType attribute differs from eContentType"));
    }
    let content_digest = match content {
        Content::Digest(d) => d.to_vec(),
        Content::Bytes(b) => hash(digest_oid, b).ok_or_else(|| invalid("unknown digest"))?,
    };
    let md = single(attrs, ID_MESSAGE_DIGEST)?.ok_or_else(|| invalid("no messageDigest"))?;
    if md.decode_as::<OctetString>()?.as_bytes() != content_digest {
        return Err(invalid("messageDigest does not match the content"));
    }
    check_ess(attrs, &cert_der, mode)?;

    let digest = hash(digest_oid, raw_attrs).ok_or_else(|| invalid("unknown digest"))?;
    verify_signature(
        &cert,
        signer.signature_alg.oid,
        digest_oid,
        signer.signature.as_bytes(),
        &digest,
    )?;

    let tst = match signer.unsigned_attrs.as_ref() {
        Some(u) => single(u, ID_AA_SIGNATURE_TIMESTAMP)?
            .map(|v| v.to_der())
            .transpose()?,
        None => None,
    };
    Ok(Verified {
        cert_der,
        signature_value: signer.signature.as_bytes().to_vec(),
        tst,
    })
}

fn verify_signature(
    cert: &Certificate,
    sig_alg: Oid,
    digest_oid: Oid,
    sig: &[u8],
    digest: &[u8],
) -> Result<(), CmsError> {
    let spki = cert.tbs_certificate().subject_public_key_info().to_der()?;
    let bad = |_| invalid("signature does not verify");
    let rsa_hash = if sig_alg == RSA_ENCRYPTION {
        Some(digest_oid)
    } else if sig_alg == SHA256_WITH_RSA {
        Some(ID_SHA256)
    } else if sig_alg == SHA384_WITH_RSA {
        Some(ID_SHA384)
    } else if sig_alg == SHA512_WITH_RSA {
        Some(ID_SHA512)
    } else {
        None
    };
    if let Some(rsa_hash) = rsa_hash {
        use rsa::pkcs8::DecodePublicKey;
        use rsa::signature::hazmat::PrehashVerifier;
        if rsa_hash != digest_oid {
            return Err(invalid("signature algorithm and digest algorithm differ"));
        }
        let pk = rsa::PublicKey::from_public_key_der(&spki)
            .map_err(|_| invalid("certificate key is not RSA"))?;
        let s = rsa::pkcs1v15::Signature::try_from(sig).map_err(bad)?;
        if digest_oid == ID_SHA256 {
            rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk)
                .verify_prehash(digest, &s)
                .map_err(bad)
        } else if digest_oid == ID_SHA384 {
            rsa::pkcs1v15::VerifyingKey::<sha2::Sha384>::new(pk)
                .verify_prehash(digest, &s)
                .map_err(bad)
        } else {
            rsa::pkcs1v15::VerifyingKey::<sha2::Sha512>::new(pk)
                .verify_prehash(digest, &s)
                .map_err(bad)
        }
    } else if sig_alg == ECDSA_WITH_SHA256 {
        use p256::ecdsa::signature::hazmat::PrehashVerifier;
        use p256::pkcs8::DecodePublicKey;
        if digest_oid != ID_SHA256 {
            return Err(invalid("signature algorithm and digest algorithm differ"));
        }
        let vk = p256::ecdsa::VerifyingKey::from_public_key_der(&spki)
            .map_err(|_| invalid("certificate key is not P-256"))?;
        let s = p256::ecdsa::Signature::from_der(sig).map_err(bad)?;
        vk.verify_prehash(digest, &s).map_err(bad)
    } else {
        Err(CmsError::Unsupported(format!(
            "signature algorithm {sig_alg}"
        )))
    }
}

/// Verifies a detached CMS against the content digest: messageDigest, the
/// signature over the signed attributes with the embedded certificate's key,
/// and the signingCertificateV2 hash.
pub fn verify_detached(cms_der: &[u8], content_digest: &[u8; 32]) -> Result<Verified, CmsError> {
    let (sd, signer) = parse(cms_der)?;
    if sd.encap_content.econtent.is_some() {
        return Err(CmsError::Unsupported("content is not detached".into()));
    }
    verify_with(
        &sd,
        &signer,
        Content::Digest(content_digest),
        Mode::Pades,
        &raw_signed_attrs(cms_der)?,
    )
}

/// Verifies a timestamp token: a SignedData with encapsulated content, from
/// any authority. Returns the result, the eContentType and the content.
pub(crate) fn verify_encapsulated(cms_der: &[u8]) -> Result<(Verified, Oid, Vec<u8>), CmsError> {
    let (sd, signer) = parse(cms_der)?;
    let content = sd
        .encap_content
        .econtent
        .as_ref()
        .ok_or_else(|| invalid("no encapsulated content"))?
        .as_bytes()
        .to_vec();
    let verified = verify_with(
        &sd,
        &signer,
        Content::Bytes(&content),
        Mode::Timestamp,
        &raw_signed_attrs(cms_der)?,
    )?;
    Ok((verified, sd.encap_content.econtent_type, content))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsa::pkcs8::DecodePrivateKey;
    use rsa::signature::SignatureEncoding;
    use rsa::signature::hazmat::PrehashSigner;
    use sha2::{Digest, Sha256};

    // A made-up RSA-2048 test key, generated for these tests only. It protects nothing.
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
        alg: KeyAlg,
        sign: SignFn,
    }

    fn cert_for(key: &rcgen::KeyPair) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec![]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "Test Signer");
        params.self_signed(key).unwrap().der().to_vec()
    }

    fn rsa_signer() -> Signer {
        let key =
            rcgen::KeyPair::from_pem_and_sign_algo(RSA_KEY_PEM, &rcgen::PKCS_RSA_SHA256).unwrap();
        let sk = rsa::PrivateKey::from_pkcs8_pem(RSA_KEY_PEM).unwrap();
        let sk = rsa::pkcs1v15::SigningKey::<Sha256>::new(sk);
        Signer {
            cert: cert_for(&key),
            alg: KeyAlg::Rsa,
            sign: Box::new(move |d| sk.sign_prehash(d).unwrap().to_vec()),
        }
    }

    fn p256_signer() -> Signer {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let sk = p256::ecdsa::SigningKey::from_pkcs8_der(&key.serialize_der()).unwrap();
        Signer {
            cert: cert_for(&key),
            alg: KeyAlg::P256,
            sign: Box::new(move |d| {
                let s: p256::ecdsa::Signature = sk.sign_prehash(d).unwrap();
                s.to_bytes().to_vec()
            }),
        }
    }

    fn build(s: &Signer, content: &[u8; 32]) -> Vec<u8> {
        let attrs = signed_attrs(content, &s.cert).unwrap();
        let sig = (s.sign)(&attrs.digest);
        signed_data(&attrs, &sig, &s.cert, s.alg, None).unwrap()
    }

    #[test]
    fn signs_and_verifies_rsa() {
        let s = rsa_signer();
        let cms = build(&s, &[7u8; 32]);
        let v = verify_detached(&cms, &[7u8; 32]).unwrap();
        assert_eq!(v.cert_der, s.cert);
        assert_eq!(v.tst, None);
        assert_eq!(v.signature_value, signature_value(&cms).unwrap());
        // sha256WithRSAEncryption, as the spec requires (the verifier also accepts rsaEncryption).
        let (_, signer) = parse(&cms).unwrap();
        assert_eq!(
            signer.signature_alg.oid.to_string(),
            "1.2.840.113549.1.1.11"
        );
    }

    #[test]
    fn signs_and_verifies_p256() {
        let s = p256_signer();
        let cms = build(&s, &[7u8; 32]);
        let v = verify_detached(&cms, &[7u8; 32]).unwrap();
        assert_eq!(v.cert_der, s.cert);
        // DER form, not raw r||s.
        assert_eq!(v.signature_value[0], 0x30);
    }

    #[test]
    fn wrong_content_digest_fails() {
        let s = p256_signer();
        let cms = build(&s, &[7u8; 32]);
        assert!(verify_detached(&cms, &[8u8; 32]).is_err());
    }

    #[test]
    fn tampered_signature_fails() {
        let s = rsa_signer();
        let mut cms = build(&s, &[7u8; 32]);
        let n = cms.len();
        cms[n - 1] ^= 1; // last byte lies in the signature
        assert!(verify_detached(&cms, &[7u8; 32]).is_err());
    }

    #[test]
    fn wrong_key_signature_fails() {
        // Signed by one key, certificate of another.
        let a = p256_signer();
        let b = p256_signer();
        let attrs = signed_attrs(&[7u8; 32], &b.cert).unwrap();
        let sig = (a.sign)(&attrs.digest);
        let cms = signed_data(&attrs, &sig, &b.cert, KeyAlg::P256, None).unwrap();
        assert!(verify_detached(&cms, &[7u8; 32]).is_err());
    }

    #[test]
    fn ski_signer_identifier_is_refused_for_pades() {
        let s = p256_signer();
        let attrs = signed_attrs(&[7u8; 32], &s.cert).unwrap();
        let sig = (s.sign)(&attrs.digest);
        let opts = BuildOptions {
            ski_sid: Some(vec![1; 20]),
            ..Default::default()
        };
        let cms = build_signed_data_with(ID_DATA, None, &attrs, &sig, &s.cert, s.alg, None, &opts)
            .unwrap();
        assert!(matches!(
            verify_detached(&cms, &[7u8; 32]),
            Err(CmsError::Unsupported(_))
        ));
    }

    #[test]
    fn timestamp_token_is_carried() {
        let s = p256_signer();
        let attrs = signed_attrs(&[7u8; 32], &s.cert).unwrap();
        let sig = (s.sign)(&attrs.digest);
        // Any ContentInfo will do for the carrying test.
        let tst = [0x30, 0x03, 0x06, 0x01, 0x00];
        let cms = signed_data(&attrs, &sig, &s.cert, s.alg, Some(&tst)).unwrap();
        let v = verify_detached(&cms, &[7u8; 32]).unwrap();
        assert_eq!(v.tst.as_deref(), Some(&tst[..]));
    }

    /// Reads the OIDs of an attribute SET in order.
    fn attr_oids(set: &[u8]) -> Vec<String> {
        use der::Decode;
        let set = der::asn1::SetOfVec::<crate::asn1::Attribute>::from_der(set).unwrap();
        set.iter().map(|a| a.oid.to_string()).collect()
    }

    #[test]
    fn signed_attrs_have_no_signing_time() {
        let s = p256_signer();
        let attrs = signed_attrs(&[7u8; 32], &s.cert).unwrap();
        assert_eq!(attrs.der[0], 0x31);
        assert_eq!(attrs.digest, <[u8; 32]>::from(Sha256::digest(&attrs.der)));
        assert_eq!(
            attr_oids(&attrs.der),
            [
                "1.2.840.113549.1.9.3",
                "1.2.840.113549.1.9.4",
                "1.2.840.113549.1.9.16.2.47"
            ]
        );
    }

    #[test]
    fn ecdsa_raw_to_der_strips_and_pads() {
        let mut rs = [0u8; 64];
        rs[31] = 1;
        rs[32] = 0x80;
        let der = ecdsa_raw_to_der(&rs).unwrap();
        let mut want = vec![0x30, 0x26, 0x02, 0x01, 0x01, 0x02, 0x21, 0x00, 0x80];
        want.extend([0u8; 31]);
        assert_eq!(der, want);
        assert!(ecdsa_raw_to_der(&rs[..63]).is_err());
    }

    #[test]
    fn encapsulated_content_round_trips() {
        // Building block for a fake timestamp authority.
        let s = p256_signer();
        let content = b"tst-info-bytes";
        let digest: [u8; 32] = Sha256::digest(content).into();
        let attrs = attrs_with_type(crate::asn1::ID_CT_TST_INFO, &digest, &s.cert).unwrap();
        let sig = (s.sign)(&attrs.digest);
        let cms = build_signed_data(
            crate::asn1::ID_CT_TST_INFO,
            Some(content),
            &attrs,
            &sig,
            &s.cert,
            s.alg,
            None,
        )
        .unwrap();
        assert_eq!(verify_encapsulated(&cms).unwrap().2, content);
    }

    #[test]
    #[ignore = "needs openssl on PATH"]
    fn openssl_accepts_detached_cms() {
        for s in [rsa_signer(), p256_signer()] {
            let dir = tempfile::tempdir().unwrap();
            let content = dir.path().join("content.bin");
            std::fs::write(&content, b"hello pades").unwrap();
            let digest: [u8; 32] = Sha256::digest(b"hello pades").into();
            std::fs::write(dir.path().join("sig.der"), build(&s, &digest)).unwrap();
            let out = std::process::Command::new("openssl")
                .args(["cms", "-verify", "-binary", "-noverify", "-inform", "DER"])
                .arg("-in")
                .arg(dir.path().join("sig.der"))
                .arg("-content")
                .arg(&content)
                .args(["-out", "/dev/null"])
                .output()
                .expect("openssl on PATH");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }
    }
}
