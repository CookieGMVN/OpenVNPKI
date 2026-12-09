//! The local HTTPS certificate: generating it, keeping it on disk, and
//! building the TLS config the gateway serves with.
//!
//! The certificate is self-signed and not a CA. The user trusts that one
//! certificate for SSL in the macOS keychain, so it is its own trust anchor.

use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{
    CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose, SanType,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use sha1::{Digest, Sha1};
use time::OffsetDateTime;
use zeroize::Zeroizing;

pub const CERT_FILE: &str = "https-cert.pem";
pub const KEY_FILE: &str = "https-key.pem";
pub const PENDING_CERT_FILE: &str = "https-cert.new.pem";
pub const PENDING_KEY_FILE: &str = "https-key.new.pem";
pub const COMMON_NAME: &str = "OpenVNPKI local connection";
/// Under Apple's 825 day limit for server certificates.
pub const VALID_DAYS: i64 = 820;

/// A certificate and its private key, both PEM.
pub struct LocalCert {
    pub cert_pem: String,
    pub key_pem: Zeroizing<String>,
}

/// What the app shows and checks about a certificate.
pub struct CertInfo {
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    /// SHA-1 of the DER, upper-case hex, as `security -Z` prints it.
    pub sha1_hex: String,
}

#[derive(Debug, thiserror::Error)]
pub enum HttpsError {
    #[error("file error: {0}")]
    Io(#[from] std::io::Error),
    #[error("store error: {0}")]
    Store(#[from] ovnp_store::StoreError),
    #[error("bad certificate: {0}")]
    BadCert(String),
}

fn bad(e: impl std::fmt::Display) -> HttpsError {
    HttpsError::BadCert(e.to_string())
}

/// Makes a new self-signed certificate and key, valid from one day before
/// `now` for [`VALID_DAYS`] days.
pub fn generate(now: OffsetDateTime) -> Result<LocalCert, HttpsError> {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(bad)?;
    let mut params = CertificateParams::default();
    params.is_ca = IsCa::ExplicitNoCa;
    params.subject_alt_names = vec![
        SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        SanType::DnsName("localhost".try_into().map_err(bad)?),
    ];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, COMMON_NAME);
    params.distinguished_name = dn;
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    params.not_before = now - time::Duration::days(1);
    params.not_after = params.not_before + time::Duration::days(VALID_DAYS);
    let cert = params.self_signed(&key).map_err(bad)?;
    Ok(LocalCert {
        cert_pem: cert.pem(),
        key_pem: Zeroizing::new(key.serialize_pem()),
    })
}

/// Reads the validity dates and fingerprint out of a PEM certificate.
pub fn cert_info(cert_pem: &str) -> Result<CertInfo, HttpsError> {
    let (_, pem) = x509_parser::pem::parse_x509_pem(cert_pem.as_bytes()).map_err(bad)?;
    let x = pem.parse_x509().map_err(bad)?;
    let digest = Sha1::digest(&pem.contents);
    let sha1_hex = digest.iter().map(|b| format!("{b:02X}")).collect();
    Ok(CertInfo {
        not_before: x.validity().not_before.to_datetime(),
        not_after: x.validity().not_after.to_datetime(),
        sha1_hex,
    })
}

/// Writes the certificate and key as pending files, leaving the current pair
/// alone. Returns the pending certificate path, for the keychain.
pub fn save_pending(dir: &Path, cert: &LocalCert) -> Result<PathBuf, HttpsError> {
    let cert_path = dir.join(PENDING_CERT_FILE);
    ovnp_store::write_private(&dir.join(PENDING_KEY_FILE), cert.key_pem.as_bytes())?;
    ovnp_store::write_private(&cert_path, cert.cert_pem.as_bytes())?;
    Ok(cert_path)
}

/// Moves the pending pair over the current one, key first. Works with or
/// without a current pair. If the second rename fails, the current key is
/// removed so `load` reports nothing instead of a mismatched pair.
pub fn promote_pending(dir: &Path) -> Result<(), HttpsError> {
    let (pk, pc) = (dir.join(PENDING_KEY_FILE), dir.join(PENDING_CERT_FILE));
    let (k, c) = (dir.join(KEY_FILE), dir.join(CERT_FILE));
    if !pk.is_file() || !pc.is_file() {
        return Err(
            std::io::Error::new(std::io::ErrorKind::NotFound, "no pending certificate").into(),
        );
    }
    std::fs::rename(&pk, &k)?;
    if let Err(e) = std::fs::rename(&pc, &c) {
        let _ = std::fs::remove_file(&k);
        let _ = std::fs::remove_file(&c);
        return Err(e.into());
    }
    Ok(())
}

fn remove_if_there(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Removes the pending files. Missing files are fine.
pub fn delete_pending(dir: &Path) -> std::io::Result<()> {
    remove_if_there(&dir.join(PENDING_CERT_FILE))?;
    remove_if_there(&dir.join(PENDING_KEY_FILE))
}

/// Removes the current pair. Missing files are fine.
pub fn delete(dir: &Path) -> std::io::Result<()> {
    remove_if_there(&dir.join(KEY_FILE))?;
    remove_if_there(&dir.join(CERT_FILE))
}

/// Reads the current pair. `None` unless both files exist.
pub fn load(dir: &Path) -> Result<Option<LocalCert>, HttpsError> {
    let read = |name: &str| match std::fs::read_to_string(dir.join(name)) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(HttpsError::from(e)),
    };
    let (Some(cert_pem), Some(key_pem)) = (read(CERT_FILE)?, read(KEY_FILE)?) else {
        return Ok(None);
    };
    Ok(Some(LocalCert {
        cert_pem,
        key_pem: Zeroizing::new(key_pem),
    }))
}

/// TLS 1.2 and 1.3, no client certificates, HTTP/1.1 only.
pub fn server_config(cert: &LocalCert) -> Result<Arc<rustls::ServerConfig>, HttpsError> {
    let chain = CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(bad)?;
    if chain.is_empty() {
        return Err(bad("no certificate in PEM"));
    }
    let key = PrivateKeyDer::from_pem_slice(cert.key_pem.as_bytes()).map_err(bad)?;
    // The ring provider has no post-quantum groups, which is fine on loopback.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .map_err(bad)?
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .map_err(bad)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(cfg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn now() -> OffsetDateTime {
        datetime!(2026-12-09 12:00 UTC)
    }

    fn promoted(dir: &Path) -> LocalCert {
        let c = generate(now()).unwrap();
        save_pending(dir, &c).unwrap();
        promote_pending(dir).unwrap();
        c
    }

    #[test]
    fn generated_certificate_has_the_spec_fields() {
        use x509_parser::extensions::GeneralName;
        let c = generate(now()).unwrap();
        let (_, pem) = x509_parser::pem::parse_x509_pem(c.cert_pem.as_bytes()).unwrap();
        let x = pem.parse_x509().unwrap();
        assert_eq!(
            x.subject()
                .iter_common_name()
                .next()
                .unwrap()
                .as_str()
                .unwrap(),
            COMMON_NAME
        );
        assert_eq!(x.issuer(), x.subject());
        assert!(!x.basic_constraints().unwrap().unwrap().value.ca);

        let san = x.subject_alternative_name().unwrap().unwrap().value;
        assert_eq!(san.general_names.len(), 2);
        assert!(
            san.general_names
                .iter()
                .any(|g| matches!(g, GeneralName::IPAddress(b) if *b == [127, 0, 0, 1]))
        );
        assert!(
            san.general_names
                .iter()
                .any(|g| matches!(g, GeneralName::DNSName("localhost")))
        );

        let eku = x.extended_key_usage().unwrap().unwrap().value;
        assert!(eku.server_auth);
        assert!(!eku.client_auth && !eku.code_signing && !eku.email_protection && !eku.any);
        assert!(eku.other.is_empty());
        let ku = x.key_usage().unwrap().unwrap().value;
        assert!(ku.digital_signature());
        assert_eq!(ku.flags.count_ones(), 1);

        let spki = x.public_key();
        assert_eq!(spki.algorithm.algorithm.to_id_string(), "1.2.840.10045.2.1");
        let curve = spki.algorithm.parameters.as_ref().unwrap();
        assert_eq!(
            curve.as_oid().unwrap().to_id_string(),
            "1.2.840.10045.3.1.7"
        );
        assert_eq!(
            x.signature_algorithm.algorithm.to_id_string(),
            "1.2.840.10045.4.3.2"
        );

        let nb = x.validity().not_before.to_datetime();
        let na = x.validity().not_after.to_datetime();
        assert_eq!(nb, now() - time::Duration::days(1));
        assert_eq!(na - nb, time::Duration::days(VALID_DAYS));
        assert!(na - nb <= time::Duration::days(825));
    }

    #[test]
    fn cert_info_reads_validity_and_sha1() {
        let c = generate(now()).unwrap();
        let info = cert_info(&c.cert_pem).unwrap();
        let expect = now() - time::Duration::days(1) + time::Duration::days(VALID_DAYS);
        assert_eq!(info.not_after, expect);
        assert_eq!(info.not_before, now() - time::Duration::days(1));
        assert_eq!(info.sha1_hex.len(), 40);
        assert!(
            info.sha1_hex
                .chars()
                .all(|ch| ch.is_ascii_digit() || ('A'..='F').contains(&ch))
        );
        assert!(cert_info("garbage").is_err());
    }

    #[test]
    fn pending_then_promote_replaces_current() {
        let d = tempfile::tempdir().unwrap();
        let old = promoted(d.path());
        let new = generate(now()).unwrap();
        let p = save_pending(d.path(), &new).unwrap();
        assert_eq!(p, d.path().join(PENDING_CERT_FILE));
        assert_eq!(load(d.path()).unwrap().unwrap().cert_pem, old.cert_pem);
        promote_pending(d.path()).unwrap();
        let got = load(d.path()).unwrap().unwrap();
        assert_eq!(got.cert_pem, new.cert_pem);
        assert_eq!(*got.key_pem, *new.key_pem);
        assert_ne!(got.cert_pem, old.cert_pem);
        assert!(!d.path().join(PENDING_CERT_FILE).exists());
        assert!(!d.path().join(PENDING_KEY_FILE).exists());
    }

    #[test]
    fn promote_without_pending_fails_and_keeps_current() {
        let d = tempfile::tempdir().unwrap();
        let old = promoted(d.path());
        assert!(promote_pending(d.path()).is_err());
        assert_eq!(load(d.path()).unwrap().unwrap().cert_pem, old.cert_pem);
    }

    #[test]
    fn delete_pending_leaves_current_alone() {
        let d = tempfile::tempdir().unwrap();
        let old = promoted(d.path());
        save_pending(d.path(), &generate(now()).unwrap()).unwrap();
        delete_pending(d.path()).unwrap();
        delete_pending(d.path()).unwrap();
        assert!(!d.path().join(PENDING_CERT_FILE).exists());
        assert!(!d.path().join(PENDING_KEY_FILE).exists());
        assert_eq!(load(d.path()).unwrap().unwrap().cert_pem, old.cert_pem);
        delete(d.path()).unwrap();
        delete(d.path()).unwrap();
        assert!(load(d.path()).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn key_file_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        promoted(d.path());
        for f in [KEY_FILE, CERT_FILE] {
            let m = std::fs::metadata(d.path().join(f))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(m & 0o077, 0, "{f} mode {m:o}");
        }
    }

    #[test]
    fn load_with_one_file_missing_is_none() {
        let d = tempfile::tempdir().unwrap();
        assert!(load(d.path()).unwrap().is_none());
        promoted(d.path());
        std::fs::remove_file(d.path().join(KEY_FILE)).unwrap();
        assert!(load(d.path()).unwrap().is_none());
    }

    #[test]
    fn load_rejects_garbage() {
        let d = tempfile::tempdir().unwrap();
        std::fs::write(d.path().join(CERT_FILE), "not a pem").unwrap();
        std::fs::write(d.path().join(KEY_FILE), "not a pem").unwrap();
        let res = load(d.path()).and_then(|c| server_config(&c.unwrap()));
        assert!(res.is_err());
    }

    #[test]
    fn server_config_offers_http11_only() {
        let c = generate(now()).unwrap();
        let cfg = server_config(&c).unwrap();
        assert_eq!(cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
    }
}
