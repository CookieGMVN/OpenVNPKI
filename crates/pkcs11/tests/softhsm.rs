//! Integration tests against SoftHSM. Run with
//! `source <(scripts/softhsm-fixture.sh) && cargo test -p ovnp-pkcs11`.
//! PKCS#11 `C_Initialize` is per process, so all tests share one worker.

use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::Duration;

use ovnp_core::{CertId, CertInfo, DigestAlg, OvnpError, TokenInfo};
use ovnp_pkcs11::{ModuleInfo, ModuleSource, TokenHandle, spawn_worker};
use sha2::{Digest, Sha256};

const PIN: &str = "123456";
const POLL: Duration = Duration::from_millis(200);

/// Serializes the tests that enter a wrong PIN, since they change the shared
/// token's retry flags.
static WRONG_PIN: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn handle() -> Option<&'static TokenHandle> {
    static H: OnceLock<Option<TokenHandle>> = OnceLock::new();
    H.get_or_init(|| {
        let Ok(path) = std::env::var("SOFTHSM2_MODULE") else {
            eprintln!("skipped: SOFTHSM2_MODULE unset");
            return None;
        };
        let m = ModuleInfo {
            path: PathBuf::from(path),
            source: ModuleSource::Custom,
        };
        Some(spawn_worker(vec![m], POLL))
    })
    .as_ref()
}

fn cert_where(h: &TokenHandle, f: impl Fn(&CertInfo) -> bool) -> CertInfo {
    let tokens: Vec<TokenInfo> = h.tokens();
    tokens
        .iter()
        .flat_map(|t| t.certs.iter())
        .find(|c| f(c))
        .expect("cert present")
        .clone()
}

fn rsa_cert(h: &TokenHandle) -> CertInfo {
    cert_where(h, |c| c.tax_code.as_deref() == Some("0101234567"))
}

fn ec_cert(h: &TokenHandle) -> CertInfo {
    cert_where(h, |c| c.personal_id.as_deref() == Some("001090000789"))
}

fn digest() -> Vec<u8> {
    Sha256::digest(b"hello").to_vec()
}

#[test]
fn lists_both_certs() {
    let Some(h) = handle() else { return };
    let tokens = h.tokens();
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].label, "OVNP Test");
    assert_eq!(tokens[0].certs.len(), 2);
    rsa_cert(h);
    ec_cert(h);
}

#[test]
fn rsa_signature_verifies() {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::hazmat::PrehashVerifier;
    let Some(h) = handle() else { return };
    let c = rsa_cert(h);
    let d = digest();
    let r = h.sign(&c.id, DigestAlg::Sha256, &d, PIN).unwrap();
    assert_eq!(r.certificate_der, c.der);
    let pk = rsa::PublicKey::from_public_key_der(&r.public_key_spki).unwrap();
    let vk = VerifyingKey::<Sha256>::new(pk);
    let sig = Signature::try_from(r.signature.as_slice()).unwrap();
    vk.verify_prehash(&d, &sig).unwrap();
}

#[test]
fn ec_signature_verifies() {
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    let Some(h) = handle() else { return };
    let c = ec_cert(h);
    let d = digest();
    let r = h.sign(&c.id, DigestAlg::Sha256, &d, PIN).unwrap();
    assert_eq!(r.signature.len(), 64);
    let vk = VerifyingKey::from_public_key_der(&r.public_key_spki).unwrap();
    let sig = Signature::from_slice(&r.signature).unwrap();
    vk.verify_prehash(&d, &sig).unwrap();
}

#[test]
fn wrong_pin_is_reported() {
    let Some(h) = handle() else { return };
    let _serial = WRONG_PIN.lock().unwrap_or_else(|e| e.into_inner());
    let c = rsa_cert(h);
    let r = h.sign(&c.id, DigestAlg::Sha256, &digest(), "000000");
    assert!(matches!(r, Err(OvnpError::PinIncorrect)), "{r:?}");
}

#[test]
fn rejects_wrong_digest_length() {
    let Some(h) = handle() else { return };
    let c = rsa_cert(h);
    let r = h.sign(&c.id, DigestAlg::Sha256, &[0u8; 31], PIN);
    assert!(matches!(r, Err(OvnpError::Unsupported(_))), "{r:?}");
}

#[test]
fn unknown_cert_is_reported() {
    let Some(h) = handle() else { return };
    let serial = h.tokens()[0].serial.clone();
    let r = h.export_cert(&CertId::new(&serial, &[0xff]));
    assert!(matches!(r, Err(OvnpError::NoSuchCert)), "{r:?}");
    let r = h.export_cert(&CertId("nope:ff".into()));
    assert!(matches!(r, Err(OvnpError::TokenRemoved)), "{r:?}");
}

#[test]
fn export_returns_der() {
    let Some(h) = handle() else { return };
    let c = rsa_cert(h);
    assert_eq!(h.export_cert(&c.id).unwrap(), c.der);
}

#[test]
fn wrong_pin_state_is_fresh_when_sign_returns() {
    let Some(h) = handle() else { return };
    let _serial = WRONG_PIN.lock().unwrap_or_else(|e| e.into_inner());
    let c = ec_cert(h);
    let serial = c.id.token_serial().unwrap().to_string();
    let state = |h: &TokenHandle| {
        h.tokens()
            .into_iter()
            .find(|t| t.serial == serial)
            .unwrap()
            .pin_state
    };
    // Setup: a good login clears SoftHSM's CKF_USER_PIN_COUNT_LOW; wait for
    // a periodic scan to publish that, so the check below can tell a fresh
    // snapshot from a stale one.
    h.sign(&c.id, DigestAlg::Sha256, &digest(), PIN).unwrap();
    std::thread::sleep(POLL * 3);
    assert_eq!(state(h), ovnp_core::PinState::Ok, "setup");

    let r = h.sign(&c.id, DigestAlg::Sha256, &digest(), "000001");
    assert!(matches!(r, Err(OvnpError::PinIncorrect)), "{r:?}");
    // Read immediately: the worker must have rescanned before replying.
    assert_ne!(state(h), ovnp_core::PinState::Ok);
}
