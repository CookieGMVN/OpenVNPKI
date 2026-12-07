//! A token whose user PIN was never initialized (`CKF_USER_PIN_INITIALIZED`
//! clear) must be refused before any login, so OVNP never sends a PIN to a
//! token that has nothing to check it against (for example the read-only
//! Feitian Castle emulator).
//!
//! Runs against SoftHSM when `SOFTHSM2_MODULE` is set (see
//! `scripts/softhsm-fixture.sh`). It uses its own SoftHSM token directory
//! under Cargo's target tmp dir, in its own process, so it does not disturb
//! the shared fixture token used by `softhsm.rs`.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::object::{Attribute, CertificateType, ObjectClass};
use cryptoki::types::AuthPin;
use ovnp_core::{DigestAlg, OvnpError, TokenInfo};
use ovnp_pkcs11::{ModuleInfo, ModuleSource, spawn_worker};
use sha2::{Digest, Sha256};

const LABEL: &str = "OVNP No User PIN";

/// A fresh, empty SoftHSM token directory under Cargo's target tmp dir.
/// It is removed when the returned guard drops, even on a failed assert.
fn private_softhsm_conf() -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new()
        .prefix("no-user-pin-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let tokens = dir.path().join("tokens");
    std::fs::create_dir_all(&tokens).unwrap();
    let conf = dir.path().join("softhsm2.conf");
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            tokens.display()
        ),
    )
    .unwrap();
    (dir, conf)
}

fn subject_der(cert_der: &[u8]) -> Vec<u8> {
    use x509_parser::prelude::{FromDer, X509Certificate};
    let (_, cert) = X509Certificate::from_der(cert_der).unwrap();
    cert.tbs_certificate.subject.as_raw().to_vec()
}

/// Initializes a token with an SO PIN only (no `C_InitPIN`), and stores one
/// public certificate on it.
fn token_without_user_pin(ctx: &Pkcs11) {
    let free = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| !ctx.get_token_info(*s).unwrap().token_initialized())
        .expect("SoftHSM offers a free slot");
    ctx.init_token(free, &AuthPin::from("12345678"), LABEL)
        .unwrap();
    let slot = ctx
        .get_slots_with_token()
        .unwrap()
        .into_iter()
        .find(|s| ctx.get_token_info(*s).unwrap().label().trim() == LABEL)
        .unwrap();
    assert!(!ctx.get_token_info(slot).unwrap().user_pin_initialized());

    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["no-user-pin.test".into()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    // A R/W public session (no login) may create public token objects.
    let session = ctx.open_rw_session(slot).unwrap();
    session
        .create_object(&[
            Attribute::Class(ObjectClass::CERTIFICATE),
            Attribute::CertificateType(CertificateType::X_509),
            Attribute::Token(true),
            Attribute::Private(false),
            Attribute::Subject(subject_der(cert.der())),
            Attribute::Id(vec![0x42]),
            Attribute::Value(cert.der().to_vec()),
        ])
        .unwrap();
}

#[test]
fn sign_is_refused_before_login_when_token_has_no_user_pin() {
    let Ok(module) = std::env::var("SOFTHSM2_MODULE") else {
        eprintln!("skipped: SOFTHSM2_MODULE unset");
        return;
    };
    let (_dir, conf) = private_softhsm_conf();
    // SAFETY: this is the only test in this binary, and no other thread
    // exists yet that could read the environment concurrently.
    unsafe { std::env::set_var("SOFTHSM2_CONF", &conf) };

    // Set the token up through our own context. It is never dropped:
    // dropping it would C_Finalize the library under the worker.
    let setup = std::mem::ManuallyDrop::new(Pkcs11::new(&module).unwrap());
    setup
        .initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK))
        .unwrap();
    token_without_user_pin(&setup);

    let h = spawn_worker(
        vec![ModuleInfo {
            path: PathBuf::from(&module),
            source: ModuleSource::Custom,
        }],
        Duration::from_millis(200),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    let token: TokenInfo = loop {
        if let Some(t) = h
            .tokens()
            .into_iter()
            .find(|t| t.label == LABEL && !t.certs.is_empty())
        {
            break t;
        }
        assert!(Instant::now() < deadline, "token never listed");
        std::thread::sleep(Duration::from_millis(100));
    };

    let digest = Sha256::digest(b"hello").to_vec();
    let r = h.sign(&token.certs[0].id, DigestAlg::Sha256, &digest, "123456");
    // Without the guard, C_Login runs and SoftHSM answers
    // CKR_USER_PIN_NOT_INITIALIZED, which surfaces as OvnpError::Pkcs11.
    assert!(matches!(r, Err(OvnpError::Unsupported(_))), "{r:?}");

    drop(h);
}
