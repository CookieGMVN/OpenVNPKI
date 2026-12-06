//! End to end: real PKCS#11 worker on SoftHSM, real gateway on a loopback
//! port, an auto-approver in place of the dialog, and plain HTTP calls.
//! Run with `source <(scripts/softhsm-fixture.sh) && cargo test -p ovnp --test e2e_softhsm`.
//! Skips (and passes) when `SOFTHSM2_MODULE` is unset.

use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ovnp_core::Outcome;
use ovnp_gateway::{ApprovalDecision, GatewayEvent, GatewayState, SessionPolicy, SystemClock, serve};
use ovnp_pkcs11::{ModuleInfo, ModuleSource, spawn_worker};
use ovnp_store::{RememberPin, RequestLog, SiteKind, Sites};
use rsa::pkcs8::DecodePublicKey;
use rsa::signature::Verifier;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

const ORIGIN: &str = "http://localhost:8000";
const PIN: &str = "123456";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn e2e_signs_with_softhsm_after_approval() {
    let Ok(module) = std::env::var("SOFTHSM2_MODULE") else {
        eprintln!("skipped: SOFTHSM2_MODULE unset (source <(scripts/softhsm-fixture.sh))");
        return;
    };
    tokio::time::timeout(Duration::from_secs(60), run(module))
        .await
        .expect("e2e test timed out (stuck worker or dialog?)");
}

async fn run(module: String) {
    let worker = spawn_worker(
        vec![ModuleInfo {
            path: PathBuf::from(module),
            source: ModuleSource::Custom,
        }],
        Duration::from_millis(200),
    );
    // The worker discovers tokens in the background; wait for both certs.
    while worker.tokens().iter().map(|t| t.certs.len()).sum::<usize>() < 2 {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    let dir = tempfile::tempdir().unwrap();
    let mut sites = Sites::default();
    sites.allow(ORIGIN, SiteKind::Website).unwrap();
    let (tx, mut rx) = mpsc::channel(16);
    let log = Arc::new(Mutex::new(
        RequestLog::open(&dir.path().join("requests.jsonl")).unwrap(),
    ));
    let state = GatewayState {
        backend: Arc::new(worker),
        sites: Arc::new(RwLock::new(sites)),
        ask_unknown: Arc::new(AtomicBool::new(true)),
        remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
        policy: Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock)))),
        events: tx,
        log: log.clone(),
    };
    // Port 52080 may be busy on a dev machine; serve takes the next free one.
    let (addr, _server) = serve(state, 52080).await.unwrap();

    // The dialog stand-in. It answers Approval only; anything else is a bug
    // in the flow, so it panics (the join below turns that into a failure).
    let approver = tokio::spawn(async move {
        while let Some(ev) = rx.recv().await {
            match ev {
                GatewayEvent::Approval(a) => {
                    let _ = a.reply.send(ApprovalDecision::Approve {
                        pin: Zeroizing::new(PIN.to_string()),
                        remember: false,
                        silent_10min: false,
                    });
                }
                GatewayEvent::Logged(_) => {}
                other => panic!("unexpected gateway event: {other:?}"),
            }
        }
    });

    let base = format!("http://{addr}");
    let http = reqwest::Client::new();
    let certs: Vec<Value> = http
        .get(format!("{base}/v1/certificates"))
        .header("Origin", ORIGIN)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(certs.len(), 2, "{certs:?}");
    let by_key = |k: &str| {
        certs
            .iter()
            .find(|c| c["key"].as_str().unwrap().starts_with(k))
            .unwrap_or_else(|| panic!("no {k} cert in {certs:?}"))
    };

    for key in ["RSA", "EC"] {
        let cert = by_key(key);
        let digest = Sha256::digest(b"OVNP e2e");
        let res = http
            .post(format!("{base}/v1/sign"))
            .header("Origin", ORIGIN)
            .json(&json!({
                "certId": cert["id"],
                "digestAlg": "SHA-256",
                "digest": B64.encode(digest),
                "document": { "name": "e2e.txt", "kind": "text", "summary": "OVNP e2e" },
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), 200, "{key}");
        let body: Value = res.json().await.unwrap();
        let sig = B64.decode(body["signature"].as_str().unwrap()).unwrap();
        let spki = B64.decode(body["publicKey"].as_str().unwrap()).unwrap();
        assert_eq!(
            B64.decode(body["certificate"].as_str().unwrap()).unwrap(),
            B64.decode(cert["certificate"].as_str().unwrap()).unwrap()
        );
        if key == "RSA" {
            let pk = rsa::PublicKey::from_public_key_der(&spki).unwrap();
            let vk = rsa::pkcs1v15::VerifyingKey::<Sha256>::new(pk);
            let sig = rsa::pkcs1v15::Signature::try_from(sig.as_slice()).unwrap();
            // The token signed a prehashed digest, so `verify` over the same
            // message bytes must hold.
            vk.verify(b"OVNP e2e", &sig).expect("RSA signature verifies");
        } else {
            use p256::ecdsa::{Signature, VerifyingKey};
            assert_eq!(sig.len(), 64, "raw r||s");
            let vk = VerifyingKey::from_public_key_der(&spki).unwrap();
            let sig = Signature::from_slice(&sig).unwrap();
            vk.verify(b"OVNP e2e", &sig).expect("EC signature verifies");
        }
    }

    let last = log.lock().unwrap().recent(1);
    assert_eq!(last.last().unwrap().outcome, Outcome::Signed);
    assert!(!approver.is_finished(), "approver died: unexpected event");
    approver.abort();
}
