//! `POST /v1/sign/xml`: format-aware signing of e-invoices, with a software
//! RSA key standing in for the token. Test data is shared with
//! `ovnp-xmldsig` and is all invented.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt;
use ovnp_core::{
    CertId, CertInfo, DetailLabel, DigestAlg, KeyKind, Outcome, OvnpError, PinState, SignResult,
    TokenInfo,
};
use ovnp_gateway::{
    ApprovalDecision, ApprovalRequest, GatewayEvent, GatewayState, SessionPolicy, SystemClock,
    TokenBackend, router,
};
use ovnp_store::{RememberPin, RequestLog, SiteKind, Sites};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tower::ServiceExt;
use zeroize::Zeroizing;

const ALLOWED: &str = "https://hoadon.example.vn";
const SERIAL: &str = "TOK1";
const HOST: &str = "127.0.0.1:52080";
const HANG: Duration = Duration::from_secs(5);
const INVOICE: &str = include_str!("../../xmldsig/tests/data/einvoice.xml");
const CERT_DER: &[u8] = include_bytes!("../../xmldsig/tests/data/test-rsa.cert.der");
const KEY_DER: &[u8] = include_bytes!("../../xmldsig/tests/data/test-rsa.key.der");

/// Signs with the test RSA key, or returns a signature by some other key
/// when `wrong_key` is set (a token whose key does not match its cert).
struct SoftToken {
    wrong_key: bool,
    signs: AtomicUsize,
}

impl TokenBackend for SoftToken {
    fn tokens(&self) -> Vec<TokenInfo> {
        vec![TokenInfo {
            slot_id: 0,
            label: "Test".into(),
            manufacturer: "Test".into(),
            model: "Soft".into(),
            serial: SERIAL.into(),
            module: "/x/lib.so".into(),
            pin_state: PinState::Ok,
            certs: vec![cert()],
            write_protected: false,
            castle: false,
        }]
    }

    fn sign(
        &self,
        _cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError> {
        use rsa::pkcs8::DecodePrivateKey;
        use rsa::signature::SignatureEncoding;
        use rsa::signature::hazmat::PrehashSigner;
        assert_eq!(alg, DigestAlg::Sha256);
        if pin != "123456" {
            return Err(OvnpError::PinIncorrect);
        }
        self.signs.fetch_add(1, Ordering::SeqCst);
        let key = rsa::pkcs1v15::SigningKey::<rsa::sha2::Sha256>::from_pkcs8_der(KEY_DER).unwrap();
        let mut signature = key.sign_prehash(digest).unwrap().to_vec();
        if self.wrong_key {
            signature[5] ^= 1;
        }
        Ok(SignResult {
            signature,
            certificate_der: CERT_DER.to_vec(),
            public_key_spki: Vec::new(),
        })
    }
}

fn cert_id() -> CertId {
    CertId::new(SERIAL, &[0x01])
}

fn cert() -> CertInfo {
    CertInfo {
        id: cert_id(),
        subject_cn: "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
        organization: None,
        tax_code: Some("0101234567".into()),
        personal_id: None,
        issuer_cn: "Test".into(),
        serial_hex: "01".into(),
        not_before: time::OffsetDateTime::UNIX_EPOCH,
        not_after: time::OffsetDateTime::UNIX_EPOCH,
        key: KeyKind::Rsa { bits: 2048 },
        sha256_fingerprint_hex: String::new(),
        der: CERT_DER.to_vec(),
    }
}

struct Harness {
    app: Router,
    state: GatewayState,
    events: mpsc::Receiver<GatewayEvent>,
    backend: Arc<SoftToken>,
    _dir: tempfile::TempDir,
}

fn harness(wrong_key: bool) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut sites = Sites::default();
    sites.allow(ALLOWED, SiteKind::Website).unwrap();
    let (tx, rx) = mpsc::channel(64);
    let backend = Arc::new(SoftToken {
        wrong_key,
        signs: AtomicUsize::new(0),
    });
    let state = GatewayState {
        timestamper: Arc::new(ovnp_gateway::UnavailableTimestamper),
        local_offset: time::UtcOffset::UTC,
        backend: backend.clone(),
        sites: Arc::new(RwLock::new(sites)),
        ask_unknown: Arc::new(AtomicBool::new(true)),
        remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
        policy: Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock)))),
        events: tx,
        log: Arc::new(Mutex::new(
            RequestLog::open(&dir.path().join("requests.jsonl")).unwrap(),
        )),
    };
    Harness {
        app: router(state.clone()),
        state,
        events: rx,
        backend,
        _dir: dir,
    }
}

impl Harness {
    async fn next_approval(&mut self) -> ApprovalRequest {
        loop {
            match timeout(HANG, self.events.recv())
                .await
                .expect("approval timed out")
            {
                Some(GatewayEvent::Approval(a)) => return a,
                Some(GatewayEvent::Logged(_)) => continue,
                other => panic!("unexpected event {other:?}"),
            }
        }
    }

    fn outcomes(&self) -> Vec<(Option<String>, Outcome)> {
        let mut v = self.state.log.lock().unwrap().recent(100);
        v.reverse();
        v.into_iter().map(|e| (e.document, e.outcome)).collect()
    }
}

fn body(profile: &str, xml: &str) -> Value {
    json!({ "certId": cert_id().0, "profile": profile, "xml": B64.encode(xml) })
}

fn req(body: &Value) -> Request<Body> {
    Request::post("/v1/sign/xml")
        .header("host", HOST)
        .header("origin", ALLOWED)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

async fn call(app: Router, req: Request<Body>) -> (StatusCode, Value) {
    let resp = timeout(HANG, app.oneshot(req)).await.unwrap().unwrap();
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn approve() -> ApprovalDecision {
    ApprovalDecision::Approve {
        pin: Zeroizing::new("123456".into()),
        remember: false,
        silent_10min: false,
    }
}

const NAME: &str = "Hóa đơn giá trị gia tăng 1C26TAA #185";

#[tokio::test]
async fn shows_the_invoice_and_returns_it_signed() {
    let mut h = harness(false);
    let app = h.app.clone();
    let pending = tokio::spawn(call(app, req(&body("vn-einvoice", INVOICE))));
    let a = h.next_approval().await;
    let doc = &a.request.document;
    assert_eq!(doc.name, NAME);
    assert_eq!(doc.kind, "xml");
    assert_eq!(doc.summary, None);
    let details = doc.details.as_ref().expect("details read by OVNP");
    let buyer = details
        .rows
        .iter()
        .find(|r| r.label == DetailLabel::Buyer)
        .unwrap();
    assert_eq!(buyer.value, "CÔNG TY CP XYZ");
    a.reply.send(approve()).ok().unwrap();

    let (status, resp) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{resp}");
    let signed = String::from_utf8(B64.decode(resp["xml"].as_str().unwrap()).unwrap()).unwrap();
    assert!(signed.contains(
        "<DSCKS>\n    <NBan><Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\" Id=\"seller\">"
    ));
    assert_eq!(
        B64.decode(resp["certificate"].as_str().unwrap()).unwrap(),
        CERT_DER
    );
    assert_eq!(h.outcomes(), [(Some(NAME.to_owned()), Outcome::Signed)]);
}

#[tokio::test]
async fn refuses_bad_requests_before_asking() {
    let mut h = harness(false);
    let cases = [
        (
            json!({ "certId": cert_id().0, "profile": "vn-einvoice" }),
            "bad_request",
        ),
        (
            json!({ "certId": cert_id().0, "profile": "vn-einvoice", "xml": "%%%" }),
            "bad_request",
        ),
        (body("vn-tax-return", INVOICE), "unknown_profile"),
        (body("vn-einvoice", "<TDiep/>"), "bad_document"),
        // Deep enough to overflow a blocking thread's stack if it were
        // canonicalized, which would abort the whole app.
        (
            body(
                "vn-einvoice",
                &INVOICE.replace(
                    "<PBan>",
                    &format!("{}{}<PBan>", "<a>".repeat(50_000), "</a>".repeat(50_000)),
                ),
            ),
            "bad_document",
        ),
        (
            json!({ "certId": cert_id().0, "profile": "vn-einvoice", "xml": B64.encode([0xff, 0xfe]) }),
            "bad_document",
        ),
    ];
    for (b, code) in cases {
        let (status, resp) = call(h.app.clone(), req(&b)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(resp["error"], code, "{b}");
    }
    let mut unknown = body("vn-einvoice", INVOICE);
    unknown["certId"] = json!("TOK1:ff");
    let (status, resp) = call(h.app.clone(), req(&unknown)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(resp["error"], "no_such_certificate");

    assert!(h.events.try_recv().is_err(), "the user is never asked");
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_signature_that_does_not_verify_is_not_returned() {
    let mut h = harness(true);
    let app = h.app.clone();
    let pending = tokio::spawn(call(app, req(&body("vn-einvoice", INVOICE))));
    h.next_approval().await.reply.send(approve()).ok().unwrap();
    let (status, resp) = pending.await.unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(resp["error"], "internal");
    assert!(resp.get("xml").is_none());
    let outcomes = h.outcomes();
    assert!(
        matches!(outcomes.last(), Some((_, Outcome::Error(e))) if e.contains("verify")),
        "{outcomes:?}"
    );
}

#[tokio::test]
async fn large_invoices_fit() {
    let line = INVOICE
        .split("<HHDVu>")
        .nth(1)
        .unwrap()
        .split("</HHDVu>")
        .next()
        .unwrap();
    let many = format!("<HHDVu>{line}</HHDVu>").repeat(800);
    let xml = INVOICE.replacen("<DSHHDVu>", &format!("<DSHHDVu>{many}"), 1);
    assert!(xml.len() > 200 * 1024, "{}", xml.len());
    let mut h = harness(false);
    let app = h.app.clone();
    let pending = tokio::spawn(call(app, req(&body("vn-einvoice", &xml))));
    h.next_approval().await.reply.send(approve()).ok().unwrap();
    let (status, resp) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{resp}");
}

#[tokio::test]
async fn body_over_4_mib_is_refused() {
    let h = harness(false);
    let huge = "x".repeat(4 * 1024 * 1024);
    let (status, _) = call(h.app.clone(), req(&body("vn-einvoice", &huge))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn preflight_is_answered() {
    let h = harness(false);
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::options("/v1/sign/xml")
                .header("host", HOST)
                .header("origin", ALLOWED)
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "content-type")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    assert_eq!(
        resp.headers()["access-control-allow-origin"]
            .to_str()
            .unwrap(),
        ALLOWED
    );
}
