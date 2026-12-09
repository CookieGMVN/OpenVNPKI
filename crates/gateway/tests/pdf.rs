//! `POST /v1/sign/pdf`, with a software RSA key standing in for the token and
//! a fake timestamp authority. All documents are generated and invented.

use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt;
use ovnp_cms::test_tsa::{FakeTsa, Tweak};
use ovnp_core::{
    CertId, CertInfo, DetailLabel, DetailWarning, DigestAlg, DocumentKind, KeyKind, Outcome,
    OvnpError, PinState, SignResult, TokenInfo,
};
use ovnp_gateway::{
    ApprovalDecision, ApprovalRequest, GatewayEvent, GatewayState, SessionPolicy, Stamped,
    SystemClock, Timestamper, TokenBackend, TsaCall, TsaError, router,
};
use ovnp_pdfsign::testpdf;
use ovnp_store::{RememberPin, RequestLog, SiteKind, Sites};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use tokio::sync::mpsc;
use tokio::time::timeout;
use tower::ServiceExt;
use zeroize::Zeroizing;

const ALLOWED: &str = "https://hopdong.example.vn";
const SERIAL: &str = "TOK1";
const HOST: &str = "127.0.0.1:52080";
const HANG: Duration = Duration::from_secs(10);
const CERT_DER: &[u8] = include_bytes!("../../xmldsig/tests/data/test-rsa.cert.der");
const KEY_DER: &[u8] = include_bytes!("../../xmldsig/tests/data/test-rsa.key.der");

struct SoftToken {
    signs: AtomicUsize,
    cn: String,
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
            certs: vec![cert(&self.cn)],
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
        Ok(SignResult {
            signature: key.sign_prehash(digest).unwrap().to_vec(),
            certificate_der: CERT_DER.to_vec(),
            public_key_spki: Vec::new(),
        })
    }
}

fn cert_id() -> CertId {
    CertId::new(SERIAL, &[0x01])
}

fn cert(cn: &str) -> CertInfo {
    CertInfo {
        id: cert_id(),
        subject_cn: cn.into(),
        organization: Some("Công ty Thử nghiệm".into()),
        tax_code: None,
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

/// A timestamper that answers like the fake authority, or fails.
struct FakeTimestamper {
    tsa: FakeTsa,
    tweak: Tweak,
    fail: Option<TsaError>,
    host: String,
    /// The host `stamp` reports; `host` is only what the dialog is told.
    answered_by: String,
    is_default: bool,
    seen: Mutex<Vec<Option<String>>>,
}

impl FakeTimestamper {
    fn new() -> FakeTimestamper {
        FakeTimestamper {
            tsa: FakeTsa::new(),
            tweak: Tweak::None,
            fail: None,
            host: "tsa.test.example".into(),
            answered_by: "tsa.test.example".into(),
            is_default: false,
            seen: Mutex::new(Vec::new()),
        }
    }
}

impl Timestamper for FakeTimestamper {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Stamped, TsaError>> + Send>> {
        self.seen.lock().unwrap().push(req.url.clone());
        let out = match &self.fail {
            Some(e) => Err(e.clone()),
            None => Ok(Stamped {
                der: self.tsa.respond(&req.request_der, self.tweak),
                host: self.answered_by.clone(),
            }),
        };
        Box::pin(async move { out })
    }

    fn target(&self, _url: Option<&str>) -> (String, bool) {
        (self.host.clone(), self.is_default)
    }
}

struct Harness {
    app: Router,
    state: GatewayState,
    events: mpsc::Receiver<GatewayEvent>,
    backend: Arc<SoftToken>,
    tsa: Arc<FakeTimestamper>,
    _dir: tempfile::TempDir,
}

fn harness() -> Harness {
    harness_with(FakeTimestamper::new(), "Nguyễn Văn A")
}

fn harness_with(tsa: FakeTimestamper, cn: &str) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut sites = Sites::default();
    sites.allow(ALLOWED, SiteKind::Website).unwrap();
    let (tx, rx) = mpsc::channel(64);
    let backend = Arc::new(SoftToken {
        signs: AtomicUsize::new(0),
        cn: cn.into(),
    });
    let tsa = Arc::new(tsa);
    let state = GatewayState {
        timestamper: tsa.clone(),
        local_offset: time::UtcOffset::from_hms(7, 0, 0).unwrap(),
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
        tsa,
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

    /// Sends `b`, approves the dialog, returns the response.
    async fn sign(&mut self, b: Value) -> (StatusCode, Value) {
        let pending = tokio::spawn(call(self.app.clone(), req(&b)));
        let a = self.next_approval().await;
        a.reply.send(approve()).ok().unwrap();
        pending.await.unwrap()
    }
}

fn body(pdf: &[u8]) -> Value {
    json!({ "certId": cert_id().0, "pdf": B64.encode(pdf) })
}

fn req(body: &Value) -> Request<Body> {
    Request::post("/v1/sign/pdf")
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

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).rposition(|w| w == needle)
}

/// The CMS in the last `/Contents`, verified over the last `/ByteRange`.
fn verify(pdf: &[u8]) -> ovnp_cms::Verified {
    let br_at = find(pdf, b"/ByteRange [").expect("ByteRange") + b"/ByteRange [".len();
    let end = br_at + pdf[br_at..].iter().position(|&b| b == b']').unwrap();
    let nums: Vec<usize> = std::str::from_utf8(&pdf[br_at..end])
        .unwrap()
        .split_whitespace()
        .map(|n| n.parse().unwrap())
        .collect();
    let [0, a, b, c] = nums[..] else {
        panic!("{nums:?}")
    };
    assert_eq!(b + c, pdf.len());
    let mut h = Sha256::new();
    h.update(&pdf[..a]);
    h.update(&pdf[b..]);
    let digest: [u8; 32] = h.finalize().into();
    let hex = std::str::from_utf8(&pdf[a + 1..b - 1]).unwrap();
    let cms: Vec<u8> = (0..hex.len() / 2)
        .map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap())
        .collect();
    // DER length of the outer SEQUENCE; the rest is zero padding.
    let len = match cms[1] {
        n if n < 0x80 => 2 + n as usize,
        n => {
            let k = (n & 0x7f) as usize;
            2 + k
                + cms[2..2 + k]
                    .iter()
                    .fold(0usize, |acc, &x| acc << 8 | x as usize)
        }
    };
    ovnp_cms::verify_detached(&cms[..len], &digest).expect("the signature verifies")
}

fn decode_pdf(resp: &Value) -> Vec<u8> {
    B64.decode(resp["pdf"].as_str().unwrap()).unwrap()
}

#[tokio::test]
async fn signs_pdf_invisible_with_timestamp() {
    let mut h = harness();
    let (status, resp) = h.sign(body(&testpdf::simple(2))).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let out = decode_pdf(&resp);
    let v = verify(&out);
    assert!(v.tst.is_some(), "the token is embedded");
    assert_eq!(resp["timestamp"]["tsa"], "tsa.test.example");
    let time = resp["timestamp"]["time"].as_str().unwrap();
    assert!(time.ends_with('Z') && time.len() == 20, "{time}");
    assert_eq!(
        B64.decode(resp["certificate"].as_str().unwrap()).unwrap(),
        CERT_DER
    );
    assert_eq!(h.outcomes(), [(Some("PDF".to_owned()), Outcome::Signed)]);
}

#[tokio::test]
async fn signs_pdf_visible() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(1));
    b["appearance"] = json!({ "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 });
    let (status, resp) = h.sign(b).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    let out = decode_pdf(&resp);
    verify(&out);
    assert!(find(&out, b"/Subtype /Widget").is_some() || find(&out, b"/Widget").is_some());
    assert!(find(&out, b"/Rect [360").is_some(), "the widget has a rect");
}

#[tokio::test]
async fn timestamp_false_gives_null() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(1));
    b["timestamp"] = json!(false);
    let (status, resp) = h.sign(b).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert!(resp["timestamp"].is_null());
    assert!(verify(&decode_pdf(&resp)).tst.is_none());
    assert!(h.tsa.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn encrypted_is_bad_document() {
    let mut h = harness();
    let (status, resp) = call(h.app.clone(), req(&body(&testpdf::encrypted()))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp["error"], "bad_document");
    assert!(h.events.try_recv().is_err(), "the user is never asked");
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn small_box_is_bad_request() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(1));
    b["appearance"] = json!({ "page": 1, "x": 10, "y": 10, "width": 100, "height": 20 });
    let (status, resp) = call(h.app.clone(), req(&b)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp["error"], "bad_request");
    assert!(h.events.try_recv().is_err());
}

#[tokio::test]
async fn over_16_mib_is_too_large() {
    let h = harness();
    let mut pdf = testpdf::simple(1);
    pdf.resize(16 * 1024 * 1024 + 1, b' ');
    let (status, resp) = call(h.app.clone(), req(&body(&pdf))).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert_eq!(resp["error"], "too_large");
}

#[tokio::test]
async fn bad_requests_are_refused_before_asking() {
    let mut h = harness();
    let pdf = testpdf::simple(1);
    let cases = [
        json!({ "certId": cert_id().0 }),
        json!({ "certId": cert_id().0, "pdf": "%%%" }),
        json!({ "certId": cert_id().0, "pdf": B64.encode(&pdf), "timestamp": "yes" }),
    ];
    for b in cases {
        let (status, resp) = call(h.app.clone(), req(&b)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{b}");
        assert_eq!(resp["error"], "bad_request", "{b}");
    }
    let mut not_pdf = body(b"hello");
    let (status, resp) = call(h.app.clone(), req(&not_pdf)).await;
    assert_eq!(
        (status, &resp["error"]),
        (StatusCode::BAD_REQUEST, &json!("bad_document"))
    );
    not_pdf["certId"] = json!("TOK1:ff");
    let (status, resp) = call(h.app.clone(), req(&not_pdf)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(resp["error"], "no_such_certificate");
    assert!(h.events.try_recv().is_err(), "the user is never asked");
}

#[tokio::test]
async fn invalid_site_tsa_url_is_bad_request() {
    let mut h = harness();
    for url in ["ftp://tsa.example/", "not a url", "", "http://"] {
        let mut b = body(&testpdf::simple(1));
        // An unknown certificate would be 404 if the URL were checked later.
        b["certId"] = json!("TOK1:ff");
        b["timestamp"] = json!({ "url": url });
        let (status, resp) = call(h.app.clone(), req(&b)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{url:?}");
        assert_eq!(resp["error"], "bad_request", "{url:?}");
    }
    assert!(h.events.try_recv().is_err());
    assert!(h.tsa.seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn unsupported_char_is_bad_request() {
    // The signer's name has characters Be Vietnam Pro lacks.
    let mut h = harness_with(FakeTimestamper::new(), "日本語");
    let mut b = body(&testpdf::simple(1));
    b["appearance"] = json!({ "page": 1, "x": 10, "y": 10, "width": 200, "height": 70 });
    let (status, resp) = call(h.app.clone(), req(&b)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(resp["error"], "bad_request");
    assert!(h.events.try_recv().is_err());
}

#[tokio::test]
async fn dialog_rows_for_pdf() {
    let mut h = harness();
    let pdf = testpdf::titled("Hợp đồng 12");
    let mut b = body(&pdf);
    b["fileName"] = json!("hop-dong\u{7}-12.pdf");
    b["appearance"] = json!({ "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 });
    let pending = tokio::spawn(call(h.app.clone(), req(&b)));
    let a = h.next_approval().await;
    let doc = &a.request.document;
    assert_eq!(doc.name, "Hợp đồng 12");
    assert_eq!(doc.kind, "pdf");
    assert_eq!(doc.preview.as_deref(), Some(pdf.as_slice()));
    let d = doc.details.as_ref().unwrap();
    assert_eq!(d.kind, DocumentKind::Pdf);
    assert_eq!(d.size_bytes, pdf.len());
    let sha = Sha256::digest(&pdf)
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<String>();
    let rows: Vec<(DetailLabel, &str)> = d.rows.iter().map(|r| (r.label, &*r.value)).collect();
    assert_eq!(
        rows,
        [
            (DetailLabel::FileName, "hop-dong-12.pdf"),
            (DetailLabel::Title, "Hợp đồng 12"),
            (DetailLabel::Pages, "1|1.7"),
            (DetailLabel::Appearance, "1|bottom-right"),
            (DetailLabel::Timestamp, "tsa.test.example"),
            (DetailLabel::Sha256, sha.as_str()),
        ]
    );
    assert!(d.warnings.is_empty());
    a.reply.send(approve()).ok().unwrap();
    let (status, resp) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        h.outcomes(),
        [(Some("Hợp đồng 12".to_owned()), Outcome::Signed)]
    );
}

#[tokio::test]
async fn dialog_rows_without_name_title_box_or_timestamp() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(3));
    b["timestamp"] = json!(false);
    let pending = tokio::spawn(call(h.app.clone(), req(&b)));
    let a = h.next_approval().await;
    let d = a.request.document.details.clone().unwrap();
    let rows: Vec<(DetailLabel, &str)> = d.rows.iter().map(|r| (r.label, &*r.value)).collect();
    assert_eq!(rows[0], (DetailLabel::Title, "—"));
    assert_eq!(rows[1], (DetailLabel::Pages, "3|1.7"));
    assert_eq!(rows[2], (DetailLabel::Timestamp, ""));
    assert_eq!(rows[3].0, DetailLabel::Sha256);
    assert_eq!(rows.len(), 4);
    a.reply.send(approve()).ok().unwrap();
    pending.await.unwrap();
}

#[tokio::test]
async fn dialog_marks_the_default_tsa_and_the_regions() {
    let mut tsa = FakeTimestamper::new();
    tsa.is_default = true;
    tsa.host = "tsa.ca.gov.vn".into();
    let mut h = harness_with(tsa, "Nguyễn Văn A");
    // Page is 595 x 842; centres chosen inside each cell.
    let cases = [
        (0.0, 0.0, "top-left"),
        (200.0, 0.0, "top"),
        (395.0, 0.0, "top-right"),
        (0.0, 380.0, "left"),
        (200.0, 380.0, "center"),
        (395.0, 380.0, "right"),
        (0.0, 700.0, "bottom-left"),
        (200.0, 700.0, "bottom"),
    ];
    for (x, y, key) in cases {
        let mut b = body(&testpdf::simple(1));
        b["appearance"] = json!({ "page": 1, "x": x, "y": y, "width": 150, "height": 100 });
        let pending = tokio::spawn(call(h.app.clone(), req(&b)));
        let a = h.next_approval().await;
        let d = a.request.document.details.clone().unwrap();
        let ap = d
            .rows
            .iter()
            .find(|r| r.label == DetailLabel::Appearance)
            .unwrap();
        assert_eq!(ap.value, format!("1|{key}"), "{x},{y}");
        let ts = d
            .rows
            .iter()
            .find(|r| r.label == DetailLabel::TimestampDefault);
        assert_eq!(ts.unwrap().value, "tsa.ca.gov.vn");
        a.reply.send(ApprovalDecision::Deny).ok().unwrap();
        pending.await.unwrap();
    }
}

#[tokio::test]
async fn warnings_reach_the_dialog() {
    let mut h = harness();
    // Sign once, then sign the result again at the same place.
    let mut b = body(&testpdf::simple(1));
    b["appearance"] = json!({ "page": 1, "x": 360, "y": 730, "width": 200, "height": 70 });
    let (status, first) = h.sign(b.clone()).await;
    assert_eq!(status, StatusCode::OK, "{first}");
    b["pdf"] = first["pdf"].clone();
    let pending = tokio::spawn(call(h.app.clone(), req(&b)));
    let a = h.next_approval().await;
    let d = a.request.document.details.clone().unwrap();
    assert_eq!(
        d.warnings,
        [
            DetailWarning::AlreadySigned { count: 1 },
            DetailWarning::BoxOverlapsSignature
        ]
    );
    a.reply.send(ApprovalDecision::Deny).ok().unwrap();
    pending.await.unwrap();
}

#[tokio::test]
async fn tsa_bad_answers_fail_request() {
    let cases: [(Tweak, Option<TsaError>); 4] = [
        (Tweak::WrongNonce, None),
        (Tweak::WrongImprint, None),
        (Tweak::Rejected, None),
        (Tweak::None, Some(TsaError::Timeout)),
    ];
    for (tweak, fail) in cases {
        let mut tsa = FakeTimestamper::new();
        tsa.tweak = tweak;
        tsa.fail = fail.clone();
        let mut h = harness_with(tsa, "Nguyễn Văn A");
        let (status, resp) = h.sign(body(&testpdf::simple(1))).await;
        assert_eq!(status, StatusCode::BAD_GATEWAY, "{tweak:?} {fail:?}");
        assert_eq!(resp["error"], "timestamp_failed");
        assert!(resp.get("pdf").is_none());
        let outcomes = h.outcomes();
        match outcomes.last() {
            Some((_, Outcome::Error(text))) => assert!(
                !text.contains("PKCS#11") && text.contains("timestamp"),
                "{text}"
            ),
            other => panic!("{other:?}"),
        }
    }
}

#[tokio::test]
async fn site_tsa_url_passed_through() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(1));
    b["timestamp"] = json!({ "url": " https://tsa.example/ " });
    let (status, resp) = h.sign(b).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(
        *h.tsa.seen.lock().unwrap(),
        [Some("https://tsa.example/".to_string())]
    );
    // `true` leaves the choice to the timestamper.
    let (_, _) = h.sign(body(&testpdf::simple(1))).await;
    assert_eq!(h.tsa.seen.lock().unwrap()[1], None);
}

#[tokio::test]
async fn box_text_uses_the_local_offset() {
    let mut h = harness();
    let mut b = body(&testpdf::simple(1));
    b["appearance"] = json!({ "page": 1, "x": 10, "y": 10, "width": 200, "height": 70 });
    let (status, resp) = h.sign(b).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    // The signing time /M carries the configured +07:00 offset.
    let out = decode_pdf(&resp);
    assert!(find(&out, b"+07'00')").is_some());
}

#[tokio::test]
async fn preflight_is_answered() {
    let h = harness();
    let resp = h
        .app
        .clone()
        .oneshot(
            Request::options("/v1/sign/pdf")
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
}

#[tokio::test]
async fn body_over_22_mib_is_refused() {
    let h = harness();
    let huge = "x".repeat(22 * 1024 * 1024 + 1);
    let (status, _) = call(
        h.app.clone(),
        req(&json!({ "certId": cert_id().0, "pdf": huge })),
    )
    .await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
}

#[tokio::test]
async fn tsa_in_the_response_is_the_host_that_answered() {
    let mut tsa = FakeTimestamper::new();
    tsa.host = "tsa.ca.gov.vn".into();
    tsa.is_default = true;
    tsa.answered_by = "ca.gov.vn".into();
    let mut h = harness_with(tsa, "Nguyễn Văn A");
    let (status, resp) = h.sign(body(&testpdf::simple(1))).await;
    assert_eq!(status, StatusCode::OK, "{resp}");
    assert_eq!(resp["timestamp"]["tsa"], "ca.gov.vn");
}

#[tokio::test]
async fn file_name_rules() {
    let mut h = harness();
    let long = "a".repeat(256);
    let exact = "a".repeat(255);
    for bad in [
        long.as_str(),
        "x\u{202E}fdp.exe",
        "a\u{200B}b.pdf",
        "a\u{FEFF}.pdf",
    ] {
        let mut b = body(&testpdf::simple(1));
        b["fileName"] = json!(bad);
        let (status, resp) = call(h.app.clone(), req(&b)).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{bad:?}");
        assert_eq!(resp["error"], "bad_request", "{bad:?}");
    }
    assert!(h.events.try_recv().is_err(), "the user is never asked");
    // 255 characters after dropping control characters is fine.
    let mut b = body(&testpdf::simple(1));
    b["fileName"] = json!(format!("{exact}\u{7}"));
    let pending = tokio::spawn(call(h.app.clone(), req(&b)));
    let a = h.next_approval().await;
    let d = a.request.document.details.clone().unwrap();
    assert_eq!(d.rows[0].label, DetailLabel::FileName);
    assert_eq!(d.rows[0].value, exact);
    a.reply.send(ApprovalDecision::Deny).ok().unwrap();
    pending.await.unwrap();
}

#[tokio::test]
async fn invisible_characters_are_removed_from_the_title() {
    let mut h = harness();
    let pdf = testpdf::titled("Hợp\u{202E} đồng\u{200B}");
    let pending = tokio::spawn(call(h.app.clone(), req(&body(&pdf))));
    let a = h.next_approval().await;
    let doc = &a.request.document;
    assert_eq!(doc.name, "Hợp đồng");
    let d = doc.details.as_ref().unwrap();
    assert_eq!(d.rows[0].value, "Hợp đồng");
    a.reply.send(approve()).ok().unwrap();
    let (status, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.outcomes()[0].0.as_deref(), Some("Hợp đồng"));
}

/// A request whose body notes when it is first polled.
fn watched_request(b: &Value, read: Arc<AtomicBool>) -> Request<Body> {
    use http_body_util::{BodyExt, Full};
    let bytes = axum::body::Bytes::from(serde_json::to_vec(b).unwrap());
    let body = Full::new(bytes).map_frame(move |f| {
        read.store(true, Ordering::SeqCst);
        f
    });
    Request::post("/v1/sign/pdf")
        .header("host", HOST)
        .header("origin", ALLOWED)
        .header("content-type", "application/json")
        .body(Body::new(body))
        .unwrap()
}

#[tokio::test]
async fn a_third_pdf_waits_for_a_slot_before_its_body_is_read() {
    let mut h = harness();
    let b = body(&testpdf::simple(1));
    // Two requests hold both slots: the first in its dialog, the second
    // behind it on the sign lock.
    let first = tokio::spawn(call(h.app.clone(), req(&b)));
    let a1 = h.next_approval().await;
    let second = tokio::spawn(call(h.app.clone(), req(&b)));
    tokio::time::sleep(Duration::from_millis(300)).await;
    let read = Arc::new(AtomicBool::new(false));
    let third = tokio::spawn(call(h.app.clone(), watched_request(&b, read.clone())));
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(
        !read.load(Ordering::SeqCst),
        "the third body was read while both slots were taken"
    );
    // Finishing the first frees a slot; the third is read after that.
    a1.reply.send(ApprovalDecision::Deny).ok().unwrap();
    first.await.unwrap();
    let a2 = h.next_approval().await;
    a2.reply.send(ApprovalDecision::Deny).ok().unwrap();
    second.await.unwrap();
    let a3 = h.next_approval().await;
    assert!(read.load(Ordering::SeqCst));
    a3.reply.send(ApprovalDecision::Deny).ok().unwrap();
    third.await.unwrap();
}
