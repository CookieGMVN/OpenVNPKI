//! HTTP API tests for the gateway, driven through `tower::ServiceExt::oneshot`
//! with a scriptable fake token backend and a fake approver reading `events`.

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use http_body_util::BodyExt;
use ovnp_core::{
    CertId, CertInfo, DigestAlg, KeyKind, LogEntry, Outcome, OvnpError, PinState, SignResult,
    TokenInfo,
};
use ovnp_gateway::{
    ApprovalDecision, ApprovalRequest, GatewayEvent, GatewayState, ServeLimits, SessionPolicy,
    SystemClock, TlsSwitch, TokenBackend, https, router, serve, serve_with_limits,
    serve_with_shutdown, serve_with_tls,
};
use ovnp_store::{RememberPin, RequestLog, SiteKind, Sites};
use serde_json::{Value, json};
use tokio::sync::{mpsc, oneshot};
use tokio::time::timeout;
use tower::ServiceExt;
use zeroize::Zeroizing;

const ALLOWED: &str = "https://dichvucong.gov.vn";
const SERIAL: &str = "TOK1";
const SIG: &[u8] = b"fake-signature-bytes";
const CERT_DER: &[u8] = b"fake-cert-der";
const SPKI: &[u8] = b"fake-spki";
/// A valid Host header for `oneshot` tests (the router has no bound port).
const HOST: &str = "127.0.0.1:52080";
const HANG: Duration = Duration::from_secs(5);

/// Gets the PIN and the backend's token list, which it may change (to
/// simulate retry counters dropping or the token being unplugged).
type SignFn = dyn Fn(&str, &mut Vec<TokenInfo>) -> Result<SignResult, OvnpError> + Send + Sync;

struct FakeBackend {
    tokens: Mutex<Vec<TokenInfo>>,
    sign_fn: Box<SignFn>,
    signs: AtomicUsize,
}

impl FakeBackend {
    /// "123456" signs; any other PIN is incorrect.
    fn new() -> Self {
        Self::with(|pin| {
            if pin == "123456" {
                Ok(ok_result())
            } else {
                Err(OvnpError::PinIncorrect)
            }
        })
    }

    fn with(f: impl Fn(&str) -> Result<SignResult, OvnpError> + Send + Sync + 'static) -> Self {
        Self::scripted(move |pin, _| f(pin))
    }

    fn scripted(
        f: impl Fn(&str, &mut Vec<TokenInfo>) -> Result<SignResult, OvnpError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            tokens: Mutex::new(vec![token()]),
            sign_fn: Box::new(f),
            signs: AtomicUsize::new(0),
        }
    }

    fn with_pin_state(self, state: PinState) -> Self {
        self.tokens.lock().unwrap()[0].pin_state = state;
        self
    }
}

impl TokenBackend for FakeBackend {
    fn tokens(&self) -> Vec<TokenInfo> {
        self.tokens.lock().unwrap().clone()
    }

    fn sign(
        &self,
        cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError> {
        assert_eq!(cert, &cert_id());
        assert_eq!(alg, DigestAlg::Sha256);
        assert_eq!(digest.len(), 32);
        let r = (self.sign_fn)(pin, &mut self.tokens.lock().unwrap());
        self.signs.fetch_add(1, Ordering::SeqCst);
        r
    }
}

fn ok_result() -> SignResult {
    SignResult {
        signature: SIG.to_vec(),
        certificate_der: CERT_DER.to_vec(),
        public_key_spki: SPKI.to_vec(),
    }
}

fn cert_id() -> CertId {
    CertId::new(SERIAL, &[0x01])
}

fn cert() -> CertInfo {
    let not_before = time::macros::datetime!(2025-01-01 00:00 UTC);
    CertInfo {
        id: cert_id(),
        subject_cn: "CONG TY A".into(),
        organization: Some("CONG TY A".into()),
        tax_code: Some("0101234567".into()),
        personal_id: None,
        issuer_cn: "VNPT-CA".into(),
        serial_hex: "0a1b".into(),
        not_before,
        not_after: not_before + time::Duration::days(730),
        key: KeyKind::Rsa { bits: 2048 },
        sha256_fingerprint_hex: "00".into(),
        der: CERT_DER.to_vec(),
    }
}

fn token() -> TokenInfo {
    TokenInfo {
        slot_id: 0,
        label: "VNPT".into(),
        manufacturer: "VNPT".into(),
        model: "Token".into(),
        serial: SERIAL.into(),
        module: "/x/lib.so".into(),
        pin_state: PinState::Ok,
        certs: vec![cert()],
        write_protected: false,
    }
}

struct Harness {
    app: Router,
    state: GatewayState,
    events: mpsc::Receiver<GatewayEvent>,
    backend: Arc<FakeBackend>,
    _dir: tempfile::TempDir,
}

fn harness(backend: FakeBackend) -> Harness {
    harness_with_capacity(backend, 64)
}

fn harness_with_capacity(backend: FakeBackend, capacity: usize) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let mut sites = Sites::default();
    sites.allow(ALLOWED, SiteKind::Website).unwrap();
    let (tx, rx) = mpsc::channel(capacity);
    let backend = Arc::new(backend);
    let state = GatewayState {
        timestamper: Arc::new(ovnp_gateway::UnavailableTimestamper),
        local_offset: time::UtcOffset::UTC,
        backend: backend.clone(),
        sites: Arc::new(RwLock::new(sites)),
        ask_unknown: Arc::new(AtomicBool::new(true)),
        remember_mode: Arc::new(RwLock::new(RememberPin::FiveMinutes)),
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
    fn log(&self) -> Vec<LogEntry> {
        let mut v = self.state.log.lock().unwrap().recent(100);
        v.reverse();
        v
    }

    fn outcomes(&self) -> Vec<Outcome> {
        self.log().into_iter().map(|e| e.outcome).collect()
    }

    fn spawn(&self, req: Request<Body>) -> tokio::task::JoinHandle<(StatusCode, HeaderMap, Value)> {
        let app = self.app.clone();
        tokio::spawn(async move { call(app, req).await })
    }

    /// Next `Approval` event, skipping `Logged` ones.
    async fn next_approval(&mut self) -> ApprovalRequest {
        next_approval(&mut self.events).await
    }

    /// Everything currently queued, without waiting.
    fn drain(&mut self) -> Vec<GatewayEvent> {
        let mut v = Vec::new();
        while let Ok(e) = self.events.try_recv() {
            v.push(e);
        }
        v
    }
}

async fn next_approval(rx: &mut mpsc::Receiver<GatewayEvent>) -> ApprovalRequest {
    loop {
        match timeout(HANG, rx.recv()).await.expect("approval timed out") {
            Some(GatewayEvent::Approval(a)) => return a,
            Some(GatewayEvent::Logged(_)) => continue,
            Some(_) => panic!("unexpected event while waiting for approval"),
            None => panic!("events channel closed"),
        }
    }
}

async fn call(app: Router, req: Request<Body>) -> (StatusCode, HeaderMap, Value) {
    let resp = timeout(HANG, app.oneshot(req))
        .await
        .expect("request timed out")
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or(Value::Null)
    };
    (status, headers, body)
}

fn get(path: &str, origin: Option<&str>) -> Request<Body> {
    let mut b = Request::get(path).header("host", HOST);
    if let Some(o) = origin {
        b = b.header("origin", o);
    }
    b.body(Body::empty()).unwrap()
}

fn sign_body(digest: &[u8]) -> Value {
    json!({
        "certId": cert_id().0,
        "digestAlg": "SHA-256",
        "digest": B64.encode(digest),
        "document": {"name": "hoadon.xml", "kind": "xml", "summary": "Invoice 1"}
    })
}

fn sign_req(origin: &str, body: &Value) -> Request<Body> {
    Request::post("/v1/sign")
        .header("host", HOST)
        .header("origin", origin)
        .header("content-type", "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
}

fn approve(pin: &str) -> ApprovalDecision {
    ApprovalDecision::Approve {
        pin: Zeroizing::new(pin.to_string()),
        remember: false,
        silent_10min: false,
    }
}

fn header<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).map(|v| v.to_str().unwrap())
}

#[tokio::test]
async fn status_reports_counts_to_allowed_origin() {
    let h = harness(FakeBackend::new());
    let (status, headers, body) = call(h.app.clone(), get("/v1/status", Some(ALLOWED))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["version"], "0.1.0");
    assert_eq!(body["tokens"], 1);
    assert_eq!(body["certificates"], 1);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some(ALLOWED)
    );
    assert_eq!(header(&headers, "vary"), Some("origin"));
}

/// Discovery must work before the user has allowed a site: an unknown
/// origin that may still be asked about can read the version, but not the
/// counts. Status never prompts, blocks or logs.
#[tokio::test]
async fn status_unknown_origin_gets_cors_and_version_only() {
    let mut h = harness(FakeBackend::new());
    let origin = "https://new.example";
    let (status, headers, body) = call(h.app.clone(), get("/v1/status", Some(origin))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some(origin)
    );
    assert_eq!(header(&headers, "vary"), Some("origin"));
    assert_eq!(body, json!({ "version": "0.1.0" }));
    assert!(h.drain().is_empty(), "no prompt, no log event");
    assert!(h.log().is_empty());
    let sites = h.state.sites.read().unwrap();
    assert!(sites.blocked.is_empty());
    assert!(!sites.is_allowed(origin));
}

#[tokio::test]
async fn status_refused_origins_get_no_cors() {
    let h = harness(FakeBackend::new());
    h.state.sites.write().unwrap().block(
        "https://evil.example",
        None,
        time::OffsetDateTime::UNIX_EPOCH,
    );
    let (status, headers, body) = call(
        h.app.clone(),
        get("/v1/status", Some("https://evil.example")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("access-control-allow-origin").is_none());
    assert_eq!(header(&headers, "vary"), Some("origin"));
    assert_eq!(body, json!({ "version": "0.1.0" }));

    // Unknown while the helper is set to refuse: no CORS either, and status
    // does not add the origin to the blocked list.
    h.state.ask_unknown.store(false, Ordering::SeqCst);
    let (_, headers, body) = call(
        h.app.clone(),
        get("/v1/status", Some("https://new.example")),
    )
    .await;
    assert!(headers.get("access-control-allow-origin").is_none());
    assert_eq!(body, json!({ "version": "0.1.0" }));
    assert_eq!(h.state.sites.read().unwrap().blocked.len(), 1);

    // No Origin at all (not a browser): no CORS, no counts.
    let (status, headers, body) = call(h.app.clone(), get("/v1/status", None)).await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get("access-control-allow-origin").is_none());
    assert_eq!(header(&headers, "vary"), Some("origin"));
    assert_eq!(body, json!({ "version": "0.1.0" }));
}

#[tokio::test]
async fn certificates_allowed_origin_gets_cors() {
    let h = harness(FakeBackend::new());
    let (status, headers, body) = call(h.app.clone(), get("/v1/certificates", Some(ALLOWED))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some(ALLOWED)
    );
    assert_eq!(header(&headers, "vary"), Some("origin"));
    let c = &body[0];
    assert_eq!(c["id"], cert_id().0);
    assert_eq!(c["subjectCn"], "CONG TY A");
    assert_eq!(c["organization"], "CONG TY A");
    assert_eq!(c["taxCode"], "0101234567");
    assert_eq!(c["personalId"], Value::Null);
    assert_eq!(c["issuerCn"], "VNPT-CA");
    assert_eq!(c["serialHex"], "0a1b");
    assert_eq!(c["notBefore"], "2025-01-01T00:00:00Z");
    assert_eq!(c["key"], "RSA-2048");
    assert_eq!(c["pinState"], "ok");
    assert_eq!(c["certificate"], B64.encode(CERT_DER));
    // Listing is not logged.
    assert!(h.log().is_empty());
}

#[tokio::test]
async fn unknown_origin_blocked_when_ask_off() {
    let mut h = harness(FakeBackend::new());
    h.state.ask_unknown.store(false, Ordering::SeqCst);
    let (status, headers, body) = call(
        h.app.clone(),
        get("/v1/certificates", Some("https://evil.example")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "origin_not_allowed");
    assert!(headers.get("access-control-allow-origin").is_none());
    let sites = h.state.sites.read().unwrap();
    assert!(
        sites
            .blocked
            .iter()
            .any(|b| b.origin == "https://evil.example")
    );
    assert!(!sites.is_allowed("https://evil.example"));
    drop(sites);
    assert_eq!(h.outcomes(), vec![Outcome::Blocked]);
    // No dialog: only the Logged event.
    let events = h.drain();
    assert_eq!(events.len(), 1);
    assert!(matches!(&events[0], GatewayEvent::Logged(e) if e.outcome == Outcome::Blocked));
}

/// A blocked site that keeps calling leaves at most one log line a minute,
/// not one per request; the attempt time still follows every request.
#[tokio::test]
async fn blocked_attempts_are_logged_once_per_minute() {
    let mut h = harness(FakeBackend::new());
    let evil = "https://evil.example";
    let epoch = time::OffsetDateTime::UNIX_EPOCH;
    h.state.sites.write().unwrap().block(evil, None, epoch);
    for _ in 0..5 {
        let (status, _, _) = call(h.app.clone(), get("/v1/certificates", Some(evil))).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    h.state.sites.write().unwrap().blocked[0].last_attempt = epoch;
    let (status, _, _) = call(h.app.clone(), sign_req(evil, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(
        h.state.sites.read().unwrap().blocked[0].last_attempt > epoch,
        "a coalesced attempt still refreshes the attempt time"
    );
    assert_eq!(h.outcomes(), vec![Outcome::Blocked]);
    let logged = h
        .drain()
        .into_iter()
        .filter(|e| matches!(e, GatewayEvent::Logged(_)))
        .count();
    assert_eq!(logged, 1);

    // Another origin gets its own line.
    h.state.ask_unknown.store(false, Ordering::SeqCst);
    let (status, _, _) = call(
        h.app.clone(),
        get("/v1/certificates", Some("https://other.example")),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.outcomes(), vec![Outcome::Blocked, Outcome::Blocked]);
}

#[tokio::test]
async fn missing_or_null_origin_is_rejected() {
    let h = harness(FakeBackend::new());
    for origin in [None, Some("null")] {
        let (status, headers, body) = call(h.app.clone(), get("/v1/certificates", origin)).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{origin:?}");
        assert_eq!(body["error"], "origin_not_allowed");
        assert!(headers.get("access-control-allow-origin").is_none());
    }
}

#[tokio::test]
async fn rejects_foreign_host_header() {
    let h = harness(FakeBackend::new());
    for host in [
        "evil.example",
        "evil.example:52080",
        "127.0.0.1.evil.example:52080",
    ] {
        let req = Request::get("/v1/certificates")
            .header("host", host)
            .header("origin", ALLOWED)
            .body(Body::empty())
            .unwrap();
        let (status, headers, body) = call(h.app.clone(), req).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{host}");
        assert_eq!(body["error"], "origin_not_allowed");
        assert!(headers.get("access-control-allow-origin").is_none());
    }
    // Status and preflights are covered too.
    let req = Request::get("/v1/status")
        .header("host", "evil.example")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(h.app.clone(), req).await.0, StatusCode::FORBIDDEN);
    let req = Request::options("/v1/sign")
        .header("host", "evil.example")
        .header("origin", ALLOWED)
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(h.app.clone(), req).await.0, StatusCode::FORBIDDEN);
    // A missing Host header is refused as well.
    let req = Request::get("/v1/status").body(Body::empty()).unwrap();
    assert_eq!(call(h.app.clone(), req).await.0, StatusCode::FORBIDDEN);
    // Loopback names are accepted case-insensitively, on any port here.
    for host in ["LOCALHOST:1234", "127.0.0.1", "localhost"] {
        let req = Request::get("/v1/status")
            .header("host", host)
            .body(Body::empty())
            .unwrap();
        assert_eq!(call(h.app.clone(), req).await.0, StatusCode::OK, "{host}");
    }
}

#[tokio::test]
async fn blocked_origin_is_refused_without_prompt() {
    let mut h = harness(FakeBackend::new());
    h.state.sites.write().unwrap().block(
        "https://evil.example",
        None,
        time::OffsetDateTime::UNIX_EPOCH,
    );
    assert!(h.state.ask_unknown.load(Ordering::SeqCst));
    let pending = h.spawn(get("/v1/certificates", Some("https://evil.example")));
    let (status, headers, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "origin_not_allowed");
    assert!(headers.get("access-control-allow-origin").is_none());
    assert_eq!(h.outcomes(), vec![Outcome::Blocked]);
    // The attempt time is refreshed.
    let last_attempt = h
        .state
        .sites
        .read()
        .unwrap()
        .blocked
        .iter()
        .find(|b| b.origin == "https://evil.example")
        .unwrap()
        .last_attempt;
    assert!(last_attempt > time::OffsetDateTime::UNIX_EPOCH);
    // No Connect prompt: only the Logged event, and nothing else turns up.
    let mut events = h.drain();
    if let Ok(Some(e)) = timeout(Duration::from_millis(100), h.events.recv()).await {
        events.push(e);
    }
    assert_eq!(events.len(), 1);
    assert!(matches!(&events[0], GatewayEvent::Logged(e) if e.outcome == Outcome::Blocked));

    // A blocked origin also fails the preflight.
    let req = Request::options("/v1/sign")
        .header("host", HOST)
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    assert_eq!(call(h.app.clone(), req).await.0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn concurrent_unknown_origin_requests_share_one_prompt() {
    let mut h = harness(FakeBackend::new());
    let origin = "https://einvoice.example.vn";
    let p1 = h.spawn(get("/v1/certificates", Some(origin)));
    let p2 = h.spawn(get("/v1/certificates", Some(origin)));
    let connect = match timeout(HANG, h.events.recv()).await.unwrap().unwrap() {
        GatewayEvent::Connect(c) => c,
        _ => panic!("expected Connect"),
    };
    assert_eq!(connect.origin, origin);
    // While that prompt is open, no second prompt appears.
    assert!(
        timeout(Duration::from_millis(200), h.events.recv())
            .await
            .is_err(),
        "second event while the first prompt was open"
    );
    connect.reply.send(true).unwrap();
    assert_eq!(p1.await.unwrap().0, StatusCode::OK);
    assert_eq!(p2.await.unwrap().0, StatusCode::OK);
    assert!(
        !h.drain()
            .iter()
            .any(|e| matches!(e, GatewayEvent::Connect(_))),
        "exactly one Connect"
    );
}

#[tokio::test]
async fn concurrent_unknown_origin_requests_share_a_refusal() {
    let mut h = harness(FakeBackend::new());
    let origin = "https://einvoice.example.vn";
    let p1 = h.spawn(get("/v1/certificates", Some(origin)));
    let p2 = h.spawn(get("/v1/certificates", Some(origin)));
    match timeout(HANG, h.events.recv()).await.unwrap().unwrap() {
        GatewayEvent::Connect(c) => c.reply.send(false).unwrap(),
        _ => panic!("expected Connect"),
    }
    assert_eq!(p1.await.unwrap().0, StatusCode::FORBIDDEN);
    assert_eq!(p2.await.unwrap().0, StatusCode::FORBIDDEN);
    assert!(
        !h.drain()
            .iter()
            .any(|e| matches!(e, GatewayEvent::Connect(_)))
    );
    // Both refusals fall in one minute: logged once.
    assert_eq!(h.outcomes(), vec![Outcome::Blocked]);
}

#[tokio::test]
async fn unknown_origin_asks_user_and_allows() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(get("/v1/certificates", Some("https://Einvoice.Example.vn")));
    match timeout(HANG, h.events.recv()).await.unwrap().unwrap() {
        GatewayEvent::Connect(c) => {
            assert_eq!(c.origin, "https://einvoice.example.vn");
            c.reply.send(true).unwrap();
        }
        _ => panic!("expected Connect"),
    }
    let (status, headers, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some("https://Einvoice.Example.vn")
    );
    assert!(
        h.state
            .sites
            .read()
            .unwrap()
            .is_allowed("https://einvoice.example.vn")
    );
}

#[tokio::test]
async fn preflight_answers_private_network() {
    let h = harness(FakeBackend::new());
    let req = Request::options("/v1/sign")
        .header("host", HOST)
        .header("origin", ALLOWED)
        .header("access-control-request-method", "POST")
        .header("access-control-request-headers", "content-type")
        .header("access-control-request-private-network", "true")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = call(h.app.clone(), req).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some(ALLOWED)
    );
    assert_eq!(
        header(&headers, "access-control-allow-private-network"),
        Some("true")
    );
    assert!(
        header(&headers, "access-control-allow-methods")
            .unwrap()
            .contains("POST")
    );
    assert_eq!(
        header(&headers, "access-control-allow-headers"),
        Some("content-type")
    );
    assert_eq!(header(&headers, "access-control-max-age"), Some("600"));
    assert_eq!(header(&headers, "vary"), Some("origin"));

    // Unknown origin with ask_unknown off is refused at preflight.
    h.state.ask_unknown.store(false, Ordering::SeqCst);
    let req = Request::options("/v1/sign")
        .header("host", HOST)
        .header("origin", "https://evil.example")
        .header("access-control-request-method", "POST")
        .body(Body::empty())
        .unwrap();
    let (status, headers, _) = call(h.app.clone(), req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert!(headers.get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn sign_approved_returns_signature() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    assert_eq!(a.request.origin, ALLOWED);
    assert_eq!(a.request.cert_id, cert_id());
    assert_eq!(a.request.digest, vec![7; 32]);
    assert_eq!(a.request.document.name, "hoadon.xml");
    assert_eq!(a.token_serial, SERIAL);
    assert_eq!(a.pin_state, PinState::Ok);
    assert_eq!(a.previous_error, None);
    assert!(!a.pin_remembered);
    a.reply.send(approve("123456")).ok().unwrap();
    let (status, headers, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "access-control-allow-origin"),
        Some(ALLOWED)
    );
    assert_eq!(
        B64.decode(body["signature"].as_str().unwrap()).unwrap(),
        SIG
    );
    assert_eq!(
        B64.decode(body["certificate"].as_str().unwrap()).unwrap(),
        CERT_DER
    );
    assert_eq!(
        B64.decode(body["publicKey"].as_str().unwrap()).unwrap(),
        SPKI
    );
    let log = h.log();
    assert_eq!(log.len(), 1);
    assert_eq!(log[0].outcome, Outcome::Signed);
    assert_eq!(log[0].cert_label.as_deref(), Some("CONG TY A"));
    assert_eq!(log[0].document.as_deref(), Some("hoadon.xml"));
    // remember=false: nothing kept.
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
}

#[tokio::test]
async fn sign_denied_returns_403() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    a.reply.send(ApprovalDecision::Deny).ok().unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "denied");
    assert_eq!(h.outcomes(), vec![Outcome::Denied]);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn sign_rejects_bad_digest() {
    let mut h = harness(FakeBackend::new());
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 31]))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad_digest");

    let mut wrong_alg = sign_body(&[7; 32]);
    wrong_alg["digestAlg"] = json!("SHA-1");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &wrong_alg)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad_digest");

    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &json!({"certId": "x"}))).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(body["error"], "bad_request");

    assert!(h.drain().is_empty(), "approver must never be called");
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

/// Site-written text in the log is capped, so an allowed site cannot fill
/// the log (and the in-app list) with 64 KiB document names.
#[tokio::test]
async fn log_caps_site_written_document_name() {
    let h = harness(FakeBackend::new());
    let mut body = sign_body(&[7; 32]);
    body["certId"] = json!("no-such-cert");
    body["document"]["name"] = json!("ạ".repeat(1000));
    let (status, _, resp) = call(h.app.clone(), sign_req(ALLOWED, &body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(resp["error"], "no_such_certificate");
    let log = h.log();
    assert_eq!(log.len(), 1);
    let doc = log[0].document.as_deref().unwrap();
    assert_eq!(doc.chars().count(), 256, "{doc}");
    assert!(doc.ends_with('…'), "{doc}");
    assert!(doc.starts_with("ạạạ"));
}

#[tokio::test]
async fn sign_body_over_64k_rejected() {
    let mut h = harness(FakeBackend::new());
    let mut body = sign_body(&[7; 32]);
    body["document"]["summary"] = json!("x".repeat(70 * 1024));
    let (status, _, _) = call(h.app.clone(), sign_req(ALLOWED, &body)).await;
    assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
    assert!(h.drain().is_empty());
}

#[tokio::test]
async fn wrong_pin_reasks_within_same_request() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let first = h.next_approval().await;
    assert_eq!(first.previous_error, None);
    let id = first.id;
    first
        .reply
        .send(ApprovalDecision::Approve {
            pin: Zeroizing::new("000000".into()),
            remember: true,
            silent_10min: true,
        })
        .ok()
        .unwrap();
    let second = h.next_approval().await;
    assert_eq!(second.id, id);
    assert_eq!(second.previous_error.as_deref(), Some("pin_incorrect"));
    // The failed PIN must not have been remembered.
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
    second.reply.send(approve("123456")).ok().unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        B64.decode(body["signature"].as_str().unwrap()).unwrap(),
        SIG
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 2);
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin, Outcome::Signed]);
    assert!(
        h.drain()
            .iter()
            .all(|e| matches!(e, GatewayEvent::Logged(_))),
        "no third approval"
    );
}

fn remember(h: &Harness, pin: &str) {
    h.state.policy.lock().unwrap().remember_pin(
        SERIAL,
        Zeroizing::new(pin.into()),
        RememberPin::FiveMinutes,
    );
}

/// With a PIN remembered, the dialog still opens (the user approves every
/// signature) but says so, and signing needs no typed PIN.
#[tokio::test]
async fn remembered_pin_is_offered_and_used_without_typing() {
    let mut h = harness(FakeBackend::new());
    remember(&h, "123456");
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    assert!(a.pin_remembered, "the dialog must know a PIN is remembered");
    a.reply
        .send(ApprovalDecision::ApproveWithRememberedPin {
            silent_10min: false,
        })
        .ok()
        .unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        B64.decode(body["signature"].as_str().unwrap()).unwrap(),
        SIG
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 1);
    assert_eq!(h.outcomes(), vec![Outcome::Signed]);
    // Still remembered for the next signature.
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_some());
}

/// A remembered PIN that the token now rejects (changed elsewhere) is
/// forgotten, and the dialog asks for the PIN with the token's fresh state.
#[tokio::test]
async fn stale_remembered_pin_is_forgotten_and_pin_asked() {
    let mut h = harness(counting_backend());
    remember(&h, "999999");
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let first = h.next_approval().await;
    assert!(first.pin_remembered);
    let id = first.id;
    first
        .reply
        .send(ApprovalDecision::ApproveWithRememberedPin {
            silent_10min: false,
        })
        .ok()
        .unwrap();
    let second = h.next_approval().await;
    assert_eq!(second.id, id);
    assert!(
        !second.pin_remembered,
        "a rejected PIN must not be offered again"
    );
    assert_eq!(second.previous_error.as_deref(), Some("pin_incorrect"));
    assert_eq!(second.pin_state, PinState::CountLow);
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
    second.reply.send(approve("123456")).ok().unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::OK);
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin, Outcome::Signed]);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 2);
}

/// The PIN can expire or be cleared (screen lock) while the dialog is open.
/// Then nothing is signed and the dialog asks for the PIN instead.
#[tokio::test]
async fn remembered_pin_gone_before_approval_asks_again() {
    let mut h = harness(FakeBackend::new());
    remember(&h, "123456");
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let first = h.next_approval().await;
    assert!(first.pin_remembered);
    h.state.policy.lock().unwrap().forget_all();
    first
        .reply
        .send(ApprovalDecision::ApproveWithRememberedPin {
            silent_10min: false,
        })
        .ok()
        .unwrap();
    let second = h.next_approval().await;
    assert!(!second.pin_remembered);
    assert_eq!(second.previous_error, None);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    second.reply.send(approve("123456")).ok().unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::OK);
    assert_eq!(h.outcomes(), vec![Outcome::Signed]);
}

#[tokio::test]
async fn sign_token_removed_returns_409() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::TokenRemoved)));
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    a.reply.send(approve("123456")).ok().unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "token_removed");
    assert_eq!(h.outcomes(), vec![Outcome::TokenRemoved]);
}

/// The worker refuses a token without a user PIN (`CKF_USER_PIN_INITIALIZED`
/// clear) before any login. That reaches clients as the existing `internal`
/// code, and neither the response nor the log carries the PIN.
#[tokio::test]
async fn sign_on_token_without_user_pin_returns_internal() {
    let mut h = harness(FakeBackend::with(|_| {
        Err(OvnpError::Unsupported(
            "token has no user PIN, so it cannot sign".into(),
        ))
    }));
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    a.reply.send(approve("135790")).ok().unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(body, serde_json::json!({ "error": "internal" }));
    let outcomes = h.outcomes();
    assert!(
        matches!(outcomes.as_slice(), [Outcome::Error(m)] if m.contains("no user PIN") && !m.contains("135790")),
        "{outcomes:?}"
    );
}

#[tokio::test]
async fn concurrent_signs_are_serialized() {
    let mut h = harness(FakeBackend::new());
    let mut b2 = sign_body(&[8; 32]);
    b2["document"]["name"] = json!("second.xml");
    let p1 = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let p2 = h.spawn(sign_req(ALLOWED, &b2));

    let first = h.next_approval().await;
    // While the first dialog is open, no second dialog may appear.
    assert!(
        timeout(Duration::from_millis(200), h.next_approval())
            .await
            .is_err(),
        "second approval arrived before the first was answered"
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    let first_doc = first.request.document.name.clone();
    first.reply.send(approve("123456")).ok().unwrap();

    let second = h.next_approval().await;
    // The first request's sign finished before the second dialog opened.
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 1);
    assert_ne!(second.id, first.id);
    let docs: HashSet<String> = [first_doc, second.request.document.name.clone()].into();
    assert_eq!(
        docs,
        ["hoadon.xml".to_string(), "second.xml".to_string()].into()
    );
    second.reply.send(approve("123456")).ok().unwrap();

    assert_eq!(p1.await.unwrap().0, StatusCode::OK);
    assert_eq!(p2.await.unwrap().0, StatusCode::OK);
    assert_eq!(h.outcomes(), vec![Outcome::Signed, Outcome::Signed]);
}

#[tokio::test]
async fn client_disconnect_cancels_approval() {
    let mut h = harness(FakeBackend::new());
    let mut fut = Box::pin(
        h.app
            .clone()
            .oneshot(sign_req(ALLOWED, &sign_body(&[7; 32]))),
    );
    let mut a = tokio::select! {
        _ = &mut fut => panic!("request finished without approval"),
        a = next_approval(&mut h.events) => a,
    };
    assert!(!a.reply.is_closed());
    drop(fut);
    timeout(Duration::from_secs(1), a.reply.closed())
        .await
        .expect("reply not closed after client disconnect");
    assert!(a.reply.is_closed());
    assert_eq!(h.outcomes(), vec![Outcome::Cancelled]);
    let events = h.drain();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, GatewayEvent::Logged(l) if l.outcome == Outcome::Cancelled))
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    // The serialization lock was released: a new request gets a dialog.
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    h.next_approval()
        .await
        .reply
        .send(ApprovalDecision::Deny)
        .ok()
        .unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn ui_dropping_reply_returns_cancelled_403() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    drop(h.next_approval().await);
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "cancelled");
    assert_eq!(h.outcomes(), vec![Outcome::Cancelled]);
}

#[tokio::test]
async fn silent_grant_skips_dialog_and_announces() {
    let mut h = harness(FakeBackend::new());
    {
        let mut p = h.state.policy.lock().unwrap();
        p.remember_pin(
            SERIAL,
            Zeroizing::new("123456".into()),
            RememberPin::FiveMinutes,
        );
        assert!(p.grant_silent(ALLOWED, &cert_id()));
    }
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        B64.decode(body["signature"].as_str().unwrap()).unwrap(),
        SIG
    );
    let events = h.drain();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, GatewayEvent::Approval(_)))
    );
    let silent: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            GatewayEvent::SilentSigned { origin, document } => Some((origin, document)),
            _ => None,
        })
        .collect();
    assert_eq!(silent.len(), 1);
    assert_eq!(silent[0].0, ALLOWED);
    assert_eq!(silent[0].1, "hoadon.xml");
    assert_eq!(h.outcomes(), vec![Outcome::SignedSilently]);
}

#[tokio::test]
async fn approve_with_remember_and_silent_updates_policy() {
    let mut h = harness(FakeBackend::new());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    h.next_approval()
        .await
        .reply
        .send(ApprovalDecision::Approve {
            pin: Zeroizing::new("123456".into()),
            remember: true,
            silent_10min: true,
        })
        .ok()
        .unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::OK);
    let p = h.state.policy.lock().unwrap();
    assert_eq!(
        p.pin_for(SERIAL).as_deref().map(String::as_str),
        Some("123456")
    );
    assert!(p.silent_allowed(ALLOWED, &cert_id(), SERIAL));
}

#[tokio::test]
async fn serve_binds_loopback_and_falls_back() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let h = harness(FakeBackend::new());
    // Occupy the first port. If something else already holds it, serve must
    // skip it just the same; either way 52080 is taken while serve runs.
    let _occupied = std::net::TcpListener::bind("127.0.0.1:52080");
    let (addr, server) = serve(h.state.clone(), 52080).await.unwrap();
    assert!(addr.ip().is_loopback());
    assert_ne!(addr.port(), 52080);
    assert!((52081..=52089).contains(&addr.port()), "{addr}");

    let raw_get = |host: String| async move {
        let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
        let req = format!("GET /v1/status HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        timeout(HANG, s.read_to_end(&mut buf))
            .await
            .unwrap()
            .unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    };
    let text = raw_get(format!("LocalHost:{}", addr.port())).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("\"version\":\"0.1.0\""), "{text}");
    // The router knows its bound port: another port is refused.
    let text = raw_get("127.0.0.1:52080".to_string()).await;
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("origin_not_allowed"), "{text}");
    server.abort();
}

/// Sends one raw HTTP/1.1 request and reads the whole response.
async fn raw_http(addr: std::net::SocketAddr, req: String) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    timeout(HANG, s.read_to_end(&mut buf))
        .await
        .expect("response timed out")
        .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

#[tokio::test]
async fn serve_with_shutdown_stops_accepting() {
    let h = harness(FakeBackend::new());
    let (stop, stop_rx) = oneshot::channel();
    let (addr, server) = serve_with_shutdown(h.state.clone(), 0, stop_rx)
        .await
        .unwrap();
    let get = format!(
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    let text = raw_http(addr, get).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");

    stop.send(()).unwrap();
    timeout(HANG, server)
        .await
        .expect("server did not stop")
        .unwrap();
    let refused = tokio::net::TcpStream::connect(addr).await;
    assert!(refused.is_err(), "still accepting after shutdown");
}

/// The app tells dialogs apart by id, so ids never repeat within the
/// process, even after Pause and Resume serve the same state again.
#[tokio::test]
async fn approval_ids_stay_unique_across_restarts() {
    let mut h = harness(FakeBackend::new());
    let mut ids = HashSet::new();
    for _ in 0..2 {
        let (stop, stop_rx) = oneshot::channel();
        let (addr, server) = serve_with_shutdown(h.state.clone(), 0, stop_rx)
            .await
            .unwrap();
        let body = serde_json::to_string(&sign_body(&[7u8; 32])).unwrap();
        let post = format!(
            "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {ALLOWED}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            addr.port(),
            body.len()
        );
        let client = tokio::spawn(raw_http(addr, post));
        let a = h.next_approval().await;
        assert!(ids.insert(a.id), "approval id {} repeated", a.id);
        a.reply.send(ApprovalDecision::Deny).ok().unwrap();
        let text = timeout(HANG, client).await.expect("client hung").unwrap();
        assert!(text.starts_with("HTTP/1.1 403"), "{text}");
        stop.send(()).unwrap();
        timeout(HANG, server)
            .await
            .expect("server did not stop")
            .unwrap();
    }
}

#[tokio::test]
async fn shutdown_cancels_sign_waiting_for_approval() {
    let mut h = harness(FakeBackend::new());
    let (stop, stop_rx) = oneshot::channel();
    let (addr, server) = serve_with_shutdown(h.state.clone(), 0, stop_rx)
        .await
        .unwrap();
    let body = serde_json::to_string(&sign_body(&[7u8; 32])).unwrap();
    let post = format!(
        "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {ALLOWED}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        addr.port(),
        body.len()
    );
    let client = tokio::spawn(raw_http(addr, post));
    // The dialog is "open": hold its reply and never answer.
    let _held = h.next_approval().await;

    stop.send(()).unwrap();
    let text = timeout(HANG, client).await.expect("client hung").unwrap();
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    assert!(text.contains("cancelled"), "{text}");
    timeout(HANG, server)
        .await
        .expect("server did not stop")
        .unwrap();
    assert_eq!(h.outcomes(), vec![Outcome::Cancelled]);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn shutdown_during_connect_prompt_does_not_block_origin() {
    let mut h = harness(FakeBackend::new());
    let (stop, stop_rx) = oneshot::channel();
    let (addr, server) = serve_with_shutdown(h.state.clone(), 0, stop_rx)
        .await
        .unwrap();
    let origin = "https://new.example.vn";
    let get = format!(
        "GET /v1/certificates HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {origin}\r\n\
         Connection: close\r\n\r\n",
        addr.port()
    );
    let client = tokio::spawn(raw_http(addr, get));
    let _held = match timeout(HANG, h.events.recv()).await.unwrap() {
        Some(GatewayEvent::Connect(c)) => c,
        other => panic!("expected Connect, got {other:?}"),
    };
    stop.send(()).unwrap();
    let text = timeout(HANG, client).await.expect("client hung").unwrap();
    assert!(text.contains("cancelled"), "{text}");
    timeout(HANG, server)
        .await
        .expect("server did not stop")
        .unwrap();
    let sites = h.state.sites.read().unwrap();
    assert!(
        !sites.blocked.iter().any(|b| b.origin == origin),
        "pausing is not the user's answer"
    );
    assert!(!sites.is_allowed(origin));
}

#[tokio::test]
async fn ask_every_time_overrides_existing_silent_grant() {
    let mut h = harness(FakeBackend::new());
    grant_silent(&h, "123456");
    // The user ticks "Ask every time" after the grant was made.
    h.state
        .sites
        .write()
        .unwrap()
        .allowed
        .iter_mut()
        .find(|a| a.origin == ALLOWED)
        .unwrap()
        .ask_every_time = true;
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    a.reply.send(ApprovalDecision::Deny).unwrap();
    let (status, _, body) = timeout(HANG, pending).await.unwrap().unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "denied");
    assert!(
        !h.drain()
            .iter()
            .any(|e| matches!(e, GatewayEvent::SilentSigned { .. }))
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    assert_eq!(h.outcomes(), vec![Outcome::Denied]);
}

#[tokio::test]
async fn removed_then_reallowed_origin_loses_its_grant() {
    let mut h = harness(FakeBackend::new());
    grant_silent(&h, "123456");
    // The site is removed (the gateway's lists only, as if the app had not
    // revoked anything), then the user allows it again from the prompt.
    h.state.sites.write().unwrap().remove(ALLOWED).unwrap();
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    match timeout(HANG, h.events.recv()).await.unwrap() {
        Some(GatewayEvent::Connect(c)) => c.reply.send(true).unwrap(),
        other => panic!("expected Connect, got {other:?}"),
    }
    let a = h.next_approval().await;
    a.reply.send(ApprovalDecision::Deny).unwrap();
    let (status, _, _) = timeout(HANG, pending).await.unwrap().unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    let p = h.state.policy.lock().unwrap();
    assert!(!p.silent_allowed(ALLOWED, &cert_id(), SERIAL));
    assert!(p.pin_for(SERIAL).is_some(), "the PIN itself is kept");
}

/// A policy holding `pin` for the token and a silent grant for ALLOWED.
fn grant_silent(h: &Harness, pin: &str) {
    let mut p = h.state.policy.lock().unwrap();
    p.remember_pin(SERIAL, Zeroizing::new(pin.into()), RememberPin::UntilUnplug);
    assert!(p.grant_silent(ALLOWED, &cert_id()));
}

fn no_approval(events: &[GatewayEvent]) -> bool {
    !events
        .iter()
        .any(|e| matches!(e, GatewayEvent::Approval(_)))
}

fn dummy_log_event() -> GatewayEvent {
    GatewayEvent::Logged(LogEntry {
        at: time::OffsetDateTime::UNIX_EPOCH,
        origin: "https://filler.example".into(),
        action: ovnp_core::Action::Sign,
        document: None,
        cert_label: None,
        outcome: Outcome::Denied,
    })
}

#[tokio::test]
async fn silent_sign_waits_for_room_to_announce() {
    let mut h = harness_with_capacity(FakeBackend::new(), 1);
    grant_silent(&h, "123456");
    // The channel is full before the request arrives.
    h.state.events.try_send(dummy_log_event()).unwrap();
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    // With no room for SilentSigned, the request must not finish, and the
    // token must not have signed yet.
    let mut pending = pending;
    assert!(
        timeout(Duration::from_millis(200), &mut pending)
            .await
            .is_err(),
        "silent sign returned while SilentSigned could not be sent"
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    // The approver drains the filler; the next event is the announcement.
    assert!(matches!(
        timeout(HANG, h.events.recv()).await.unwrap().unwrap(),
        GatewayEvent::Logged(_)
    ));
    match timeout(HANG, h.events.recv()).await.unwrap().unwrap() {
        GatewayEvent::SilentSigned { origin, document } => {
            assert_eq!(origin, ALLOWED);
            assert_eq!(document, "hoadon.xml");
        }
        _ => panic!("expected SilentSigned"),
    }
    let (status, _, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK);
    assert_eq!(h.outcomes(), vec![Outcome::SignedSilently]);
}

#[tokio::test]
async fn silent_sign_refused_when_events_closed() {
    let mut h = harness(FakeBackend::new());
    grant_silent(&h, "123456");
    let (_tx, dummy) = mpsc::channel(1);
    drop(std::mem::replace(&mut h.events, dummy));
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(body["error"], "cancelled");
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    assert_eq!(h.outcomes(), vec![Outcome::Cancelled]);
}

#[tokio::test]
async fn locked_token_returns_423_without_dialog() {
    let mut h = harness(FakeBackend::new().with_pin_state(PinState::Locked));
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "pin_locked");
    assert!(no_approval(&h.drain()));
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
    assert_eq!(h.log().len(), 1);
}

#[tokio::test]
async fn unknown_cert_returns_404_without_dialog() {
    let mut h = harness(FakeBackend::new());
    let mut body = sign_body(&[7; 32]);
    body["certId"] = json!("TOK1:ff");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &body)).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(body["error"], "no_such_certificate");
    assert!(no_approval(&h.drain()));
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

/// Wrong PIN drops the token to CountLow, like a real driver.
fn counting_backend() -> FakeBackend {
    FakeBackend::scripted(|pin, tokens| {
        if pin == "123456" {
            Ok(ok_result())
        } else {
            tokens[0].pin_state = PinState::CountLow;
            Err(OvnpError::PinIncorrect)
        }
    })
}

#[tokio::test]
async fn silent_wrong_pin_forgets_and_asks_with_fresh_state() {
    let mut h = harness(counting_backend());
    grant_silent(&h, "999999");
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    // The stale PIN and its grant are gone before the dialog opens.
    {
        let p = h.state.policy.lock().unwrap();
        assert!(p.pin_for(SERIAL).is_none());
        assert!(!p.silent_allowed(ALLOWED, &cert_id(), SERIAL));
    }
    assert_eq!(
        a.pin_state,
        PinState::CountLow,
        "dialog must show fresh state"
    );
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin]);
    a.reply.send(approve("123456")).ok().unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::OK);
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin, Outcome::Signed]);
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn silent_wrong_pin_then_locked_returns_423_without_dialog() {
    let mut h = harness(FakeBackend::scripted(|_, tokens| {
        tokens[0].pin_state = PinState::Locked;
        Err(OvnpError::PinIncorrect)
    }));
    grant_silent(&h, "999999");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "pin_locked");
    assert!(no_approval(&h.drain()));
}

#[tokio::test]
async fn silent_wrong_pin_then_token_gone_returns_409_without_dialog() {
    let mut h = harness(FakeBackend::scripted(|_, tokens| {
        tokens.clear();
        Err(OvnpError::PinIncorrect)
    }));
    grant_silent(&h, "999999");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "token_removed");
    assert!(no_approval(&h.drain()));
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin, Outcome::TokenRemoved]);
}

#[tokio::test]
async fn silent_pin_locked_returns_423() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::PinLocked)));
    grant_silent(&h, "123456");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::LOCKED);
    assert_eq!(body["error"], "pin_locked");
    assert!(no_approval(&h.drain()));
}

#[tokio::test]
async fn silent_token_removed_returns_409() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::TokenRemoved)));
    grant_silent(&h, "123456");
    let (status, _, body) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "token_removed");
    assert!(no_approval(&h.drain()));
    assert_eq!(h.outcomes(), vec![Outcome::TokenRemoved]);
}

#[tokio::test]
async fn reask_refreshes_state_and_stops_for_vanished_token() {
    // Fresh counter on the re-ask.
    let mut h = harness(counting_backend());
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    h.next_approval()
        .await
        .reply
        .send(approve("000000"))
        .ok()
        .unwrap();
    let second = h.next_approval().await;
    assert_eq!(second.pin_state, PinState::CountLow);
    second.reply.send(ApprovalDecision::Deny).ok().unwrap();
    assert_eq!(pending.await.unwrap().0, StatusCode::FORBIDDEN);

    // Token unplugged during the wrong-PIN attempt: 409, no second dialog.
    let mut h = harness(FakeBackend::scripted(|_, tokens| {
        tokens.clear();
        Err(OvnpError::PinIncorrect)
    }));
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    h.next_approval()
        .await
        .reply
        .send(approve("000000"))
        .ok()
        .unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "token_removed");
    assert!(no_approval(&h.drain()), "no dialog for a vanished token");
    assert_eq!(h.outcomes(), vec![Outcome::WrongPin, Outcome::TokenRemoved]);
}

/// Starts the real listener with `limits` on a free port.
async fn serve_limited(
    h: &Harness,
    limits: ServeLimits,
) -> (std::net::SocketAddr, oneshot::Sender<()>) {
    let (stop, stop_rx) = oneshot::channel();
    let (addr, _server) = serve_with_limits(h.state.clone(), 0, stop_rx, limits)
        .await
        .unwrap();
    (addr, stop)
}

#[tokio::test]
async fn slow_headers_are_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_millis(200),
        max_connections: 64,
        ..ServeLimits::default()
    };
    let (addr, _stop) = serve_limited(&h, limits).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /v1/status HTTP/1.1\r\n").await.unwrap();
    let mut buf = Vec::new();
    timeout(HANG, s.read_to_end(&mut buf))
        .await
        .expect("a client sending headers slowly must be dropped")
        .ok();
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.is_empty() || text.starts_with("HTTP/1.1 408"),
        "{text}"
    );
}

#[tokio::test]
async fn connections_beyond_cap_wait_for_a_free_slot() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_secs(5),
        max_connections: 2,
        ..ServeLimits::default()
    };
    let (addr, _stop) = serve_limited(&h, limits).await;
    let a = tokio::net::TcpStream::connect(addr).await.unwrap();
    let _b = tokio::net::TcpStream::connect(addr).await.unwrap();
    // Let the server accept A and B before C arrives.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
    let get = format!(
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
        addr.port()
    );
    c.write_all(get.as_bytes()).await.unwrap();
    let mut first = [0u8; 1];
    assert!(
        timeout(Duration::from_millis(300), c.read(&mut first))
            .await
            .is_err(),
        "a third connection was served while two were open"
    );
    drop(a);
    let mut buf = Vec::new();
    timeout(HANG, c.read_to_end(&mut buf))
        .await
        .expect("the waiting connection was never served")
        .unwrap();
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
}

#[tokio::test]
async fn sign_waiting_longer_than_header_timeout_still_succeeds() {
    let mut h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_millis(200),
        max_connections: 64,
        ..ServeLimits::default()
    };
    let (addr, _stop) = serve_limited(&h, limits).await;
    let body = sign_body(&[7; 32]).to_string();
    let post = format!(
        "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {ALLOWED}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        addr.port(),
        body.len()
    );
    let pending = tokio::spawn(raw_http(addr, post));
    let a = h.next_approval().await;
    tokio::time::sleep(Duration::from_millis(600)).await;
    a.reply.send(approve("123456")).ok().unwrap();
    let text = pending.await.unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
}

#[tokio::test]
async fn slow_body_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut h = harness(FakeBackend::new());
    let limits = ServeLimits {
        body_read_timeout: Duration::from_millis(200),
        ..ServeLimits::default()
    };
    let (addr, _stop) = serve_limited(&h, limits).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let head = format!(
        "POST /v1/sign HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nOrigin: {ALLOWED}\r\n\
         Content-Type: application/json\r\nContent-Length: 100\r\n\r\n{{\"certId\"",
        addr.port()
    );
    s.write_all(head.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    timeout(HANG, s.read_to_end(&mut buf))
        .await
        .expect("a client sending its body slowly must be dropped")
        .ok();
    let text = String::from_utf8_lossy(&buf);
    assert!(
        text.is_empty() || text.starts_with("HTTP/1.1 408"),
        "{text}"
    );
    assert!(no_approval(&h.drain()));
}

#[tokio::test]
async fn idle_keep_alive_connection_is_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_millis(200),
        ..ServeLimits::default()
    };
    let (addr, _stop) = serve_limited(&h, limits).await;
    let mut s = tokio::net::TcpStream::connect(addr).await.unwrap();
    let get = format!(
        "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
        addr.port()
    );
    s.write_all(get.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    timeout(HANG, s.read_to_end(&mut buf))
        .await
        .expect("an idle keep-alive connection must not hold its slot forever")
        .unwrap();
    assert!(String::from_utf8_lossy(&buf).starts_with("HTTP/1.1 200"));
}

/// A listener started with [`serve_with_tls`] and HTTPS switched on, plus a
/// client that trusts only its certificate.
struct TlsServer {
    addr: std::net::SocketAddr,
    stop: oneshot::Sender<()>,
    task: tokio::task::JoinHandle<()>,
    switch: TlsSwitch,
    client: tokio_rustls::TlsConnector,
}

async fn serve_tls(h: &Harness, limits: ServeLimits) -> TlsServer {
    let cert = https::generate(time::OffsetDateTime::now_utc()).unwrap();
    let switch: TlsSwitch = Arc::new(RwLock::new(Some(https::server_config(&cert).unwrap())));
    let (stop, stop_rx) = oneshot::channel();
    let (addr, task) = serve_with_tls(h.state.clone(), 0, stop_rx, limits, switch.clone())
        .await
        .unwrap();
    TlsServer {
        addr,
        stop,
        task,
        switch,
        client: tls_client(&cert),
    }
}

fn tls_client(cert: &https::LocalCert) -> tokio_rustls::TlsConnector {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    for der in CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes()) {
        roots.add(der.unwrap()).unwrap();
    }
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
}

/// Sends one raw HTTP/1.1 request over TLS and reads the whole response.
/// A failed handshake is an `Err`.
async fn tls_http(
    client: &tokio_rustls::TlsConnector,
    addr: std::net::SocketAddr,
    req: String,
) -> std::io::Result<String> {
    use rustls::pki_types::ServerName;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let tcp = tokio::net::TcpStream::connect(addr).await?;
    let name = ServerName::IpAddress(std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST).into());
    let mut s = timeout(HANG, client.connect(name, tcp))
        .await
        .expect("handshake timed out")?;
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    match timeout(HANG, s.read_to_end(&mut buf))
        .await
        .expect("response timed out")
    {
        Ok(_) => {}
        // A server that closes without close_notify still sent its response.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {}
        Err(e) => return Err(e),
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

fn raw_status_get(host: &str, origin: Option<&str>) -> String {
    let origin = origin
        .map(|o| format!("Origin: {o}\r\n"))
        .unwrap_or_default();
    format!("GET /v1/status HTTP/1.1\r\nHost: {host}\r\n{origin}Connection: close\r\n\r\n")
}

fn raw_sign_post(host: &str, origin: &str) -> String {
    let body = sign_body(&[7; 32]).to_string();
    format!(
        "POST /v1/sign HTTP/1.1\r\nHost: {host}\r\nOrigin: {origin}\r\n\
         Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

/// The status line and the body of a raw response, without the headers that
/// change between calls (such as `date`).
fn status_and_body(text: &str) -> (&str, &str) {
    let status = text.lines().next().unwrap_or_default();
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or_default();
    (status, body)
}

#[tokio::test]
async fn one_port_serves_tls_and_http() {
    let h = harness(FakeBackend::new());
    let s = serve_tls(&h, ServeLimits::default()).await;
    let host = format!("127.0.0.1:{}", s.addr.port());
    let req = raw_status_get(&host, Some(ALLOWED));

    let text = tls_http(&s.client, s.addr, req.clone()).await.unwrap();
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(
        text.contains(&format!("access-control-allow-origin: {ALLOWED}\r\n")),
        "{text}"
    );
    assert!(text.contains("\"certificates\":1"), "{text}");

    let text = raw_http(s.addr, req).await;
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(
        text.contains(&format!("access-control-allow-origin: {ALLOWED}\r\n")),
        "{text}"
    );
}

#[tokio::test]
async fn host_and_origin_checks_apply_over_tls() {
    let h = harness(FakeBackend::new());
    let evil = "https://evil.example";
    h.state
        .sites
        .write()
        .unwrap()
        .block(evil, None, time::OffsetDateTime::UNIX_EPOCH);
    let s = serve_tls(&h, ServeLimits::default()).await;
    let port = s.addr.port();

    // A foreign Host is refused the same way over both.
    let req = raw_status_get(&format!("evil.example:{port}"), Some(ALLOWED));
    let over_tls = tls_http(&s.client, s.addr, req.clone()).await.unwrap();
    let over_http = raw_http(s.addr, req).await;
    assert!(over_http.starts_with("HTTP/1.1 403"), "{over_http}");
    assert!(over_http.contains("origin_not_allowed"), "{over_http}");
    assert_eq!(status_and_body(&over_tls), status_and_body(&over_http));
    assert!(
        !over_tls.contains("access-control-allow-origin"),
        "{over_tls}"
    );

    // So is the loopback host on another port.
    let req = raw_status_get("127.0.0.1:52080", Some(ALLOWED));
    let over_tls = tls_http(&s.client, s.addr, req.clone()).await.unwrap();
    let over_http = raw_http(s.addr, req).await;
    assert!(over_http.starts_with("HTTP/1.1 403"), "{over_http}");
    assert_eq!(status_and_body(&over_tls), status_and_body(&over_http));

    // A sign request from a blocked origin gets the same refusal, no dialog.
    let req = raw_sign_post(&format!("127.0.0.1:{port}"), evil);
    let over_tls = tls_http(&s.client, s.addr, req.clone()).await.unwrap();
    let over_http = raw_http(s.addr, req).await;
    assert!(over_http.starts_with("HTTP/1.1 403"), "{over_http}");
    assert!(over_http.contains("origin_not_allowed"), "{over_http}");
    assert_eq!(status_and_body(&over_tls), status_and_body(&over_http));
    assert!(
        !over_tls.contains("access-control-allow-origin"),
        "{over_tls}"
    );
    assert_eq!(h.backend.signs.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn switching_tls_off_fails_handshakes_and_keeps_http() {
    let h = harness(FakeBackend::new());
    let s = serve_tls(&h, ServeLimits::default()).await;
    let req = raw_status_get(&format!("127.0.0.1:{}", s.addr.port()), Some(ALLOWED));
    let text = tls_http(&s.client, s.addr, req.clone()).await.unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");

    *s.switch.write().unwrap() = None;
    assert!(tls_http(&s.client, s.addr, req.clone()).await.is_err());
    let text = raw_http(s.addr, req.clone()).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");

    // And back on, without a restart.
    let cert = https::generate(time::OffsetDateTime::now_utc()).unwrap();
    *s.switch.write().unwrap() = Some(https::server_config(&cert).unwrap());
    let text = tls_http(&tls_client(&cert), s.addr, req).await.unwrap();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
}

#[tokio::test]
async fn silent_connection_still_times_out_with_tls_on() {
    use tokio::io::AsyncReadExt;
    let h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_millis(300),
        ..ServeLimits::default()
    };
    let s = serve_tls(&h, limits).await;
    let mut c = tokio::net::TcpStream::connect(s.addr).await.unwrap();
    let mut buf = [0u8; 16];
    let n = timeout(Duration::from_secs(2), c.read(&mut buf))
        .await
        .expect("a silent connection must be dropped")
        .unwrap();
    assert_eq!(n, 0);
}

#[tokio::test]
async fn tls_handshake_that_stalls_is_dropped() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let h = harness(FakeBackend::new());
    let limits = ServeLimits {
        header_read_timeout: Duration::from_millis(300),
        max_connections: 1,
        ..ServeLimits::default()
    };
    let s = serve_tls(&h, limits).await;
    let mut c = tokio::net::TcpStream::connect(s.addr).await.unwrap();
    c.write_all(&[0x16]).await.unwrap();
    let mut buf = [0u8; 16];
    let read = timeout(Duration::from_secs(2), c.read(&mut buf))
        .await
        .expect("a stalled handshake must be dropped");
    assert!(matches!(read, Ok(0) | Err(_)), "{read:?}");
    // Its slot came back.
    let get = raw_status_get(&format!("127.0.0.1:{}", s.addr.port()), None);
    let text = raw_http(s.addr, get).await;
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
}

#[tokio::test]
async fn shutdown_does_not_wait_for_a_stalled_tls_handshake() {
    use tokio::io::AsyncWriteExt;
    let h = harness(FakeBackend::new());
    let s = serve_tls(&h, ServeLimits::default()).await;
    let mut c = tokio::net::TcpStream::connect(s.addr).await.unwrap();
    c.write_all(&[0x16]).await.unwrap();
    // Let the server accept it before stopping.
    tokio::time::sleep(Duration::from_millis(100)).await;
    s.stop.send(()).unwrap();
    timeout(Duration::from_secs(2), s.task)
        .await
        .expect("shutdown waited for a half-open handshake")
        .unwrap();
}

#[tokio::test]
async fn token_removed_during_sign_forgets_remembered_pin() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::TokenRemoved)));
    remember(&h, "123456");
    let pending = h.spawn(sign_req(ALLOWED, &sign_body(&[7; 32])));
    let a = h.next_approval().await;
    a.reply
        .send(ApprovalDecision::ApproveWithRememberedPin {
            silent_10min: false,
        })
        .ok()
        .unwrap();
    let (status, _, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(body["error"], "token_removed");
    assert!(h.state.policy.lock().unwrap().pin_for(SERIAL).is_none());
}

#[tokio::test]
async fn silent_token_removed_forgets_pin_and_grant() {
    let mut h = harness(FakeBackend::with(|_| Err(OvnpError::TokenRemoved)));
    grant_silent(&h, "123456");
    let (status, _, _) = call(h.app.clone(), sign_req(ALLOWED, &sign_body(&[7; 32]))).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let p = h.state.policy.lock().unwrap();
    assert!(p.pin_for(SERIAL).is_none());
    assert!(!p.silent_allowed(ALLOWED, &cert_id(), SERIAL));
    drop(p);
    assert!(no_approval(&h.drain()));
}
