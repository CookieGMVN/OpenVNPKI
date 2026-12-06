//! Origin policy and hand-written CORS. Only allowlisted origins get CORS
//! headers; an unknown origin is either asked about or blocked.

use std::sync::atomic::Ordering;

use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, HOST, ORIGIN, VARY,
};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ovnp_core::{Action, Outcome};
use ovnp_store::{SiteKind, normalize_origin};
use tokio::sync::oneshot;

use crate::events::{ConnectRequest, GatewayEvent};
use crate::routes::{ApiError, PATHS};
use crate::server::App;

const ALLOW_PRIVATE_NETWORK: &str = "access-control-allow-private-network";
const REQUEST_PRIVATE_NETWORK: &str = "access-control-request-private-network";

/// The caller's normalized origin, put into request extensions by [`gate`].
#[derive(Clone)]
pub(crate) struct RequestOrigin(pub(crate) String);

/// State for [`gate`]: which action a blocked attempt is logged as.
#[derive(Clone)]
pub(crate) struct Gate {
    pub(crate) app: App,
    pub(crate) action: Action,
}

/// The raw `Origin` header (echoed back in ACAO, as the browser compares it
/// byte for byte) and its normalized form.
fn origin_of(headers: &HeaderMap) -> Option<(HeaderValue, String)> {
    let raw = headers.get(ORIGIN)?;
    let norm = normalize_origin(raw.to_str().ok()?)?;
    Some((raw.clone(), norm))
}

fn is_allowed(app: &App, origin: &str) -> bool {
    app.state
        .sites
        .read()
        .expect("sites lock")
        .is_allowed(origin)
}

enum SiteStatus {
    Allowed,
    Blocked,
    Unknown,
}

/// `origin` must already be normalized.
fn site_status(app: &App, origin: &str) -> SiteStatus {
    let sites = app.state.sites.read().expect("sites lock");
    if sites.is_allowed(origin) {
        SiteStatus::Allowed
    } else if sites.blocked.iter().any(|b| b.origin == origin) {
        SiteStatus::Blocked
    } else {
        SiteStatus::Unknown
    }
}

fn add_cors(headers: &mut HeaderMap, origin: HeaderValue) {
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(VARY, HeaderValue::from_static("origin"));
}

/// True if `host` (a `Host` header value) names this machine's loopback
/// listener: `127.0.0.1` or `localhost`, case-insensitive, with the bound
/// port when it is known (any port, or none, when it is not).
fn host_ok(host: &str, bound_port: Option<u16>) -> bool {
    let (name, port) = match host.rsplit_once(':') {
        Some((name, port)) => match port.parse::<u16>() {
            Ok(p) if port.bytes().all(|b| b.is_ascii_digit()) => (name, Some(p)),
            _ => return false,
        },
        None => (host, None),
    };
    let loopback = name.eq_ignore_ascii_case("127.0.0.1") || name.eq_ignore_ascii_case("localhost");
    let port_ok = match bound_port {
        Some(bound) => port == Some(bound),
        None => true,
    };
    loopback && port_ok
}

/// Defense in depth against DNS rebinding: every request, preflights and
/// `/v1/status` included, must address the loopback listener by name.
pub(crate) async fn host_check(State(app): State<App>, req: Request, next: Next) -> Response {
    // HTTP/1.1 sends `Host`; HTTP/2 carries the authority in the URI instead.
    let host = match req.headers().get(HOST) {
        Some(v) => v.to_str().ok().map(str::to_owned),
        None => req.uri().authority().map(|a| a.as_str().to_owned()),
    };
    if !host.is_some_and(|h| host_ok(&h, app.bound_port)) {
        return ApiError::ORIGIN_NOT_ALLOWED.into_response();
    }
    next.run(req).await
}

/// Answers CORS preflights for the API paths; passes everything else on.
pub(crate) async fn preflight(State(app): State<App>, req: Request, next: Next) -> Response {
    if req.method() != Method::OPTIONS || !PATHS.contains(&req.uri().path()) {
        return next.run(req).await;
    }
    let Some((raw, norm)) = origin_of(req.headers()) else {
        return ApiError::ORIGIN_NOT_ALLOWED.into_response();
    };
    // An unknown origin passes the preflight only when the real request may
    // still ask the user; that request does the gating. Blocked never passes.
    let pass = match site_status(&app, &norm) {
        SiteStatus::Allowed => true,
        SiteStatus::Blocked => false,
        SiteStatus::Unknown => app.state.ask_unknown.load(Ordering::SeqCst),
    };
    if !pass {
        return ApiError::ORIGIN_NOT_ALLOWED.into_response();
    }
    let wants_private_network = req
        .headers()
        .get(REQUEST_PRIVATE_NETWORK)
        .is_some_and(|v| v.as_bytes().eq_ignore_ascii_case(b"true"));
    let mut resp = StatusCode::NO_CONTENT.into_response();
    let h = resp.headers_mut();
    add_cors(h, raw);
    h.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("content-type"),
    );
    h.insert(ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    if wants_private_network {
        h.insert(ALLOW_PRIVATE_NETWORK, HeaderValue::from_static("true"));
    }
    resp
}

/// For endpoints anyone may call: adds CORS headers only for allowed origins.
pub(crate) async fn cors_if_allowed(State(app): State<App>, req: Request, next: Next) -> Response {
    let allowed = origin_of(req.headers()).filter(|(_, norm)| is_allowed(&app, norm));
    let mut resp = next.run(req).await;
    if let Some((raw, _)) = allowed {
        add_cors(resp.headers_mut(), raw);
    }
    resp
}

/// For protected endpoints: requires an allowed origin, asking the user about
/// an unknown one when `ask_unknown` is on.
pub(crate) async fn gate(State(gate): State<Gate>, mut req: Request, next: Next) -> Response {
    let app = &gate.app;
    let Some((raw, norm)) = origin_of(req.headers()) else {
        return ApiError::ORIGIN_NOT_ALLOWED.into_response();
    };
    if !admit(app, &norm).await {
        app.state.sites.write().expect("sites lock").block(
            &norm,
            None,
            time::OffsetDateTime::now_utc(),
        );
        app.state
            .policy
            .lock()
            .expect("policy lock")
            .revoke_origin(&norm);
        app.record(&norm, gate.action, None, None, Outcome::Blocked);
        return ApiError::ORIGIN_NOT_ALLOWED.into_response();
    }
    req.extensions_mut().insert(RequestOrigin(norm));
    let mut resp = next.run(req).await;
    add_cors(resp.headers_mut(), raw);
    resp
}

/// Whether `origin` may proceed. Only an unknown origin (neither allowed nor
/// blocked) can cause a prompt, and prompts are serialized: a request that
/// waited for another's prompt re-checks the lists and so shares its answer
/// instead of asking again.
async fn admit(app: &App, origin: &str) -> bool {
    match site_status(app, origin) {
        SiteStatus::Allowed => return true,
        SiteStatus::Blocked => return false,
        SiteStatus::Unknown if !app.state.ask_unknown.load(Ordering::SeqCst) => return false,
        SiteStatus::Unknown => {}
    }
    let _one_prompt = app.connect_lock.lock().await;
    match site_status(app, origin) {
        SiteStatus::Allowed => true,
        SiteStatus::Blocked => false,
        SiteStatus::Unknown => {
            let yes = ask_user(app, origin).await;
            // An origin that had to ask again was removed or never allowed:
            // no grant from before may carry over, whatever the answer.
            app.state
                .policy
                .lock()
                .expect("policy lock")
                .revoke_origin(origin);
            if yes {
                // Cannot fail: `origin` is already normalized.
                let _ = app
                    .state
                    .sites
                    .write()
                    .expect("sites lock")
                    .allow(origin, SiteKind::Website);
            } else {
                // Recorded before the lock is released, so waiters see it.
                app.state.sites.write().expect("sites lock").block(
                    origin,
                    None,
                    time::OffsetDateTime::now_utc(),
                );
            }
            yes
        }
    }
}

/// True only if the user said yes. A dropped reply or a
/// closed event channel counts as no.
async fn ask_user(app: &App, origin: &str) -> bool {
    let (reply, rx) = oneshot::channel();
    let sent = app
        .state
        .events
        .send(GatewayEvent::Connect(ConnectRequest {
            origin: origin.to_string(),
            reply,
        }))
        .await;
    sent.is_ok() && rx.await.unwrap_or(false)
}
