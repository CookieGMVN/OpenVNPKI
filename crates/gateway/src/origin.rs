//! Origin policy and hand-written CORS. Only allowlisted origins get CORS
//! headers; an unknown origin is either asked about or blocked.

use std::sync::atomic::Ordering;

use axum::extract::{Request, State};
use axum::http::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    ACCESS_CONTROL_MAX_AGE, ORIGIN, VARY,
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

fn add_cors(headers: &mut HeaderMap, origin: HeaderValue) {
    headers.insert(ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(VARY, HeaderValue::from_static("origin"));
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
    // still ask the user; that request does the gating.
    if !is_allowed(&app, &norm) && !app.state.ask_unknown.load(Ordering::SeqCst) {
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
    if !is_allowed(app, &norm) {
        if ask_user(app, &norm).await {
            // Cannot fail: `norm` is already normalized.
            let _ = app
                .state
                .sites
                .write()
                .expect("sites lock")
                .allow(&norm, SiteKind::Website);
        } else {
            app.state.sites.write().expect("sites lock").block(
                &norm,
                None,
                time::OffsetDateTime::now_utc(),
            );
            app.record(&norm, gate.action, None, None, Outcome::Blocked);
            return ApiError::ORIGIN_NOT_ALLOWED.into_response();
        }
    }
    req.extensions_mut().insert(RequestOrigin(norm));
    let mut resp = next.run(req).await;
    add_cors(resp.headers_mut(), raw);
    resp
}

/// True only if asking is enabled and the user said yes. A dropped reply or a
/// closed event channel counts as no.
async fn ask_user(app: &App, origin: &str) -> bool {
    if !app.state.ask_unknown.load(Ordering::SeqCst) {
        return false;
    }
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
