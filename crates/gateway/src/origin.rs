//! Origin policy and hand-written CORS. Protected endpoints send CORS
//! headers only to allowed origins; an unknown origin is either asked about
//! or blocked. `/v1/status` is readable by any origin a preflight would pass.

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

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

/// A blocked origin is logged at most once per this window.
const BLOCKED_LOG_WINDOW: Duration = Duration::from_secs(60);

/// Coalesces Blocked log entries: a blocked site that keeps calling leaves
/// one entry a minute, not one per request.
#[derive(Default)]
pub(crate) struct BlockedLog {
    /// Origins logged within the window, and when.
    last: HashMap<String, Instant>,
}

impl BlockedLog {
    /// True if a refusal of `origin` at `now` should be logged; records it.
    fn should_log(&mut self, origin: &str, now: Instant) -> bool {
        self.last
            .retain(|_, at| now.saturating_duration_since(*at) < BLOCKED_LOG_WINDOW);
        if self.last.contains_key(origin) {
            return false;
        }
        self.last.insert(origin.to_owned(), now);
        true
    }
}

/// The raw `Origin` header (echoed back in ACAO, as the browser compares it
/// byte for byte) and its normalized form.
fn origin_of(headers: &HeaderMap) -> Option<(HeaderValue, String)> {
    let raw = headers.get(ORIGIN)?;
    let norm = normalize_origin(raw.to_str().ok()?)?;
    Some((raw.clone(), norm))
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

/// Whether a preflight from an origin in `status` passes: allowed, or
/// unknown while the helper may still ask the user. Blocked never passes.
fn passes_preflight(app: &App, status: &SiteStatus) -> bool {
    match status {
        SiteStatus::Allowed => true,
        SiteStatus::Blocked => false,
        SiteStatus::Unknown => app.state.ask_unknown.load(Ordering::SeqCst),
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
    // still ask the user; that request does the gating.
    if !passes_preflight(&app, &site_status(&app, &norm)) {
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

/// Whether `/v1/status` may include the token and certificate counts: only
/// for an allowed origin. Put into request extensions by [`status_cors`].
#[derive(Clone, Copy)]
pub(crate) struct ShowCounts(pub(crate) bool);

/// For `/v1/status`, which pages call to discover the helper before the
/// user has allowed them: CORS headers for every origin a preflight would
/// pass, so discovery works for a site that is not allowed yet. Only allowed
/// origins see the counts. Never prompts, blocks or logs.
pub(crate) async fn status_cors(State(app): State<App>, mut req: Request, next: Next) -> Response {
    let origin = origin_of(req.headers());
    let status = origin.as_ref().map(|(_, norm)| site_status(&app, norm));
    let cors = status.as_ref().is_some_and(|s| passes_preflight(&app, s));
    let counts = matches!(status, Some(SiteStatus::Allowed));
    req.extensions_mut().insert(ShowCounts(counts));
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    // The body and headers depend on the origin, whoever asks.
    headers.insert(VARY, HeaderValue::from_static("origin"));
    if let Some((raw, _)) = origin.filter(|_| cors) {
        add_cors(headers, raw);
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
        // Refreshes the attempt time on every request, logged or not.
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
        let log = app
            .blocked_log
            .lock()
            .expect("blocked log lock")
            .should_log(&norm, Instant::now());
        if log {
            app.record(&norm, gate.action, None, None, Outcome::Blocked);
        }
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
                app.state
                    .sites
                    .write()
                    .expect("sites lock")
                    .deny_by_user(origin, time::OffsetDateTime::now_utc());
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

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::*;

    #[test]
    fn blocked_log_coalesces_per_origin_per_minute() {
        let mut log = BlockedLog::default();
        let t0 = Instant::now();
        assert!(log.should_log("https://a.example", t0));
        assert!(!log.should_log("https://a.example", t0 + Duration::from_secs(30)));
        assert!(log.should_log("https://b.example", t0 + Duration::from_secs(30)));
        assert!(!log.should_log("https://a.example", t0 + Duration::from_secs(59)));
        assert!(log.should_log("https://a.example", t0 + Duration::from_secs(61)));
        // Old origins are forgotten, so the map does not grow without bound.
        assert!(log.should_log("https://c.example", t0 + Duration::from_secs(200)));
        assert_eq!(log.last.len(), 1);
    }
}
