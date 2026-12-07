//! The `/v1` endpoints and the approval-and-sign flow.

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Bytes;
use axum::extract::rejection::BytesRejection;
use axum::extract::{DefaultBodyLimit, Extension, State};
use axum::http::StatusCode;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ovnp_core::{
    Action, CertId, CertInfo, DigestAlg, DocumentMeta, KeyKind, Outcome, OvnpError, PinState,
    SignRequest, SignResult, TokenInfo,
};
use ovnp_store::RememberPin;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::events::{ApprovalDecision, ApprovalRequest, GatewayEvent};
use crate::origin::{self, Gate, RequestOrigin, ShowCounts};
use crate::server::App;

pub(crate) const PATHS: [&str; 4] = ["/v1/status", "/v1/certificates", "/v1/sign", "/v1/sign/xml"];
const BODY_LIMIT: usize = 64 * 1024;
/// Whole documents are larger than digests: an invoice with many lines
/// easily passes 64 KiB, and base64 adds a third.
const XML_BODY_LIMIT: usize = 4 * 1024 * 1024;
const DIGEST_LEN: usize = 32;

/// Approval ids, unique for the life of the process: Pause and Resume build
/// a new router on the same state, and the app tells dialogs apart by id.
static NEXT_APPROVAL_ID: AtomicU64 = AtomicU64::new(1);

pub(crate) fn build(app: App) -> Router {
    let gate = |action| {
        from_fn_with_state(
            Gate {
                app: app.clone(),
                action,
            },
            origin::gate,
        )
    };
    let deadline = |limit| {
        from_fn_with_state(
            BodyDeadline {
                app: app.clone(),
                limit,
            },
            body_deadline,
        )
    };
    Router::new()
        .route(
            "/v1/status",
            get(status).route_layer(from_fn_with_state(app.clone(), origin::status_cors)),
        )
        .route(
            "/v1/certificates",
            get(certificates).route_layer(gate(Action::ListCertificates)),
        )
        .route(
            "/v1/sign",
            post(sign)
                .route_layer(deadline(BODY_LIMIT))
                .route_layer(gate(Action::Sign)),
        )
        .route(
            "/v1/sign/xml",
            post(sign_xml)
                .route_layer(DefaultBodyLimit::max(XML_BODY_LIMIT))
                .route_layer(deadline(XML_BODY_LIMIT))
                .route_layer(gate(Action::Sign)),
        )
        .layer(from_fn_with_state(app.clone(), origin::preflight))
        // Outermost: refuse non-loopback Host headers (DNS rebinding).
        .layer(from_fn_with_state(app.clone(), origin::host_check))
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        // Outermost of all: a shutdown ends every request still in flight.
        .layer(from_fn_with_state(app.clone(), cancel_on_shutdown))
        .with_state(app)
}

#[derive(Clone)]
struct BodyDeadline {
    app: App,
    limit: usize,
}

/// Reads the whole request body within `body_read_timeout`, so a client
/// that trickles its body cannot hold a connection slot. Answers `408` (no
/// body) when it is late and `413` when it is over the route's limit.
async fn body_deadline(
    State(BodyDeadline { app, limit }): State<BodyDeadline>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let (parts, body) = req.into_parts();
    let read = axum::body::to_bytes(body, limit);
    match tokio::time::timeout(app.body_read_timeout, read).await {
        Err(_) => StatusCode::REQUEST_TIMEOUT.into_response(),
        Ok(Err(e)) if is_length_limit(&e) => StatusCode::PAYLOAD_TOO_LARGE.into_response(),
        Ok(Err(_)) => ApiError::BAD_REQUEST.into_response(),
        Ok(Ok(bytes)) => {
            next.run(axum::extract::Request::from_parts(parts, bytes.into()))
                .await
        }
    }
}

fn is_length_limit(e: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(s) = source {
        if s.is::<http_body_util::LengthLimitError>() {
            return true;
        }
        source = s.source();
    }
    false
}

/// Answers `cancelled` once the server starts shutting down. Dropping the
/// inner future drops any open dialog's reply (the app sees the request
/// withdrawn), logs Cancelled through the sign flow's outcome guard, and
/// abandons an unanswered Connect prompt without blocking the origin.
async fn cancel_on_shutdown(
    State(app): State<App>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    tokio::select! {
        resp = next.run(req) => resp,
        () = app.stopped() => ApiError::CANCELLED.into_response(),
    }
}

/// `{"error": code}` with its status.
#[derive(Clone, Copy, Debug)]
pub(crate) struct ApiError(StatusCode, &'static str);

impl ApiError {
    pub(crate) const BAD_REQUEST: Self = Self(StatusCode::BAD_REQUEST, "bad_request");
    pub(crate) const BAD_DIGEST: Self = Self(StatusCode::BAD_REQUEST, "bad_digest");
    pub(crate) const BAD_DOCUMENT: Self = Self(StatusCode::BAD_REQUEST, "bad_document");
    pub(crate) const UNKNOWN_PROFILE: Self = Self(StatusCode::BAD_REQUEST, "unknown_profile");
    pub(crate) const ORIGIN_NOT_ALLOWED: Self = Self(StatusCode::FORBIDDEN, "origin_not_allowed");
    pub(crate) const DENIED: Self = Self(StatusCode::FORBIDDEN, "denied");
    /// 403 rather than a non-standard 499: the protocol uses RFC 9110 codes only.
    pub(crate) const CANCELLED: Self = Self(StatusCode::FORBIDDEN, "cancelled");
    pub(crate) const NO_SUCH_CERTIFICATE: Self = Self(StatusCode::NOT_FOUND, "no_such_certificate");
    pub(crate) const TOKEN_REMOVED: Self = Self(StatusCode::CONFLICT, "token_removed");
    pub(crate) const PIN_LOCKED: Self = Self(StatusCode::LOCKED, "pin_locked");
    pub(crate) const INTERNAL: Self = Self(StatusCode::INTERNAL_SERVER_ERROR, "internal");
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.0, Json(serde_json::json!({ "error": self.1 }))).into_response()
    }
}

async fn tokens(app: &App) -> Result<Vec<TokenInfo>, ApiError> {
    let backend = app.state.backend.clone();
    tokio::task::spawn_blocking(move || backend.tokens())
        .await
        .map_err(|_| ApiError::INTERNAL)
}

// ---- GET /v1/status ----

#[derive(Serialize)]
struct StatusJson {
    version: &'static str,
    /// Counts are shown to allowed origins only (protocol §6.1, §12).
    #[serde(skip_serializing_if = "Option::is_none")]
    tokens: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    certificates: Option<usize>,
}

async fn status(
    State(app): State<App>,
    Extension(ShowCounts(counts)): Extension<ShowCounts>,
) -> Result<Json<StatusJson>, ApiError> {
    let mut json = StatusJson {
        version: ovnp_core::VERSION,
        tokens: None,
        certificates: None,
    };
    if counts {
        let tokens = tokens(&app).await?;
        json.tokens = Some(tokens.len());
        json.certificates = Some(tokens.iter().map(|t| t.certs.len()).sum());
    }
    Ok(Json(json))
}

// ---- GET /v1/certificates ----

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CertJson {
    id: String,
    subject_cn: String,
    organization: Option<String>,
    tax_code: Option<String>,
    personal_id: Option<String>,
    issuer_cn: String,
    serial_hex: String,
    #[serde(with = "time::serde::rfc3339")]
    not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    not_after: OffsetDateTime,
    key: String,
    pin_state: &'static str,
    certificate: String,
}

impl CertJson {
    fn new(c: &CertInfo, pin_state: PinState) -> Self {
        CertJson {
            id: c.id.0.clone(),
            subject_cn: c.subject_cn.clone(),
            organization: c.organization.clone(),
            tax_code: c.tax_code.clone(),
            personal_id: c.personal_id.clone(),
            issuer_cn: c.issuer_cn.clone(),
            serial_hex: c.serial_hex.clone(),
            not_before: c.not_before,
            not_after: c.not_after,
            key: match c.key {
                KeyKind::Rsa { bits } => format!("RSA-{bits}"),
                KeyKind::EcP256 => "EC-P256".to_string(),
            },
            pin_state: match pin_state {
                PinState::Ok => "ok",
                PinState::CountLow => "count_low",
                PinState::FinalTry => "final_try",
                PinState::Locked => "locked",
            },
            certificate: B64.encode(&c.der),
        }
    }
}

async fn certificates(State(app): State<App>) -> Result<Json<Vec<CertJson>>, ApiError> {
    let tokens = tokens(&app).await?;
    Ok(Json(
        tokens
            .iter()
            .flat_map(|t| t.certs.iter().map(|c| CertJson::new(c, t.pin_state)))
            .collect(),
    ))
}

// ---- POST /v1/sign ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct SignBody {
    cert_id: String,
    digest_alg: String,
    digest: String,
    document: DocumentBody,
}

#[derive(Deserialize)]
struct DocumentBody {
    name: String,
    kind: String,
    #[serde(default)]
    summary: Option<String>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SignJson {
    signature: String,
    certificate: String,
    public_key: String,
}

impl From<SignResult> for SignJson {
    fn from(r: SignResult) -> Self {
        SignJson {
            signature: B64.encode(&r.signature),
            certificate: B64.encode(&r.certificate_der),
            public_key: B64.encode(&r.public_key_spki),
        }
    }
}

fn parse_sign(body: &[u8], origin: String) -> Result<SignRequest, ApiError> {
    let b: SignBody = serde_json::from_slice(body).map_err(|_| ApiError::BAD_REQUEST)?;
    if b.digest_alg != "SHA-256" {
        return Err(ApiError::BAD_DIGEST);
    }
    let digest = B64.decode(&b.digest).map_err(|_| ApiError::BAD_DIGEST)?;
    if digest.len() != DIGEST_LEN {
        return Err(ApiError::BAD_DIGEST);
    }
    Ok(SignRequest {
        origin,
        cert_id: CertId(b.cert_id),
        digest_alg: DigestAlg::Sha256,
        digest,
        document: DocumentMeta {
            name: b.document.name,
            kind: b.document.kind,
            summary: b.document.summary,
            details: None,
            preview: None,
        },
    })
}

async fn sign(
    State(app): State<App>,
    Extension(RequestOrigin(origin)): Extension<RequestOrigin>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(b) => b,
        Err(r) if r.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            // The protocol defines no body for 413.
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        Err(_) => return ApiError::BAD_REQUEST.into_response(),
    };
    // Validate before anything reaches the user or the token.
    let req = match parse_sign(&body, origin) {
        Ok(r) => r,
        Err(e) => return e.into_response(),
    };
    match run_sign(&app, &req, |r| std::future::ready(Ok(r))).await {
        Ok(r) => Json(SignJson::from(r)).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Runs the approval-and-sign flow for `req` under the sign lock. `post`
/// turns the token's result into the response value; when it fails, the
/// request fails and that is the outcome logged.
async fn run_sign<T, Fut>(
    app: &App,
    req: &SignRequest,
    post: impl Fn(SignResult) -> Fut + Send + Sync,
) -> Result<T, ApiError>
where
    Fut: Future<Output = Result<T, OvnpError>> + Send,
    T: Send,
{
    // From here on exactly one outcome is logged: by `finish`, or as
    // Cancelled by the guard's drop if the client goes away first.
    let mut outcome = OutcomeGuard {
        app: app.clone(),
        origin: req.origin.clone(),
        document: req.document.name.clone(),
        cert_label: None,
        done: false,
    };
    let _serialized = app.sign_lock.lock().await;
    let result = sign_flow(app, req, &mut outcome, post).await;
    if !outcome.done {
        // An early `?` (e.g. a failed blocking task) is not a cancellation.
        outcome.finish(Outcome::Error("internal".into()));
    }
    result
}

// ---- POST /v1/sign/xml ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct XmlBody {
    cert_id: String,
    profile: String,
    xml: String,
}

#[derive(Serialize)]
struct XmlJson {
    xml: String,
    certificate: String,
}

async fn sign_xml(
    State(app): State<App>,
    Extension(RequestOrigin(origin)): Extension<RequestOrigin>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(b) => b,
        Err(r) if r.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        Err(_) => return ApiError::BAD_REQUEST.into_response(),
    };
    match sign_xml_flow(&app, &body, origin).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Reads the document, shows what OVNP read in the dialog, signs the
/// digest of its `SignedInfo` and returns the signed document. Nothing
/// reaches the user or the token until the document has been read.
async fn sign_xml_flow(app: &App, body: &[u8], origin: String) -> Result<XmlJson, ApiError> {
    let b: XmlBody = serde_json::from_slice(body).map_err(|_| ApiError::BAD_REQUEST)?;
    let bytes = B64.decode(&b.xml).map_err(|_| ApiError::BAD_REQUEST)?;
    if b.profile != ovnp_xmldsig::einvoice::PROFILE {
        return Err(ApiError::UNKNOWN_PROFILE);
    }
    let xml = String::from_utf8(bytes).map_err(|_| ApiError::BAD_DOCUMENT)?;
    let cert_id = CertId(b.cert_id);
    let Some((_, cert)) = find_cert(app, &cert_id).await? else {
        return Err(ApiError::NO_SUCH_CERTIFICATE);
    };
    // The heavy part (parsing and canonicalizing a large document) runs off
    // the async threads, a few documents at a time.
    let reading = app
        .xml_readers
        .clone()
        .acquire_owned()
        .await
        .map_err(|_| ApiError::INTERNAL)?;
    let prepared = tokio::task::spawn_blocking(move || {
        let _reading = reading;
        ovnp_xmldsig::einvoice::prepare(&xml, &cert, OffsetDateTime::now_utc())
    })
    .await
    .map_err(|_| ApiError::INTERNAL)?
    .map_err(|_| ApiError::BAD_DOCUMENT)?;
    let prepared = Arc::new(prepared);
    let req = SignRequest {
        origin,
        cert_id,
        digest_alg: DigestAlg::Sha256,
        digest: prepared.digest.to_vec(),
        document: DocumentMeta {
            name: prepared.name.clone(),
            kind: "xml".into(),
            summary: None,
            details: Some(prepared.details.clone()),
            preview: None,
        },
    };
    // The self-check re-parses the whole document, so it runs off the
    // async threads too.
    run_sign(app, &req, |r| {
        let prepared = Arc::clone(&prepared);
        async move {
            let unverified = || {
                OvnpError::Pkcs11(
                    "the token's signature did not verify against the certificate".into(),
                )
            };
            let signature = r.signature.clone();
            let xml = tokio::task::spawn_blocking(move || prepared.finish(&signature))
                .await
                .map_err(|_| unverified())?
                .map_err(|_| unverified())?;
            Ok(XmlJson {
                xml: B64.encode(xml),
                certificate: B64.encode(&r.certificate_der),
            })
        }
    })
    .await
}

/// Logs the request's single outcome. If dropped unfinished (the HTTP request
/// future was dropped mid-flow, e.g. client disconnect), logs Cancelled.
struct OutcomeGuard {
    app: App,
    origin: String,
    document: String,
    cert_label: Option<String>,
    done: bool,
}

impl OutcomeGuard {
    fn record(&self, outcome: Outcome) {
        self.app.record(
            &self.origin,
            Action::Sign,
            Some(self.document.clone()),
            self.cert_label.clone(),
            outcome,
        );
    }

    /// Records the final outcome and disarms the guard.
    fn finish(&mut self, outcome: Outcome) {
        self.done = true;
        self.record(outcome);
    }

    /// Maps a sign error to its response, logging it as the final outcome.
    /// The `OvnpError` messages never contain a PIN.
    fn fail(&mut self, e: OvnpError) -> ApiError {
        match e {
            OvnpError::TokenRemoved => {
                self.finish(Outcome::TokenRemoved);
                ApiError::TOKEN_REMOVED
            }
            OvnpError::PinLocked => {
                self.finish(Outcome::Error(e.to_string()));
                ApiError::PIN_LOCKED
            }
            OvnpError::NoSuchCert => {
                self.finish(Outcome::Error(e.to_string()));
                ApiError::NO_SUCH_CERTIFICATE
            }
            other => {
                self.finish(Outcome::Error(other.to_string()));
                ApiError::INTERNAL
            }
        }
    }
}

impl Drop for OutcomeGuard {
    fn drop(&mut self) {
        if !self.done {
            self.record(Outcome::Cancelled);
        }
    }
}

async fn sign_with(
    app: &App,
    req: &SignRequest,
    pin: Zeroizing<String>,
) -> Result<SignResult, OvnpError> {
    let backend = app.state.backend.clone();
    let cert = req.cert_id.clone();
    let alg = req.digest_alg;
    let digest = req.digest.clone();
    tokio::task::spawn_blocking(move || backend.sign(&cert, alg, &digest, &pin))
        .await
        .unwrap_or_else(|_| Err(OvnpError::Pkcs11("sign task failed".into())))
}

async fn find_cert(app: &App, id: &CertId) -> Result<Option<(TokenInfo, CertInfo)>, ApiError> {
    Ok(tokens(app).await?.into_iter().find_map(|t| {
        let c = t.certs.iter().find(|c| &c.id == id)?.clone();
        Some((t, c))
    }))
}

/// The token's retry state after a wrong PIN, for the next dialog. A locked
/// or vanished token ends the request instead (423 / 409), with no dialog.
async fn fresh_pin_state(
    app: &App,
    serial: &str,
    outcome: &mut OutcomeGuard,
) -> Result<PinState, ApiError> {
    match tokens(app).await?.into_iter().find(|t| t.serial == serial) {
        None => {
            forget_if_removed(app, serial, &OvnpError::TokenRemoved);
            Err(outcome.fail(OvnpError::TokenRemoved))
        }
        Some(t) if t.pin_state == PinState::Locked => Err(outcome.fail(OvnpError::PinLocked)),
        Some(t) => Ok(t.pin_state),
    }
}

/// The approval-and-sign sequence. Runs under `sign_lock`. `post` runs on
/// the token's result before the outcome is logged.
async fn sign_flow<T, Fut>(
    app: &App,
    req: &SignRequest,
    outcome: &mut OutcomeGuard,
    post: impl Fn(SignResult) -> Fut + Send + Sync,
) -> Result<T, ApiError>
where
    Fut: Future<Output = Result<T, OvnpError>> + Send,
    T: Send,
{
    let Some((token, cert)) = find_cert(app, &req.cert_id).await? else {
        return Err(outcome.fail(OvnpError::NoSuchCert));
    };
    outcome.cert_label = Some(cert.subject_cn.clone());
    let serial = token.serial.clone();
    if token.pin_state == PinState::Locked {
        return Err(outcome.fail(OvnpError::PinLocked));
    }

    // Silent path: a live grant plus a remembered PIN skip the dialog, and
    // only while the site is still allowed and not set to ask every time.
    // (The origin gate admitted it when the request arrived; the lists may
    // have changed while it waited for the sign lock.)
    let silent_pin = {
        let site_permits = {
            let sites = app.state.sites.read().expect("sites lock");
            sites
                .allowed
                .iter()
                .any(|a| a.origin == req.origin && !a.ask_every_time)
        };
        let mut policy = app.state.policy.lock().expect("policy lock");
        if !site_permits {
            policy.revoke_origin(&req.origin);
        }
        if site_permits && policy.silent_allowed(&req.origin, &cert.id, &serial) {
            policy.pin_for(&serial)
        } else {
            None
        }
    };
    let mut pin_state = token.pin_state;
    if let Some(pin) = silent_pin {
        // A silent signature must never go out unannounced: reserve room for
        // SilentSigned before signing. A closed channel (no UI) means no
        // silent sign; the dialog path below then ends as cancelled.
        if let Ok(permit) = app.state.events.reserve().await {
            let signed = match sign_with(app, req, pin).await {
                Ok(r) => post(r).await,
                Err(e) => Err(e),
            };
            match signed {
                Ok(r) => {
                    permit.send(GatewayEvent::SilentSigned {
                        origin: req.origin.clone(),
                        document: req.document.name.clone(),
                    });
                    outcome.finish(Outcome::SignedSilently);
                    return Ok(r);
                }
                Err(OvnpError::PinIncorrect) => {
                    drop(permit);
                    // The stored PIN went stale: drop it and its grants, then ask.
                    app.state
                        .policy
                        .lock()
                        .expect("policy lock")
                        .forget_token(&serial);
                    outcome.record(Outcome::WrongPin);
                    pin_state = fresh_pin_state(app, &serial, outcome).await?;
                }
                Err(e) => {
                    // Free the reserved slot so the outcome's Logged event fits.
                    drop(permit);
                    forget_if_removed(app, &serial, &e);
                    return Err(outcome.fail(e));
                }
            }
        }
    }

    // Dialog path. A wrong PIN re-asks under the same id.
    let id = NEXT_APPROVAL_ID.fetch_add(1, Ordering::Relaxed);
    let mut previous_error = None;
    loop {
        let pin_remembered = app
            .state
            .policy
            .lock()
            .expect("policy lock")
            .pin_for(&serial)
            .is_some();
        let (reply, rx) = oneshot::channel();
        let ask = GatewayEvent::Approval(ApprovalRequest {
            id,
            request: req.clone(),
            cert: cert.clone(),
            token_serial: serial.clone(),
            pin_state,
            previous_error: previous_error.take(),
            pin_remembered,
            reply,
        });
        if app.state.events.send(ask).await.is_err() {
            outcome.finish(Outcome::Cancelled);
            return Err(ApiError::CANCELLED);
        }
        // If this future is dropped here, `rx` drops with it, closing the
        // UI's `reply`, and `outcome` logs Cancelled.
        let decision = match rx.await {
            Ok(d) => d,
            Err(_) => {
                outcome.finish(Outcome::Cancelled);
                return Err(ApiError::CANCELLED);
            }
        };
        // `typed` is false when the user chose the remembered PIN.
        let (pin, remember, silent_10min, typed) = match decision {
            ApprovalDecision::Deny => {
                outcome.finish(Outcome::Denied);
                return Err(ApiError::DENIED);
            }
            ApprovalDecision::Approve {
                pin,
                remember,
                silent_10min,
            } => (pin, remember, silent_10min, true),
            ApprovalDecision::ApproveWithRememberedPin { silent_10min } => {
                let stored = app
                    .state
                    .policy
                    .lock()
                    .expect("policy lock")
                    .pin_for(&serial);
                match stored {
                    Some(pin) => (pin, false, silent_10min, false),
                    // Expired or cleared (screen lock) while the dialog was
                    // open: sign nothing, ask for the PIN instead.
                    None => continue,
                }
            }
        };
        match sign_with(app, req, pin.clone()).await {
            Ok(r) => {
                // The PIN was right whatever `post` says, so it is kept.
                {
                    let mode = *app.state.remember_mode.read().expect("remember lock");
                    let mut policy = app.state.policy.lock().expect("policy lock");
                    // A remembered PIN keeps its original expiry: using it
                    // does not extend the time it is held.
                    if typed && remember && mode != RememberPin::Never {
                        policy.remember_pin(&serial, pin, mode);
                    }
                    if silent_10min {
                        policy.grant_silent(&req.origin, &cert.id);
                    }
                }
                return match post(r).await {
                    Ok(t) => {
                        outcome.finish(Outcome::Signed);
                        Ok(t)
                    }
                    Err(e) => Err(outcome.fail(e)),
                };
            }
            Err(OvnpError::PinIncorrect) => {
                if !typed {
                    // The remembered PIN went stale: drop it and its grants.
                    app.state
                        .policy
                        .lock()
                        .expect("policy lock")
                        .forget_token(&serial);
                }
                outcome.record(Outcome::WrongPin);
                pin_state = fresh_pin_state(app, &serial, outcome).await?;
                previous_error = Some("pin_incorrect".to_string());
            }
            Err(e) => {
                forget_if_removed(app, &serial, &e);
                return Err(outcome.fail(e));
            }
        }
    }
}

/// A token that vanished mid-sign may be back before the next poll notices
/// (a quick re-plug), so its remembered PIN and grants go now.
fn forget_if_removed(app: &App, serial: &str, e: &OvnpError) {
    if matches!(e, OvnpError::TokenRemoved) {
        app.state
            .policy
            .lock()
            .expect("policy lock")
            .forget_token(serial);
    }
}
