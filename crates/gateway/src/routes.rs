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
    Action, CertId, CertInfo, DetailLabel, DetailRow, DetailWarning, DigestAlg, DocumentDetails,
    DocumentKind, DocumentMeta, KeyKind, Outcome, OvnpError, PinState, SignRequest, SignResult,
    TokenInfo,
};
use ovnp_store::RememberPin;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use zeroize::Zeroizing;

use crate::events::{ApprovalDecision, ApprovalRequest, GatewayEvent};
use crate::origin::{self, Gate, RequestOrigin, ShowCounts};
use crate::server::App;

pub(crate) const PATHS: [&str; 5] = [
    "/v1/status",
    "/v1/certificates",
    "/v1/sign",
    "/v1/sign/xml",
    "/v1/sign/pdf",
];
const BODY_LIMIT: usize = 64 * 1024;
/// Whole documents are larger than digests: an invoice with many lines
/// easily passes 64 KiB, and base64 adds a third.
const XML_BODY_LIMIT: usize = 4 * 1024 * 1024;
/// A PDF up to 16 MiB decoded travels as base64 inside this.
const PDF_BODY_LIMIT: usize = 22 * 1024 * 1024;
/// The largest PDF accepted, decoded.
const PDF_MAX: usize = 16 * 1024 * 1024;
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
        .route(
            "/v1/sign/pdf",
            post(sign_pdf)
                .route_layer(DefaultBodyLimit::max(PDF_BODY_LIMIT))
                .route_layer(from_fn_with_state(
                    BodyDeadline {
                        app: app.clone(),
                        limit: PDF_BODY_LIMIT,
                    },
                    pdf_slot,
                ))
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

/// One of the few PDFs OVNP holds at once. A request takes its slot before
/// its body is buffered and keeps it until the response is built, so memory
/// is bounded however many requests wait behind an open dialog.
#[derive(Clone)]
struct PdfSlot(Arc<OwnedSemaphorePermit>);

/// Waits for a [`PdfSlot`], then reads the body as [`body_deadline`] does.
/// The deadline covers the read only, not the wait for the slot.
async fn pdf_slot(
    State(state): State<BodyDeadline>,
    mut req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let Ok(permit) = state.app.pdf_readers.clone().acquire_owned().await else {
        return ApiError::INTERNAL.into_response();
    };
    req.extensions_mut().insert(PdfSlot(Arc::new(permit)));
    body_deadline(State(state), req, next).await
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
    pub(crate) const TOO_LARGE: Self = Self(StatusCode::PAYLOAD_TOO_LARGE, "too_large");
    pub(crate) const TIMESTAMP_FAILED: Self = Self(StatusCode::BAD_GATEWAY, "timestamp_failed");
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

// ---- POST /v1/sign/pdf ----

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PdfBody {
    cert_id: String,
    pdf: String,
    #[serde(default)]
    file_name: Option<String>,
    #[serde(default)]
    appearance: Option<AppearanceBody>,
    #[serde(default)]
    timestamp: Option<TimestampOpt>,
}

#[derive(Deserialize)]
struct AppearanceBody {
    page: u32,
    x: f64,
    y: f64,
    width: f64,
    height: f64,
}

/// `true` (the default), `false`, or `{ "url": … }`.
#[derive(Deserialize)]
#[serde(untagged)]
enum TimestampOpt {
    Flag(bool),
    Site { url: String },
}

#[derive(Serialize)]
struct PdfJson {
    pdf: String,
    certificate: String,
    timestamp: Option<PdfTimestamp>,
}

#[derive(Serialize)]
struct PdfTimestamp {
    time: String,
    tsa: String,
}

/// Where a file name stops being worth showing.
const FILE_NAME_CHARS: usize = 255;

/// The site's text without control characters, cut to `max` characters.
fn clean_text(s: &str, max: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(max).collect()
}

use ovnp_xmldsig::einvoice::default_ignorable;

/// The file name as shown, or `None` if it is empty. Refused when, without
/// control characters, it is over 255 characters or holds invisible or
/// direction characters (the rule the XML dialog applies).
fn file_name_text(name: &str) -> Result<Option<String>, ApiError> {
    let name: String = name.chars().filter(|c| !c.is_control()).collect();
    if name.chars().count() > FILE_NAME_CHARS || name.chars().any(default_ignorable) {
        return Err(ApiError::BAD_REQUEST);
    }
    Ok(Some(name).filter(|n| !n.is_empty()))
}

/// The response for a PDF the library refused.
fn pdf_error(e: &ovnp_pdfsign::PdfError) -> ApiError {
    use ovnp_pdfsign::PdfError;
    match e {
        // Something about the requested box; the site can retry without it.
        PdfError::BadBox(_) | PdfError::UnsupportedChar(_) => ApiError::BAD_REQUEST,
        // Our own limit or a bug, not a fault in the user's file.
        PdfError::Internal(_) => ApiError::INTERNAL,
        _ => ApiError::BAD_DOCUMENT,
    }
}

/// Which ninth of the viewed page holds the box's centre.
fn region_key(b: &ovnp_pdfsign::ViewedBox, viewed: (f32, f32)) -> &'static str {
    const KEYS: [[&str; 3]; 3] = [
        ["top-left", "top", "top-right"],
        ["left", "center", "right"],
        ["bottom-left", "bottom", "bottom-right"],
    ];
    let cell = |centre: f32, size: f32| ((centre / (size / 3.0)).floor().max(0.0) as usize).min(2);
    let col = cell(b.x + b.width / 2.0, viewed.0);
    let row = cell(b.y + b.height / 2.0, viewed.1);
    KEYS[row][col]
}

fn upper_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02X}");
        s
    })
}

async fn sign_pdf(
    State(app): State<App>,
    Extension(RequestOrigin(origin)): Extension<RequestOrigin>,
    Extension(slot): Extension<PdfSlot>,
    body: Result<Bytes, BytesRejection>,
) -> Response {
    let body = match body {
        Ok(b) => b,
        Err(r) if r.status() == StatusCode::PAYLOAD_TOO_LARGE => {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        }
        Err(_) => return ApiError::BAD_REQUEST.into_response(),
    };
    // The slot is held until the response is built, and by any blocking work
    // still running if the client goes away first.
    match sign_pdf_flow(&app, body, origin, &slot.0).await {
        Ok(r) => Json(r).into_response(),
        Err(e) => e.into_response(),
    }
}

/// Reads the PDF, shows what OVNP read in the dialog, signs the digest of the
/// signed attributes, timestamps the signature if asked, and returns the
/// signed file. Nothing reaches the user or the token until the PDF has been
/// read. Never prints the request: `preview` holds the whole file.
async fn sign_pdf_flow(
    app: &App,
    body: Bytes,
    origin: String,
    slot: &Arc<OwnedSemaphorePermit>,
) -> Result<PdfJson, ApiError> {
    let b: PdfBody = serde_json::from_slice(&body).map_err(|_| ApiError::BAD_REQUEST)?;
    drop(body);
    let PdfBody {
        cert_id,
        pdf,
        file_name,
        appearance,
        timestamp,
    } = b;
    let bytes = B64.decode(&pdf).map_err(|_| ApiError::BAD_REQUEST)?;
    // Neither the request nor its base64 text is needed any more.
    drop(pdf);
    if bytes.len() > PDF_MAX {
        return Err(ApiError::TOO_LARGE);
    }
    // The site's choice of timestamp server is checked before anything else.
    let (stamp, site_url) = match timestamp {
        None | Some(TimestampOpt::Flag(true)) => (true, None),
        Some(TimestampOpt::Flag(false)) => (false, None),
        Some(TimestampOpt::Site { url }) => {
            let url = url.trim().to_string();
            if !ovnp_store::valid_tsa_url(&url) {
                return Err(ApiError::BAD_REQUEST);
            }
            (true, Some(url))
        }
    };
    let tsa_target = stamp.then(|| app.state.timestamper.target(site_url.as_deref()));
    let viewed_box = appearance.map(|a| ovnp_pdfsign::ViewedBox {
        page: a.page,
        x: a.x as f32,
        y: a.y as f32,
        width: a.width as f32,
        height: a.height as f32,
    });
    let file_name = match file_name {
        Some(n) => file_name_text(&n)?,
        None => None,
    };
    let cert_id = CertId(cert_id);
    let Some((_, cert)) = find_cert(app, &cert_id).await? else {
        return Err(ApiError::NO_SUCH_CERTIFICATE);
    };
    // The heavy part (parsing, laying out, hashing) runs off the async
    // threads; the request's slot already limits how many run at once.
    let now = OffsetDateTime::now_utc().to_offset(app.state.local_offset);
    let options = ovnp_pdfsign::SignOptions {
        appearance: viewed_box,
        text: ovnp_pdfsign::BoxText {
            signer: cert.subject_cn.clone(),
            org: cert.organization.clone(),
            when: now,
        },
    };
    let bytes: Arc<[u8]> = bytes.into();
    let prepared = {
        let (bytes, cert_der) = (Arc::clone(&bytes), cert.der.clone());
        // A detached blocking task outlives a dropped request, so it keeps
        // the slot: parses in flight never exceed the slots.
        let slot = Arc::clone(slot);
        tokio::task::spawn_blocking(move || {
            let _slot = slot;
            ovnp_pdfsign::prepare(&bytes, &cert_der, &options, now)
        })
    }
    .await
    .map_err(|_| ApiError::INTERNAL)?
    .map_err(|e| pdf_error(&e))?;

    let info = &prepared.inspected;
    let title = info
        .title
        .as_deref()
        .map(|t| {
            clean_text(t, usize::MAX)
                .chars()
                .filter(|c| !default_ignorable(*c))
                .collect::<String>()
        })
        .filter(|t| !t.is_empty());
    let mut rows = Vec::new();
    if let Some(name) = &file_name {
        rows.push(DetailRow {
            label: DetailLabel::FileName,
            value: name.clone(),
        });
    }
    rows.push(DetailRow {
        label: DetailLabel::Title,
        value: title.clone().unwrap_or_else(|| "—".into()),
    });
    rows.push(DetailRow {
        label: DetailLabel::Pages,
        value: format!("{}|{}", info.pages, info.version),
    });
    if let (Some(vb), Some(viewed)) = (&viewed_box, prepared.viewed_size) {
        rows.push(DetailRow {
            label: DetailLabel::Appearance,
            value: format!("{}|{}", vb.page, region_key(vb, viewed)),
        });
    }
    rows.push(match &tsa_target {
        Some((host, true)) => DetailRow {
            label: DetailLabel::TimestampDefault,
            value: host.clone(),
        },
        Some((host, false)) => DetailRow {
            label: DetailLabel::Timestamp,
            value: host.clone(),
        },
        None => DetailRow {
            label: DetailLabel::Timestamp,
            value: String::new(),
        },
    });
    rows.push(DetailRow {
        label: DetailLabel::Sha256,
        value: upper_hex(&info.sha256),
    });
    let warnings = prepared
        .warnings
        .iter()
        .map(|w| match w {
            ovnp_pdfsign::PdfWarning::AlreadySigned(n) => {
                DetailWarning::AlreadySigned { count: *n }
            }
            ovnp_pdfsign::PdfWarning::BoxOverlapsSignature => DetailWarning::BoxOverlapsSignature,
        })
        .collect();
    let req = SignRequest {
        origin,
        cert_id,
        digest_alg: DigestAlg::Sha256,
        digest: prepared.attrs.digest.to_vec(),
        document: DocumentMeta {
            name: title.or(file_name).unwrap_or_else(|| "PDF".to_string()),
            kind: "pdf".into(),
            summary: None,
            details: Some(DocumentDetails {
                kind: DocumentKind::Pdf,
                size_bytes: bytes.len(),
                rows,
                warnings,
            }),
            preview: Some(bytes),
        },
    };
    let prepared = Arc::new(prepared);
    let slot = Arc::clone(slot);
    let timestamper = Arc::clone(&app.state.timestamper);
    run_sign(app, &req, |r| {
        let prepared = Arc::clone(&prepared);
        let timestamper = Arc::clone(&timestamper);
        let slot = Arc::clone(&slot);
        let site_url = site_url.clone();
        let stamp = tsa_target.is_some();
        async move {
            let unverified = || {
                OvnpError::Pkcs11(
                    "the token's signature did not verify against the certificate".into(),
                )
            };
            let mut token = None;
            if stamp {
                let value = prepared
                    .signature_value_for_tsa(&r.signature)
                    .map_err(|_| unverified())?;
                let ts_req = ovnp_cms::ts_request(&value);
                let answer = timestamper
                    .stamp(crate::tsa::TsaCall {
                        request_der: ts_req.der.clone(),
                        url: site_url,
                    })
                    .await
                    .map_err(|e| {
                        eprintln!("ovnp: timestamp failed: {e:?}");
                        OvnpError::TimestampFailed
                    })?;
                let stamp =
                    ovnp_cms::check_ts_response(&answer.der, &ts_req, OffsetDateTime::now_utc())
                        .map_err(|e| {
                            eprintln!("ovnp: timestamp failed: {e:?}");
                            OvnpError::TimestampFailed
                        })?;
                // The host that answered, not the one the dialog named.
                token = Some((stamp, answer.host));
            }
            let signature = r.signature.clone();
            let der = token.as_ref().map(|(t, _)| t.token_der.clone());
            // The self-check re-reads the whole file, so it runs off the
            // async threads too.
            let pdf = tokio::task::spawn_blocking(move || {
                let _slot = slot;
                prepared.finish(&signature, der.as_deref())
            })
            .await
            .map_err(|_| unverified())?
            .map_err(|_| unverified())?;
            let timestamp = token.map(|(t, host)| PdfTimestamp {
                time: rfc3339_utc(t.gen_time),
                tsa: host,
            });
            Ok(PdfJson {
                pdf: B64.encode(pdf),
                certificate: B64.encode(&r.certificate_der),
                timestamp,
            })
        }
    })
    .await
}

/// `2026-12-07T05:01:02Z`: UTC, whole seconds.
fn rfc3339_utc(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    t.replace_nanosecond(0)
        .unwrap_or(t)
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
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
            OvnpError::TimestampFailed => {
                self.finish(Outcome::Error(e.to_string()));
                ApiError::TIMESTAMP_FAILED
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

#[cfg(test)]
mod tests {
    use super::*;
    use ovnp_pdfsign::PdfError;

    fn pair(e: ApiError) -> (StatusCode, &'static str) {
        (e.0, e.1)
    }

    #[test]
    fn pdf_error_maps_each_kind() {
        let doc = pair(ApiError::BAD_DOCUMENT);
        let req = pair(ApiError::BAD_REQUEST);
        assert_eq!(pair(pdf_error(&PdfError::BadBox("x"))), req);
        assert_eq!(pair(pdf_error(&PdfError::UnsupportedChar('x'))), req);
        assert_eq!(pair(pdf_error(&PdfError::Encrypted)), doc);
        assert_eq!(pair(pdf_error(&PdfError::Unreadable)), doc);
        // Our own failure is not the user's file being broken.
        assert_eq!(
            pair(pdf_error(&PdfError::Internal("x".into()))),
            pair(ApiError::INTERNAL)
        );
    }
}
