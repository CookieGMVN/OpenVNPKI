//! Gateway state, router assembly and the loopback listener.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::time::Duration;

use axum::Router;
use ovnp_core::{Action, LogEntry, Outcome};
use ovnp_store::{RememberPin, RequestLog, Sites};
use time::OffsetDateTime;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::backend::TokenBackend;
use crate::events::GatewayEvent;
use crate::origin::BlockedLog;
use crate::policy::SessionPolicy;

/// Site-written text kept in a log entry (document name, certificate label)
/// is cut to this many characters.
pub(crate) const LOG_TEXT_CHARS: usize = 256;

/// `text` cut to [`LOG_TEXT_CHARS`] characters, ending in "…" if it was cut.
fn cap_log_text(text: Option<String>) -> Option<String> {
    text.map(|t| match t.char_indices().nth(LOG_TEXT_CHARS) {
        None => t,
        Some(_) => {
            let mut cut: String = t.chars().take(LOG_TEXT_CHARS - 1).collect();
            cut.push('…');
            cut
        }
    })
}

/// Everything the gateway shares with the app. The std locks are never held
/// across an `.await`, so the UI thread can take them synchronously.
#[derive(Clone)]
pub struct GatewayState {
    pub backend: Arc<dyn TokenBackend>,
    pub sites: Arc<RwLock<Sites>>,
    pub ask_unknown: Arc<AtomicBool>,
    pub remember_mode: Arc<RwLock<RememberPin>>,
    pub policy: Arc<Mutex<SessionPolicy>>,
    pub events: mpsc::Sender<GatewayEvent>,
    pub log: Arc<Mutex<RequestLog>>,
    pub timestamper: Arc<dyn crate::tsa::Timestamper>,
    /// The offset the signature box's "Ngày ký" line shows. The app passes
    /// the local offset it read at startup; the gateway never reads it.
    pub local_offset: time::UtcOffset,
}

/// Router-internal state: the public state plus per-router bookkeeping.
#[derive(Clone)]
pub(crate) struct App {
    pub(crate) state: GatewayState,
    /// Held around the whole approval-and-sign sequence of one request, so
    /// only one dialog is open and one sign runs at a time.
    pub(crate) sign_lock: Arc<tokio::sync::Mutex<()>>,
    /// Held while a Connect prompt is open, so at most one is shown at a time.
    pub(crate) connect_lock: Arc<tokio::sync::Mutex<()>>,
    /// The listening port when known (set by [`serve`]); checked against the
    /// `Host` header. `None` accepts any port on a loopback host name.
    pub(crate) bound_port: Option<u16>,
    /// Turns true when the server is shutting down (see [`serve_with_shutdown`]).
    pub(crate) stopping: watch::Receiver<bool>,
    /// When each blocked origin was last logged (see [`BlockedLog`]).
    pub(crate) blocked_log: Arc<Mutex<BlockedLog>>,
    /// A request body must arrive in full within this time.
    pub(crate) body_read_timeout: Duration,
    /// Bounds how many XML documents are read at once, so parallel large
    /// requests cannot take every core and a lot of memory.
    pub(crate) xml_readers: Arc<Semaphore>,
    /// Bounds how many PDFs are prepared at once.
    pub(crate) pdf_readers: Arc<Semaphore>,
}

/// Documents read at the same time by `POST /v1/sign/xml`.
const XML_READERS: usize = 2;
/// PDFs prepared at the same time by `POST /v1/sign/pdf`.
const PDF_READERS: usize = 2;

impl App {
    pub(crate) fn new(
        state: GatewayState,
        bound_port: Option<u16>,
        stopping: watch::Receiver<bool>,
        body_read_timeout: Duration,
    ) -> App {
        App {
            state,
            sign_lock: Arc::new(tokio::sync::Mutex::new(())),
            connect_lock: Arc::new(tokio::sync::Mutex::new(())),
            bound_port,
            stopping,
            blocked_log: Arc::new(Mutex::new(BlockedLog::default())),
            body_read_timeout,
            xml_readers: Arc::new(Semaphore::new(XML_READERS)),
            pdf_readers: Arc::new(Semaphore::new(PDF_READERS)),
        }
    }

    /// Appends to the request log and tells the app. Synchronous (the event is
    /// sent with `try_send`) so it can run from a drop guard; a full channel
    /// only loses the UI refresh, the log file still has the entry. The
    /// site-written `document` and `cert_label` are capped first.
    pub(crate) fn record(
        &self,
        origin: &str,
        action: Action,
        document: Option<String>,
        cert_label: Option<String>,
        outcome: Outcome,
    ) {
        let entry = LogEntry {
            at: OffsetDateTime::now_utc(),
            origin: origin.to_string(),
            action,
            document: cap_log_text(document),
            cert_label: cap_log_text(cert_label),
            outcome,
        };
        // A failed write must not fail the request; the event still goes out.
        let _ = self.state.log.lock().expect("log lock").append(&entry);
        self.notify(GatewayEvent::Logged(entry));
    }

    /// Fire-and-forget event for the app (see [`App::record`]).
    pub(crate) fn notify(&self, event: GatewayEvent) {
        let _ = self.state.events.try_send(event);
    }

    /// Resolves once the server starts shutting down; never, for a router
    /// that is not being served with a shutdown signal.
    pub(crate) async fn stopped(&self) {
        let mut rx = self.stopping.clone();
        if rx.wait_for(|stopping| *stopping).await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

pub fn router(state: GatewayState) -> Router {
    // The sender is dropped at once: such a router never stops by itself.
    let (_, stopping) = watch::channel(false);
    build(state, None, stopping, ServeLimits::default())
}

fn build(
    state: GatewayState,
    bound_port: Option<u16>,
    stopping: watch::Receiver<bool>,
    limits: ServeLimits,
) -> Router {
    crate::routes::build(App::new(
        state,
        bound_port,
        stopping,
        limits.body_read_timeout,
    ))
}

/// How many ports after `first_port` to try.
const PORT_ATTEMPTS: u16 = 10;

/// Limits on connections to the listener.
#[derive(Clone, Copy, Debug)]
pub struct ServeLimits {
    /// A client that has not sent its full request headers by then is
    /// dropped. The approval wait inside `POST /v1/sign` happens after the
    /// headers, so it is not affected.
    pub header_read_timeout: Duration,
    /// A client that has not sent its full request body by then gets
    /// `408`. The body is read before the approval dialog opens.
    pub body_read_timeout: Duration,
    /// Connections open at once. Further connections wait in the OS accept
    /// queue until one closes.
    pub max_connections: usize,
}

impl Default for ServeLimits {
    fn default() -> Self {
        ServeLimits {
            header_read_timeout: Duration::from_secs(10),
            body_read_timeout: Duration::from_secs(10),
            max_connections: 64,
        }
    }
}

/// Pause after a failed `accept` (for example, out of file descriptors), so
/// the loop does not spin.
const ACCEPT_ERROR_PAUSE: Duration = Duration::from_millis(50);

/// The TLS config HTTPS is served with, or `None` to serve plain HTTP only.
/// It is read once for each new connection, so changing it takes effect
/// without a restart.
pub type TlsSwitch = Arc<RwLock<Option<Arc<rustls::ServerConfig>>>>;

/// Binds `127.0.0.1` on the first free port in `first_port..first_port + 10`
/// and serves the API there until the returned task is aborted.
pub async fn serve(
    state: GatewayState,
    first_port: u16,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    serve_until(
        state,
        first_port,
        std::future::pending(),
        ServeLimits::default(),
        TlsSwitch::default(),
    )
    .await
}

/// Like [`serve`], but stops when `shutdown` fires (or its sender is
/// dropped). The listener closes at once; requests still in flight end as
/// `cancelled` (a waiting dialog is withdrawn, an unanswered Connect prompt
/// blocks nothing), and the returned task finishes when the last connection
/// has closed.
pub async fn serve_with_shutdown(
    state: GatewayState,
    first_port: u16,
    shutdown: oneshot::Receiver<()>,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    serve_with_limits(state, first_port, shutdown, ServeLimits::default()).await
}

/// [`serve_with_shutdown`] with explicit [`ServeLimits`].
pub async fn serve_with_limits(
    state: GatewayState,
    first_port: u16,
    shutdown: oneshot::Receiver<()>,
    limits: ServeLimits,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    serve_with_tls(state, first_port, shutdown, limits, TlsSwitch::default()).await
}

/// [`serve_with_limits`] that also serves HTTPS on the same port while `tls`
/// holds a config. A connection whose first byte starts a TLS handshake gets
/// TLS; anything else is plain HTTP, as before. The wait for that first byte
/// and the handshake together must finish within `header_read_timeout`.
pub async fn serve_with_tls(
    state: GatewayState,
    first_port: u16,
    shutdown: oneshot::Receiver<()>,
    limits: ServeLimits,
    tls: TlsSwitch,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    serve_until(
        state,
        first_port,
        async {
            let _ = shutdown.await;
        },
        limits,
        tls,
    )
    .await
}

async fn serve_until(
    state: GatewayState,
    first_port: u16,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
    limits: ServeLimits,
    tls: TlsSwitch,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    let mut last_err = None;
    for offset in 0..PORT_ATTEMPTS {
        let Some(port) = first_port.checked_add(offset) else {
            break;
        };
        match TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await {
            Ok(listener) => {
                let addr = listener.local_addr()?;
                let (stop_tx, stopping) = watch::channel(false);
                let app = build(state, Some(addr.port()), stopping.clone(), limits);
                let signal = async move {
                    shutdown.await;
                    let _ = stop_tx.send(true);
                };
                let handle =
                    tokio::spawn(accept_loop(listener, app, signal, limits, tls, stopping));
                return Ok((addr, handle));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no port available")))
}

/// One HTTP/1.1 connection over `io`, with the header read timeout.
fn http1_connection<I>(
    io: I,
    app: Router,
    limits: ServeLimits,
) -> hyper::server::conn::http1::Connection<
    hyper_util::rt::TokioIo<I>,
    hyper_util::service::TowerToHyperService<Router>,
>
where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use hyper_util::rt::{TokioIo, TokioTimer};
    hyper::server::conn::http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(limits.header_read_timeout)
        .serve_connection(
            TokioIo::new(io),
            hyper_util::service::TowerToHyperService::new(app),
        )
}

/// What a connection turned out to be once its first byte arrived.
enum Opened {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::server::TlsStream<TcpStream>>),
}

/// Waits for the first byte without reading it. `0x16` starts a TLS
/// handshake, which is then completed; anything else stays plain HTTP.
async fn open(stream: TcpStream, cfg: Arc<rustls::ServerConfig>) -> Option<Opened> {
    let mut first = [0u8; 1];
    match stream.peek(&mut first).await {
        Ok(1) if first[0] == 0x16 => tokio_rustls::TlsAcceptor::from(cfg)
            .accept(stream)
            .await
            .ok()
            .map(|s| Opened::Tls(Box::new(s))),
        Ok(1) => Some(Opened::Plain(stream)),
        // Closed before sending anything, or failed.
        _ => None,
    }
}

/// Resolves once `stopping` turns true; never if its sender is gone first.
async fn until_stopping(mut stopping: watch::Receiver<bool>) {
    if stopping.wait_for(|s| *s).await.is_err() {
        std::future::pending::<()>().await;
    }
}

/// Serves connections until `signal` fires: at most `max_connections` at
/// once, each with a header read timeout. While `tls` holds a config, each
/// connection is first peeked at to tell HTTPS from HTTP (see [`open`]).
/// On shutdown the listener closes at once and the task ends when the last
/// connection has finished.
async fn accept_loop(
    listener: TcpListener,
    app: Router,
    signal: impl std::future::Future<Output = ()> + Send + 'static,
    limits: ServeLimits,
    tls: TlsSwitch,
    stopping: watch::Receiver<bool>,
) {
    use hyper_util::server::graceful::GracefulShutdown;

    let graceful = GracefulShutdown::new();
    let slots = Arc::new(Semaphore::new(limits.max_connections.max(1)));
    tokio::pin!(signal);
    loop {
        // Take a slot before accepting, so a full gateway leaves new
        // connections waiting in the OS queue.
        let slot = tokio::select! {
            () = &mut signal => break,
            s = Arc::clone(&slots).acquire_owned() => match s {
                Ok(s) => s,
                Err(_) => break,
            },
        };
        let stream = tokio::select! {
            () = &mut signal => break,
            r = listener.accept() => match r {
                Ok((stream, _)) => stream,
                Err(_) => {
                    tokio::time::sleep(ACCEPT_ERROR_PAUSE).await;
                    continue;
                }
            },
        };
        let cfg = tls.read().unwrap_or_else(PoisonError::into_inner).clone();
        let Some(cfg) = cfg else {
            let conn = graceful.watch(http1_connection(stream, app.clone(), limits));
            tokio::spawn(async move {
                let _ = conn.await;
                drop(slot);
            });
            continue;
        };
        // Taken before spawning, so shutdown waits for this task and still
        // reaches a connection whose handshake ends just after it.
        let watcher = graceful.watcher();
        let app = app.clone();
        let stopping = stopping.clone();
        tokio::spawn(async move {
            let opened = tokio::select! {
                () = until_stopping(stopping) => None,
                r = tokio::time::timeout(limits.header_read_timeout, open(stream, cfg)) => {
                    r.ok().flatten()
                }
            };
            let _ = match opened {
                Some(Opened::Plain(s)) => watcher.watch(http1_connection(s, app, limits)).await,
                Some(Opened::Tls(s)) => watcher.watch(http1_connection(s, app, limits)).await,
                None => Ok(()),
            };
            drop(slot);
        });
    }
    drop(listener);
    graceful.shutdown().await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cap_log_text_keeps_short_text_and_cuts_long_on_char_boundary() {
        assert_eq!(cap_log_text(Some("hd.xml".into())), Some("hd.xml".into()));
        assert_eq!(cap_log_text(None), None);
        let exact = "ạ".repeat(LOG_TEXT_CHARS);
        assert_eq!(cap_log_text(Some(exact.clone())), Some(exact));
        let long = cap_log_text(Some("ạ".repeat(LOG_TEXT_CHARS + 1))).unwrap();
        assert_eq!(long.chars().count(), LOG_TEXT_CHARS);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn record_caps_document_and_cert_label() {
        let dir = tempfile::tempdir().unwrap();
        let (tx, _rx) = mpsc::channel(4);
        let state = GatewayState {
            timestamper: Arc::new(crate::tsa::UnavailableTimestamper),
            local_offset: time::UtcOffset::UTC,
            backend: Arc::new(NoTokens),
            sites: Arc::new(RwLock::new(Sites::default())),
            ask_unknown: Arc::new(AtomicBool::new(true)),
            remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
            policy: Arc::new(Mutex::new(crate::policy::SessionPolicy::new(Arc::new(
                crate::policy::SystemClock,
            )))),
            events: tx,
            log: Arc::new(Mutex::new(
                RequestLog::open(&dir.path().join("requests.jsonl")).unwrap(),
            )),
        };
        let (_, stopping) = watch::channel(false);
        let app = App::new(state.clone(), None, stopping, Duration::from_secs(10));
        let long = "x".repeat(10_000);
        app.record(
            "https://a.vn",
            Action::Sign,
            Some(long.clone()),
            Some(long),
            Outcome::Denied,
        );
        let e = &state.log.lock().unwrap().recent(1)[0];
        assert_eq!(e.document.as_ref().unwrap().chars().count(), LOG_TEXT_CHARS);
        assert_eq!(
            e.cert_label.as_ref().unwrap().chars().count(),
            LOG_TEXT_CHARS
        );
    }

    struct NoTokens;
    impl TokenBackend for NoTokens {
        fn tokens(&self) -> Vec<ovnp_core::TokenInfo> {
            Vec::new()
        }
        fn sign(
            &self,
            _: &ovnp_core::CertId,
            _: ovnp_core::DigestAlg,
            _: &[u8],
            _: &str,
        ) -> Result<ovnp_core::SignResult, ovnp_core::OvnpError> {
            Err(ovnp_core::OvnpError::NoSuchCert)
        }
    }
}
