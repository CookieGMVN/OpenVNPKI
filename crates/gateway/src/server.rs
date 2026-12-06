//! Gateway state, router assembly and the loopback listener.

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex, RwLock};

use axum::Router;
use ovnp_core::{Action, LogEntry, Outcome};
use ovnp_store::{RememberPin, RequestLog, Sites};
use time::OffsetDateTime;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::backend::TokenBackend;
use crate::events::GatewayEvent;
use crate::policy::SessionPolicy;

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
}

/// Router-internal state: the public state plus per-router bookkeeping.
#[derive(Clone)]
pub(crate) struct App {
    pub(crate) state: GatewayState,
    /// Held around the whole approval-and-sign sequence of one request, so
    /// only one dialog is open and one sign runs at a time.
    pub(crate) sign_lock: Arc<tokio::sync::Mutex<()>>,
    pub(crate) next_id: Arc<AtomicU64>,
    /// Held while a Connect prompt is open, so at most one is shown at a time.
    pub(crate) connect_lock: Arc<tokio::sync::Mutex<()>>,
    /// The listening port when known (set by [`serve`]); checked against the
    /// `Host` header. `None` accepts any port on a loopback host name.
    pub(crate) bound_port: Option<u16>,
    /// Turns true when the server is shutting down (see [`serve_with_shutdown`]).
    pub(crate) stopping: watch::Receiver<bool>,
}

impl App {
    /// Appends to the request log and tells the app. Synchronous (the event is
    /// sent with `try_send`) so it can run from a drop guard; a full channel
    /// only loses the UI refresh, the log file still has the entry.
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
            document,
            cert_label,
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
    build(state, None, stopping)
}

fn build(state: GatewayState, bound_port: Option<u16>, stopping: watch::Receiver<bool>) -> Router {
    let app = App {
        state,
        sign_lock: Arc::new(tokio::sync::Mutex::new(())),
        next_id: Arc::new(AtomicU64::new(1)),
        connect_lock: Arc::new(tokio::sync::Mutex::new(())),
        bound_port,
        stopping,
    };
    crate::routes::build(app)
}

/// How many ports after `first_port` to try.
const PORT_ATTEMPTS: u16 = 10;

/// Binds `127.0.0.1` on the first free port in `first_port..first_port + 10`
/// and serves the API there until the returned task is aborted.
pub async fn serve(
    state: GatewayState,
    first_port: u16,
) -> std::io::Result<(SocketAddr, JoinHandle<()>)> {
    serve_until(state, first_port, std::future::pending()).await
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
    serve_until(state, first_port, async {
        let _ = shutdown.await;
    })
    .await
}

async fn serve_until(
    state: GatewayState,
    first_port: u16,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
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
                let app = build(state, Some(addr.port()), stopping);
                let signal = async move {
                    shutdown.await;
                    let _ = stop_tx.send(true);
                };
                let handle = tokio::spawn(async move {
                    // Only returns on a listener error or after shutdown.
                    let _ = axum::serve(listener, app)
                        .with_graceful_shutdown(signal)
                        .await;
                });
                return Ok((addr, handle));
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| std::io::Error::other("no port available")))
}
