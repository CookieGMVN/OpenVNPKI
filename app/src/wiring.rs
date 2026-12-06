//! Startup: the token worker, the gateway on its own tokio thread, and the
//! forwarders that wake the UI when something happens.

use std::net::SocketAddr;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ovnp_gateway::{GatewayEvent, GatewayState, SessionPolicy, SystemClock};
use ovnp_pkcs11::{TokenEvent, TokenHandle};
use ovnp_store::{RememberPin, RequestLog, Sites, Store};
use time::OffsetDateTime;
use tokio::sync::mpsc;

/// Capacity of the gateway → UI event channel.
pub const EVENTS_CAPACITY: usize = 32;
/// Request-log retention.
const LOG_KEEP_DAYS: i64 = 90;
/// How often the token worker looks for plugged and unplugged tokens.
const TOKEN_POLL: Duration = Duration::from_secs(2);

/// Everything the UI shares with the worker and the gateway.
pub struct Runtime {
    pub tokens: TokenHandle,
    /// Where the gateway listens; `None` if it could not start.
    pub addr: Option<SocketAddr>,
    pub events: mpsc::Receiver<GatewayEvent>,
    pub policy: Arc<Mutex<SessionPolicy>>,
    /// The gateway's live site lists. The UI saves them to the Store.
    pub sites: Arc<RwLock<Sites>>,
    pub remember_mode: Arc<RwLock<RememberPin>>,
    pub ask_unknown: Arc<AtomicBool>,
    /// The request log, for the recent list and today's count.
    pub log: Option<Arc<Mutex<RequestLog>>>,
    /// Keeps the macOS sleep and lock observers registered.
    pub _lock_watch: LockWatch,
}

impl Runtime {
    /// A runtime with no gateway, for tests: the returned sender plays the
    /// gateway's part.
    #[cfg(test)]
    pub fn detached(tokens: TokenHandle, sites: Sites) -> (Runtime, mpsc::Sender<GatewayEvent>) {
        let (tx, events) = mpsc::channel(EVENTS_CAPACITY);
        let rt = Runtime {
            tokens,
            addr: None,
            events,
            policy: Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock)))),
            sites: Arc::new(RwLock::new(sites)),
            remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
            ask_unknown: Arc::new(AtomicBool::new(true)),
            log: None,
            _lock_watch: LockWatch::none(),
        };
        (rt, tx)
    }
}

/// Starts the token worker and the gateway. Never panics: if the gateway
/// cannot start, the app still opens and the status bar says so.
/// Call on the main thread (the macOS observers are registered here).
pub fn start_runtime(store: &Store, egui_ctx: egui::Context) -> Runtime {
    let settings = store.settings();
    let modules = ovnp_pkcs11::discover_modules(&settings.custom_modules);
    let tokens = ovnp_pkcs11::spawn_worker(modules, TOKEN_POLL);

    let policy = Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock))));
    let sites = Arc::new(RwLock::new(store.sites().clone()));
    let remember_mode = Arc::new(RwLock::new(settings.remember_pin));
    let ask_unknown = Arc::new(AtomicBool::new(settings.ask_unknown_sites));

    forward_token_events(&tokens, &policy, &egui_ctx);
    let lock_watch = LockWatch::start(Arc::clone(&policy));

    let (ui_tx, events) = mpsc::channel(EVENTS_CAPACITY);
    let log = match RequestLog::open(&store.dir().join("requests.jsonl")) {
        Ok(mut log) => {
            if let Err(e) = log.prune(OffsetDateTime::now_utc(), LOG_KEEP_DAYS) {
                eprintln!("ovnp: could not prune the request log: {e}");
            }
            Some(Arc::new(Mutex::new(log)))
        }
        Err(e) => {
            eprintln!("ovnp: cannot open the request log, gateway not started: {e}");
            None
        }
    };

    let addr = log.as_ref().and_then(|log| {
        let (gw_tx, gw_rx) = mpsc::channel(EVENTS_CAPACITY);
        let state = GatewayState {
            backend: Arc::new(tokens.clone()),
            sites: Arc::clone(&sites),
            ask_unknown: Arc::clone(&ask_unknown),
            remember_mode: Arc::clone(&remember_mode),
            policy: Arc::clone(&policy),
            events: gw_tx,
            log: Arc::clone(log),
        };
        spawn_gateway(state, settings.port, gw_rx, ui_tx, egui_ctx)
    });

    Runtime {
        tokens,
        addr,
        events,
        policy,
        sites,
        remember_mode,
        ask_unknown,
        log,
        _lock_watch: lock_watch,
    }
}

/// Runs the gateway on the `ovnp-gateway` thread and waits until it is
/// listening (or has failed). Events pass through a forwarder that wakes
/// the UI after each one, even while the window is hidden.
fn spawn_gateway(
    state: GatewayState,
    port: u16,
    mut gw_rx: mpsc::Receiver<GatewayEvent>,
    ui_tx: mpsc::Sender<GatewayEvent>,
    ctx: egui::Context,
) -> Option<SocketAddr> {
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new()
        .name("ovnp-gateway".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("ovnp: cannot start the gateway runtime: {e}");
                    let _ = ready_tx.send(None);
                    return;
                }
            };
            rt.block_on(async move {
                tokio::spawn(async move {
                    while let Some(event) = gw_rx.recv().await {
                        if ui_tx.send(event).await.is_err() {
                            break; // the UI is gone
                        }
                        ctx.request_repaint();
                    }
                });
                match ovnp_gateway::serve(state, port).await {
                    Ok((addr, server)) => {
                        let _ = ready_tx.send(Some(addr));
                        let _ = server.await;
                    }
                    Err(e) => {
                        eprintln!("ovnp: gateway could not listen on ports {port}+: {e}");
                        let _ = ready_tx.send(None);
                    }
                }
            });
        });
    if let Err(e) = spawned {
        eprintln!("ovnp: cannot spawn the gateway thread: {e}");
        return None;
    }
    ready_rx.recv().ok().flatten()
}

/// Repaints on every token change, and forgets a token's remembered PIN
/// (and its silent grants) the moment it is unplugged.
fn forward_token_events(
    tokens: &TokenHandle,
    policy: &Arc<Mutex<SessionPolicy>>,
    ctx: &egui::Context,
) {
    let rx = tokens.subscribe();
    let policy = Arc::clone(policy);
    let ctx = ctx.clone();
    let spawned = std::thread::Builder::new()
        .name("ovnp-token-events".into())
        .spawn(move || {
            for event in rx {
                if let TokenEvent::Removed { serial } = &event {
                    forget_token(&policy, serial);
                }
                ctx.request_repaint();
            }
        });
    if let Err(e) = spawned {
        eprintln!("ovnp: cannot watch token events: {e}");
    }
}

fn forget_token(policy: &Mutex<SessionPolicy>, serial: &str) {
    // A poisoned lock still holds the secrets; clear them anyway.
    let mut p = policy.lock().unwrap_or_else(|e| e.into_inner());
    p.forget_token(serial);
}

/// Forgets every remembered PIN and silent grant (lock, sleep, quit).
pub fn forget_all(policy: &Mutex<SessionPolicy>) {
    let mut p = policy.lock().unwrap_or_else(|e| e.into_inner());
    p.forget_all();
}

/// Observers that clear remembered PINs when the screen locks or the
/// computer sleeps. Dropping it unregisters them.
pub struct LockWatch {
    #[cfg(target_os = "macos")]
    _observers: Vec<macos::Observer>,
}

impl LockWatch {
    #[cfg(any(test, not(target_os = "macos")))]
    pub fn none() -> LockWatch {
        LockWatch {
            #[cfg(target_os = "macos")]
            _observers: Vec::new(),
        }
    }

    #[cfg(target_os = "macos")]
    fn start(policy: Arc<Mutex<SessionPolicy>>) -> LockWatch {
        LockWatch {
            _observers: macos::observe_lock_and_sleep(move || forget_all(&policy)),
        }
    }

    // TODO(M3): Windows/Linux lock and sleep
    #[cfg(not(target_os = "macos"))]
    fn start(_policy: Arc<Mutex<SessionPolicy>>) -> LockWatch {
        LockWatch::none()
    }
}

#[cfg(target_os = "macos")]
mod macos {
    //! `NSWorkspace` sleep notifications and the distributed
    //! `com.apple.screenIsLocked` notification.

    use std::ptr::NonNull;
    use std::sync::Arc;

    use block2::RcBlock;
    use objc2::rc::Retained;
    use objc2::runtime::{NSObjectProtocol, ProtocolObject};
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceScreensDidSleepNotification, NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter, NSString,
    };

    /// A registered observer; removed from its centre on drop.
    pub struct Observer {
        center: Retained<NSNotificationCenter>,
        token: Retained<ProtocolObject<dyn NSObjectProtocol>>,
    }

    impl Drop for Observer {
        fn drop(&mut self) {
            // SAFETY: `token` was returned by this centre's
            // `addObserverForName:object:queue:usingBlock:`.
            unsafe { self.center.removeObserver(self.token.as_ref()) };
        }
    }

    pub fn observe_lock_and_sleep(on_event: impl Fn() + Send + Sync + 'static) -> Vec<Observer> {
        let on_event = Arc::new(on_event);
        let block = RcBlock::new(move |_note: NonNull<NSNotification>| on_event());

        let workspace_center = NSWorkspace::sharedWorkspace().notificationCenter();
        // NSDistributedNotificationCenter is a subclass of NSNotificationCenter.
        let distributed: Retained<NSNotificationCenter> =
            Retained::into_super(NSDistributedNotificationCenter::defaultCenter());
        let screen_locked = NSString::from_str("com.apple.screenIsLocked");

        // SAFETY: the notification-name statics are provided by AppKit.
        let workspace_names = unsafe {
            [
                NSWorkspaceWillSleepNotification,
                NSWorkspaceScreensDidSleepNotification,
            ]
        };
        let mut out = Vec::with_capacity(3);
        let mut add = |center: &Retained<NSNotificationCenter>, name: &NSString| {
            // SAFETY: the block is `Send + Sync` (it only calls `on_event`,
            // which is), takes the documented argument, and with no queue
            // runs on the posting thread.
            let token = unsafe {
                center.addObserverForName_object_queue_usingBlock(Some(name), None, None, &block)
            };
            out.push(Observer {
                center: center.clone(),
                token,
            });
        };
        for name in workspace_names {
            add(&workspace_center, name);
        }
        add(&distributed, &screen_locked);
        out
    }
}
