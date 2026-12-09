//! Startup: the token worker, the gateway on its own tokio runtime, and the
//! forwarders that wake the UI when something happens.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use ovnp_gateway::{
    Clock, GatewayEvent, GatewayState, ServeLimits, SessionPolicy, SystemClock, TlsSwitch,
};
use ovnp_pkcs11::{ModuleInfo, TokenEvent, TokenHandle};
use ovnp_store::{RememberPin, RequestLog, Sites, Store};
use time::OffsetDateTime;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use crate::notify::{self, Notice, Notifier};
use crate::safari::keychain::Keychain;

/// Capacity of the gateway → UI event channel.
pub const EVENTS_CAPACITY: usize = 32;
/// Request-log retention.
const LOG_KEEP_DAYS: i64 = 90;
/// How often the running app prunes the request log.
const LOG_PRUNE_EVERY: Duration = Duration::from_secs(24 * 60 * 60);
/// How often the token worker looks for plugged and unplugged tokens.
const TOKEN_POLL: Duration = Duration::from_secs(2);
/// How long Resume waits for the paused server to let go of its port.
const STOP_WAIT: Duration = Duration::from_secs(3);

/// Hands a new module list to the token worker (a recorder in tests).
pub type ModuleSink = Arc<dyn Fn(Vec<ModuleInfo>) + Send + Sync>;

/// Everything the UI shares with the worker and the gateway.
pub struct Runtime {
    pub tokens: TokenHandle,
    /// The gateway; `None` if it could not be set up at all.
    pub gateway: Option<Gateway>,
    pub events: mpsc::Receiver<GatewayEvent>,
    pub policy: Arc<Mutex<SessionPolicy>>,
    /// The gateway's live site lists. The UI saves them to the Store.
    pub sites: Arc<RwLock<Sites>>,
    pub remember_mode: Arc<RwLock<RememberPin>>,
    /// The timestamp server setting, shared with the gateway's timestamper.
    pub tsa_url: Arc<RwLock<Option<String>>>,
    pub ask_unknown: Arc<AtomicBool>,
    /// The request log, for the recent list and today's count.
    pub log: Option<Arc<Mutex<RequestLog>>>,
    pub set_modules: ModuleSink,
    pub notifier: Notifier,
    /// Plain notices, such as the Safari support renewal reminder.
    pub notice: Notice,
    /// What the gateway serves HTTPS with; Safari support sets it.
    pub tls: TlsSwitch,
    /// The login keychain for Safari support; `None` where the Settings row
    /// is not offered (everywhere but macOS).
    pub keychain: Option<Arc<dyn Keychain>>,
    /// The wall clock for the app's daily checks.
    pub clock: Arc<dyn Clock>,
    /// Where the start-at-login LaunchAgent goes; `None` where unsupported.
    pub launch_agents: Option<PathBuf>,
    /// Keeps the macOS sleep and lock observers registered.
    pub _lock_watch: LockWatch,
}

fn token_sink(tokens: &TokenHandle) -> ModuleSink {
    let tokens = tokens.clone();
    Arc::new(move |modules| tokens.set_modules(modules))
}

impl Runtime {
    /// A runtime with no gateway, for tests: the returned sender plays the
    /// gateway's part. Nothing here touches the real LaunchAgents folder or
    /// keychain, or shows a system notification.
    #[cfg(test)]
    pub fn detached(tokens: TokenHandle, sites: Sites) -> (Runtime, mpsc::Sender<GatewayEvent>) {
        let (tx, events) = mpsc::channel(EVENTS_CAPACITY);
        let rt = Runtime {
            set_modules: token_sink(&tokens),
            tokens,
            gateway: None,
            events,
            policy: Arc::new(Mutex::new(SessionPolicy::new(Arc::new(SystemClock)))),
            sites: Arc::new(RwLock::new(sites)),
            remember_mode: Arc::new(RwLock::new(RememberPin::Never)),
            tsa_url: Arc::new(RwLock::new(None)),
            ask_unknown: Arc::new(AtomicBool::new(true)),
            log: None,
            notifier: Arc::new(|_, _| Ok(())),
            notice: Arc::new(|_, _| Ok(())),
            tls: TlsSwitch::default(),
            keychain: cfg!(target_os = "macos").then(|| {
                Arc::new(crate::safari::keychain::FakeKeychain::default()) as Arc<dyn Keychain>
            }),
            clock: Arc::new(SystemClock),
            launch_agents: None,
            _lock_watch: LockWatch::none(),
        };
        (rt, tx)
    }

    /// Like [`Runtime::detached`], but with a real gateway serving on a free
    /// port, its log in `dir`.
    #[cfg(test)]
    pub fn with_gateway(tokens: TokenHandle, sites: Sites, dir: &std::path::Path) -> Runtime {
        let (mut rt, _) = Runtime::detached(tokens, sites);
        let log = Arc::new(Mutex::new(
            RequestLog::open(&dir.join("requests.jsonl")).unwrap(),
        ));
        let (ui_tx, events) = mpsc::channel(EVENTS_CAPACITY);
        let (gw_tx, gw_rx) = mpsc::channel(EVENTS_CAPACITY);
        let state = GatewayState {
            // Tests never reach a timestamp server.
            timestamper: Arc::new(ovnp_gateway::UnavailableTimestamper),
            local_offset: time::UtcOffset::UTC,
            backend: Arc::new(rt.tokens.clone()),
            sites: Arc::clone(&rt.sites),
            ask_unknown: Arc::clone(&rt.ask_unknown),
            remember_mode: Arc::clone(&rt.remember_mode),
            policy: Arc::clone(&rt.policy),
            events: gw_tx,
            log: Arc::clone(&log),
        };
        let mut gw = Gateway::new(
            state,
            gw_rx,
            ui_tx,
            egui::Context::default(),
            Arc::clone(&rt.tls),
        )
        .unwrap();
        gw.start(0).unwrap();
        rt.gateway = Some(gw);
        rt.events = events;
        rt.log = Some(log);
        rt
    }
}

/// Whether the gateway is serving, paused by the user, or down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GatewayStatus {
    Listening(SocketAddr),
    Paused,
    NotRunning,
}

struct Serving {
    addr: SocketAddr,
    stop: oneshot::Sender<()>,
    task: JoinHandle<()>,
}

/// The loopback server on its own tokio runtime. It can be paused (the
/// server stops, requests in flight end as cancelled) and resumed.
pub struct Gateway {
    /// Always `Some` until dropped.
    rt: Option<tokio::runtime::Runtime>,
    state: GatewayState,
    /// Read for each new connection, so it holds across pause and resume.
    tls: TlsSwitch,
    serving: Option<Serving>,
    /// A paused server that may still be closing its last connections.
    stopping: Option<JoinHandle<()>>,
    paused: bool,
}

impl Gateway {
    /// Builds the runtime and the event forwarder, which wakes the UI after
    /// each event, even while the window is hidden. Does not listen yet.
    /// HTTPS is served on the same port while `tls` holds a config.
    pub fn new(
        state: GatewayState,
        mut gw_rx: mpsc::Receiver<GatewayEvent>,
        ui_tx: mpsc::Sender<GatewayEvent>,
        ctx: egui::Context,
        tls: TlsSwitch,
    ) -> std::io::Result<Gateway> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("ovnp-gateway")
            .enable_all()
            .build()?;
        rt.spawn(async move {
            while let Some(event) = gw_rx.recv().await {
                if ui_tx.send(event).await.is_err() {
                    break; // the UI is gone
                }
                ctx.request_repaint();
            }
        });
        Ok(Gateway {
            rt: Some(rt),
            state,
            tls,
            serving: None,
            stopping: None,
            paused: false,
        })
    }

    fn rt(&self) -> &tokio::runtime::Runtime {
        self.rt.as_ref().expect("gateway runtime")
    }

    pub fn status(&self) -> GatewayStatus {
        match (&self.serving, self.paused) {
            (Some(s), _) => GatewayStatus::Listening(s.addr),
            (None, true) => GatewayStatus::Paused,
            (None, false) => GatewayStatus::NotRunning,
        }
    }

    /// Listens on the first free port from `port` (see `ovnp_gateway::serve`).
    /// Waits briefly for a paused server to release its port first.
    pub fn start(&mut self, port: u16) -> std::io::Result<SocketAddr> {
        if let Some(s) = &self.serving {
            return Ok(s.addr);
        }
        if let Some(task) = self.stopping.take() {
            let _ = self
                .rt()
                .block_on(async { tokio::time::timeout(STOP_WAIT, task).await });
        }
        let (stop, stop_rx) = oneshot::channel();
        let state = self.state.clone();
        let (addr, task) = self.rt().block_on(ovnp_gateway::serve_with_tls(
            state,
            port,
            stop_rx,
            ServeLimits::default(),
            Arc::clone(&self.tls),
        ))?;
        self.serving = Some(Serving { addr, stop, task });
        self.paused = false;
        Ok(addr)
    }

    /// Stops listening. Requests in flight, including those waiting in a
    /// dialog, end as cancelled; nothing waits on the UI.
    pub fn pause(&mut self) {
        if let Some(s) = self.serving.take() {
            let _ = s.stop.send(());
            self.stopping = Some(s.task);
        }
        self.paused = true;
    }
}

impl Drop for Gateway {
    /// Does not wait for a sign stuck in a token driver: quitting must not
    /// hang on it.
    fn drop(&mut self) {
        if let Some(rt) = self.rt.take() {
            rt.shutdown_background();
        }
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
    let remember_mode = Arc::new(RwLock::new(effective_remember(
        settings.remember_pin,
        LOCK_CLEARING,
    )));
    let tsa_url = Arc::new(RwLock::new(settings.tsa_url.clone()));
    let ask_unknown = Arc::new(AtomicBool::new(settings.ask_unknown_sites));

    let tls = TlsSwitch::default();

    forward_token_events(&tokens, &policy, &egui_ctx);
    let lock_watch = LockWatch::start(Arc::clone(&policy));

    let (ui_tx, events) = mpsc::channel(EVENTS_CAPACITY);
    let log = match RequestLog::open(&store.dir().join("requests.jsonl")) {
        Ok(log) => {
            let log = Arc::new(Mutex::new(log));
            prune_log(&log);
            spawn_log_pruner(&log, LOG_PRUNE_EVERY);
            Some(log)
        }
        Err(e) => {
            eprintln!("ovnp: cannot open the request log, gateway not started: {e}");
            None
        }
    };

    let gateway = log.as_ref().and_then(|log| {
        let (gw_tx, gw_rx) = mpsc::channel(EVENTS_CAPACITY);
        let state = GatewayState {
            timestamper: Arc::new(ovnp_gateway::HttpTimestamper::new(Arc::clone(&tsa_url))),
            local_offset: crate::app::local_offset(),
            backend: Arc::new(tokens.clone()),
            sites: Arc::clone(&sites),
            ask_unknown: Arc::clone(&ask_unknown),
            remember_mode: Arc::clone(&remember_mode),
            policy: Arc::clone(&policy),
            events: gw_tx,
            log: Arc::clone(log),
        };
        let mut gw = match Gateway::new(state, gw_rx, ui_tx, egui_ctx, Arc::clone(&tls)) {
            Ok(gw) => gw,
            Err(e) => {
                eprintln!("ovnp: cannot start the gateway runtime: {e}");
                return None;
            }
        };
        if let Err(e) = gw.start(settings.port) {
            eprintln!(
                "ovnp: gateway could not listen on ports {}+: {e}",
                settings.port
            );
        }
        Some(gw)
    });

    Runtime {
        set_modules: token_sink(&tokens),
        tokens,
        gateway,
        events,
        policy,
        sites,
        remember_mode,
        tsa_url,
        ask_unknown,
        log,
        notifier: notify::system_notifier(),
        notice: notify::system_notice(),
        tls,
        keychain: system_keychain(),
        clock: Arc::new(SystemClock),
        launch_agents: crate::login_item::launch_agents_dir(),
        _lock_watch: lock_watch,
    }
}

/// The login keychain, through `/usr/bin/security`. Safari support is
/// macOS only.
fn system_keychain() -> Option<Arc<dyn Keychain>> {
    #[cfg(target_os = "macos")]
    return Some(Arc::new(crate::safari::keychain::SecurityCli));
    #[cfg(not(target_os = "macos"))]
    None
}

/// Drops request-log entries older than [`LOG_KEEP_DAYS`].
fn prune_log(log: &Mutex<RequestLog>) {
    let mut log = log.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = log.prune(OffsetDateTime::now_utc(), LOG_KEEP_DAYS) {
        eprintln!("ovnp: could not prune the request log: {e}");
    }
}

/// Prunes `log` every `every` for as long as it exists, so old entries go
/// even when the app runs for weeks without a restart.
fn spawn_log_pruner(log: &Arc<Mutex<RequestLog>>, every: Duration) {
    let log = Arc::downgrade(log);
    let spawned = std::thread::Builder::new()
        .name("ovnp-log-prune".into())
        .spawn(move || {
            loop {
                std::thread::sleep(every);
                let Some(log) = log.upgrade() else { break };
                prune_log(&log);
            }
        });
    if let Err(e) = spawned {
        eprintln!("ovnp: cannot prune the request log while running: {e}");
    }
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

/// Forgets a token's remembered PIN and its silent grants.
pub fn forget_token(policy: &Mutex<SessionPolicy>, serial: &str) {
    // A poisoned lock still holds the secrets; clear them anyway.
    let mut p = policy.lock().unwrap_or_else(|e| e.into_inner());
    p.forget_token(serial);
}

/// Forgets every remembered PIN and silent grant (lock, sleep, quit).
pub fn forget_all(policy: &Mutex<SessionPolicy>) {
    let mut p = policy.lock().unwrap_or_else(|e| e.into_inner());
    p.forget_all();
}

/// Whether remembered PINs are cleared when the screen locks or the
/// computer sleeps on this platform (protocol §9.2.4). Only macOS so far.
pub const LOCK_CLEARING: bool = cfg!(target_os = "macos");

/// The Remember-PIN mode in effect: `saved`, or `Never` where locking the
/// screen cannot clear remembered PINs yet.
pub fn effective_remember(saved: RememberPin, lock_clearing: bool) -> RememberPin {
    if lock_clearing {
        saved
    } else {
        RememberPin::Never
    }
}

/// Observers that clear remembered PINs when the screen locks, the user
/// switches away, or the computer sleeps. Dropping it unregisters them.
pub struct LockWatch {
    #[cfg(target_os = "macos")]
    _observer: Option<macos::Observer>,
}

impl LockWatch {
    #[cfg(any(test, not(target_os = "macos")))]
    pub fn none() -> LockWatch {
        LockWatch {
            #[cfg(target_os = "macos")]
            _observer: None,
        }
    }

    #[cfg(target_os = "macos")]
    fn start(policy: Arc<Mutex<SessionPolicy>>) -> LockWatch {
        LockWatch {
            _observer: Some(macos::Observer::start(move |event| {
                forget_all(&policy);
                // No PIN or site in this line; it lets a human confirm the
                // observer fired (see notes-m1.md).
                eprintln!("ovnp: {event}: remembered PINs cleared");
            })),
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
    //! Sleep, fast-user-switch and screen-lock notifications.
    //!
    //! `NSWorkspace` notifications reach the app whether or not it is
    //! active. The distributed `com.apple.screenIsLocked` does not by
    //! default: AppKit suspends distributed delivery while the app is
    //! inactive (and the user is usually in the browser when they lock), so
    //! it is registered with `DeliverImmediately`, which needs the
    //! selector-based API and therefore a small observer class.

    use std::sync::Arc;

    use objc2::rc::Retained;
    use objc2::runtime::{AnyObject, NSObject};
    use objc2::{AnyThread, DefinedClass, define_class, msg_send, sel};
    use objc2_app_kit::{
        NSWorkspace, NSWorkspaceScreensDidSleepNotification,
        NSWorkspaceSessionDidResignActiveNotification, NSWorkspaceWillSleepNotification,
    };
    use objc2_foundation::{
        NSDistributedNotificationCenter, NSNotification, NSNotificationCenter,
        NSNotificationSuspensionBehavior, NSString,
    };

    /// Called with the notification's name.
    type Callback = Arc<dyn Fn(&str) + Send + Sync>;

    pub struct Ivars {
        on_event: Callback,
    }

    define_class!(
        // SAFETY:
        // - NSObject has no subclassing requirements.
        // - `LockObserver` does not implement `Drop`.
        #[unsafe(super(NSObject))]
        #[name = "OVNPLockObserver"]
        #[ivars = Ivars]
        struct LockObserver;

        impl LockObserver {
            // SAFETY: the signature matches the selector the notification
            // centres call: one `NSNotification *` argument, void return.
            #[unsafe(method(ovnpNotification:))]
            fn notification(&self, note: &NSNotification) {
                (self.ivars().on_event)(&note.name().to_string());
            }
        }
    );

    impl LockObserver {
        fn new(on_event: Callback) -> Retained<Self> {
            let this = Self::alloc().set_ivars(Ivars { on_event });
            // SAFETY: NSObject's designated initializer.
            unsafe { msg_send![super(this), init] }
        }
    }

    /// The registered observer; unregistered from both centres on drop.
    pub struct Observer {
        object: Retained<LockObserver>,
        workspace: Retained<NSNotificationCenter>,
        distributed: Retained<NSDistributedNotificationCenter>,
    }

    impl Observer {
        pub fn start(on_event: impl Fn(&str) + Send + Sync + 'static) -> Observer {
            let object = LockObserver::new(Arc::new(on_event));
            let observer: &AnyObject = &object;
            let workspace = NSWorkspace::sharedWorkspace().notificationCenter();
            let distributed = NSDistributedNotificationCenter::defaultCenter();
            // SAFETY: the notification-name statics are provided by AppKit.
            let names = unsafe {
                [
                    NSWorkspaceWillSleepNotification,
                    NSWorkspaceScreensDidSleepNotification,
                    NSWorkspaceSessionDidResignActiveNotification,
                ]
            };
            for name in names {
                // SAFETY: `observer` implements `ovnpNotification:` with the
                // signature the centre calls; it is removed in `Drop` before
                // it can be freed (the centre does not retain it).
                unsafe {
                    workspace.addObserver_selector_name_object(
                        observer,
                        sel!(ovnpNotification:),
                        Some(name),
                        None,
                    )
                };
            }
            let locked = NSString::from_str("com.apple.screenIsLocked");
            // SAFETY: as above. `DeliverImmediately` delivers even while
            // OVNP is not the active app.
            unsafe {
                distributed.addObserver_selector_name_object_suspensionBehavior(
                    observer,
                    sel!(ovnpNotification:),
                    Some(&locked),
                    None,
                    NSNotificationSuspensionBehavior::DeliverImmediately,
                )
            };
            Observer {
                object,
                workspace,
                distributed,
            }
        }

        /// Posts a sleep notification to the workspace centre, which
        /// delivers it in-process (tests).
        #[cfg(test)]
        pub fn post_workspace_sleep(&self) {
            // SAFETY: an AppKit name static; no object is passed.
            unsafe {
                self.workspace
                    .postNotificationName_object(NSWorkspaceWillSleepNotification, None)
            };
        }

        /// Sends the observer the message the distributed centre sends on a
        /// screen lock (tests). Not posted for real: a distributed
        /// `com.apple.screenIsLocked` would reach every app on the machine.
        #[cfg(test)]
        pub fn send_lock_message(&self) {
            let name = NSString::from_str("com.apple.screenIsLocked");
            // SAFETY: no object is passed.
            let note = unsafe { NSNotification::notificationWithName_object(&name, None) };
            // SAFETY: `ovnpNotification:` takes one NSNotification, returns void.
            let _: () = unsafe { msg_send![&*self.object, ovnpNotification: &*note] };
        }
    }

    impl Drop for Observer {
        fn drop(&mut self) {
            let observer: &AnyObject = &self.object;
            // SAFETY: `observer` was added to both centres in `start`.
            unsafe {
                self.workspace.removeObserver(observer);
                self.distributed.removeObserver(observer);
            }
        }
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};

    use super::macos::Observer;

    #[test]
    fn lock_observer_runs_callback_and_unregisters_on_drop() {
        let calls = Arc::new(AtomicUsize::new(0));
        let names = Arc::new(Mutex::new(Vec::new()));
        let observer = {
            let calls = Arc::clone(&calls);
            let names = Arc::clone(&names);
            Observer::start(move |name| {
                calls.fetch_add(1, Ordering::SeqCst);
                names.lock().unwrap().push(name.to_owned());
            })
        };
        observer.post_workspace_sleep();
        assert_eq!(calls.load(Ordering::SeqCst), 1, "sleep notification");
        observer.send_lock_message();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "screen-lock message");
        assert_eq!(
            *names.lock().unwrap(),
            [
                "NSWorkspaceWillSleepNotification",
                "com.apple.screenIsLocked"
            ]
        );

        // A second observer outlives the first, to post after the drop.
        let other = Observer::start(|_| {});
        drop(observer);
        other.post_workspace_sleep();
        assert_eq!(calls.load(Ordering::SeqCst), 2, "removed on drop");
    }
}

#[cfg(test)]
mod prune_tests {
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use ovnp_core::{Action, LogEntry, Outcome};
    use ovnp_store::RequestLog;
    use time::OffsetDateTime;

    use super::spawn_log_pruner;

    #[test]
    fn running_app_prunes_old_log_entries_periodically() {
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(Mutex::new(
            RequestLog::open(&dir.path().join("requests.jsonl")).unwrap(),
        ));
        spawn_log_pruner(&log, Duration::from_millis(20));
        // Appended after the pruner started, as if it aged while running.
        let old = LogEntry {
            at: OffsetDateTime::now_utc() - time::Duration::days(91),
            origin: "https://a.vn".into(),
            action: Action::Sign,
            document: None,
            cert_label: None,
            outcome: Outcome::Denied,
        };
        log.lock().unwrap().append(&old).unwrap();
        let deadline = Instant::now() + Duration::from_secs(5);
        while !log.lock().unwrap().recent(10).is_empty() {
            assert!(Instant::now() < deadline, "old entry never pruned");
            std::thread::sleep(Duration::from_millis(10));
        }
        let reopened = RequestLog::open(&dir.path().join("requests.jsonl")).unwrap();
        assert!(reopened.recent(10).is_empty());
    }
}

#[cfg(test)]
mod remember_tests {
    use ovnp_store::RememberPin;

    use super::{LOCK_CLEARING, effective_remember};

    /// Where locking the screen cannot clear remembered PINs yet, no PIN is
    /// remembered, whatever the settings file says.
    #[test]
    fn remember_pin_is_never_without_lock_clearing() {
        for r in [
            RememberPin::Never,
            RememberPin::FiveMinutes,
            RememberPin::UntilUnplug,
        ] {
            assert_eq!(effective_remember(r, false), RememberPin::Never, "{r:?}");
            assert_eq!(effective_remember(r, true), r, "{r:?}");
        }
        assert_eq!(LOCK_CLEARING, cfg!(target_os = "macos"));
    }
}

#[cfg(test)]
mod https_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use ovnp_gateway::https;
    use ovnp_store::Sites;

    use super::{GatewayStatus, Runtime};

    /// GET /v1/status over TLS, trusting only `cert`. Returns the raw response.
    async fn tls_status(cert: &https::LocalCert, addr: std::net::SocketAddr) -> String {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, ServerName};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let mut roots = rustls::RootCertStore::empty();
        for der in CertificateDer::pem_slice_iter(cert.cert_pem.as_bytes()) {
            roots.add(der.unwrap()).unwrap();
        }
        // Deprecated only for lacking post-quantum key exchange, which a
        // loopback test does not need; the gateway's tests use it too.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = tokio_rustls::TlsConnector::from(Arc::new(cfg));
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let name =
            ServerName::IpAddress(std::net::IpAddr::from(std::net::Ipv4Addr::LOCALHOST).into());
        let mut s = client.connect(name, tcp).await.unwrap();
        let req = format!(
            "GET /v1/status HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n",
            addr.port()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        match s.read_to_end(&mut buf).await {
            Ok(_) => {}
            // A server that closes without close_notify still sent its response.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !buf.is_empty() => {}
            Err(e) => panic!("{e}"),
        }
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn https_survives_pause_and_resume() {
        let dir = tempfile::tempdir().unwrap();
        let tokens = ovnp_pkcs11::spawn_worker(Vec::new(), Duration::from_secs(60));
        let mut rt = Runtime::with_gateway(tokens, Sites::default(), dir.path());
        let cert = https::generate(time::OffsetDateTime::now_utc()).unwrap();
        *rt.tls.write().unwrap() = Some(https::server_config(&cert).unwrap());

        let gw = rt.gateway.as_mut().unwrap();
        gw.pause();
        assert_eq!(gw.status(), GatewayStatus::Paused);
        let addr = gw.start(0).unwrap();

        let client = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let text = client.block_on(async {
            tokio::time::timeout(Duration::from_secs(10), tls_status(&cert, addr))
                .await
                .expect("TLS request timed out")
        });
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    }
}
