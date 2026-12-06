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
