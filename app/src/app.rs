//! `OvnpApp`: owns the store, the runtime handles and the prompt queue, and
//! lays out the window: status bar, side navigation, the page, then at most
//! one modal on top (a prompt, or the Add site dialog).

use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc as std_mpsc;
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use egui::{
    Align2, CentralPanel, Frame, Id, Margin, Modal, Panel, RichText, ScrollArea, Stroke,
    ThemePreference, ViewportCommand,
};
use ovnp_core::{LogEntry, Outcome, TokenInfo};
use ovnp_gateway::{ApprovalDecision, GatewayEvent, SessionPolicy};
use ovnp_pkcs11::TokenHandle;
use ovnp_store::{Language, RememberPin, RequestLog, Settings, SiteKind, Sites, Store, ThemePref};
use rust_i18n::t;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::mpsc;

use crate::approval::{self, Gone, INPUT_GUARD, Prompt, Prompts, display_origin};
use crate::dialogs::{DialogResult, Dialogs, SaveKind};
use crate::nav::{NavAction, NavCounts};
use crate::notify::{self, Notifier};
use crate::pages::requests::RequestsAction;
use crate::pages::settings::SettingsAction;
use crate::pages::sites::{AddSite, AddSiteResult, SitesAction};
use crate::pages::{requests, settings, sites, tokens};
use crate::theme::Palette;
use crate::tray::{Tray, TrayAction, TrayView};
use crate::wiring::{self, Gateway, GatewayStatus, LockWatch, ModuleSink, Runtime};
use crate::{fonts, login_item, nav, status_bar, theme};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Tokens,
    Requests,
    Sites,
    Settings,
}

/// How many request-log entries the app keeps in memory.
const RECENT_LIMIT: usize = 1000;
/// How long a toast stays up.
const TOAST_TIME: Duration = Duration::from_secs(6);
/// The shortest gap between two saves of the site lists caused by gateway
/// activity (blocked attempts, last-request times).
const SITES_SAVE_INTERVAL: Duration = Duration::from_secs(1);
/// The exported request log's file name.
const CSV_FILE_NAME: &str = "ovnp-requests.csv";

/// The UI language for a setting and the system locale: `"vi"` or `"en"`.
pub fn ui_language(setting: Language, system_locale: Option<&str>) -> &'static str {
    match setting {
        Language::Vi => "vi",
        Language::En => "en",
        Language::System => match system_locale {
            Some(l) if l.get(..2).is_some_and(|p| p.eq_ignore_ascii_case("vi")) => "vi",
            _ => "en",
        },
    }
}

/// Whether the OVNP window is on screen and has keyboard focus. Unknown
/// counts as not focused.
fn window_focused(ctx: &egui::Context) -> bool {
    ctx.input(|i| {
        let v = i.viewport();
        v.focused == Some(true) && v.minimized != Some(true) && v.visible() != Some(false)
    })
}

fn theme_preference(pref: ThemePref) -> ThemePreference {
    match pref {
        ThemePref::System => ThemePreference::System,
        ThemePref::Light => ThemePreference::Light,
        ThemePref::Dark => ThemePreference::Dark,
    }
}

static LOCAL_OFFSET: OnceLock<UtcOffset> = OnceLock::new();

/// Records the local UTC offset. Call from `main` before any thread starts:
/// on Unix the offset can only be read safely while single-threaded.
pub fn init_local_offset() {
    let _ = LOCAL_OFFSET.set(UtcOffset::current_local_offset().unwrap_or(UtcOffset::UTC));
}

/// The local offset recorded at startup, or UTC.
pub fn local_offset() -> UtcOffset {
    LOCAL_OFFSET.get().copied().unwrap_or(UtcOffset::UTC)
}

/// A short message in the bottom-right corner.
pub struct Toast {
    pub text: String,
    pub error: bool,
    until: Instant,
}

/// A silent signature whose system notification could not be shown.
struct NotifyFailure {
    origin: String,
    document: String,
    error: String,
}

pub struct OvnpApp {
    pub page: Page,
    pub store: Store,
    pub tokens: TokenHandle,
    pub ctx: egui::Context,
    system_locale: Option<String>,
    requests: requests::RequestsPage,
    settings_page: settings::SettingsPage,

    gateway: Option<Gateway>,
    /// The port setting the gateway was last started with.
    started_port: Option<u16>,
    events: mpsc::Receiver<GatewayEvent>,
    policy: Arc<Mutex<SessionPolicy>>,
    sites: Arc<RwLock<Sites>>,
    remember_mode: Arc<RwLock<RememberPin>>,
    ask_unknown: Arc<AtomicBool>,
    log: Option<Arc<Mutex<RequestLog>>>,
    set_modules: ModuleSink,
    notifier: Notifier,
    launch_agents: Option<PathBuf>,
    _lock_watch: LockWatch,
    tray: Option<Tray>,
    dialogs: Dialogs,
    notify_failed_tx: std_mpsc::Sender<NotifyFailure>,
    notify_failed: std_mpsc::Receiver<NotifyFailure>,

    prompts: Prompts,
    /// The Add site dialog, while open.
    add_site: Option<AddSite>,
    /// Request-log entries, newest first.
    pub recent: VecDeque<LogEntry>,
    /// Keyboard input to the dialogs is dropped until then: the window was
    /// just raised, or a new prompt came to the front. A user typing in
    /// another app must not type a PIN or press Enter in OVNP by accident.
    guard_until: Option<Instant>,
    pub toasts: Vec<Toast>,
    /// The live site lists changed and are not saved yet.
    sites_dirty: bool,
    last_sites_save: Option<Instant>,
    /// The last save of the site lists failed (toast once, not every retry).
    sites_save_failed: bool,
    /// Quit was chosen: closing the window really quits.
    quitting: bool,
    #[cfg(debug_assertions)]
    shot: Option<crate::debug_shot::Shot>,
}

impl OvnpApp {
    pub fn new(ctx: &egui::Context, store: Store, rt: Runtime, tray: Option<Tray>) -> Self {
        fonts::install_fonts(ctx);
        theme::apply_theme(ctx, false);
        theme::apply_theme(ctx, true);
        let settings_page = settings::SettingsPage::new(store.settings());
        let recent = rt
            .log
            .as_ref()
            .map(|log| {
                let log = log.lock().unwrap_or_else(|e| e.into_inner());
                log.recent(RECENT_LIMIT).into()
            })
            .unwrap_or_default();
        let started_port = rt
            .gateway
            .as_ref()
            .filter(|g| matches!(g.status(), GatewayStatus::Listening(_)))
            .map(|_| store.settings().port);
        if tray.is_none() {
            // Started in the background, but nothing could bring it back.
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        }
        let (notify_failed_tx, notify_failed) = std_mpsc::channel();
        let app = OvnpApp {
            page: Page::Tokens,
            store,
            tokens: rt.tokens,
            ctx: ctx.clone(),
            system_locale: sys_locale::get_locale(),
            requests: requests::RequestsPage::default(),
            settings_page,
            gateway: rt.gateway,
            started_port,
            events: rt.events,
            policy: rt.policy,
            sites: rt.sites,
            remember_mode: rt.remember_mode,
            ask_unknown: rt.ask_unknown,
            log: rt.log,
            set_modules: rt.set_modules,
            notifier: rt.notifier,
            launch_agents: rt.launch_agents,
            _lock_watch: rt._lock_watch,
            tray,
            dialogs: Dialogs::new(ctx.clone()),
            notify_failed_tx,
            notify_failed,
            prompts: Prompts::default(),
            add_site: None,
            recent,
            guard_until: None,
            toasts: Vec::new(),
            sites_dirty: false,
            last_sites_save: None,
            sites_save_failed: false,
            quitting: false,
            #[cfg(debug_assertions)]
            shot: crate::debug_shot::Shot::from_env(),
        };
        app.apply_settings();
        #[cfg(debug_assertions)]
        let app = {
            let mut app = app;
            if let Some(mut shot) = app.shot.take() {
                shot.apply(ctx, &mut app.page);
                if let Some(staged) = shot.staged_prompt(&app.tokens.tokens()) {
                    app.stage(staged);
                }
                if shot.paused {
                    app.toggle_pause();
                }
                if let Some(text) = shot.add_site.clone() {
                    let sites = app.live_sites();
                    let error = sites::parse_site(&text, &sites).err();
                    app.add_site = Some(AddSite { text, error });
                }
                app.shot = Some(shot);
            }
            app
        };
        app
    }

    /// Applies the stored language and theme to the UI.
    fn apply_settings(&self) {
        let s = self.store.settings();
        rust_i18n::set_locale(ui_language(s.language, self.system_locale.as_deref()));
        self.ctx.set_theme(theme_preference(s.theme));
    }

    /// Saves `new` and applies it at once: the gateway's Remember PIN mode
    /// and unknown-site setting, the theme and language, start at login.
    /// A failed save still applies the change for this session.
    fn save_settings(&mut self, new: Settings) {
        let old = self.store.settings().clone();
        if let Err(e) = self.store.save_settings(new.clone()) {
            eprintln!("ovnp: could not save settings: {e}");
            self.toast(t!("toast.settings_save_failed").into_owned(), true);
        }
        let remember =
            |s: &Settings| wiring::effective_remember(s.remember_pin, wiring::LOCK_CLEARING);
        *self
            .remember_mode
            .write()
            .unwrap_or_else(|e| e.into_inner()) = remember(&new);
        self.ask_unknown
            .store(new.ask_unknown_sites, Ordering::SeqCst);
        if remember(&new) == RememberPin::Never && remember(&old) != RememberPin::Never {
            // The user stopped remembering PINs: drop the ones held now.
            wiring::forget_all(&self.policy);
        }
        if new.start_at_login != old.start_at_login {
            self.apply_start_at_login(new.start_at_login);
        }
        self.apply_settings();
    }

    /// Writes or removes the LaunchAgent (macOS; nothing elsewhere yet).
    fn apply_start_at_login(&mut self, enabled: bool) {
        let Some(dir) = self.launch_agents.clone() else {
            return;
        };
        let result = std::env::current_exe().and_then(|exe| login_item::apply(&dir, enabled, &exe));
        if let Err(e) = result {
            eprintln!("ovnp: could not change start at login: {e}");
            self.toast(t!("toast.login_failed").into_owned(), true);
        }
    }

    /// A copy of the gateway's live site lists.
    fn live_sites(&self) -> Sites {
        self.sites.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Writes the gateway's live site lists to the Store.
    fn persist_sites(&mut self) {
        let sites = self.live_sites();
        match self.store.save_sites(sites) {
            Ok(()) => self.sites_save_failed = false,
            Err(e) => {
                eprintln!("ovnp: could not save sites: {e}");
                if !self.sites_save_failed {
                    self.toast(t!("toast.sites_save_failed").into_owned(), true);
                }
                self.sites_save_failed = true;
            }
        }
        self.sites_dirty = false;
        self.last_sites_save = Some(Instant::now());
    }

    /// Saves the site lists at most once a second, so a blocked site that
    /// keeps retrying cannot turn into a stream of file writes.
    fn persist_sites_soon(&mut self, ctx: &egui::Context) {
        if !self.sites_dirty {
            return;
        }
        match self.last_sites_save.map(|t| t.elapsed()) {
            Some(since) if since < SITES_SAVE_INTERVAL => {
                ctx.request_repaint_after(SITES_SAVE_INTERVAL - since);
            }
            _ => self.persist_sites(),
        }
    }

    /// Sign requests waiting for an answer (the nav badge).
    fn waiting_requests(&self) -> usize {
        #[cfg(debug_assertions)]
        if let Some(n) = self.shot.as_ref().and_then(|s| s.waiting) {
            return n;
        }
        self.prompts.waiting_signs()
    }

    /// Signatures made today (local time).
    fn signed_today(&self) -> usize {
        let local = local_offset();
        let today = OffsetDateTime::now_utc().to_offset(local).date();
        self.recent
            .iter()
            .take_while(|e| e.at.to_offset(local).date() >= today)
            .filter(|e| matches!(e.outcome, Outcome::Signed | Outcome::SignedSilently))
            .count()
    }

    pub fn gateway_status(&self) -> GatewayStatus {
        self.gateway
            .as_ref()
            .map_or(GatewayStatus::NotRunning, Gateway::status)
    }

    fn toast(&mut self, text: String, error: bool) {
        self.toasts.push(Toast {
            text,
            error,
            until: Instant::now() + TOAST_TIME,
        });
    }

    fn toast_gone(&mut self, gone: Gone) {
        match gone {
            // Pausing the gateway withdrew it; the user did that themselves.
            Gone::Withdrawn { .. } if self.gateway_status() == GatewayStatus::Paused => {}
            Gone::Withdrawn { origin } => {
                let text = t!("toast.cancelled", origin = display_origin(&origin)).into_owned();
                self.toast(text, false);
            }
            Gone::Failed(outcome) => {
                let text = match outcome {
                    Outcome::TokenRemoved => t!("toast.token_removed"),
                    Outcome::Error(e) if e == ovnp_core::OvnpError::PinLocked.to_string() => {
                        t!("toast.pin_locked")
                    }
                    _ => t!("toast.failed"),
                };
                self.toast(text.into_owned(), true);
            }
        }
    }

    /// Brings the window forward and arms the input guard, so keys meant for
    /// another app do not land in a dialog.
    fn raise(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.guard_until = Some(Instant::now() + INPUT_GUARD);
    }

    /// Announces a silent signature with a system notification, off the UI
    /// thread. A failure comes back to `notify_failed`.
    fn notify_silent(&self, origin: String, document: String) {
        let notifier = Arc::clone(&self.notifier);
        let tx = self.notify_failed_tx.clone();
        let ctx = self.ctx.clone();
        let spawned = std::thread::Builder::new()
            .name("ovnp-notify".into())
            .spawn({
                let (origin, document) = (origin.clone(), document.clone());
                move || {
                    if let Err(error) = notifier(&origin, &document) {
                        let _ = tx.send(NotifyFailure {
                            origin,
                            document,
                            error,
                        });
                        ctx.request_repaint();
                    }
                }
            });
        if let Err(e) = spawned {
            let _ = self.notify_failed_tx.send(NotifyFailure {
                origin,
                document,
                error: e.to_string(),
            });
        }
    }

    /// A silent signature must never go unseen: when the system would not
    /// show its notification, say it in the app and bring the window up.
    fn on_notify_failed(&mut self, ctx: &egui::Context) {
        let failures: Vec<_> = self.notify_failed.try_iter().collect();
        for f in failures {
            eprintln!(
                "ovnp: the system notification for a silent signature failed: {}",
                f.error
            );
            let text = t!(
                "toast.silent_signed",
                origin = display_origin(&f.origin),
                document = notify::clean_document(&f.document)
            )
            .into_owned();
            self.toast(text, true);
            self.raise(ctx);
        }
    }

    /// Takes everything the gateway sent since the last frame. Returns true
    /// if the window should come forward.
    fn drain_events(&mut self) -> bool {
        let mut raise = false;
        while let Ok(event) = self.events.try_recv() {
            match event {
                GatewayEvent::Approval(req) => {
                    let mode = *self.remember_mode.read().unwrap_or_else(|e| e.into_inner());
                    raise |= self.prompts.push_approval(req, mode);
                }
                GatewayEvent::Connect(req) => {
                    self.prompts.push_connect(req);
                    raise = true;
                }
                GatewayEvent::Logged(entry) => self.on_logged(entry),
                GatewayEvent::SilentSigned { origin, document } => {
                    self.notify_silent(origin, document);
                }
            }
        }
        raise
    }

    fn on_logged(&mut self, entry: LogEntry) {
        if entry.outcome == Outcome::Blocked {
            // The gateway has already added the origin to its blocked list.
            self.sites_dirty = true;
        } else {
            let mut sites = self.sites.write().unwrap_or_else(|e| e.into_inner());
            if let Some(site) = sites.allowed.iter_mut().find(|a| a.origin == entry.origin) {
                site.last_request = Some(entry.at);
                self.sites_dirty = true;
            }
        }
        if let Some(gone) = self.prompts.on_logged(&entry) {
            self.toast_gone(gone);
        }
        self.recent.push_front(entry);
        self.recent.truncate(RECENT_LIMIT);
    }

    /// Answers the front Connect prompt. The answer goes into the live site
    /// lists and the Store before the gateway hears it.
    fn answer_connect(&mut self, allow: bool) {
        let Some(Prompt::Connect(c)) = self.prompts.front() else {
            return;
        };
        let origin = c.origin.clone();
        {
            let mut sites = self.sites.write().unwrap_or_else(|e| e.into_inner());
            if allow {
                // Cannot fail: the gateway only sends normalized origins.
                let _ = sites.allow(&origin, SiteKind::Website);
            } else {
                sites.deny_by_user(&origin, OffsetDateTime::now_utc());
            }
        }
        // A site that has to ask to connect holds no grant from before.
        self.revoke_grants(&origin);
        self.persist_sites();
        self.prompts.answer_connect(allow);
    }

    /// Ends the silent grants of `origin`: the user removed or blocked the
    /// site, or set it to ask every time. Remembered PINs stay.
    fn revoke_grants(&self, origin: &str) {
        let mut p = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        p.revoke_origin(origin);
    }

    /// Stops the gateway, or starts it again on the saved port. Requests in
    /// flight when it stops end as cancelled in the gateway; their dialogs
    /// close without the "withdrew its request" toast.
    fn toggle_pause(&mut self) {
        let port = self.store.settings().port;
        let Some(gw) = self.gateway.as_mut() else {
            return;
        };
        match gw.status() {
            GatewayStatus::Listening(_) => gw.pause(),
            GatewayStatus::Paused | GatewayStatus::NotRunning => match gw.start(port) {
                Ok(_) => self.started_port = Some(port),
                Err(e) => {
                    eprintln!("ovnp: gateway could not listen on ports {port}+: {e}");
                    self.toast(t!("toast.gateway_failed", port = port).into_owned(), true);
                }
            },
        }
    }

    /// Handles a tray menu click.
    pub fn on_tray(&mut self, action: TrayAction) {
        let ctx = self.ctx.clone();
        match action {
            TrayAction::Review => {
                self.prompts.review();
                self.raise(&ctx);
            }
            TrayAction::Open => self.raise(&ctx),
            TrayAction::TogglePause => self.toggle_pause(),
            TrayAction::Quit => {
                wiring::forget_all(&self.policy);
                self.quitting = true;
                ctx.send_viewport_cmd(ViewportCommand::Close);
            }
        }
    }

    /// What the tray menu should say now.
    pub fn tray_view(&self) -> TrayView {
        let status = match self.gateway_status() {
            GatewayStatus::Listening(_) => {
                t!("tray.status", count = self.tokens.tokens().len())
            }
            GatewayStatus::Paused => t!("tray.status_paused"),
            GatewayStatus::NotRunning => t!("tray.status_off"),
        };
        let pause = match self.gateway_status() {
            GatewayStatus::Listening(_) => t!("tray.pause"),
            _ => t!("tray.resume"),
        };
        TrayView {
            status: status.into_owned(),
            review: self.prompts.first_approval().map(|p| {
                t!(
                    "tray.review",
                    origin = display_origin(&p.req.request.origin)
                )
                .into_owned()
            }),
            open: t!("tray.open").into_owned(),
            pause: pause.into_owned(),
            quit: t!("tray.quit").into_owned(),
        }
    }

    /// A PKCS#11 library the user picked: keep it and rescan.
    fn add_library(&mut self, path: PathBuf) {
        let mut new = self.store.settings().clone();
        if !new.custom_modules.contains(&path) {
            new.custom_modules.push(path);
            self.save_settings(new);
        }
        self.rescan_modules();
    }

    fn remove_library(&mut self, path: &PathBuf) {
        let mut new = self.store.settings().clone();
        new.custom_modules.retain(|p| p != path);
        self.save_settings(new);
        self.rescan_modules();
    }

    fn rescan_modules(&self) {
        let custom = &self.store.settings().custom_modules;
        (self.set_modules)(ovnp_pkcs11::discover_modules(custom));
    }

    fn on_dialog(&mut self, result: DialogResult) {
        match result {
            DialogResult::Saved { what, result } => {
                if let Err(e) = result {
                    eprintln!("ovnp: could not save the file: {e}");
                    let text = match what {
                        SaveKind::Certificate => t!("toast.export_failed"),
                        SaveKind::Csv => t!("toast.csv_failed"),
                    };
                    self.toast(text.into_owned(), true);
                }
            }
            DialogResult::Library(path) => self.add_library(path),
            DialogResult::Cancelled => {}
        }
    }

    /// Every kept entry matching the Requests filter, as CSV.
    fn export_csv(&mut self) {
        let all: Vec<LogEntry> = match &self.log {
            Some(log) => log
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .recent(usize::MAX),
            None => self.recent.iter().cloned().collect(),
        };
        let rows = self.requests.filter(&all);
        let csv = requests::to_csv(&rows, local_offset());
        let filter = (t!("requests.csv_filter").into_owned(), &["csv"][..]);
        self.dialogs.save(
            SaveKind::Csv,
            CSV_FILE_NAME.into(),
            filter,
            csv.into_bytes(),
        );
    }

    /// For tests: types into the port field's buffer.
    #[cfg(test)]
    fn settings_page_port(&mut self, text: &str) {
        self.settings_page.set_port_text(text);
    }

    /// Runs every frame, also while the window is hidden.
    fn tick(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        // Read before any raise below takes effect.
        let focused = window_focused(ctx);
        if self.drain_events() {
            self.raise(ctx);
        }
        self.on_notify_failed(ctx);
        for gone in self.prompts.tick(now) {
            self.toast_gone(gone);
        }
        if self.prompts.front_changed() {
            self.guard_until = Some(now + INPUT_GUARD);
            self.prompts.arm_guard(now, focused);
        }
        for id in self.prompts.take_widget_resets() {
            approval::forget_pin_widget(ctx, id);
        }
        for result in self.dialogs.take_results() {
            self.on_dialog(result);
        }
        let actions = self.tray.as_ref().map(Tray::actions).unwrap_or_default();
        for action in actions {
            self.on_tray(action);
        }
        if self.tray.is_some() {
            let view = self.tray_view();
            if let Some(tray) = &mut self.tray {
                tray.update(view);
            }
        }
        self.persist_sites_soon(ctx);
        if !self.prompts.is_empty() {
            // Notice a site that goes away while its dialog is open.
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        #[cfg(debug_assertions)]
        let shot_allows_close = self.shot.as_ref().is_some_and(|s| s.allows_close());
        #[cfg(not(debug_assertions))]
        let shot_allows_close = false;
        // Closing hides the window while something can bring it back: the
        // tray, or a sign request reaching the running gateway.
        let can_come_back =
            self.tray.is_some() || matches!(self.gateway_status(), GatewayStatus::Listening(_));
        if ctx.input(|i| i.viewport().close_requested())
            && can_come_back
            && !self.quitting
            && !shot_allows_close
        {
            ctx.send_viewport_cmd(ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(ViewportCommand::Visible(false));
        }
    }

    /// Drops keyboard input while the input guard runs (see `guard_until`).
    /// Dropped, not buffered: nothing typed then reaches a dialog later.
    fn apply_input_guard(&mut self, ctx: &egui::Context) {
        let Some(until) = self.guard_until else {
            return;
        };
        let now = Instant::now();
        if now >= until {
            self.guard_until = None;
            return;
        }
        ctx.input_mut(|i| {
            i.events.retain(|e| {
                !matches!(
                    e,
                    egui::Event::Text(_)
                        | egui::Event::Key { .. }
                        | egui::Event::Paste(_)
                        | egui::Event::Ime(_)
                        | egui::Event::Copy
                        | egui::Event::Cut
                )
            });
            i.keys_down.clear();
        });
        ctx.request_repaint_after(until - now);
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        self.apply_input_guard(&ui.ctx().clone());
        let dark = ui.visuals().dark_mode;
        let pal = theme::palette(dark);
        let tokens = self.tokens.tokens();

        // The status bar goes first so it spans the full width.
        let signed = self.signed_today();
        let gateway = self.gateway_status();
        Panel::bottom("status")
            .exact_size(28.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(pal.bar)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| status_bar::show(ui, gateway, Some(signed)));

        let counts = NavCounts {
            tokens: tokens.len(),
            sites: self
                .sites
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .allowed
                .len(),
            waiting: self.waiting_requests(),
        };
        let nav_action = Panel::left("nav")
            .exact_size(180.0)
            .resizable(false)
            .frame(Frame::new().fill(pal.bar).inner_margin(Margin {
                left: 10,
                right: 10,
                top: 14,
                bottom: 10,
            }))
            .show(ui, |ui| nav::show(ui, &mut self.page, counts))
            .inner;
        if nav_action == Some(NavAction::ToggleTheme) {
            let theme = if dark {
                ThemePref::Light
            } else {
                ThemePref::Dark
            };
            let new = Settings {
                theme,
                ..self.store.settings().clone()
            };
            self.save_settings(new);
        }

        CentralPanel::no_frame()
            .frame(Frame::new().fill(pal.bg))
            .show(ui, |ui| {
                ScrollArea::vertical()
                    .auto_shrink(false)
                    .show(ui, |ui| self.page_ui(ui, &tokens));
            });

        let ctx = ui.ctx().clone();
        self.add_site_ui(&ctx, &pal);
        self.prompt_ui(&ctx, &pal);
        self.toasts_ui(&ctx, &pal);
    }

    fn page_ui(&mut self, ui: &mut egui::Ui, tokens: &[TokenInfo]) {
        // Top padding differs a little per page in the canvas.
        let top = match self.page {
            Page::Tokens | Page::Sites => 18,
            Page::Requests | Page::Settings => 16,
        };
        let margin = Margin {
            left: 22,
            right: 22,
            top,
            bottom: 22,
        };
        Frame::new()
            .inner_margin(margin)
            .show(ui, |ui| match self.page {
                Page::Tokens => {
                    let pending = self.prompts.first_approval();
                    match tokens::show(ui, tokens, pending, local_offset()) {
                        Some(tokens::TokensAction::OpenSettings) => self.page = Page::Settings,
                        Some(tokens::TokensAction::Review) => self.prompts.review(),
                        Some(tokens::TokensAction::Deny) => self.prompts.deny_first(),
                        Some(tokens::TokensAction::Export(cert)) => {
                            let filter =
                                (t!("tokens.export_filter").into_owned(), &["cer", "der"][..]);
                            self.dialogs.save(
                                SaveKind::Certificate,
                                tokens::certificate_file_name(&cert),
                                filter,
                                cert.der.clone(),
                            );
                        }
                        None => {}
                    }
                }
                Page::Requests => {
                    let recent: Vec<&LogEntry> = self.recent.iter().collect();
                    let exporting = self.dialogs.is_open();
                    let action =
                        requests::show(ui, &mut self.requests, &recent, local_offset(), exporting);
                    if let Some(RequestsAction::ExportCsv) = action {
                        self.export_csv();
                    }
                }
                Page::Sites => {
                    let live = self.live_sites();
                    let ask = self.store.settings().ask_unknown_sites;
                    if let Some(action) = sites::show(ui, &live, ask, local_offset()) {
                        self.on_sites_action(action);
                    }
                }
                Page::Settings => {
                    let current = self.store.settings().clone();
                    let found = ovnp_pkcs11::discover_modules(&current.custom_modules);
                    let drivers = settings::drivers(&found, &current.custom_modules, tokens);
                    // Also when the gateway is not running: it starts on the
                    // saved port when resumed.
                    let port_restart = self.started_port != Some(current.port);
                    let picking = self.dialogs.is_open();
                    let action = settings::show(
                        ui,
                        &mut self.settings_page,
                        &current,
                        &drivers,
                        port_restart,
                        picking,
                    );
                    match action {
                        Some(SettingsAction::Save(new)) => self.save_settings(new),
                        Some(SettingsAction::AddLibrary) => self
                            .dialogs
                            .pick_library(t!("settings.library_filter").into_owned()),
                        Some(SettingsAction::RemoveLibrary(path)) => self.remove_library(&path),
                        None => {}
                    }
                }
            });
    }

    fn on_sites_action(&mut self, action: SitesAction) {
        match action {
            SitesAction::Add(prefill) => {
                self.add_site = Some(AddSite {
                    text: prefill,
                    error: None,
                });
            }
            SitesAction::Remove(origin) => {
                let removed = self
                    .sites
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&origin);
                if removed.is_ok() {
                    self.revoke_grants(&origin);
                    self.persist_sites();
                }
            }
            SitesAction::AskEveryTime(origin, ask) => {
                {
                    let mut sites = self.sites.write().unwrap_or_else(|e| e.into_inner());
                    if let Some(s) = sites.allowed.iter_mut().find(|a| a.origin == origin) {
                        s.ask_every_time = ask;
                    }
                }
                if ask {
                    self.revoke_grants(&origin);
                }
                self.persist_sites();
            }
            SitesAction::AskUnknown(ask) => {
                let new = Settings {
                    ask_unknown_sites: ask,
                    ..self.store.settings().clone()
                };
                self.save_settings(new);
            }
        }
    }

    /// The Add site dialog. Hidden (not closed) while a prompt is on screen.
    fn add_site_ui(&mut self, ctx: &egui::Context, pal: &Palette) {
        if !(self.prompts.is_empty() || self.prompts.is_set_aside()) {
            return;
        }
        let live = self.live_sites();
        let Some(state) = self.add_site.as_mut() else {
            return;
        };
        let r = Modal::new(Id::unique("ovnp-add-site"))
            .frame(approval::modal_frame(pal))
            .show(ctx, |ui| sites::add_site_modal(ui, state, &live, pal));
        match r.inner {
            Some(AddSiteResult::Add(origin)) => {
                let added = self
                    .sites
                    .write()
                    .unwrap_or_else(|e| e.into_inner())
                    .allow(&origin, SiteKind::Website);
                match added {
                    Ok(()) => {
                        self.persist_sites();
                        self.add_site = None;
                    }
                    Err(_) => state.error = Some(t!("sites.add_invalid").into_owned()),
                }
            }
            Some(AddSiteResult::Cancel) => self.add_site = None,
            None if r.should_close() => self.add_site = None,
            None => {}
        }
    }

    /// The front prompt as a modal, unless the user set it aside.
    fn prompt_ui(&mut self, ctx: &egui::Context, pal: &Palette) {
        enum Act {
            Decide(ApprovalDecision),
            SetAside,
            Connect(bool),
        }
        if self.prompts.is_set_aside() {
            return;
        }
        let sites = Arc::clone(&self.sites);
        let act = match self.prompts.front_mut() {
            Some(Prompt::Approval(p)) => {
                p.site_asks_every_time = sites
                    .read()
                    .unwrap_or_else(|e| e.into_inner())
                    .allowed
                    .iter()
                    .any(|a| a.origin == p.req.request.origin && a.ask_every_time);
                let busy = p.submitted.is_some();
                let r = Modal::new(Id::unique(("ovnp-approval", p.id())))
                    .frame(approval::modal_frame(pal))
                    .show(ctx, |ui| approval::approval_modal(ui, p, pal));
                match r.inner {
                    Some(d) => Some(Act::Decide(d)),
                    // Escape or a click outside only puts the request aside;
                    // the Tokens banner and the nav badge keep it in view.
                    None if r.should_close() && !busy => Some(Act::SetAside),
                    None => None,
                }
            }
            Some(Prompt::Connect(c)) => {
                let origin = c.origin.clone();
                let r = Modal::new(Id::unique(("ovnp-connect", origin.as_str())))
                    .frame(approval::modal_frame(pal))
                    .show(ctx, |ui| approval::connect_modal(ui, &origin, pal));
                // Escape does not answer: a dropped reply blocks the site.
                r.inner.map(Act::Connect)
            }
            None => None,
        };
        match act {
            Some(Act::Decide(d)) => self.prompts.decide_front(d),
            Some(Act::SetAside) => {
                self.prompts.set_aside_front();
                self.page = Page::Tokens;
            }
            Some(Act::Connect(allow)) => self.answer_connect(allow),
            None => {}
        }
    }

    fn toasts_ui(&mut self, ctx: &egui::Context, pal: &Palette) {
        let now = Instant::now();
        self.toasts.retain(|t| t.until > now);
        let Some(next) = self.toasts.iter().map(|t| t.until).min() else {
            return;
        };
        ctx.request_repaint_after(next - now);
        egui::Area::new(Id::unique("ovnp-toasts"))
            .anchor(Align2::RIGHT_BOTTOM, [-14.0, -40.0])
            .order(egui::Order::Tooltip)
            .interactable(false)
            .show(ctx, |ui| {
                for t in &self.toasts {
                    Frame::new()
                        .fill(pal.bar)
                        .stroke(Stroke::new(1.0, pal.stroke))
                        .corner_radius(theme::RADIUS)
                        .inner_margin(Margin::symmetric(12, 8))
                        .show(ui, |ui| {
                            ui.set_max_width(320.0);
                            let color = if t.error { pal.risk } else { pal.text };
                            ui.label(RichText::new(&t.text).size(theme::NOTE).color(color));
                        });
                }
            });
    }

    /// Puts a prompt in the queue directly (debug screenshots).
    #[cfg(debug_assertions)]
    fn stage(&mut self, staged: crate::debug_shot::Staged) {
        use crate::debug_shot::Staged;
        match staged {
            Staged::Approval { req, set_aside } => {
                let mode = *self.remember_mode.read().unwrap_or_else(|e| e.into_inner());
                self.prompts.push_approval(*req, mode);
                if set_aside {
                    // Note the front first, or the next frame's front change
                    // would bring the request back.
                    self.prompts.front_changed();
                    self.prompts.set_aside_front();
                }
            }
            Staged::Connect(req) => self.prompts.push_connect(req),
        }
    }
}

impl eframe::App for OvnpApp {
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.tick(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
        #[cfg(debug_assertions)]
        if let Some(shot) = &mut self.shot {
            shot.tick(ui.ctx(), !self.prompts.is_empty());
        }
    }

    fn on_exit(&mut self) {
        wiring::forget_all(&self.policy);
    }
}

impl Drop for OvnpApp {
    fn drop(&mut self) {
        wiring::forget_all(&self.policy);
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use std::path::PathBuf;

    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };
    use ovnp_core::{Action, PinState};
    use ovnp_gateway::ConnectRequest;
    use tokio::sync::oneshot;

    use super::*;
    use crate::approval::tests::request;

    #[test]
    fn language_follows_system_then_setting() {
        assert_eq!(ui_language(Language::System, Some("vi-VN")), "vi");
        assert_eq!(ui_language(Language::System, Some("en-US")), "en");
        assert_eq!(ui_language(Language::En, Some("vi-VN")), "en");
    }

    struct Fixture {
        harness: Harness<'static, OvnpApp>,
        gateway: mpsc::Sender<GatewayEvent>,
        sites: Arc<RwLock<Sites>>,
        remember_mode: Arc<RwLock<RememberPin>>,
        policy: Arc<Mutex<SessionPolicy>>,
        /// Every module list handed to the token worker.
        modules: Arc<Mutex<Vec<Vec<ovnp_pkcs11::ModuleInfo>>>>,
        /// Every (origin, document) the notifier was asked to show.
        notified: Arc<Mutex<Vec<(String, String)>>>,
        launch_agents: PathBuf,
        dir: tempfile::TempDir,
        _home: tempfile::TempDir,
    }

    #[derive(Default)]
    struct Options {
        /// Serve a real gateway (on a free port) instead of a test sender.
        real_gateway: bool,
        notify_fails: bool,
        extra_sites: Vec<&'static str>,
        settings: Option<Settings>,
    }

    fn app() -> Fixture {
        app_with(Options::default())
    }

    fn app_with(opts: Options) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let home = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        let settings = opts.settings.unwrap_or(Settings {
            language: Language::En,
            theme: ThemePref::Light,
            ..Settings::default()
        });
        store.save_settings(settings).unwrap();
        let mut sites = store.sites().clone();
        for origin in &opts.extra_sites {
            sites.allow(origin, SiteKind::Website).unwrap();
        }
        store.save_sites(sites.clone()).unwrap();
        let tokens = ovnp_pkcs11::spawn_worker(Vec::new(), Duration::from_secs(60));
        let (mut rt, gateway) = if opts.real_gateway {
            let rt = Runtime::with_gateway(tokens, sites, dir.path());
            (rt, mpsc::channel(1).0)
        } else {
            Runtime::detached(tokens, sites)
        };
        let modules = Arc::new(Mutex::new(Vec::new()));
        let m = Arc::clone(&modules);
        rt.set_modules = Arc::new(move |list| m.lock().unwrap().push(list));
        let notified = Arc::new(Mutex::new(Vec::new()));
        let n = Arc::clone(&notified);
        let fails = opts.notify_fails;
        rt.notifier = Arc::new(move |origin: &str, document: &str| {
            n.lock()
                .unwrap()
                .push((origin.to_owned(), document.to_owned()));
            if fails {
                Err("notifications are off".into())
            } else {
                Ok(())
            }
        });
        let launch_agents = home.path().join("Library/LaunchAgents");
        rt.launch_agents = Some(launch_agents.clone());
        let sites = Arc::clone(&rt.sites);
        let remember_mode = Arc::clone(&rt.remember_mode);
        let policy = Arc::clone(&rt.policy);
        let harness = Harness::builder()
            .with_size([860.0, 560.0])
            .build_eframe(move |cc| OvnpApp::new(&cc.egui_ctx, store, rt, None));
        Fixture {
            harness,
            gateway,
            sites,
            remember_mode,
            policy,
            modules,
            notified,
            launch_agents,
            dir,
            _home: home,
        }
    }

    fn goto(f: &mut Fixture, page: Page) {
        f.harness.state_mut().page = page;
        f.harness.run_steps(3);
    }

    fn button<'h>(h: &'h Harness<'_, OvnpApp>, label: &'h str) -> egui_kittest::Node<'h> {
        h.get_by_role_and_label(egui::accesskit::Role::Button, label)
    }

    /// Runs frames until `done` holds (helper threads deliver results).
    fn run_until(f: &mut Fixture, mut done: impl FnMut(&OvnpApp) -> bool) {
        for _ in 0..100 {
            f.harness.run_steps(1);
            if done(f.harness.state()) {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!("condition not reached");
    }

    /// Waits out the input guard of a prompt that just arrived.
    fn pass_guard(f: &mut Fixture) {
        std::thread::sleep(INPUT_GUARD + Duration::from_millis(50));
        f.harness.run_steps(3);
    }

    fn focus_pin(f: &mut Fixture) {
        f.harness
            .get_by_role(egui::accesskit::Role::PasswordInput)
            .focus();
        f.harness.run_steps(2);
    }

    fn pin_focused(f: &Fixture) -> bool {
        f.harness
            .get_by_role(egui::accesskit::Role::PasswordInput)
            .is_focused()
    }

    fn set_window_focused(f: &mut Fixture, focused: bool) {
        f.harness
            .input_mut()
            .viewports
            .get_mut(&egui::ViewportId::ROOT)
            .unwrap()
            .focused = Some(focused);
    }

    fn banner_labels(h: &Harness<'_, OvnpApp>) -> Vec<String> {
        let wants = format!(" {} ", t!("banner.wants_to_sign"));
        h.query_all_by(|n| {
            n.role() == egui::accesskit::Role::Label
                && n.value().is_some_and(|v| v.contains(&wants))
        })
        .filter_map(|n| n.accesskit_node().value())
        .collect()
    }

    #[test]
    fn banner_shows_only_with_pending() {
        let _l = crate::test_locale("en");
        let mut f = app();
        f.harness.run_steps(3);
        assert!(banner_labels(&f.harness).is_empty());

        let (req, _rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        let labels = banner_labels(&f.harness);
        assert_eq!(labels.len(), 1, "{labels:?}");
        assert!(labels[0].contains("einvoice.example.vn"), "{labels:?}");
        assert!(!labels[0].contains("https://"), "{labels:?}");
        assert_eq!(f.harness.state().waiting_requests(), 1);
    }

    #[test]
    fn pending_closes_when_reply_dropped_with_toast() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (req, rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        assert_eq!(f.harness.state().prompts.len(), 1);
        drop(rx); // the site closed the connection
        f.harness.run_steps(2);
        let app = f.harness.state();
        assert!(app.prompts.is_empty());
        let expected = t!("toast.cancelled", origin = "einvoice.example.vn").into_owned();
        assert!(
            app.toasts.iter().any(|t| t.text == expected),
            "missing toast {expected:?}"
        );
    }

    #[test]
    fn connect_answer_is_persisted_and_sent() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (reply, mut rx) = oneshot::channel();
        let origin = "https://new.example.vn".to_string();
        f.gateway
            .try_send(GatewayEvent::Connect(ConnectRequest {
                origin: origin.clone(),
                reply,
            }))
            .unwrap();
        f.harness.run_steps(3);
        f.harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &t!("connect.allow"))
            .click();
        f.harness.run_steps(3);
        assert_eq!(rx.try_recv(), Ok(true));
        assert!(f.sites.read().unwrap().is_allowed(&origin));
        let reopened = Store::open(f.dir.path()).unwrap();
        assert!(reopened.sites().is_allowed(&origin), "sites.json not saved");
        assert!(f.harness.state().prompts.is_empty());
    }

    #[test]
    fn connect_block_is_persisted() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (reply, mut rx) = oneshot::channel();
        let origin = "https://bad.example.vn".to_string();
        f.gateway
            .try_send(GatewayEvent::Connect(ConnectRequest {
                origin: origin.clone(),
                reply,
            }))
            .unwrap();
        f.harness.run_steps(3);
        f.harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &t!("connect.block"))
            .click();
        f.harness.run_steps(3);
        assert_eq!(rx.try_recv(), Ok(false));
        let reopened = Store::open(f.dir.path()).unwrap();
        assert!(reopened.sites().blocked.iter().any(|b| b.origin == origin));
    }

    #[test]
    fn logged_blocked_saves_sites() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let origin = "https://evil.example.vn";
        // What the gateway does before it logs a Blocked attempt.
        f.sites
            .write()
            .unwrap()
            .block(origin, None, OffsetDateTime::now_utc());
        f.gateway
            .try_send(GatewayEvent::Logged(LogEntry {
                at: OffsetDateTime::now_utc(),
                origin: origin.into(),
                action: Action::ListCertificates,
                document: None,
                cert_label: None,
                outcome: Outcome::Blocked,
            }))
            .unwrap();
        f.harness.run_steps(2);
        let reopened = Store::open(f.dir.path()).unwrap();
        assert!(reopened.sites().blocked.iter().any(|b| b.origin == origin));
        assert_eq!(f.harness.state().recent.len(), 1);
    }

    #[test]
    fn wrong_pin_keeps_dialog_open_with_error() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (req, mut rx) = request(5, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        pass_guard(&mut f);
        focus_pin(&mut f);
        f.harness
            .get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("000000");
        f.harness.run_steps(2);
        f.harness
            .get_by_role_and_label(egui::accesskit::Role::Button, &t!("sign.sign"))
            .click();
        f.harness.run_steps(2);
        assert!(matches!(
            rx.try_recv(),
            Ok(ApprovalDecision::Approve { .. })
        ));
        assert_eq!(
            f.harness.state().prompts.len(),
            1,
            "dialog stays while signing"
        );

        let (mut again, _rx2) = request(5, PinState::FinalTry);
        again.previous_error = Some("pin_incorrect".into());
        f.gateway.try_send(GatewayEvent::Approval(again)).unwrap();
        f.harness.run_steps(3);
        assert!(f.harness.query_by_label(&t!("pin.incorrect")).is_some());
        assert!(f.harness.query_by_label(&t!("pin.final_try")).is_some());
        let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
            panic!("dialog closed")
        };
        assert!(p.pin.is_empty());
    }

    #[test]
    fn pin_field_gets_cursor_only_after_guard_in_focused_window() {
        let _l = crate::test_locale("en");
        let mut f = app();
        set_window_focused(&mut f, true);
        f.harness.run_steps(2);
        let (req, _rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        assert!(
            !pin_focused(&f),
            "no cursor in the PIN field within the guard"
        );
        pass_guard(&mut f);
        assert!(pin_focused(&f), "cursor once the guard is over");
    }

    #[test]
    fn pin_field_gets_no_cursor_when_prompt_arrives_in_background() {
        let _l = crate::test_locale("en");
        let mut f = app();
        set_window_focused(&mut f, false);
        f.harness.run_steps(2);
        let (req, _rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        // The raise gives the window focus, but the user was elsewhere.
        set_window_focused(&mut f, true);
        pass_guard(&mut f);
        assert!(!pin_focused(&f), "the user must click into the PIN field");
    }

    #[test]
    fn keys_within_guard_are_dropped_not_buffered() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (req, mut rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        // Even with the field focused, typing and Enter within the guard
        // do nothing.
        focus_pin(&mut f);
        f.harness
            .get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("123456");
        f.harness.key_press(egui::Key::Enter);
        f.harness.run_steps(2);
        let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
            panic!("dialog closed")
        };
        assert!(p.pin.is_empty(), "text within the guard must be dropped");
        assert!(rx.try_recv().is_err(), "nothing submitted");

        pass_guard(&mut f);
        assert!(f.harness.state().prompts.front().is_some());
        let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
            panic!("dialog closed")
        };
        assert!(p.pin.is_empty(), "dropped input does not arrive later");
        focus_pin(&mut f);
        f.harness
            .get_by_role(egui::accesskit::Role::PasswordInput)
            .type_text("123456");
        f.harness.run_steps(2);
        let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
            panic!("dialog closed")
        };
        assert_eq!(p.pin.as_str(), "123456", "typing works after the guard");
    }

    #[test]
    fn connect_behind_set_aside_approval_shows_once_approval_leaves() {
        let _l = crate::test_locale("en");
        let allow = t!("connect.allow").into_owned();
        for withdraw in [false, true] {
            let mut f = app();
            let (req, rx) = request(1, PinState::Ok);
            f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
            let (reply, _crx) = oneshot::channel();
            let connect = ConnectRequest {
                origin: "https://new.example.vn".into(),
                reply,
            };
            f.gateway.try_send(GatewayEvent::Connect(connect)).unwrap();
            f.harness.run_steps(3);
            pass_guard(&mut f);

            f.harness.key_press(egui::Key::Escape);
            f.harness.run_steps(3);
            assert!(f.harness.state().prompts.is_set_aside());
            assert!(f.harness.query_by_label(&allow).is_none());

            if withdraw {
                drop(rx);
            } else {
                f.harness
                    .get_by_role_and_label(egui::accesskit::Role::Button, &t!("banner.deny"))
                    .click();
            }
            f.harness.run_steps(3);
            assert!(
                matches!(f.harness.state().prompts.front(), Some(Prompt::Connect(_))),
                "withdraw={withdraw}"
            );
            assert!(
                f.harness.query_by_label(&allow).is_some(),
                "withdraw={withdraw}: the Connect prompt must be visible"
            );
        }
    }

    #[test]
    fn remove_builtin_button_disabled() {
        let _l = crate::test_locale("en");
        let mut f = app_with(Options {
            extra_sites: vec!["https://einvoice.example.vn"],
            ..Options::default()
        });
        goto(&mut f, Page::Sites);
        let builtin = t!("sites.remove_site", site = "thuedientu.gdt.gov.vn").into_owned();
        let own = t!("sites.remove_site", site = "einvoice.example.vn").into_owned();
        assert!(button(&f.harness, &builtin).accesskit_node().is_disabled());
        assert!(!button(&f.harness, &own).accesskit_node().is_disabled());
        assert!(
            f.harness
                .query_by_label(&t!("sites.count", count = 3))
                .is_some()
        );

        button(&f.harness, &own).click();
        f.harness.run_steps(3);
        assert!(
            !f.sites
                .read()
                .unwrap()
                .is_allowed("https://einvoice.example.vn")
        );
        let reopened = Store::open(f.dir.path()).unwrap();
        assert!(!reopened.sites().is_allowed("https://einvoice.example.vn"));
        // The header count follows the rows.
        assert!(
            f.harness
                .query_by_label(&t!("sites.count", count = 2))
                .is_some()
        );
        assert!(f.harness.query_by_label(&own).is_none());
    }

    #[test]
    fn add_site_modal_validates_and_adds() {
        let _l = crate::test_locale("en");
        let mut f = app();
        goto(&mut f, Page::Sites);
        button(&f.harness, &t!("sites.add")).click();
        f.harness.run_steps(3);
        let field = f.harness.get_by_role(egui::accesskit::Role::TextInput);
        field.focus();
        f.harness.run_steps(1);
        f.harness
            .get_by_role(egui::accesskit::Role::TextInput)
            .type_text("ftp://files.example.vn");
        f.harness.run_steps(2);
        button(&f.harness, &t!("sites.add_button")).click();
        f.harness.run_steps(3);
        assert!(f.harness.query_by_label(&t!("sites.add_invalid")).is_some());
        assert_eq!(f.sites.read().unwrap().allowed.len(), 2);

        f.harness.state_mut().add_site.as_mut().unwrap().text = "HoaDon.example.vn".into();
        f.harness.run_steps(2);
        button(&f.harness, &t!("sites.add_button")).click();
        f.harness.run_steps(3);
        assert!(f.harness.state().add_site.is_none(), "dialog closes");
        assert!(
            f.sites
                .read()
                .unwrap()
                .is_allowed("https://hoadon.example.vn")
        );
        let reopened = Store::open(f.dir.path()).unwrap();
        let added = reopened
            .sites()
            .allowed
            .iter()
            .find(|a| a.origin == "https://hoadon.example.vn")
            .expect("saved");
        assert_eq!(added.kind, SiteKind::Website);
        assert!(
            f.harness
                .query_by_label(&t!("sites.count", count = 3))
                .is_some()
        );
    }

    #[test]
    fn settings_change_persists_and_applies() {
        let _l = crate::test_locale("en");
        let mut f = app();
        goto(&mut f, Page::Settings);
        f.harness.get_by_value(&t!("settings.pin_never")).click();
        f.harness.run_steps(3);
        f.harness
            .get_by_label(&t!("settings.pin_five_minutes"))
            .click();
        f.harness.run_steps(3);
        let reopened = Store::open(f.dir.path()).unwrap();
        assert_eq!(reopened.settings().remember_pin, RememberPin::FiveMinutes);
        assert_eq!(*f.remember_mode.read().unwrap(), RememberPin::FiveMinutes);

        // "Ask about unknown sites" reaches the gateway at once too.
        goto(&mut f, Page::Sites);
        f.harness.get_by_label(&t!("sites.ask_unknown")).click();
        f.harness.run_steps(3);
        assert!(!f.harness.state().ask_unknown.load(Ordering::SeqCst));
        assert!(
            !Store::open(f.dir.path())
                .unwrap()
                .settings()
                .ask_unknown_sites
        );
    }

    #[test]
    fn custom_module_added_triggers_rescan() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let lib = tempfile::Builder::new().suffix(".so").tempfile().unwrap();
        let tx = f.harness.state().dialogs.sender();
        tx.send(DialogResult::Library(lib.path().to_path_buf()))
            .unwrap();
        f.harness.run_steps(3);
        let calls = f.modules.lock().unwrap().clone();
        let last = calls.last().expect("set_modules was called");
        assert!(last.iter().any(|m| m.path == lib.path()), "{last:?}");
        let reopened = Store::open(f.dir.path()).unwrap();
        assert_eq!(
            reopened.settings().custom_modules,
            vec![lib.path().to_path_buf()]
        );
        // Adding the same library again does not list it twice.
        tx.send(DialogResult::Library(lib.path().to_path_buf()))
            .unwrap();
        f.harness.run_steps(3);
        let reopened = Store::open(f.dir.path()).unwrap();
        assert_eq!(reopened.settings().custom_modules.len(), 1);
    }

    #[test]
    fn port_field_validates_saves_and_says_when_it_applies() {
        let _l = crate::test_locale("en");
        let mut f = app();
        goto(&mut f, Page::Settings);
        let set_port = |f: &mut Fixture, text: &str| {
            f.harness.state_mut().settings_page_port(text);
            f.harness.run_steps(1);
            f.harness
                .get_by_role(egui::accesskit::Role::TextInput)
                .focus();
            f.harness.run_steps(1);
            f.harness.key_press(egui::Key::Enter);
            f.harness.run_steps(3);
        };
        set_port(&mut f, "80");
        assert!(
            f.harness
                .query_by_label(&t!("settings.port_invalid"))
                .is_some()
        );
        assert_eq!(Store::open(f.dir.path()).unwrap().settings().port, 52080);

        set_port(&mut f, "53000");
        assert!(
            f.harness
                .query_by_label(&t!("settings.port_invalid"))
                .is_none()
        );
        assert_eq!(Store::open(f.dir.path()).unwrap().settings().port, 53000);
        assert!(
            f.harness
                .query_by_label(&t!("settings.port_restart"))
                .is_some()
        );
    }

    #[test]
    fn silent_signature_raises_notification() {
        let _l = crate::test_locale("en");
        let mut f = app();
        f.gateway
            .try_send(GatewayEvent::SilentSigned {
                origin: "https://einvoice.example.vn".into(),
                document: "Hóa đơn #000185".into(),
            })
            .unwrap();
        let notified = Arc::clone(&f.notified);
        run_until(&mut f, |_| !notified.lock().unwrap().is_empty());
        assert_eq!(
            *f.notified.lock().unwrap(),
            vec![(
                "https://einvoice.example.vn".to_string(),
                "Hóa đơn #000185".to_string()
            )]
        );
        f.harness.run_steps(3);
        assert!(f.harness.state().toasts.is_empty(), "no fallback needed");
    }

    #[test]
    fn notification_failure_shows_toast_and_raises_window() {
        let _l = crate::test_locale("en");
        let mut f = app_with(Options {
            notify_fails: true,
            ..Options::default()
        });
        f.harness.run_steps(2);
        assert!(f.harness.state().guard_until.is_none());
        f.gateway
            .try_send(GatewayEvent::SilentSigned {
                origin: "https://einvoice.example.vn".into(),
                document: "Hóa đơn #000185".into(),
            })
            .unwrap();
        run_until(&mut f, |app| !app.toasts.is_empty());
        let expected = t!(
            "toast.silent_signed",
            origin = "einvoice.example.vn",
            document = "Hóa đơn #000185"
        )
        .into_owned();
        let app = f.harness.state();
        assert!(
            app.toasts.iter().any(|t| t.text == expected),
            "missing toast {expected:?}"
        );
        assert!(app.guard_until.is_some(), "the window was raised");
    }

    /// The fallback toast shows the site-written document name the same
    /// way the notification does: no control characters, shortened.
    #[test]
    fn notification_failure_toast_cleans_document_name() {
        let _l = crate::test_locale("en");
        let mut f = app_with(Options {
            notify_fails: true,
            ..Options::default()
        });
        let document = format!("Hóa\nđơn {}", "x".repeat(500));
        f.gateway
            .try_send(GatewayEvent::SilentSigned {
                origin: "https://einvoice.example.vn".into(),
                document: document.clone(),
            })
            .unwrap();
        run_until(&mut f, |app| !app.toasts.is_empty());
        let expected = t!(
            "toast.silent_signed",
            origin = "einvoice.example.vn",
            document = crate::notify::clean_document(&document)
        )
        .into_owned();
        let app = f.harness.state();
        assert!(
            app.toasts.iter().any(|t| t.text == expected),
            "missing toast {expected:?}"
        );
        assert!(app.toasts.iter().all(|t| !t.text.contains('\n')));
        assert!(
            app.toasts
                .iter()
                .all(|t| !t.text.contains(&"x".repeat(100)))
        );
    }

    #[test]
    fn settings_save_failure_shows_toast() {
        use std::os::unix::fs::PermissionsExt;
        let _l = crate::test_locale("en");
        let mut f = app();
        f.harness.run_steps(2);
        let dir = f.dir.path().to_path_buf();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let new = Settings {
            theme: ThemePref::Dark,
            ..f.harness.state().store.settings().clone()
        };
        f.harness.state_mut().save_settings(new);
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let expected = t!("toast.settings_save_failed").into_owned();
        assert!(
            f.harness.state().toasts.iter().any(|t| t.text == expected),
            "missing toast"
        );
    }

    #[test]
    fn start_at_login_writes_launch_agent_in_given_dir() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let plist = crate::login_item::plist_path(&f.launch_agents);
        goto(&mut f, Page::Settings);
        // Off by default; switching it on writes the agent, off removes it.
        assert!(!f.harness.state().store.settings().start_at_login);
        assert!(!plist.exists());
        let label = t!("settings.start_at_login").into_owned();
        f.harness.get_by_label(&label).click();
        f.harness.run_steps(3);
        if cfg!(target_os = "macos") {
            let text = std::fs::read_to_string(&plist).unwrap();
            let exe = std::env::current_exe().unwrap();
            assert!(text.contains(&*exe.to_string_lossy()), "{text}");
        }
        f.harness.get_by_label(&label).click();
        f.harness.run_steps(3);
        assert!(!plist.exists());
    }

    #[test]
    fn pause_stops_gateway_and_resume_restarts_on_saved_port() {
        let _l = crate::test_locale("en");
        let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let mut f = app_with(Options {
            real_gateway: true,
            settings: Some(Settings {
                language: Language::En,
                theme: ThemePref::Light,
                port,
                ..Settings::default()
            }),
            ..Options::default()
        });
        f.harness.run_steps(2);
        let GatewayStatus::Listening(addr) = f.harness.state().gateway_status() else {
            panic!("gateway not listening")
        };
        f.harness.state_mut().on_tray(TrayAction::TogglePause);
        f.harness.run_steps(3);
        assert_eq!(f.harness.state().gateway_status(), GatewayStatus::Paused);
        assert!(f.harness.query_by_label(&t!("status.paused")).is_some());
        assert!(std::net::TcpStream::connect(addr).is_err());

        f.harness.state_mut().on_tray(TrayAction::TogglePause);
        f.harness.run_steps(3);
        let GatewayStatus::Listening(again) = f.harness.state().gateway_status() else {
            panic!("gateway did not resume")
        };
        assert_eq!(again.port(), port);
        assert!(std::net::TcpStream::connect(again).is_ok());
    }

    #[test]
    fn tray_review_brings_set_aside_request_back_with_guard() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let (req, _rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        f.harness.run_steps(3);
        pass_guard(&mut f);
        f.harness.key_press(egui::Key::Escape);
        f.harness.run_steps(3);
        assert!(f.harness.state().prompts.is_set_aside());
        assert!(f.harness.state().guard_until.is_none());

        f.harness.state_mut().on_tray(TrayAction::Review);
        f.harness.run_steps(2);
        assert!(!f.harness.state().prompts.is_set_aside());
        assert!(f.harness.state().guard_until.is_some(), "input guard armed");
        assert_eq!(
            f.harness.state().tray_view().review,
            Some(t!("tray.review", origin = "einvoice.example.vn").into_owned())
        );
    }

    #[test]
    fn tray_quit_forgets_pins_and_quits() {
        let _l = crate::test_locale("en");
        let mut f = app();
        f.policy.lock().unwrap().remember_pin(
            "S1",
            zeroize::Zeroizing::new("123456".into()),
            RememberPin::UntilUnplug,
        );
        f.harness.state_mut().on_tray(TrayAction::Quit);
        assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
        assert!(f.harness.state().quitting);
    }

    /// A remembered PIN for token "S1" and silent grants for `origins`.
    fn grant(f: &Fixture, origins: &[&str]) -> ovnp_core::CertId {
        let cert = ovnp_core::CertId::new("S1", &[1]);
        let mut p = f.policy.lock().unwrap();
        p.remember_pin(
            "S1",
            zeroize::Zeroizing::new("123456".into()),
            RememberPin::UntilUnplug,
        );
        for origin in origins {
            assert!(p.grant_silent(origin, &cert));
        }
        cert
    }

    #[test]
    fn removing_a_site_revokes_its_silent_grants() {
        let _l = crate::test_locale("en");
        let origin = "https://einvoice.example.vn";
        let mut f = app_with(Options {
            extra_sites: vec![origin],
            ..Options::default()
        });
        let cert = grant(&f, &[origin, "https://dichvucong.gov.vn"]);
        goto(&mut f, Page::Sites);
        let remove = t!("sites.remove_site", site = "einvoice.example.vn").into_owned();
        button(&f.harness, &remove).click();
        f.harness.run_steps(3);
        let p = f.policy.lock().unwrap();
        assert!(
            !p.silent_allowed(origin, &cert, "S1"),
            "grant outlived Remove"
        );
        assert!(p.silent_allowed("https://dichvucong.gov.vn", &cert, "S1"));
        assert!(p.pin_for("S1").is_some());
    }

    #[test]
    fn ask_every_time_revokes_silent_grants() {
        let _l = crate::test_locale("en");
        let origin = "https://einvoice.example.vn";
        let mut f = app_with(Options {
            extra_sites: vec![origin],
            ..Options::default()
        });
        let cert = grant(&f, &[origin]);
        goto(&mut f, Page::Sites);
        let name = t!("sites.ask_for", site = "einvoice.example.vn").into_owned();
        f.harness
            .get_by_role_and_label(egui::accesskit::Role::CheckBox, &name)
            .click();
        f.harness.run_steps(3);
        assert!(
            f.sites
                .read()
                .unwrap()
                .allowed
                .iter()
                .any(|a| a.origin == origin && a.ask_every_time)
        );
        assert!(!f.policy.lock().unwrap().silent_allowed(origin, &cert, "S1"));
    }

    #[test]
    fn connect_block_revokes_silent_grants() {
        let _l = crate::test_locale("en");
        let mut f = app();
        let origin = "https://old.example.vn";
        let cert = grant(&f, &[origin]);
        let (reply, _rx) = oneshot::channel();
        f.gateway
            .try_send(GatewayEvent::Connect(ConnectRequest {
                origin: origin.into(),
                reply,
            }))
            .unwrap();
        f.harness.run_steps(3);
        button(&f.harness, &t!("connect.block")).click();
        f.harness.run_steps(3);
        assert!(!f.policy.lock().unwrap().silent_allowed(origin, &cert, "S1"));
    }
}
