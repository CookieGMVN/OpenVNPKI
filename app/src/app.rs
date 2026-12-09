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
use ovnp_gateway::{ApprovalDecision, Clock, GatewayEvent, SessionPolicy};
use ovnp_pkcs11::TokenHandle;
use ovnp_store::{
    HttpsNotice, Language, RememberPin, RequestLog, Settings, SiteKind, Sites, Store, ThemePref,
};
use rust_i18n::t;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::mpsc;

use crate::approval::{self, Gone, INPUT_GUARD, Prompt, Prompts, display_origin};
use crate::dialogs::{DialogResult, Dialogs, SaveKind};
use crate::nav::{NavAction, NavCounts};
use crate::notify::{self, Notice, Notifier};
use crate::pages::change_pin::{ChangePin, ChangePinResult, PinChanger};
use crate::pages::requests::RequestsAction;
use crate::pages::settings::{SafariRow, SettingsAction};
use crate::pages::sites::{AddSite, AddSiteResult, SitesAction};
use crate::pages::{change_pin, requests, settings, sites, tokens};
use crate::safari::{self, SafariOutcome, SafariSupport};
use crate::theme::Palette;
use crate::tray::{Tray, TrayAction, TrayView};
use crate::wiring::{self, Gateway, GatewayStatus, LockWatch, ModuleSink, Runtime};
use crate::{fonts, login_item, nav, status_bar, theme};

mod actions;
#[cfg(test)]
mod tests;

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
/// How often the Safari support expiry check runs.
const SAFARI_CHECK_EVERY: time::Duration = time::Duration::DAY;
/// The longest the app sleeps while hidden, so the expiry check still runs.
const SAFARI_WAKE: Duration = Duration::from_secs(60 * 60);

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
    tsa_url: Arc<RwLock<Option<String>>>,
    ask_unknown: Arc<AtomicBool>,
    log: Option<Arc<Mutex<RequestLog>>>,
    set_modules: ModuleSink,
    notifier: Notifier,
    notice: Notice,
    /// The wall clock (a test clock in tests).
    clock: Arc<dyn Clock>,
    /// Safari support, where the Settings row is offered (macOS).
    safari: Option<SafariSupport>,
    /// When the Safari support expiry check last ran (wall clock).
    last_safari_check: Option<OffsetDateTime>,
    /// The page drawn last, to re-read Safari support when Settings opens.
    shown_page: Option<Page>,
    launch_agents: Option<PathBuf>,
    _lock_watch: LockWatch,
    tray: Option<Tray>,
    dialogs: Dialogs,
    notify_failed_tx: std_mpsc::Sender<NotifyFailure>,
    notify_failed: std_mpsc::Receiver<NotifyFailure>,

    prompts: Prompts,
    /// The Add site dialog, while open.
    add_site: Option<AddSite>,
    /// The Change PIN dialog, while open.
    change_pin: Option<ChangePin>,
    /// Runs a PIN change on the token worker.
    pin_changer: PinChanger,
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
        let pin_changer: PinChanger = {
            let tokens = rt.tokens.clone();
            Arc::new(move |serial, old, new| tokens.change_pin(serial, old, new))
        };
        // The gateway is set up by now, so a certificate that is on is
        // served as soon as the start-up check reads it.
        let safari = rt
            .keychain
            .map(|kc| SafariSupport::new(store.dir().to_path_buf(), kc, rt.tls, ctx.clone()));
        let mut app = OvnpApp {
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
            tsa_url: rt.tsa_url,
            ask_unknown: rt.ask_unknown,
            log: rt.log,
            set_modules: rt.set_modules,
            notifier: rt.notifier,
            notice: rt.notice,
            clock: rt.clock,
            safari,
            last_safari_check: None,
            shown_page: None,
            launch_agents: rt.launch_agents,
            _lock_watch: rt._lock_watch,
            tray,
            dialogs: Dialogs::new(ctx.clone()),
            notify_failed_tx,
            notify_failed,
            prompts: Prompts::default(),
            add_site: None,
            change_pin: None,
            pin_changer,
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
        let now = app.clock.now();
        app.check_safari_expiry(now);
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
                if let Some(look) = shot.change_pin.clone() {
                    app.change_pin = Some(crate::debug_shot::change_pin(&look));
                }
                app.shot = Some(shot);
            }
            app
        };
        app
    }

    /// Runs every frame, also while the window is hidden.
    fn tick(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        // Read before any raise below takes effect.
        let focused = window_focused(ctx);
        self.poll_change_pin(ctx);
        self.poll_safari();
        self.safari_daily(ctx);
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
        if self.page == Page::Settings && self.shown_page != Some(Page::Settings) {
            self.refresh_safari();
        }
        self.shown_page = Some(self.page);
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
        self.change_pin_ui(&ctx, &pal, &tokens);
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
                        Some(tokens::TokensAction::ChangePin {
                            serial,
                            holder,
                            device,
                        }) => self.change_pin = Some(ChangePin::new(serial, holder, device)),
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
                    let safari = self.safari.as_ref().map(|s| SafariRow {
                        state: s.state(),
                        busy: s.busy(),
                        until: s
                            .cert_info()
                            .map(|c| tokens::date(c.not_after, local_offset()))
                            .unwrap_or_default(),
                    });
                    let action = settings::show(
                        ui,
                        &mut self.settings_page,
                        &current,
                        &drivers,
                        port_restart,
                        picking,
                        safari,
                    );
                    match action {
                        Some(SettingsAction::Save(new)) => self.save_settings(new),
                        Some(SettingsAction::AddLibrary) => self
                            .dialogs
                            .pick_library(t!("settings.library_filter").into_owned()),
                        Some(SettingsAction::RemoveLibrary(path)) => self.remove_library(&path),
                        Some(SettingsAction::SafariTurnOn) => {
                            if let Some(s) = self.safari.as_mut() {
                                s.turn_on();
                            }
                        }
                        Some(SettingsAction::SafariTurnOff) => {
                            if let Some(s) = self.safari.as_mut() {
                                s.turn_off();
                            }
                        }
                        Some(SettingsAction::SafariRemoveLeftovers) => {
                            if let Some(s) = self.safari.as_mut() {
                                s.remove_leftovers();
                            }
                        }
                        None => {}
                    }
                }
            });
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

    /// Takes the token's answer to a running PIN change. From `tick`, so it
    /// is handled also while the window is hidden.
    fn poll_change_pin(&mut self, ctx: &egui::Context) {
        let Some(state) = self.change_pin.as_mut() else {
            return;
        };
        let Some(rx) = &state.waiting else {
            return;
        };
        let result = match rx.try_recv() {
            Ok(r) => r,
            Err(std_mpsc::TryRecvError::Empty) => return,
            // The thread ended without an answer: the call may have run.
            Err(std_mpsc::TryRecvError::Disconnected) => Err(
                ovnp_core::OvnpError::PinChangeUnclear("the PIN change stopped".into()),
            ),
        };
        // Whatever happened, the token answered (or may have taken the new
        // PIN before failing): a remembered PIN and the silent grants made
        // under it must not outlive the change.
        wiring::forget_token(&self.policy, &state.serial);
        change_pin::forget_fields(ctx, &state.serial);
        state.finish(result);
    }

    /// Closes the Change PIN dialog and drops what egui kept of its fields.
    fn close_change_pin(&mut self, ctx: &egui::Context) {
        if let Some(state) = self.change_pin.take() {
            change_pin::forget_fields(ctx, &state.serial);
        }
    }

    /// The Change PIN dialog. Like Add site, hidden while a prompt is on
    /// screen; a running change still finishes.
    fn change_pin_ui(&mut self, ctx: &egui::Context, pal: &Palette, tokens: &[TokenInfo]) {
        let Some(state) = self.change_pin.as_mut() else {
            return;
        };
        if !(self.prompts.is_empty() || self.prompts.is_set_aside()) {
            return;
        }
        let pin = tokens
            .iter()
            .find(|t| t.serial == state.serial)
            .map_or(ovnp_core::PinState::Ok, |t| t.pin_state);
        let busy = state.busy();
        let r = Modal::new(Id::unique("ovnp-change-pin"))
            .frame(approval::modal_frame(pal))
            .show(ctx, |ui| change_pin::change_pin_modal(ui, state, pin, pal));
        match r.inner {
            Some(ChangePinResult::Submit) => {
                // Before the token is asked, so no silent signature can try
                // the old PIN once the new one may be set. Again after the
                // answer, for a PIN remembered in the meantime.
                wiring::forget_token(&self.policy, &state.serial);
                let (tx, rx) = std_mpsc::channel();
                let changer = Arc::clone(&self.pin_changer);
                let serial = state.serial.clone();
                let old = zeroize::Zeroizing::new(state.current.as_str().to_owned());
                let new = zeroize::Zeroizing::new(state.new.as_str().to_owned());
                let ctx = ctx.clone();
                let spawned = std::thread::Builder::new()
                    .name("ovnp-change-pin".into())
                    .spawn(move || {
                        let _ = tx.send(changer(&serial, &old, &new));
                        ctx.request_repaint();
                    });
                match spawned {
                    Ok(_) => state.waiting = Some(rx),
                    Err(e) => state.finish(Err(ovnp_core::OvnpError::Pkcs11(e.to_string()))),
                }
            }
            Some(ChangePinResult::Cancel | ChangePinResult::Close) => self.close_change_pin(ctx),
            // Escape or a click outside, but never while the token works.
            None if r.should_close() && !busy => self.close_change_pin(ctx),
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
