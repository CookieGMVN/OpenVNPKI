//! `OvnpApp`: owns the store, the runtime handles and the prompt queue, and
//! lays out the window: status bar, side navigation, the page, then at most
//! one modal prompt on top.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use std::time::{Duration, Instant};

use egui::{
    Align2, CentralPanel, Frame, Id, Margin, Modal, Panel, RichText, ScrollArea, Stroke,
    ThemePreference, ViewportCommand,
};
use ovnp_core::{LogEntry, Outcome, TokenInfo};
use ovnp_gateway::{ApprovalDecision, GatewayEvent, SessionPolicy};
use ovnp_pkcs11::TokenHandle;
use ovnp_store::{Language, RememberPin, Settings, SiteKind, Sites, Store, ThemePref};
use rust_i18n::t;
use time::{OffsetDateTime, UtcOffset};
use tokio::sync::mpsc;

use crate::approval::{self, Gone, INPUT_GUARD, Prompt, Prompts, display_origin};
use crate::nav::{NavAction, NavCounts};
use crate::pages::{requests, settings, sites, tokens};
use crate::theme::Palette;
use crate::wiring::{self, LockWatch, Runtime};
use crate::{fonts, nav, status_bar, theme};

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
/// The shortest gap between two saves of the site lists caused by blocked
/// attempts.
const SITES_SAVE_INTERVAL: Duration = Duration::from_secs(1);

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

pub struct OvnpApp {
    pub page: Page,
    pub store: Store,
    pub tokens: TokenHandle,
    pub ctx: egui::Context,
    system_locale: Option<String>,
    requests: requests::RequestsPage,
    settings_page: settings::SettingsPage,

    gateway: Option<SocketAddr>,
    events: mpsc::Receiver<GatewayEvent>,
    policy: Arc<Mutex<SessionPolicy>>,
    sites: Arc<RwLock<Sites>>,
    remember_mode: Arc<RwLock<RememberPin>>,
    ask_unknown: Arc<AtomicBool>,
    _lock_watch: LockWatch,

    prompts: Prompts,
    /// Request-log entries, newest first. Task 9 renders the Requests page.
    pub recent: VecDeque<LogEntry>,
    /// Keyboard input to the dialogs is dropped until then: the window was
    /// just raised, or a new prompt came to the front. A user typing in
    /// another app must not type a PIN or press Enter in OVNP by accident.
    guard_until: Option<Instant>,
    pub toasts: Vec<Toast>,
    /// The live site lists changed and are not saved yet.
    sites_dirty: bool,
    last_sites_save: Option<Instant>,
    /// Closing the window hides it while the gateway runs, so sign requests
    /// can still bring it back. When this is set, closing quits instead.
    allow_close: bool,
    #[cfg(debug_assertions)]
    shot: Option<crate::debug_shot::Shot>,
}

impl OvnpApp {
    pub fn new(ctx: &egui::Context, store: Store, rt: Runtime) -> Self {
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
        let app = OvnpApp {
            page: Page::Tokens,
            store,
            tokens: rt.tokens,
            ctx: ctx.clone(),
            system_locale: sys_locale::get_locale(),
            requests: requests::RequestsPage::default(),
            settings_page,
            // With no gateway nothing can bring a hidden window back.
            allow_close: rt.addr.is_none(),
            gateway: rt.addr,
            events: rt.events,
            policy: rt.policy,
            sites: rt.sites,
            remember_mode: rt.remember_mode,
            ask_unknown: rt.ask_unknown,
            _lock_watch: rt._lock_watch,
            prompts: Prompts::default(),
            recent,
            guard_until: None,
            toasts: Vec::new(),
            sites_dirty: false,
            last_sites_save: None,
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

    fn save_settings(&mut self, new: Settings) {
        let old = self.store.settings().clone();
        if let Err(e) = self.store.save_settings(new.clone()) {
            eprintln!("ovnp: could not save settings: {e}");
        }
        *self
            .remember_mode
            .write()
            .unwrap_or_else(|e| e.into_inner()) = new.remember_pin;
        self.ask_unknown
            .store(new.ask_unknown_sites, Ordering::SeqCst);
        if new.remember_pin == RememberPin::Never && old.remember_pin != RememberPin::Never {
            // The user stopped remembering PINs: drop the ones held now.
            wiring::forget_all(&self.policy);
        }
        self.apply_settings();
    }

    /// Writes the gateway's live site lists to the Store.
    fn persist_sites(&mut self) {
        let sites = self.sites.read().unwrap_or_else(|e| e.into_inner()).clone();
        if let Err(e) = self.store.save_sites(sites) {
            eprintln!("ovnp: could not save sites: {e}");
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

    fn toast(&mut self, text: String, error: bool) {
        self.toasts.push(Toast {
            text,
            error,
            until: Instant::now() + TOAST_TIME,
        });
    }

    fn toast_gone(&mut self, gone: Gone) {
        match gone {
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

    /// Takes everything the gateway sent since the last frame. Returns true
    /// if the window was raised.
    fn drain_events(&mut self, ctx: &egui::Context) -> bool {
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
                GatewayEvent::SilentSigned { .. } => {
                    // TODO(Task 9): notify_silent(&origin, &document): every
                    // silent signature must raise a system notification.
                    // Silent grants are off in this build (see
                    // `approval::SILENT_GRANTS_ENABLED`), so none arrive.
                }
            }
        }
        if raise {
            ctx.send_viewport_cmd(ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(ViewportCommand::Focus);
        }
        raise
    }

    fn on_logged(&mut self, entry: LogEntry) {
        if entry.outcome == Outcome::Blocked {
            // The gateway has already added the origin to its blocked list.
            self.sites_dirty = true;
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
                sites.block(&origin, None, OffsetDateTime::now_utc());
            }
        }
        self.persist_sites();
        self.prompts.answer_connect(allow);
    }

    /// Runs every frame, also while the window is hidden.
    fn tick(&mut self, ctx: &egui::Context) {
        let now = Instant::now();
        // Read before any raise below takes effect.
        let focused = window_focused(ctx);
        if self.drain_events(ctx) {
            self.guard_until = Some(now + INPUT_GUARD);
        }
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
        self.persist_sites_soon(ctx);
        if !self.prompts.is_empty() {
            // Notice a site that goes away while its dialog is open.
            ctx.request_repaint_after(Duration::from_millis(250));
        }
        #[cfg(debug_assertions)]
        let shot_allows_close = self.shot.as_ref().is_some_and(|s| s.allows_close());
        #[cfg(not(debug_assertions))]
        let shot_allows_close = false;
        if ctx.input(|i| i.viewport().close_requested()) && !self.allow_close && !shot_allows_close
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
        let gateway = self.gateway;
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
            sites: self.store.sites().allowed.len(),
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
                            if let Err(e) = tokens::export_certificate(&cert) {
                                eprintln!("ovnp: could not export the certificate: {e}");
                                self.toast(t!("toast.export_failed").into_owned(), true);
                            }
                        }
                        None => {}
                    }
                }
                Page::Requests => requests::show(ui, &mut self.requests),
                Page::Sites => {
                    if let Some(new) = sites::show(ui, self.store.sites(), self.store.settings()) {
                        self.save_settings(new);
                    }
                }
                Page::Settings => {
                    let current = self.store.settings().clone();
                    if let Some(new) = settings::show(ui, &mut self.settings_page, &current) {
                        self.save_settings(new);
                    }
                }
            });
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
        let act = match self.prompts.front_mut() {
            Some(Prompt::Approval(p)) => {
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
        dir: tempfile::TempDir,
    }

    fn app() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store
            .save_settings(Settings {
                language: Language::En,
                theme: ThemePref::Light,
                ..Settings::default()
            })
            .unwrap();
        let tokens = ovnp_pkcs11::spawn_worker(Vec::new(), Duration::from_secs(60));
        let (rt, gateway) = Runtime::detached(tokens, store.sites().clone());
        let sites = Arc::clone(&rt.sites);
        let harness = Harness::builder()
            .with_size([860.0, 560.0])
            .build_eframe(move |cc| OvnpApp::new(&cc.egui_ctx, store, rt));
        Fixture {
            harness,
            gateway,
            sites,
            dir,
        }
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
}
