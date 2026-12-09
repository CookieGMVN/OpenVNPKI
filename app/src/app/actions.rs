//! Action handlers for [`OvnpApp`]: settings, sites, gateway events,
//! the tray, drivers and dialogs.

use super::*;

impl OvnpApp {
    /// Applies the stored language and theme to the UI.
    pub(super) fn apply_settings(&self) {
        let s = self.store.settings();
        rust_i18n::set_locale(ui_language(s.language, self.system_locale.as_deref()));
        self.ctx.set_theme(theme_preference(s.theme));
    }

    /// Saves `new` and applies it at once: the gateway's Remember PIN mode
    /// and unknown-site setting, the theme and language, start at login.
    /// A failed save still applies the change for this session.
    pub(super) fn save_settings(&mut self, new: Settings) {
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
        *self.tsa_url.write().unwrap_or_else(|e| e.into_inner()) = new.tsa_url.clone();
        self.ask_unknown
            .store(new.ask_unknown_sites, Ordering::SeqCst);
        {
            // A shorter setting applies to the PINs held now too. Every
            // time: after a failed save `old` is not what is in effect, and
            // limiting never lengthens a PIN's time.
            self.policy
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .limit_to(remember(&new));
        }
        if new.start_at_login != old.start_at_login {
            self.apply_start_at_login(new.start_at_login);
        }
        self.apply_settings();
    }

    /// Writes or removes the LaunchAgent (macOS; nothing elsewhere yet).
    pub(super) fn apply_start_at_login(&mut self, enabled: bool) {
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
    pub(super) fn live_sites(&self) -> Sites {
        self.sites.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Writes the gateway's live site lists to the Store.
    pub(super) fn persist_sites(&mut self) {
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
    pub(super) fn persist_sites_soon(&mut self, ctx: &egui::Context) {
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
    pub(super) fn waiting_requests(&self) -> usize {
        #[cfg(debug_assertions)]
        if let Some(n) = self.shot.as_ref().and_then(|s| s.waiting) {
            return n;
        }
        self.prompts.waiting_signs()
    }

    /// Signatures made today (local time).
    pub(super) fn signed_today(&self) -> usize {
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

    pub(super) fn toast(&mut self, text: String, error: bool) {
        self.toasts.push(Toast {
            text,
            error,
            until: Instant::now() + TOAST_TIME,
        });
    }

    pub(super) fn toast_gone(&mut self, gone: Gone) {
        match gone {
            // Pausing the gateway withdrew it; the user did that themselves.
            Gone::Withdrawn { .. } if self.gateway_status() == GatewayStatus::Paused => {}
            Gone::Withdrawn { origin } => {
                let text = t!("toast.cancelled", origin = display_origin(&origin)).into_owned();
                self.toast(text, false);
            }
            Gone::Failed(outcome) => {
                self.toast(approval::failure_text(&outcome), true);
            }
        }
    }

    /// Brings the window forward and arms the input guard, so keys meant for
    /// another app do not land in a dialog.
    pub(super) fn raise(&mut self, ctx: &egui::Context) {
        ctx.send_viewport_cmd(ViewportCommand::Visible(true));
        ctx.send_viewport_cmd(ViewportCommand::Minimized(false));
        ctx.send_viewport_cmd(ViewportCommand::Focus);
        self.guard_until = Some(Instant::now() + INPUT_GUARD);
    }

    /// Announces a silent signature with a system notification, off the UI
    /// thread. A failure comes back to `notify_failed`.
    pub(super) fn notify_silent(&self, origin: String, document: String) {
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
    pub(super) fn on_notify_failed(&mut self, ctx: &egui::Context) {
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
    pub(super) fn drain_events(&mut self) -> bool {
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

    pub(super) fn on_logged(&mut self, entry: LogEntry) {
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
    pub(super) fn answer_connect(&mut self, allow: bool) {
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
    pub(super) fn revoke_grants(&self, origin: &str) {
        let mut p = self.policy.lock().unwrap_or_else(|e| e.into_inner());
        p.revoke_origin(origin);
    }

    /// Stops the gateway, or starts it again on the saved port. Requests in
    /// flight when it stops end as cancelled in the gateway; their dialogs
    /// close without the "withdrew its request" toast.
    pub(super) fn toggle_pause(&mut self) {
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
            pause_enabled: self.gateway.is_some(),
            quit: t!("tray.quit").into_owned(),
        }
    }

    /// A PKCS#11 library the user picked: keep it and rescan.
    pub(super) fn add_library(&mut self, path: PathBuf) {
        let mut new = self.store.settings().clone();
        if !new.custom_modules.contains(&path) {
            new.custom_modules.push(path);
            self.save_settings(new);
        }
        self.rescan_modules();
    }

    pub(super) fn remove_library(&mut self, path: &PathBuf) {
        let mut new = self.store.settings().clone();
        new.custom_modules.retain(|p| p != path);
        self.save_settings(new);
        self.rescan_modules();
    }

    pub(super) fn rescan_modules(&self) {
        let custom = &self.store.settings().custom_modules;
        (self.set_modules)(ovnp_pkcs11::discover_modules(custom));
    }

    pub(super) fn on_dialog(&mut self, result: DialogResult) {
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
    pub(super) fn export_csv(&mut self) {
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

    /// Re-reads Safari support from the files and the keychain, unless a
    /// change is running (its end refreshes anyway).
    pub(super) fn refresh_safari(&mut self) {
        let now = self.clock.now();
        if let Some(s) = self.safari.as_mut()
            && !s.busy()
        {
            s.refresh(now);
        }
    }

    /// Takes the outcome of a finished Safari support change. The row shows
    /// the new state; only a failure needs saying.
    pub(super) fn poll_safari(&mut self) {
        let now = self.clock.now();
        let Some(outcome) = self.safari.as_mut().and_then(|s| s.poll(now)) else {
            return;
        };
        match outcome {
            SafariOutcome::Failed(e) => {
                eprintln!("ovnp: Safari support could not be changed: {e}");
                self.toast(t!("toast.safari_failed", error = e).into_owned(), true);
            }
            SafariOutcome::TurnedOn
            | SafariOutcome::Renewed
            | SafariOutcome::TurnedOff
            | SafariOutcome::Cancelled => {}
        }
    }

    /// Runs the expiry check once a day, and wakes the app at least hourly
    /// so it runs while the window is hidden too.
    pub(super) fn safari_daily(&mut self, ctx: &egui::Context) {
        if self.safari.is_none() {
            return;
        }
        let now = self.clock.now();
        // Either way: a clock set back a long way must not stop the checks.
        let due = self
            .last_safari_check
            .is_none_or(|last| (now - last).abs() >= SAFARI_CHECK_EVERY);
        if due {
            self.check_safari_expiry(now);
        }
        ctx.request_repaint_after(SAFARI_WAKE);
    }

    /// Re-reads Safari support (which stops HTTPS once the certificate has
    /// expired) and sends the 30- or 7-day renewal notice when one is due.
    /// What was sent is saved, so a restart does not repeat it. OVNP never
    /// renews by itself: that needs the user's password. With Safari support
    /// off this asks the keychain nothing.
    pub fn check_safari_expiry(&mut self, now: OffsetDateTime) {
        self.last_safari_check = Some(now);
        let Some(s) = self.safari.as_mut() else {
            return;
        };
        if !s.busy() {
            s.recheck(now);
        }
        let Some(not_after) = s.cert_info().map(|c| c.not_after) else {
            return;
        };
        let current = self.store.settings().clone();
        let Some(days) = safari::due_notice(not_after, now, current.https_notice.as_ref()) else {
            return;
        };
        self.send_notice(
            t!("notify.safari_renew_title").into_owned(),
            t!("notify.safari_renew_body").into_owned(),
        );
        self.save_settings(Settings {
            https_notice: Some(HttpsNotice {
                not_after: not_after.unix_timestamp(),
                sent_days: days,
            }),
            ..current
        });
    }

    /// Shows a plain system notice off the UI thread. A failure is only
    /// logged: what it says is also on the Settings page.
    pub(super) fn send_notice(&self, title: String, body: String) {
        let notice = Arc::clone(&self.notice);
        let spawned = std::thread::Builder::new()
            .name("ovnp-notice".into())
            .spawn(move || {
                if let Err(e) = notice(&title, &body) {
                    eprintln!("ovnp: a system notification could not be shown: {e}");
                }
            });
        if let Err(e) = spawned {
            eprintln!("ovnp: a system notification could not be shown: {e}");
        }
    }

    /// For tests: types into the port field's buffer.
    #[cfg(test)]
    pub(super) fn settings_page_port(&mut self, text: &str) {
        self.settings_page.set_port_text(text);
    }

    /// For tests: types into the timestamp server field's buffer.
    #[cfg(test)]
    pub(super) fn settings_page_tsa(&mut self, text: &str) {
        self.settings_page.set_tsa_text(text);
    }

    pub(super) fn on_sites_action(&mut self, action: SitesAction) {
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
}
