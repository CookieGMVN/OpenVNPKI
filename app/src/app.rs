//! `OvnpApp`: owns the store, the token handle and the current page, and lays
//! out the window: status bar, side navigation, then the page.

use egui::{CentralPanel, Frame, Margin, Panel, ScrollArea, ThemePreference};
use ovnp_core::TokenInfo;
use ovnp_pkcs11::TokenHandle;
use ovnp_store::{Language, Settings, Store, ThemePref};

use crate::nav::{NavAction, NavCounts};
use crate::pages::{requests, settings, sites, tokens};
use crate::{fonts, nav, status_bar, theme};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Page {
    Tokens,
    Requests,
    Sites,
    Settings,
}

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

fn theme_preference(pref: ThemePref) -> ThemePreference {
    match pref {
        ThemePref::System => ThemePreference::System,
        ThemePref::Light => ThemePreference::Light,
        ThemePref::Dark => ThemePreference::Dark,
    }
}

pub struct OvnpApp {
    pub page: Page,
    pub store: Store,
    pub tokens: TokenHandle,
    pub ctx: egui::Context,
    system_locale: Option<String>,
    requests: requests::RequestsPage,
    settings_page: settings::SettingsPage,
    #[cfg(debug_assertions)]
    shot: Option<crate::debug_shot::Shot>,
}

impl OvnpApp {
    pub fn new(ctx: &egui::Context, store: Store, tokens: TokenHandle) -> Self {
        fonts::install_fonts(ctx);
        theme::apply_theme(ctx, false);
        theme::apply_theme(ctx, true);
        let settings_page = settings::SettingsPage::new(store.settings());
        let app = OvnpApp {
            page: Page::Tokens,
            store,
            tokens,
            ctx: ctx.clone(),
            system_locale: sys_locale::get_locale(),
            requests: requests::RequestsPage::default(),
            settings_page,
            #[cfg(debug_assertions)]
            shot: crate::debug_shot::Shot::from_env(),
        };
        app.apply_settings();
        #[cfg(debug_assertions)]
        let app = {
            let mut app = app;
            if let Some(shot) = &app.shot {
                shot.apply(ctx, &mut app.page);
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
        if let Err(e) = self.store.save_settings(new) {
            eprintln!("ovnp: could not save settings: {e}");
        }
        self.apply_settings();
    }

    /// Sign requests waiting for an answer. Task 8 backs this with the queue.
    fn waiting_requests(&self) -> usize {
        #[cfg(debug_assertions)]
        if let Some(n) = self.shot.as_ref().and_then(|s| s.waiting) {
            return n;
        }
        0
    }

    pub fn show(&mut self, ui: &mut egui::Ui) {
        let dark = ui.visuals().dark_mode;
        let pal = theme::palette(dark);
        let tokens = self.tokens.tokens();

        // The status bar goes first so it spans the full width.
        Panel::bottom("status")
            .exact_size(28.0)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(pal.bar)
                    .inner_margin(Margin::symmetric(14, 0)),
            )
            .show(ui, |ui| status_bar::show(ui, None, None));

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
                    if tokens::show(ui, tokens) == Some(tokens::TokensAction::OpenSettings) {
                        self.page = Page::Settings;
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
}

impl eframe::App for OvnpApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.show(ui);
        #[cfg(debug_assertions)]
        if let Some(shot) = &mut self.shot {
            shot.tick(ui.ctx());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn language_follows_system_then_setting() {
        assert_eq!(ui_language(Language::System, Some("vi-VN")), "vi");
        assert_eq!(ui_language(Language::System, Some("en-US")), "en");
        assert_eq!(ui_language(Language::En, Some("vi-VN")), "en");
    }
}
