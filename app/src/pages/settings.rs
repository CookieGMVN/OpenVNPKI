//! Settings page (`Settings.dc.html`): General, Drivers and Gateway, with
//! the Safari support row at the end of Gateway on macOS.

use std::path::{Path, PathBuf};

use egui::{Align, ComboBox, Grid, Layout, RichText, TextEdit, Ui};
use ovnp_core::TokenInfo;
use ovnp_pkcs11::{BUNDLED_MODULE_FILE, ModuleInfo, ModuleSource};
use ovnp_store::{Language, RememberPin, Settings, ThemePref, valid_tsa_url};
use rust_i18n::t;

use super::{divider, note, section, weak};
use crate::safari::SafariState;
use crate::{fonts, theme, wiring};

/// The lowest port the gateway may use: below it needs root on Unix.
pub const MIN_PORT: u16 = 1024;

/// Page state that is not a setting yet: the port being typed.
pub struct SettingsPage {
    port: String,
    port_error: Option<String>,
    tsa: String,
    tsa_error: bool,
}

impl SettingsPage {
    pub fn new(settings: &Settings) -> Self {
        SettingsPage {
            port: settings.port.to_string(),
            port_error: None,
            tsa: settings.tsa_url.clone().unwrap_or_default(),
            tsa_error: false,
        }
    }

    /// For tests: replaces the text in the port field.
    #[cfg(test)]
    pub fn set_port_text(&mut self, text: &str) {
        self.port = text.to_owned();
    }

    /// For tests: replaces the text in the timestamp server field.
    #[cfg(test)]
    pub fn set_tsa_text(&mut self, text: &str) {
        self.tsa = text.to_owned();
    }
}

/// The port typed into the field, or the error to show beside it.
pub fn parse_port(text: &str) -> Result<u16, String> {
    match text.trim().parse::<u32>() {
        Ok(p) if (u32::from(MIN_PORT)..=u32::from(u16::MAX)).contains(&p) => Ok(p as u16),
        _ => Err(t!("settings.port_invalid").into_owned()),
    }
}

/// One row of the Drivers list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Driver {
    pub path: PathBuf,
    /// In the user's list of libraries, so it can be removed.
    pub custom: bool,
    /// OVNP's own OpenSC, shipped inside the app.
    pub bundled: bool,
    /// The user's copy of the bundled module, not loaded next to it.
    pub replaced: bool,
    /// The file is there (a custom library may have been deleted).
    pub found: bool,
    /// Labels of the plugged-in tokens it serves.
    pub tokens: Vec<String>,
}

/// The Drivers list: modules found on disk, then custom libraries that are
/// missing.
pub fn drivers(found: &[ModuleInfo], custom: &[PathBuf], tokens: &[TokenInfo]) -> Vec<Driver> {
    let serves = |p: &Path| {
        tokens
            .iter()
            .filter(|t| t.module == p)
            .map(|t| t.label.clone())
            .collect()
    };
    let mut out: Vec<Driver> = found
        .iter()
        .map(|m| Driver {
            path: m.path.clone(),
            custom: m.source == ModuleSource::Custom || custom.contains(&m.path),
            bundled: m.source == ModuleSource::Bundled,
            replaced: false,
            found: true,
            tokens: serves(&m.path),
        })
        .collect();
    let have_bundled = found.iter().any(|m| m.source == ModuleSource::Bundled);
    for p in custom {
        if !out.iter().any(|d| &d.path == p) {
            let copy = p.file_name().is_some_and(|n| n == BUNDLED_MODULE_FILE);
            out.push(Driver {
                path: p.clone(),
                custom: true,
                bundled: false,
                replaced: have_bundled && copy,
                found: false,
                tokens: Vec::new(),
            });
        }
    }
    out
}

impl Driver {
    /// The locale key of the status shown next to the driver.
    pub fn status_key(&self) -> &'static str {
        let in_use = !self.tokens.is_empty();
        match (self.found, in_use) {
            _ if self.replaced => "settings.driver_replaced",
            (false, _) => "settings.driver_missing",
            (true, true) if self.bundled => "settings.driver_bundled_in_use",
            (true, false) if self.bundled => "settings.driver_bundled",
            (true, true) if self.custom => "settings.driver_added_in_use",
            (true, false) if self.custom => "settings.driver_added",
            (true, true) => "settings.driver_found_in_use",
            (true, false) => "settings.driver_found",
        }
    }
}

/// A readable name for a PKCS#11 library file.
fn driver_name(path: &Path) -> String {
    let file = path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let lower = file.to_lowercase();
    if lower.contains("opensc") {
        "OpenSC".into()
    } else if lower.contains("etpkcs11") {
        "SafeNet eToken".into()
    } else if lower.contains("softhsm") {
        "SoftHSM".into()
    } else {
        file
    }
}

pub enum SettingsAction {
    Save(Settings),
    AddLibrary,
    RemoveLibrary(PathBuf),
    /// Turn on…, Renew… and Turn on again… all send this.
    SafariTurnOn,
    SafariTurnOff,
    SafariRemoveLeftovers,
}

/// What the Safari support row shows. Only macOS has one.
pub struct SafariRow<'a> {
    pub state: &'a SafariState,
    /// Waiting for macOS (its password dialog may be up): no button works.
    pub busy: bool,
    /// The certificate's expiry, as the app shows dates; empty when off.
    pub until: String,
}

const LABEL_COLUMN: f32 = 170.0;

/// `port_restart` says the saved port differs from the one the gateway was
/// started on.
pub fn show(
    ui: &mut Ui,
    page: &mut SettingsPage,
    current: &Settings,
    drivers: &[Driver],
    port_restart: bool,
    picking: bool,
    safari: Option<SafariRow>,
) -> Option<SettingsAction> {
    let pal = theme::current(ui);
    let mut s = current.clone();
    let mut action = None;

    section(ui, t!("settings.general"));
    Grid::new("st-general")
        .num_columns(2)
        .min_col_width(LABEL_COLUMN)
        .spacing([14.0, 7.0])
        .show(ui, |ui| {
            ui.label("");
            ui.checkbox(&mut s.start_at_login, t!("settings.start_at_login"));
            ui.end_row();

            ui.label(weak(ui, t!("settings.appearance")));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 14.0;
                for (value, key) in [
                    (ThemePref::System, "settings.theme_system"),
                    (ThemePref::Light, "settings.theme_light"),
                    (ThemePref::Dark, "settings.theme_dark"),
                ] {
                    ui.radio_value(&mut s.theme, value, t!(key));
                }
            });
            ui.end_row();

            ui.label(weak(ui, t!("settings.language")));
            let language = |l: Language| match l {
                Language::System => t!("settings.language_system"),
                Language::Vi => t!("settings.language_vi"),
                Language::En => t!("settings.language_en"),
            };
            ComboBox::from_id_salt("st-lang")
                .width(180.0)
                .selected_text(language(s.language))
                .show_ui(ui, |ui| {
                    for l in [Language::System, Language::Vi, Language::En] {
                        ui.selectable_value(&mut s.language, l, language(l));
                    }
                });
            ui.end_row();

            ui.label(weak(ui, t!("settings.remember_pin")));
            let remember = |r: RememberPin| match r {
                RememberPin::Never => t!("settings.pin_never"),
                RememberPin::FiveMinutes => t!("settings.pin_five_minutes"),
                RememberPin::UntilUnplug => t!("settings.pin_until_unplug"),
            };
            // Where the screen lock cannot clear remembered PINs yet (all
            // but macOS), PINs are never remembered: the box shows Never
            // and cannot be changed.
            let lock_clearing = wiring::LOCK_CLEARING;
            let shown = wiring::effective_remember(s.remember_pin, lock_clearing);
            let combo = ui
                .add_enabled_ui(lock_clearing, |ui| {
                    ComboBox::from_id_salt("st-pin")
                        .width(180.0)
                        .selected_text(remember(shown))
                        .show_ui(ui, |ui| {
                            for r in [
                                RememberPin::Never,
                                RememberPin::FiveMinutes,
                                RememberPin::UntilUnplug,
                            ] {
                                ui.selectable_value(&mut s.remember_pin, r, remember(r));
                            }
                        })
                        .response
                })
                .inner;
            if !lock_clearing {
                combo.on_disabled_hover_text(t!("common.coming_later"));
            }
            ui.end_row();
        });

    divider(ui);
    section(ui, t!("settings.drivers"));
    if drivers.is_empty() {
        ui.label(note(ui, t!("settings.no_drivers")));
    }
    Grid::new("st-drivers")
        .num_columns(3)
        .min_col_width(0.0)
        .spacing([18.0, 6.0])
        .show(ui, |ui| {
            for d in drivers {
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    ui.set_min_width(200.0);
                    ui.label(driver_name(&d.path));
                    if let Some(file) = d.path.file_name() {
                        ui.label(
                            RichText::new(file.to_string_lossy())
                                .font(fonts::mono(theme::SMALL))
                                .color(pal.weak),
                        );
                    }
                })
                .response
                .on_hover_text(d.path.display().to_string());
                if d.tokens.is_empty() {
                    ui.label(weak(ui, t!("settings.driver_no_token")));
                } else {
                    ui.label(weak(ui, d.tokens.join(", ")));
                }
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 8.0;
                    let color = match (d.found, d.tokens.is_empty()) {
                        _ if d.replaced => pal.weak,
                        (false, _) => pal.warn,
                        (true, false) => pal.ok,
                        (true, true) => pal.weak,
                    };
                    ui.label(RichText::new(t!(d.status_key())).color(color));
                    if d.custom {
                        let remove = egui::Button::new(
                            RichText::new(t!("settings.driver_remove")).size(theme::NOTE),
                        )
                        .min_size(egui::vec2(0.0, 24.0));
                        if ui.add(remove).clicked() {
                            action = Some(SettingsAction::RemoveLibrary(d.path.clone()));
                        }
                    }
                });
                ui.end_row();
            }
        });
    ui.add_space(10.0 - ui.spacing().item_spacing.y);
    if ui
        .add_enabled(!picking, egui::Button::new(t!("settings.add_library")))
        .clicked()
    {
        action = Some(SettingsAction::AddLibrary);
    }

    divider(ui);
    section(ui, t!("settings.gateway"));
    Grid::new("st-gateway")
        .num_columns(2)
        .min_col_width(LABEL_COLUMN)
        .spacing([14.0, 7.0])
        .show(ui, |ui| {
            ui.label(weak(ui, t!("settings.port")));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 10.0;
                let r = ui.add(
                    TextEdit::singleline(&mut page.port)
                        .font(fonts::mono(theme::NOTE))
                        .desired_width(80.0),
                );
                if r.changed() {
                    page.port_error = None;
                }
                if r.lost_focus() {
                    match parse_port(&page.port) {
                        Ok(port) => {
                            page.port_error = None;
                            page.port = port.to_string();
                            s.port = port;
                        }
                        Err(e) => page.port_error = Some(e),
                    }
                }
                if let Some(err) = &page.port_error {
                    ui.label(RichText::new(err).size(theme::NOTE).color(pal.risk));
                } else if port_restart {
                    ui.label(note(ui, t!("settings.port_restart")));
                }
            });
            ui.end_row();

            ui.label(weak(ui, t!("settings.tsa")));
            ui.vertical(|ui| {
                let r = ui.add(
                    TextEdit::singleline(&mut page.tsa)
                        .font(fonts::mono(theme::NOTE))
                        .hint_text(t!("settings.tsa_hint"))
                        .desired_width(260.0),
                );
                if r.changed() {
                    page.tsa_error = false;
                }
                if r.lost_focus() {
                    let text = page.tsa.trim().to_owned();
                    if text.is_empty() {
                        page.tsa_error = false;
                        page.tsa.clear();
                        s.tsa_url = None;
                    } else if valid_tsa_url(&text) {
                        page.tsa_error = false;
                        page.tsa = text.clone();
                        s.tsa_url = Some(text);
                    } else {
                        page.tsa_error = true;
                    }
                }
                if page.tsa_error {
                    ui.label(
                        RichText::new(t!("settings.tsa_invalid"))
                            .size(theme::NOTE)
                            .color(pal.risk),
                    );
                }
            });
            ui.end_row();

            ui.label("");
            // Nothing records raw requests yet.
            ui.add_enabled(
                false,
                egui::Checkbox::new(&mut s.log_raw, t!("settings.log_raw")),
            )
            .on_disabled_hover_text(t!("common.coming_later"));
            ui.end_row();
        });
    if let Some(row) = safari {
        ui.add_space(7.0 - ui.spacing().item_spacing.y);
        if let Some(a) = safari_row(ui, &row) {
            action = Some(a);
        }
    }

    if action.is_none() && s != *current {
        action = Some(SettingsAction::Save(s));
    }
    action
}

/// The Safari row's buttons: label key, and what a click does.
type SafariButtons = Vec<(&'static str, SettingsAction)>;

/// The state line (text and colour) and the buttons of the Safari row.
fn safari_parts(ui: &Ui, row: &SafariRow) -> (Option<RichText>, SafariButtons) {
    use SettingsAction::{SafariRemoveLeftovers, SafariTurnOff, SafariTurnOn};
    let pal = theme::current(ui);
    let date = row.until.as_str();
    let (line, buttons) = match row.state {
        SafariState::Off { leftovers: false } => {
            (None, vec![("settings.safari_turn_on", SafariTurnOn)])
        }
        SafariState::Off { leftovers: true } => (
            Some(weak(ui, t!("settings.safari_leftovers"))),
            vec![
                ("settings.safari_turn_on", SafariTurnOn),
                ("settings.safari_remove_leftovers", SafariRemoveLeftovers),
            ],
        ),
        SafariState::On { .. } => (
            Some(RichText::new(t!("settings.safari_on", date = date))),
            vec![("settings.safari_turn_off", SafariTurnOff)],
        ),
        SafariState::Expiring { .. } => (
            Some(RichText::new(t!("settings.safari_expiring", date = date)).color(pal.warn)),
            vec![
                ("settings.safari_renew", SafariTurnOn),
                ("settings.safari_turn_off", SafariTurnOff),
            ],
        ),
        SafariState::NotTrusted => (
            Some(RichText::new(t!("settings.safari_not_trusted")).color(pal.warn)),
            vec![
                ("settings.safari_turn_on_again", SafariTurnOn),
                ("settings.safari_turn_off", SafariTurnOff),
            ],
        ),
    };
    if row.busy {
        return (Some(weak(ui, t!("settings.safari_waiting"))), buttons);
    }
    (line, buttons)
}

/// "Safari support" in the label column; on the right the state line, the
/// buttons, the help and the reminder. Laid out by hand rather than in the
/// Gateway grid, so the long lines wrap.
fn safari_row(ui: &mut Ui, row: &SafariRow) -> Option<SettingsAction> {
    let pal = theme::current(ui);
    let (line, buttons) = safari_parts(ui, row);
    let mut action = None;
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = 14.0;
        ui.allocate_ui_with_layout(
            egui::vec2(LABEL_COLUMN, 0.0),
            Layout::top_down(Align::Min),
            |ui| {
                ui.set_width(LABEL_COLUMN);
                if line.is_none() {
                    // Level with the button's text.
                    let text = ui.text_style_height(&egui::TextStyle::Body);
                    let button = ui
                        .spacing()
                        .interact_size
                        .y
                        .max(text + 2.0 * ui.spacing().button_padding.y);
                    ui.add_space((button - text) / 2.0);
                }
                ui.label(weak(ui, t!("settings.safari")));
            },
        );
        ui.vertical(|ui| {
            if let Some(line) = line {
                ui.label(line);
            }
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                for (key, act) in buttons {
                    if ui
                        .add_enabled(!row.busy, egui::Button::new(t!(key)))
                        .clicked()
                    {
                        action = Some(act);
                    }
                }
            });
            ui.add_space(4.0);
            let help = format!(
                "{} {} {}",
                t!("settings.safari_help"),
                t!("settings.safari_password"),
                t!("settings.safari_others")
            );
            ui.label(note(ui, help));
            ui.add_space(4.0);
            ui.label(
                RichText::new(t!("settings.safari_reminder"))
                    .size(theme::NOTE)
                    .color(pal.warn),
            );
        });
    });
    action
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn port_validation() {
        let _l = crate::test_locale("en");
        assert_eq!(parse_port("52080"), Ok(52080));
        assert_eq!(parse_port(" 1024 "), Ok(1024));
        assert_eq!(parse_port("65535"), Ok(65535));
        let err = Err(t!("settings.port_invalid").into_owned());
        for bad in ["", "80", "1023", "65536", "99999999999", "-1", "52o80"] {
            assert_eq!(parse_port(bad), err, "{bad:?}");
        }
    }

    #[test]
    fn drivers_list_found_then_missing_custom() {
        let found = vec![ModuleInfo {
            path: "/opt/homebrew/lib/opensc-pkcs11.so".into(),
            source: ModuleSource::System,
        }];
        let custom = vec![PathBuf::from("/gone/libvendor.dylib")];
        let rows = drivers(&found, &custom, &[]);
        assert_eq!(rows.len(), 2);
        assert!(rows[0].found && !rows[0].custom);
        assert!(!rows[1].found && rows[1].custom);
        assert_eq!(driver_name(&rows[0].path), "OpenSC");
        assert_eq!(driver_name(&rows[1].path), "libvendor.dylib");
    }

    #[test]
    fn a_hand_added_copy_of_the_bundled_opensc_is_not_used() {
        let bundled = ModuleInfo {
            path: "/A.app/Contents/Frameworks/opensc-castle-pkcs11.so".into(),
            source: ModuleSource::Bundled,
        };
        // Discovery skipped the copy, so it is not among the found modules.
        let copy = PathBuf::from("/src/target/opensc-castle/out/opensc-castle-pkcs11.so");
        let rows = drivers(
            std::slice::from_ref(&bundled),
            std::slice::from_ref(&copy),
            &[],
        );
        assert_eq!(rows[1].path, copy);
        assert!(rows[1].custom, "the user can remove it");
        assert_eq!(rows[1].status_key(), "settings.driver_replaced");

        // The bundled path itself in the user's list: still removable.
        let rows = drivers(
            std::slice::from_ref(&bundled),
            std::slice::from_ref(&bundled.path),
            &[],
        );
        assert_eq!(rows.len(), 1);
        assert!(rows[0].custom && rows[0].bundled);
        assert_eq!(rows[0].status_key(), "settings.driver_bundled");
    }

    #[test]
    fn the_bundled_opensc_is_labelled_bundled() {
        let found = vec![ModuleInfo {
            path: "/A.app/Contents/Frameworks/opensc-castle-pkcs11.so".into(),
            source: ModuleSource::Bundled,
        }];
        let rows = drivers(&found, &[], &[]);
        assert!(rows[0].bundled && !rows[0].custom);
        assert_eq!(rows[0].status_key(), "settings.driver_bundled");
        let in_use = Driver {
            tokens: vec!["Feitian Castle".into()],
            ..rows[0].clone()
        };
        assert_eq!(in_use.status_key(), "settings.driver_bundled_in_use");
        assert_eq!(driver_name(&rows[0].path), "OpenSC");
    }
}
