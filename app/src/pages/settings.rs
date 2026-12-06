//! Settings page (`Settings.dc.html`): General, Drivers and Gateway.
//! Task 9 lists the drivers, wires Add vendor library and applies the port.
//! The HTTPS certificate row of the canvas is left out: local HTTPS is M2.

use egui::{ComboBox, Grid, RichText, TextEdit, Ui};
use ovnp_store::{Language, RememberPin, Settings, ThemePref};
use rust_i18n::t;

use super::{divider, section, weak};
use crate::{fonts, theme};

/// Page state that is not a setting yet: the port being typed.
pub struct SettingsPage {
    port: String,
}

impl SettingsPage {
    pub fn new(settings: &Settings) -> Self {
        SettingsPage {
            port: settings.port.to_string(),
        }
    }
}

const LABEL_COLUMN: f32 = 170.0;

/// Returns the new settings when the user changed one.
pub fn show(ui: &mut Ui, page: &mut SettingsPage, current: &Settings) -> Option<Settings> {
    let mut s = current.clone();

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
            ComboBox::from_id_salt("st-pin")
                .width(180.0)
                .selected_text(remember(s.remember_pin))
                .show_ui(ui, |ui| {
                    for r in [
                        RememberPin::Never,
                        RememberPin::FiveMinutes,
                        RememberPin::UntilUnplug,
                    ] {
                        ui.selectable_value(&mut s.remember_pin, r, remember(r));
                    }
                });
            ui.end_row();
        });

    divider(ui);
    section(ui, t!("settings.drivers"));
    // Task 9: one row per driver: name and version, the tokens it serves, status.
    ui.add_space(10.0 - ui.spacing().item_spacing.y);
    // Task 9: pick a PKCS#11 library and rescan.
    let _ = ui.button(t!("settings.add_library"));

    divider(ui);
    section(ui, t!("settings.gateway"));
    Grid::new("st-gateway")
        .num_columns(2)
        .min_col_width(LABEL_COLUMN)
        .spacing([14.0, 7.0])
        .show(ui, |ui| {
            ui.label(weak(ui, t!("settings.port")));
            // Task 9: validate and apply the port (the gateway restarts on it).
            ui.add(
                TextEdit::singleline(&mut page.port)
                    .font(fonts::mono(theme::NOTE))
                    .desired_width(80.0),
            );
            ui.end_row();

            ui.label("");
            ui.checkbox(&mut s.log_raw, RichText::new(t!("settings.log_raw")));
            ui.end_row();
        });

    (s != *current).then_some(s)
}
