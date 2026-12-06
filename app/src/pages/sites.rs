//! Allowed sites page (`Sites.dc.html`): heading and actions, the allowed
//! table, the Blocked section and the "ask about unknown sites" setting.
//! Also the small Add site dialog.

use egui::{Align, Layout, RichText, Role, Ui, WidgetInfo};
use egui_extras::{Column, TableBuilder};
use ovnp_store::{Sites, normalize_origin};
use rust_i18n::t;
use time::{OffsetDateTime, UtcOffset};

use super::{HEADER_HEIGHT, column_header, divider, header_rule, note, section, title_row, weak};
use crate::approval::display_origin;
use crate::theme::{self, Palette};

#[derive(Debug, PartialEq, Eq)]
pub enum SitesAction {
    /// Open the Add site dialog, prefilled (Allow… on a blocked site).
    Add(String),
    Remove(String),
    AskEveryTime(String, bool),
    AskUnknown(bool),
}

/// A button whose accessible name says which row it acts on.
fn row_button(ui: &mut Ui, enabled: bool, text: String, name: String) -> egui::Response {
    let r = ui.add_enabled(
        enabled,
        egui::Button::new(RichText::new(text).size(theme::NOTE)).min_size(egui::vec2(0.0, 24.0)),
    );
    r.widget_info(|| WidgetInfo::labeled(Role::Button, enabled, &name));
    r
}

fn short_date(d: time::Date) -> String {
    let fmt = time::macros::format_description!("[day]/[month]/[year]");
    d.format(&fmt).unwrap_or_default()
}

/// "Today 10:42", or the date for an older time.
fn when(at: OffsetDateTime, offset: UtcOffset) -> String {
    let local = at.to_offset(offset);
    let today = OffsetDateTime::now_utc().to_offset(offset).date();
    if local.date() == today {
        let fmt = time::macros::format_description!("[hour]:[minute]");
        t!(
            "sites.today_at",
            time = local.format(&fmt).unwrap_or_default()
        )
        .into_owned()
    } else {
        short_date(local.date())
    }
}

pub fn show(
    ui: &mut Ui,
    sites: &Sites,
    ask_unknown: bool,
    offset: UtcOffset,
) -> Option<SitesAction> {
    let mut action = None;
    // "Pair desktop app…" is M2, so it is disabled with a "later" tooltip.
    let buttons = [
        (t!("sites.pair").into_owned(), false),
        (t!("sites.add").into_owned(), true),
    ];
    // The count is the number of rows below.
    let count = t!("sites.count", count = sites.allowed.len());
    if title_row(ui, &t!("sites.title"), &count, &buttons) == Some(1) {
        action = Some(SitesAction::Add(String::new()));
    }
    ui.add_space(4.0 - ui.spacing().item_spacing.y);
    ui.label(note(ui, t!("sites.intro")));
    ui.add_space(12.0 - ui.spacing().item_spacing.y);

    let top = ui.cursor().top();
    TableBuilder::new(ui)
        .id_salt("sites-table")
        .striped(true)
        .resizable(false)
        .vscroll(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::remainder().clip(true))
        .column(Column::exact(120.0))
        .column(Column::exact(120.0))
        .column(Column::exact(80.0))
        .header(HEADER_HEIGHT, |mut header| {
            for key in ["sites.col_site", "sites.col_ask", "sites.col_last"] {
                header.col(|ui| column_header(ui, t!(key)));
            }
            header.col(|ui| column_header(ui, ""));
        })
        .body(|body| {
            body.rows(31.0, sites.allowed.len(), |mut row| {
                let site = &sites.allowed[row.index()];
                let shown = display_origin(&site.origin);
                row.col(|ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(shown).on_hover_text(&site.origin);
                    let detail = if site.builtin {
                        t!("sites.built_in").into_owned()
                    } else {
                        t!("sites.added", date = short_date(site.added)).into_owned()
                    };
                    ui.add(egui::Label::new(weak(ui, format!("· {detail}"))).truncate());
                });
                row.col(|ui| {
                    let mut ask = site.ask_every_time;
                    let name = t!("sites.ask_for", site = shown).into_owned();
                    let r = ui.add(egui::Checkbox::without_text(&mut ask));
                    r.widget_info(|| WidgetInfo::selected(Role::CheckBox, true, ask, &name));
                    if r.on_hover_text(&name).changed() {
                        action = Some(SitesAction::AskEveryTime(site.origin.clone(), ask));
                    }
                });
                row.col(|ui| {
                    let text = site.last_request.map(|at| when(at, offset));
                    ui.label(weak(ui, text.unwrap_or_else(|| "—".into())));
                });
                row.col(|ui| {
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let name = t!("sites.remove_site", site = shown).into_owned();
                        let r =
                            row_button(ui, !site.builtin, t!("sites.remove").into_owned(), name);
                        if r.on_disabled_hover_text(t!("sites.builtin_tip")).clicked() {
                            action = Some(SitesAction::Remove(site.origin.clone()));
                        }
                    });
                });
            });
        });
    header_rule(ui, top);

    divider(ui);
    section(ui, t!("sites.blocked"));
    ui.add_space(6.0 - ui.spacing().item_spacing.y);
    if sites.blocked.is_empty() {
        ui.label(note(ui, t!("sites.none_blocked")));
    }
    let today = OffsetDateTime::now_utc().to_offset(offset).date();
    let time_fmt = time::macros::format_description!("[hour]:[minute]");
    for b in &sites.blocked {
        let shown = display_origin(&b.origin);
        ui.horizontal(|ui| {
            let local = b.last_attempt.to_offset(offset);
            let detail = match (&b.document, local.date() == today) {
                (Some(doc), true) => t!(
                    "sites.tried",
                    document = doc,
                    time = local.format(&time_fmt).unwrap_or_default()
                ),
                (None, true) => t!(
                    "sites.tried_connect",
                    time = local.format(&time_fmt).unwrap_or_default()
                ),
                (_, false) => t!("sites.tried_on", date = short_date(local.date())),
            };
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let name = t!("sites.allow_site", site = shown).into_owned();
                if row_button(ui, true, t!("sites.allow").into_owned(), name).clicked() {
                    action = Some(SitesAction::Add(b.origin.clone()));
                }
                ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 4.0;
                    ui.label(shown).on_hover_text(&b.origin);
                    ui.add(egui::Label::new(weak(ui, format!("· {detail}"))).truncate());
                });
            });
        });
    }

    divider(ui);
    let mut ask = ask_unknown;
    if ui.checkbox(&mut ask, t!("sites.ask_unknown")).changed() {
        action = Some(SitesAction::AskUnknown(ask));
    }
    ui.add_space(2.0 - ui.spacing().item_spacing.y);
    ui.horizontal(|ui| {
        ui.add_space(22.0);
        ui.label(note(ui, t!("sites.ask_unknown_off")));
    });
    action
}

/// The Add site dialog's state.
#[derive(Default)]
pub struct AddSite {
    pub text: String,
    pub error: Option<String>,
}

pub enum AddSiteResult {
    Add(String),
    Cancel,
}

/// The origin typed into the Add site dialog, or the error to show under
/// the field. A bare host name gets `https://`.
pub fn parse_site(text: &str, sites: &Sites) -> Result<String, String> {
    let text = text.trim();
    let with_scheme = if text.contains("://") {
        text.to_owned()
    } else {
        format!("https://{text}")
    };
    let Some(origin) = normalize_origin(&with_scheme).filter(|_| !text.is_empty()) else {
        return Err(t!("sites.add_invalid").into_owned());
    };
    if sites.allowed.iter().any(|a| a.origin == origin) {
        return Err(t!("sites.add_exists").into_owned());
    }
    Ok(origin)
}

/// The body of the Add site modal, laid out like the Connect prompt: title
/// strip, what allowing means, the address field, then Cancel and Add.
pub fn add_site_modal(
    ui: &mut Ui,
    state: &mut AddSite,
    sites: &Sites,
    pal: &Palette,
) -> Option<AddSiteResult> {
    use crate::approval::{CONTENT_WIDTH, DIALOG_WIDTH, fix_width, title_strip};
    let mut result = None;
    fix_width(ui, DIALOG_WIDTH);
    ui.spacing_mut().item_spacing.y = 0.0;
    title_strip(ui, &t!("sites.add_title"), pal);
    let mut enter = false;
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            ui.spacing_mut().item_spacing.y = 6.0;
            ui.add(egui::Label::new(note(ui, t!("connect.explain"))).wrap());
            ui.add_space(4.0);
            ui.label(weak(ui, t!("sites.add_label")));
            let field = ui.add(
                egui::TextEdit::singleline(&mut state.text)
                    .hint_text("https://example.vn")
                    .desired_width(CONTENT_WIDTH),
            );
            if field.changed() {
                state.error = None;
            }
            enter = field.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            if let Some(err) = &state.error {
                ui.label(RichText::new(err).size(theme::NOTE).color(pal.risk));
            } else if parse_site(&state.text, sites).is_ok_and(|o| o.starts_with("http://")) {
                ui.label(
                    RichText::new(t!("connect.not_https"))
                        .size(theme::NOTE)
                        .color(pal.warn),
                );
            }
        });
    egui::Frame::new()
        .inner_margin(egui::Margin {
            left: 16,
            right: 16,
            top: 6,
            bottom: 14,
        })
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            let row = egui::vec2(CONTENT_WIDTH, 28.0);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let button = |text: std::borrow::Cow<'_, str>| {
                    egui::Button::new(RichText::new(text).size(theme::BODY))
                        .min_size(egui::vec2(0.0, 28.0))
                };
                let add = ui.add(button(t!("sites.add_button"))).clicked();
                if ui.add(button(t!("common.cancel"))).clicked() {
                    result = Some(AddSiteResult::Cancel);
                }
                if add || enter {
                    match parse_site(&state.text, sites) {
                        Ok(origin) => result = Some(AddSiteResult::Add(origin)),
                        Err(e) => state.error = Some(e),
                    }
                }
            });
        });
    result
}

#[cfg(test)]
mod tests {
    use ovnp_store::SiteKind;

    use super::*;

    #[test]
    fn add_site_validation() {
        let _l = crate::test_locale("en");
        let mut sites = Sites::default();
        sites
            .allow("https://einvoice.example.vn", SiteKind::Website)
            .unwrap();
        assert_eq!(
            parse_site("HTTPS://HoaDon.Example.vn:443/path", &sites).as_deref(),
            Ok("https://hoadon.example.vn")
        );
        assert_eq!(
            parse_site("  hoadon.example.vn ", &sites).as_deref(),
            Ok("https://hoadon.example.vn")
        );
        assert_eq!(
            parse_site("http://localhost:8000", &sites).as_deref(),
            Ok("http://localhost:8000")
        );
        let invalid = t!("sites.add_invalid").into_owned();
        for bad in ["", "   ", "ftp://x.vn", "file:///etc", "https://"] {
            assert_eq!(parse_site(bad, &sites), Err(invalid.clone()), "{bad:?}");
        }
        assert_eq!(
            parse_site("einvoice.example.vn", &sites),
            Err(t!("sites.add_exists").into_owned())
        );
    }
}
