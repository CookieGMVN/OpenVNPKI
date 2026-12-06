//! Allowed sites page (`Sites.dc.html`): heading and actions, the allowed
//! table, the Blocked section and the "ask about unknown sites" setting.
//! Task 9 fills both lists and wires Add site and Remove.

use egui::{Align, Layout, Ui};
use egui_extras::{Column, TableBuilder};
use ovnp_store::{Settings, Sites};
use rust_i18n::t;

use super::{HEADER_HEIGHT, column_header, divider, header_rule, note, section, title_row};

/// Returns changed settings when the user flips the unknown-sites checkbox.
pub fn show(ui: &mut Ui, sites: &Sites, settings: &Settings) -> Option<Settings> {
    // "Pair desktop app…" is M2, so it is disabled with a "later" tooltip.
    let buttons = [
        (t!("sites.pair").into_owned(), false),
        (t!("sites.add").into_owned(), true),
    ];
    let count = t!("sites.count", count = sites.allowed.len());
    // Task 9: index 1 ("Add site…") prompts for an origin and adds it.
    let _clicked = title_row(ui, &t!("sites.title"), &count, &buttons);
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
        .column(Column::remainder())
        .column(Column::exact(120.0))
        .column(Column::exact(120.0))
        .column(Column::exact(80.0))
        .header(HEADER_HEIGHT, |mut header| {
            for key in ["sites.col_site", "sites.col_ask", "sites.col_last"] {
                header.col(|ui| column_header(ui, t!(key)));
            }
            header.col(|ui| column_header(ui, ""));
        })
        .body(|_body| {
            // Task 9: one row per allowed site; Remove is disabled for built-ins.
        });
    header_rule(ui, top);

    divider(ui);
    section(ui, t!("sites.blocked"));
    // Task 9: one row per blocked origin, each with Allow….

    divider(ui);
    let mut ask = settings.ask_unknown_sites;
    let changed = ui.checkbox(&mut ask, t!("sites.ask_unknown")).changed();
    ui.add_space(2.0 - ui.spacing().item_spacing.y);
    ui.horizontal(|ui| {
        ui.add_space(22.0);
        ui.label(note(ui, t!("sites.ask_unknown_off")));
    });
    changed.then(|| Settings {
        ask_unknown_sites: ask,
        ..settings.clone()
    })
}
