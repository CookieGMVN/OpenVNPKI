//! Requests page (`Activity.dc.html`): filter bar, the request table and the
//! retention note. Task 9 fills the table from the request log, applies the
//! filter and search, and writes the CSV.

use egui::{Align, ComboBox, Layout, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use rust_i18n::t;

use super::{HEADER_HEIGHT, column_header, header_rule, note, weak};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Filter {
    #[default]
    All,
    Signed,
    DeniedOrBlocked,
}

impl Filter {
    fn label(self) -> String {
        match self {
            Filter::All => t!("requests.filter_all"),
            Filter::Signed => t!("requests.filter_signed"),
            Filter::DeniedOrBlocked => t!("requests.filter_denied"),
        }
        .into_owned()
    }
}

#[derive(Default)]
pub struct RequestsPage {
    pub filter: Filter,
    pub search: String,
}

pub fn show(ui: &mut Ui, page: &mut RequestsPage) {
    ui.horizontal(|ui| {
        ui.label(weak(ui, t!("requests.show")));
        ComboBox::from_id_salt("rq-show")
            .selected_text(page.filter.label())
            .show_ui(ui, |ui| {
                for f in [Filter::All, Filter::Signed, Filter::DeniedOrBlocked] {
                    ui.selectable_value(&mut page.filter, f, f.label());
                }
            });
        ui.add(
            TextEdit::singleline(&mut page.search)
                .hint_text(t!("requests.search_hint"))
                .desired_width(220.0),
        );
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            // Task 9: write the filtered rows as CSV.
            let _ = ui.button(t!("requests.export_csv"));
        });
    });
    ui.add_space(12.0 - ui.spacing().item_spacing.y);

    let top = ui.cursor().top();
    TableBuilder::new(ui)
        .id_salt("rq-table")
        .striped(true)
        .resizable(false)
        .vscroll(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::exact(76.0))
        .column(Column::exact(150.0))
        .column(Column::remainder())
        .column(Column::exact(150.0))
        .column(Column::exact(110.0))
        .header(HEADER_HEIGHT, |mut header| {
            for key in [
                "requests.col_time",
                "requests.col_site",
                "requests.col_document",
                "requests.col_certificate",
                "requests.col_result",
            ] {
                header.col(|ui| column_header(ui, t!(key)));
            }
        })
        .body(|_body| {
            // Task 9: one row per log entry for today.
        });
    header_rule(ui, top);

    ui.add_space(10.0 - ui.spacing().item_spacing.y);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(note(ui, t!("requests.footer", shown = 0, total = 0)));
    });
}
