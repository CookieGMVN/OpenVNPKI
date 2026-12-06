//! Requests page (`Activity.dc.html`): filter bar, today's requests from the
//! request log, and the retention note. Export CSV writes every kept entry
//! that matches the filter and the search.

use egui::{Align, ComboBox, Layout, RichText, TextEdit, Ui};
use egui_extras::{Column, TableBuilder};
use ovnp_core::{LogEntry, Outcome};
use rust_i18n::t;
use time::{OffsetDateTime, UtcOffset};

use super::{HEADER_HEIGHT, column_header, header_rule, note, weak};
use crate::approval::display_origin;
use crate::{fonts, theme};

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

    fn admits(self, outcome: &Outcome) -> bool {
        match self {
            Filter::All => true,
            Filter::Signed => matches!(outcome, Outcome::Signed | Outcome::SignedSilently),
            Filter::DeniedOrBlocked => matches!(outcome, Outcome::Denied | Outcome::Blocked),
        }
    }
}

#[derive(Default)]
pub struct RequestsPage {
    pub filter: Filter,
    pub search: String,
}

impl RequestsPage {
    /// Whether `e` passes the filter and the search. The search matches the
    /// site and the document name, ignoring case.
    pub fn matches(&self, e: &LogEntry) -> bool {
        if !self.filter.admits(&e.outcome) {
            return false;
        }
        let needle = self.search.trim().to_lowercase();
        needle.is_empty()
            || e.origin.to_lowercase().contains(&needle)
            || e.document
                .as_deref()
                .is_some_and(|d| d.to_lowercase().contains(&needle))
    }

    /// The entries that pass the filter and the search, in the given order.
    pub fn filter<'a>(&self, entries: impl IntoIterator<Item = &'a LogEntry>) -> Vec<&'a LogEntry> {
        entries.into_iter().filter(|e| self.matches(e)).collect()
    }
}

/// The locale key for an outcome's label.
fn result_key(outcome: &Outcome) -> &'static str {
    match outcome {
        Outcome::Signed => "requests.result_signed",
        Outcome::SignedSilently => "requests.result_signed_silently",
        Outcome::Denied => "requests.result_denied",
        Outcome::Blocked => "requests.result_blocked",
        Outcome::WrongPin => "requests.result_wrong_pin",
        Outcome::Cancelled => "requests.result_cancelled",
        Outcome::TokenRemoved => "requests.result_token_removed",
        Outcome::Error(_) => "requests.result_error",
    }
}

/// The CSV header; English, so files from both languages read the same.
pub const CSV_HEADER: &str = "Time,Site,Document,Certificate,Result";

/// One CSV field (RFC 4180). Site-written text that a spreadsheet would read
/// as a formula gets a leading apostrophe.
fn csv_field(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// The entries as CSV, with local times and English result names.
pub fn to_csv(entries: &[&LogEntry], offset: UtcOffset) -> String {
    let fmt = time::macros::format_description!("[year]-[month]-[day] [hour]:[minute]:[second]");
    let mut out = String::from(CSV_HEADER);
    out.push_str("\r\n");
    for e in entries {
        let at = e.at.to_offset(offset).format(&fmt).unwrap_or_default();
        let result = t!(result_key(&e.outcome), locale = "en");
        let fields = [
            at.as_str(),
            e.origin.as_str(),
            e.document.as_deref().unwrap_or(""),
            e.cert_label.as_deref().unwrap_or(""),
            &result,
        ];
        let line: Vec<String> = fields.iter().map(|f| csv_field(f)).collect();
        out.push_str(&line.join(","));
        out.push_str("\r\n");
    }
    out
}

pub enum RequestsAction {
    ExportCsv,
}

/// `recent` is newest first. Shows today's entries (local time).
pub fn show(
    ui: &mut Ui,
    page: &mut RequestsPage,
    recent: &[&LogEntry],
    offset: UtcOffset,
    exporting: bool,
) -> Option<RequestsAction> {
    let pal = theme::current(ui);
    let mut action = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.0;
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
        )
        .on_hover_text(t!("requests.search"));
        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
            if ui
                .add_enabled(!exporting, egui::Button::new(t!("requests.export_csv")))
                .clicked()
            {
                action = Some(RequestsAction::ExportCsv);
            }
        });
    });
    ui.add_space(12.0 - ui.spacing().item_spacing.y);

    let today = OffsetDateTime::now_utc().to_offset(offset).date();
    let todays: Vec<&LogEntry> = recent
        .iter()
        .copied()
        .take_while(|e| e.at.to_offset(offset).date() >= today)
        .collect();
    let rows = page.filter(todays.iter().copied());

    let top = ui.cursor().top();
    let time_fmt = time::macros::format_description!("[hour]:[minute]");
    TableBuilder::new(ui)
        .id_salt("rq-table")
        .striped(true)
        .resizable(false)
        .vscroll(false)
        .cell_layout(Layout::left_to_right(Align::Center))
        .column(Column::exact(48.0))
        .column(Column::exact(140.0).clip(true))
        .column(Column::remainder().clip(true))
        .column(Column::exact(112.0).clip(true))
        .column(Column::exact(150.0).clip(true))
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
        .body(|body| {
            body.rows(29.0, rows.len(), |mut row| {
                let e = rows[row.index()];
                row.col(|ui| {
                    let at = e.at.to_offset(offset).format(&time_fmt).unwrap_or_default();
                    ui.label(
                        RichText::new(at)
                            .font(fonts::mono(theme::SMALL))
                            .color(pal.weak),
                    );
                });
                row.col(|ui| {
                    ui.add(egui::Label::new(display_origin(&e.origin)).truncate())
                        .on_hover_text(&e.origin);
                });
                row.col(|ui| match &e.document {
                    Some(d) => {
                        ui.add(egui::Label::new(d).truncate());
                    }
                    None => {
                        ui.label(weak(ui, "—"));
                    }
                });
                row.col(|ui| match &e.cert_label {
                    Some(c) => {
                        ui.add(egui::Label::new(c).truncate());
                    }
                    None => {
                        ui.label(weak(ui, "—"));
                    }
                });
                row.col(|ui| {
                    let color = match e.outcome {
                        Outcome::Signed | Outcome::SignedSilently => pal.ok,
                        Outcome::WrongPin | Outcome::TokenRemoved => pal.warn,
                        Outcome::Blocked | Outcome::Error(_) => pal.risk,
                        Outcome::Denied | Outcome::Cancelled => pal.weak,
                    };
                    let label = t!(result_key(&e.outcome));
                    ui.add(egui::Label::new(RichText::new(label).color(color)).truncate());
                });
            });
        });
    header_rule(ui, top);

    ui.add_space(10.0 - ui.spacing().item_spacing.y);
    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(note(
            ui,
            t!("requests.footer", shown = rows.len(), total = todays.len()),
        ));
    });
    action
}

#[cfg(test)]
mod tests {
    use ovnp_core::Action;

    use super::*;

    fn entry(origin: &str, document: &str, outcome: Outcome) -> LogEntry {
        LogEntry {
            at: OffsetDateTime::now_utc(),
            origin: origin.into(),
            action: Action::Sign,
            document: Some(document.into()),
            cert_label: Some("CONG TY A".into()),
            outcome,
        }
    }

    #[test]
    fn requests_filter() {
        let entries = [
            entry("https://einvoice.example.vn", "Hóa đơn #1", Outcome::Signed),
            entry(
                "https://bhxh.example.vn",
                "EINVOICE-copy.pdf",
                Outcome::Denied,
            ),
            entry("https://unknown-site.xyz", "contract.pdf", Outcome::Blocked),
        ];
        let mut page = RequestsPage {
            filter: Filter::DeniedOrBlocked,
            ..RequestsPage::default()
        };
        assert_eq!(page.filter(&entries).len(), 2);
        page.filter = Filter::Signed;
        assert_eq!(page.filter(&entries).len(), 1);

        page.filter = Filter::All;
        page.search = "EInvoice".into();
        let found = page.filter(&entries);
        // The first by its site, the second by its document.
        assert_eq!(found.len(), 2, "{found:?}");
        assert_eq!(found[0].origin, "https://einvoice.example.vn");
        assert_eq!(found[1].origin, "https://bhxh.example.vn");

        page.filter = Filter::DeniedOrBlocked;
        assert_eq!(page.filter(&entries).len(), 1);
    }

    #[test]
    fn signed_filter_includes_silent_signatures() {
        let e = entry("https://a.vn", "x", Outcome::SignedSilently);
        let page = RequestsPage {
            filter: Filter::Signed,
            ..RequestsPage::default()
        };
        assert!(page.matches(&e));
    }

    #[test]
    fn csv_export_escapes() {
        let _l = crate::test_locale("vi");
        let e = entry("https://a.vn", "a,\"b\"", Outcome::Signed);
        let csv = to_csv(&[&e], UtcOffset::UTC);
        let mut lines = csv.split("\r\n");
        assert_eq!(lines.next(), Some("Time,Site,Document,Certificate,Result"));
        let row = lines.next().unwrap();
        assert!(row.contains(",\"a,\"\"b\"\"\","), "{row}");
        // English result names whatever the UI language.
        assert!(row.ends_with(",CONG TY A,Signed"), "{row}");
    }

    #[test]
    fn csv_defuses_formulas_from_sites() {
        let _l = crate::test_locale("en");
        let e = entry("https://a.vn", "=HYPERLINK(\"x\")", Outcome::Denied);
        let csv = to_csv(&[&e], UtcOffset::UTC);
        assert!(csv.contains(",\"'=HYPERLINK(\"\"x\"\")\","), "{csv}");
    }
}
