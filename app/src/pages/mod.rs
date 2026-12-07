//! The four pages behind the side navigation, plus the few text and rule
//! helpers they share so headings and dividers match the canvas everywhere.

pub mod change_pin;
pub mod requests;
pub mod settings;
pub mod sites;
pub mod tokens;

use egui::{RichText, Sense, Stroke, Ui, vec2};

use crate::{fonts, theme};

/// Page heading (`h1`): 17 px semibold in the strong colour.
pub fn heading(ui: &mut Ui, text: impl Into<String>) {
    let pal = theme::current(ui);
    ui.label(
        RichText::new(text)
            .font(fonts::semibold(theme::HEADING))
            .color(pal.strong),
    );
}

/// Section heading (`h2`): 15 px semibold, 6 px above the content.
pub fn section(ui: &mut Ui, text: impl Into<String>) {
    let pal = theme::current(ui);
    ui.label(
        RichText::new(text)
            .font(fonts::semibold(theme::SECTION))
            .color(pal.strong),
    );
}

/// Weak (secondary) text at body size.
pub fn weak(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text).color(theme::current(ui).weak)
}

/// A secondary note: 12.5 px, weak.
pub fn note(ui: &Ui, text: impl Into<String>) -> RichText {
    RichText::new(text)
        .size(theme::NOTE)
        .color(theme::current(ui).weak)
}

/// Height of a table header row.
pub const HEADER_HEIGHT: f32 = 28.0;

/// Table column header text: 13 px semibold, strong.
pub fn column_header(ui: &mut Ui, text: impl Into<String>) {
    let pal = theme::current(ui);
    ui.label(
        RichText::new(text)
            .font(fonts::semibold(theme::CONTROL))
            .color(pal.strong),
    );
}

/// The rule under a table header. Call with the cursor top from just before
/// the table: cells clip their own painting, so the line is drawn from here.
pub fn header_rule(ui: &mut Ui, table_top: f32) {
    let pal = theme::current(ui);
    let y = table_top + HEADER_HEIGHT;
    ui.painter()
        .hline(ui.max_rect().x_range(), y, Stroke::new(1.0, pal.stroke));
}

/// A page title row: heading, weak subtitle, then buttons on the right.
/// When the row is too narrow (long Vietnamese labels), the buttons move to a
/// line of their own, as `flex-wrap` does in the canvas. Disabled buttons are
/// features of a later version and say so on hover. Returns the index of the
/// clicked button.
pub fn title_row(
    ui: &mut Ui,
    title: &str,
    subtitle: &str,
    buttons: &[(String, bool)],
) -> Option<usize> {
    let pal = theme::current(ui);
    let (gap, button_gap) = (10.0, 6.0);
    let width = |text: &str, font: egui::FontId| {
        ui.painter()
            .layout_no_wrap(text.to_owned(), font, pal.text)
            .size()
            .x
    };
    let title_width = width(title, fonts::semibold(theme::HEADING))
        + gap
        + width(subtitle, egui::FontId::proportional(theme::BODY));
    let pad = ui.spacing().button_padding.x;
    let buttons_width: f32 = buttons
        .iter()
        .map(|(t, _)| width(t, egui::FontId::proportional(theme::CONTROL)) + 2.0 * pad + button_gap)
        .sum();
    let fits = title_width + 2.0 * gap + buttons_width <= ui.available_width();

    let add_buttons = |ui: &mut Ui, right_to_left: bool| {
        ui.spacing_mut().item_spacing.x = button_gap;
        let mut clicked = None;
        let order: Vec<usize> = if right_to_left {
            (0..buttons.len()).rev().collect()
        } else {
            (0..buttons.len()).collect()
        };
        for i in order {
            let (text, enabled) = &buttons[i];
            let r = ui.add_enabled(*enabled, egui::Button::new(text.as_str()));
            if r.on_disabled_hover_text(rust_i18n::t!("common.coming_later"))
                .clicked()
            {
                clicked = Some(i);
            }
        }
        clicked
    };

    let mut clicked = None;
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        heading(ui, title);
        ui.label(weak(ui, subtitle));
        if fits {
            clicked = ui
                .with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    add_buttons(ui, true)
                })
                .inner;
        }
    });
    if !fits {
        ui.add_space(6.0 - ui.spacing().item_spacing.y);
        clicked = ui.horizontal(|ui| add_buttons(ui, false)).inner;
    }
    clicked
}

/// A full-width 1 px divider with the canvas spacing between sections
/// (18 px above, 14 px below).
pub fn divider(ui: &mut Ui) {
    let spacing = ui.spacing().item_spacing.y;
    ui.add_space(18.0 - spacing);
    rule(ui);
    ui.add_space(14.0 - spacing);
}

/// A full-width 1 px line in the stroke colour.
pub fn rule(ui: &mut Ui) {
    let pal = theme::current(ui);
    let (rect, _) = ui.allocate_exact_size(vec2(ui.available_width(), 1.0), Sense::hover());
    ui.painter().hline(
        rect.x_range(),
        rect.center().y,
        Stroke::new(1.0, pal.stroke),
    );
}
