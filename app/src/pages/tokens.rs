//! Tokens page (`Main.dc.html`): heading with the plugged-in count, the token
//! list, and the "token not listed?" hint. Task 8 adds the waiting-request
//! banner above the heading and one collapsible section per certificate.

use egui::{RichText, Ui};
use ovnp_core::TokenInfo;
use rust_i18n::t;

use super::{heading, note, rule, weak};
use crate::theme;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TokensAction {
    OpenSettings,
}

pub fn show(ui: &mut Ui, tokens: &[TokenInfo]) -> Option<TokensAction> {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        heading(ui, t!("tokens.title"));
        ui.label(weak(ui, t!("tokens.plugged_in", count = tokens.len())));
    });
    ui.add_space(8.0 - ui.spacing().item_spacing.y);

    // Task 8: one section per certificate, each closed off by this rule.
    rule(ui);

    ui.add_space(12.0 - ui.spacing().item_spacing.y);
    let mut action = None;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        ui.label(note(ui, format!("{} ", t!("tokens.not_listed"))));
        let link = RichText::new(t!("tokens.not_listed_link")).size(theme::NOTE);
        if ui.link(link).clicked() {
            action = Some(TokensAction::OpenSettings);
        }
        ui.label(note(ui, t!("tokens.not_listed_end")));
    });
    action
}
