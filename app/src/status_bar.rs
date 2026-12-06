//! The 28 px status bar along the bottom of the window: gateway state on the
//! left, today's signature count on the right.

use std::net::SocketAddr;

use egui::{Align, Layout, RichText, Sense, Ui, vec2};
use rust_i18n::t;

use crate::{fonts, theme};

/// `gateway` is the address the gateway listens on, or `None` while it is not
/// running. Task 8 passes the live values.
pub fn show(ui: &mut Ui, gateway: Option<SocketAddr>, signed_today: Option<usize>) {
    let pal = theme::current(ui);
    let small = |s: String| RichText::new(s).size(theme::SMALL).color(pal.weak);
    ui.horizontal_centered(|ui| {
        ui.spacing_mut().item_spacing.x = 6.0;
        let (dot, _) = ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
        let color = if gateway.is_some() { pal.ok } else { pal.weak };
        ui.painter().circle_filled(dot.center(), 3.5, color);
        match gateway {
            Some(addr) => {
                ui.label(small(t!("status.listening").into_owned()));
                ui.label(
                    RichText::new(addr.to_string())
                        .font(fonts::mono(11.5))
                        .color(pal.weak),
                );
            }
            None => {
                ui.label(small(t!("status.not_running").into_owned()));
            }
        }
        if let Some(n) = signed_today {
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                ui.label(small(t!("status.signed_today", count = n).into_owned()));
            });
        }
    });
}
