//! The 180 px side navigation: app name, the four pages, then Theme and the
//! version line at the bottom.

use egui::{
    Align, Align2, Color32, CornerRadius, Layout, Pos2, Rect, Response, RichText, Role, Sense,
    Shape, Stroke, TextWrapMode, Ui, WidgetInfo, WidgetText, pos2, vec2,
};
use rust_i18n::t;

use crate::app::Page;
use crate::fonts;
use crate::theme::{self, Palette, RADIUS};

#[derive(Clone, Copy, Debug, Default)]
pub struct NavCounts {
    pub tokens: usize,
    pub sites: usize,
    /// Sign requests waiting for an answer; shown as a red badge.
    pub waiting: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NavAction {
    ToggleTheme,
}

enum Trailing {
    None,
    Count(usize),
    Badge(usize),
}

pub fn show(ui: &mut Ui, page: &mut Page, counts: NavCounts) -> Option<NavAction> {
    let pal = theme::current(ui);
    ui.spacing_mut().item_spacing.y = 2.0;

    ui.horizontal(|ui| {
        ui.add_space(8.0);
        ui.label(
            RichText::new(t!("app.name"))
                .font(fonts::semibold(theme::BODY))
                .color(pal.strong),
        );
    });
    ui.add_space(12.0);

    let count = |n: usize| {
        if n > 0 {
            Trailing::Count(n)
        } else {
            Trailing::None
        }
    };
    let items = [
        (Page::Tokens, t!("nav.tokens"), count(counts.tokens)),
        (
            Page::Requests,
            t!("nav.requests"),
            if counts.waiting > 0 {
                Trailing::Badge(counts.waiting)
            } else {
                Trailing::None
            },
        ),
        (Page::Sites, t!("nav.sites"), count(counts.sites)),
        (Page::Settings, t!("nav.settings"), Trailing::None),
    ];
    for (target, label, trailing) in items {
        let waiting = matches!(trailing, Trailing::Badge(_));
        let mut r = nav_item(ui, &pal, &label, *page == target, trailing);
        if waiting {
            r = r.on_hover_text(if counts.waiting == 1 {
                t!("nav.waiting_one")
            } else {
                t!("nav.waiting_many", count = counts.waiting)
            });
        }
        if r.clicked() {
            *page = target;
        }
    }

    let mut action = None;
    ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
        version_line(ui, &pal);
        ui.add_space(2.0);
        if theme_button(ui, &pal).clicked() {
            action = Some(NavAction::ToggleTheme);
        }
    });
    action
}

/// One page entry: a row of at least 30 px with the label on the left and an
/// optional count or badge on the right. A long label wraps onto a second
/// line, except next to the badge, where it is truncated (as in the canvas);
/// either way it never runs under the count or badge.
fn nav_item(
    ui: &mut Ui,
    pal: &Palette,
    label: &str,
    selected: bool,
    trailing: Trailing,
) -> Response {
    let fg = if selected { pal.sel_text } else { pal.text };
    let width = ui.available_width();
    let painter = ui.painter().clone();

    let (trailing_galley, trailing_width) = match trailing {
        Trailing::None => (None, 0.0),
        Trailing::Count(n) => {
            let color = if selected { pal.sel_text } else { pal.weak };
            let g = painter.layout_no_wrap(n.to_string(), fonts::mono(11.5), color);
            let w = g.size().x;
            (Some(g), w)
        }
        Trailing::Badge(n) => {
            let g = painter.layout_no_wrap(n.to_string(), fonts::semibold(11.0), Color32::WHITE);
            let w = (g.size().x + 10.0).max(18.0);
            (Some(g), w)
        }
    };
    let gap = if trailing_galley.is_some() { 8.0 } else { 0.0 };
    let label_width = (width - 16.0 - trailing_width - gap).max(0.0);
    let wrap = if matches!(trailing, Trailing::Badge(_)) {
        TextWrapMode::Truncate
    } else {
        TextWrapMode::Wrap
    };
    let galley = WidgetText::from(RichText::new(label).color(fg)).into_galley(
        ui,
        Some(wrap),
        label_width,
        egui::TextStyle::Body,
    );

    let height = (galley.size().y + 10.0).max(30.0);
    let (rect, response) = ui.allocate_exact_size(vec2(width, height), Sense::click());
    response.widget_info(|| WidgetInfo::selected(Role::Button, ui.is_enabled(), selected, label));
    if !ui.is_rect_visible(rect) {
        return response;
    }

    if selected {
        painter.rect_filled(rect, RADIUS, pal.sel_bg);
    } else if response.hovered() {
        painter.rect_filled(rect, RADIUS, pal.widget);
    }
    if response.has_focus() {
        painter.rect_stroke(
            rect,
            RADIUS,
            Stroke::new(1.0, pal.sel_text),
            egui::StrokeKind::Inside,
        );
    }

    let inner = rect.shrink2(vec2(8.0, 0.0));
    if let Some(g) = trailing_galley {
        let size = g.size();
        if let Trailing::Badge(_) = trailing {
            let badge = Rect::from_min_size(
                pos2(inner.right() - trailing_width, rect.center().y - 9.0),
                vec2(trailing_width, 18.0),
            );
            painter.rect_filled(badge, CornerRadius::same(9), pal.accent);
            painter.galley(badge.center() - size / 2.0, g, Color32::WHITE);
        } else {
            painter.galley(
                pos2(inner.right() - size.x, rect.center().y - size.y / 2.0),
                g,
                fg,
            );
        }
    }
    let pos = pos2(inner.left(), rect.center().y - galley.size().y / 2.0);
    painter.galley(pos, galley, fg);
    response
}

/// The "Theme" row: a moon glyph and a weak label.
fn theme_button(ui: &mut Ui, pal: &Palette) -> Response {
    let label = t!("nav.theme");
    let (rect, response) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::click());
    response.widget_info(|| WidgetInfo::labeled(Role::Button, ui.is_enabled(), &label));
    let painter = ui.painter();
    if response.hovered() {
        painter.rect_filled(rect, RADIUS, pal.widget);
    }
    let fg = if response.hovered() {
        pal.text
    } else {
        pal.weak
    };
    let icon = Rect::from_center_size(
        pos2(rect.left() + 8.0 + 7.0, rect.center().y),
        vec2(14.0, 14.0),
    );
    paint_moon(painter, icon, fg);
    painter.text(
        pos2(icon.right() + 7.0, rect.center().y),
        Align2::LEFT_CENTER,
        label,
        egui::FontId::proportional(theme::NOTE),
        fg,
    );
    response
}

/// The moon from the canvas (a 24-unit crescent path), drawn as an outline.
fn paint_moon(painter: &egui::Painter, rect: Rect, color: Color32) {
    let s = rect.width() / 24.0;
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    let arc = |cx: f32, cy: f32, r: f32, from: f32, to: f32, out: &mut Vec<Pos2>| {
        let steps = 24;
        for i in 0..=steps {
            let a = (from + (to - from) * i as f32 / steps as f32).to_radians();
            out.push(at(cx + r * a.cos(), cy + r * a.sin()));
        }
    };
    let mut points = Vec::with_capacity(50);
    // Outer edge: radius 8 around (12.64, 11.36), the long way round.
    arc(12.64, 11.36, 8.0, 23.1, 246.9, &mut points);
    // Inner edge: the bite, radius 7.42 around (14.75, 9.25).
    arc(14.75, 9.25, 7.42, 225.0, 45.0, &mut points);
    painter.add(Shape::closed_line(points, Stroke::new(1.8 * s, color)));
}

/// "Version v0.1.0 · Update", centred. Three widgets so each can be found and
/// the link can carry its own tooltip.
fn version_line(ui: &mut Ui, pal: &Palette) {
    let font = egui::FontId::proportional(11.0);
    let version = RichText::new(t!("nav.version", version = ovnp_core::VERSION))
        .font(font.clone())
        .color(pal.weak);
    let dot = RichText::new("·").font(font.clone()).color(pal.weak);
    let update = RichText::new(t!("nav.update")).font(font).color(pal.link);

    let gap = 4.0;
    let measure = |t: &RichText| {
        WidgetText::from(t.clone())
            .into_galley(
                ui,
                Some(TextWrapMode::Extend),
                f32::INFINITY,
                egui::TextStyle::Body,
            )
            .size()
            .x
    };
    let total = measure(&version) + measure(&dot) + measure(&update) + 2.0 * gap;
    ui.allocate_ui_with_layout(
        vec2(ui.available_width(), 18.0),
        Layout::left_to_right(Align::Center),
        |ui| {
            ui.spacing_mut().item_spacing.x = gap;
            ui.add_space(((ui.available_width() - total) / 2.0).max(0.0));
            ui.label(version);
            ui.label(dot);
            ui.link(update).on_hover_text(t!("common.coming_later"));
        },
    );
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use egui::Role;
    use egui_kittest::{Harness, kittest::Queryable};
    use ovnp_store::{Language, Settings, Store};

    use crate::app::OvnpApp;

    #[test]
    fn nav_renders_four_items_and_version() {
        let _l = crate::test_locale("en");
        let dir = tempfile::tempdir().unwrap();
        let mut store = Store::open(dir.path()).unwrap();
        store
            .save_settings(Settings {
                language: Language::En,
                ..Settings::default()
            })
            .unwrap();
        let tokens = ovnp_pkcs11::spawn_worker(Vec::new(), Duration::from_secs(60));
        let (rt, _gateway) = crate::wiring::Runtime::detached(tokens, store.sites().clone());
        let mut harness = Harness::builder()
            .with_size([860.0, 560.0])
            .build_eframe(|cc| OvnpApp::new(&cc.egui_ctx, store, rt, None));
        harness.run();

        for label in ["Tokens", "Requests", "Allowed sites", "Settings"] {
            assert!(
                harness
                    .query_by_role_and_label(Role::Button, label)
                    .is_some(),
                "nav item {label:?} missing"
            );
        }
        assert!(harness.query_by_label("Version v0.1.0").is_some());
        assert!(
            harness
                .query_by_role_and_label(Role::Link, "Update")
                .is_some()
        );
    }
}
