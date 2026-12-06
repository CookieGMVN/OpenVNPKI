//! Colours and widget style, copied from the canvas.

use egui::{Color32, CornerRadius, Shadow, Stroke, Style, Theme, vec2};

#[derive(Clone, Copy, Debug)]
pub struct Palette {
    pub bg: Color32,
    pub bar: Color32,
    pub widget: Color32,
    pub input: Color32,
    pub stroke: Color32,
    pub stripe: Color32,
    pub text: Color32,
    pub weak: Color32,
    pub strong: Color32,
    pub accent: Color32,
    /// Background of the waiting-request banner (Task 8).
    #[allow(dead_code)]
    pub pending_bg: Color32,
    pub ok: Color32,
    pub warn: Color32,
    pub risk: Color32,
    pub link: Color32,
    pub sel_bg: Color32,
    pub sel_text: Color32,
}

/// Widget corner radius, from the canvas (`border-radius: 4px`).
pub const RADIUS: u8 = 4;
/// Body text size.
pub const BODY: f32 = 13.5;
/// Buttons, inputs and table cells (`font-size: 13px`).
pub const CONTROL: f32 = 13.0;
/// Secondary lines and notes (`font-size: 12.5px`).
pub const NOTE: f32 = 12.5;
/// Small text: status bar and trailing details.
pub const SMALL: f32 = 12.0;
/// Section headings inside a page (`h2`).
pub const SECTION: f32 = 15.0;
/// Page headings (`h1`, semibold).
pub const HEADING: f32 = 17.0;

const fn hex(rgb: u32) -> Color32 {
    Color32::from_rgb((rgb >> 16) as u8, (rgb >> 8) as u8, rgb as u8)
}

pub fn palette(dark: bool) -> Palette {
    if dark {
        Palette {
            bg: hex(0x1E1F22),
            bar: hex(0x18191B),
            widget: hex(0x2C2D31),
            input: hex(0x151618),
            stroke: hex(0x3A3B40),
            stripe: hex(0x25262A),
            text: hex(0xDCDDE0),
            weak: hex(0x9C9EA4),
            strong: hex(0xFFFFFF),
            accent: hex(0xC23B2F),
            pending_bg: hex(0x3A1E1B),
            ok: hex(0x6CCB8F),
            warn: hex(0xE5B05A),
            risk: hex(0xF07A6E),
            link: hex(0x8FB0F5),
            sel_bg: hex(0x24406E),
            sel_text: hex(0xE6EEFF),
        }
    } else {
        Palette {
            bg: hex(0xF7F6F3),
            bar: hex(0xEFEDE8),
            widget: hex(0xE9E7E1),
            input: hex(0xFFFFFF),
            stroke: hex(0xD8D5CD),
            stripe: hex(0xEFEDE8),
            text: hex(0x26272B),
            weak: hex(0x66686E),
            strong: hex(0x111214),
            accent: hex(0xB3261E),
            pending_bg: hex(0xFBEDEA),
            ok: hex(0x1E7A46),
            warn: hex(0x8F5A00),
            risk: hex(0xB3261E),
            link: hex(0x2450A8),
            sel_bg: hex(0xDCE6F7),
            sel_text: hex(0x1E3A8A),
        }
    }
}

/// The palette that matches the style `ui` is drawn with.
pub fn current(ui: &egui::Ui) -> Palette {
    palette(ui.visuals().dark_mode)
}

/// Installs the light (`dark == false`) or dark style into egui's matching
/// theme slot. Install both once; egui then switches between them when the
/// theme preference (or the OS theme, for `System`) changes.
pub fn apply_theme(ctx: &egui::Context, dark: bool) {
    let theme = if dark { Theme::Dark } else { Theme::Light };
    let mut style = (*ctx.style_of(theme)).clone();
    style_for(&mut style, &palette(dark), dark);
    ctx.set_style_of(theme, style);
}

fn style_for(style: &mut Style, p: &Palette, dark: bool) {
    use egui::{FontFamily, FontId, TextStyle};

    style.text_styles = [
        (TextStyle::Body, FontId::new(BODY, FontFamily::Proportional)),
        (
            TextStyle::Button,
            FontId::new(CONTROL, FontFamily::Proportional),
        ),
        (
            TextStyle::Small,
            FontId::new(SMALL, FontFamily::Proportional),
        ),
        (TextStyle::Heading, crate::fonts::semibold(HEADING)),
        (TextStyle::Monospace, crate::fonts::mono(NOTE)),
    ]
    .into();

    let s = &mut style.spacing;
    s.item_spacing = vec2(8.0, 6.0);
    s.button_padding = vec2(10.0, 4.0);
    s.interact_size = vec2(26.0, 26.0);
    s.icon_width = 14.0;
    s.icon_width_inner = 8.0;
    s.icon_spacing = 7.0;
    s.combo_height = 220.0;

    let radius = CornerRadius::same(RADIUS);
    let v = &mut style.visuals;
    v.dark_mode = dark;
    v.override_text_color = None;
    v.weak_text_color = Some(p.weak);
    v.hyperlink_color = p.link;
    v.faint_bg_color = p.stripe;
    v.extreme_bg_color = p.input;
    v.text_edit_bg_color = Some(p.input);
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.risk;
    v.panel_fill = p.bg;
    v.window_fill = p.bg;
    v.window_stroke = Stroke::new(1.0, p.stroke);
    v.window_corner_radius = CornerRadius::same(6);
    v.menu_corner_radius = radius;
    v.window_shadow = Shadow {
        offset: [0, 4],
        blur: 16,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 90 } else { 30 }),
    };
    v.popup_shadow = Shadow {
        offset: [0, 3],
        blur: 10,
        spread: 0,
        color: Color32::from_black_alpha(if dark { 80 } else { 24 }),
    };
    v.selection.bg_fill = p.sel_bg;
    v.selection.stroke = Stroke::new(1.0, p.sel_text);
    v.text_cursor.stroke = Stroke::new(1.5, p.strong);
    v.collapsing_header_frame = false;
    v.button_frame = true;
    v.indent_has_left_vline = false;
    v.grid.stripe_fill = Some(p.stripe);
    v.table.stripe_fill = Some(p.stripe);
    v.table.header_fill = Color32::TRANSPARENT;

    // A hover a touch darker than the resting widget; pressed darker still.
    let hover = mix(p.widget, p.stroke, 0.5);
    let w = &mut v.widgets;
    w.noninteractive.bg_fill = p.bg;
    w.noninteractive.weak_bg_fill = p.bg;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.stroke);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = radius;

    w.inactive.bg_fill = p.input;
    w.inactive.weak_bg_fill = p.widget;
    w.inactive.bg_stroke = Stroke::new(1.0, p.stroke);
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.corner_radius = radius;
    w.inactive.expansion = 0.0;

    w.hovered.bg_fill = p.input;
    w.hovered.weak_bg_fill = hover;
    w.hovered.bg_stroke = Stroke::new(1.0, mix(p.stroke, p.weak, 0.35));
    w.hovered.fg_stroke = Stroke::new(1.0, p.strong);
    w.hovered.corner_radius = radius;
    w.hovered.expansion = 0.0;

    w.active.bg_fill = p.input;
    w.active.weak_bg_fill = p.stroke;
    w.active.bg_stroke = Stroke::new(1.0, p.weak);
    w.active.fg_stroke = Stroke::new(1.0, p.strong);
    w.active.corner_radius = radius;
    w.active.expansion = 0.0;

    w.open.bg_fill = p.input;
    w.open.weak_bg_fill = hover;
    w.open.bg_stroke = Stroke::new(1.0, p.stroke);
    w.open.fg_stroke = Stroke::new(1.0, p.strong);
    w.open.corner_radius = radius;
    w.open.expansion = 0.0;
}

/// Linear blend from `a` (t = 0) to `b` (t = 1) in sRGB space.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let l = |x: u8, y: u8| (f32::from(x) + (f32::from(y) - f32::from(x)) * t).round() as u8;
    Color32::from_rgb(l(a.r(), b.r()), l(a.g(), b.g()), l(a.b(), b.b()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG 2.x relative luminance of an sRGB colour.
    fn luminance(c: Color32) -> f64 {
        let lin = |v: u8| {
            let s = f64::from(v) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * lin(c.r()) + 0.7152 * lin(c.g()) + 0.0722 * lin(c.b())
    }

    fn contrast(a: Color32, b: Color32) -> f64 {
        let (la, lb) = (luminance(a), luminance(b));
        let (hi, lo) = if la > lb { (la, lb) } else { (lb, la) };
        (hi + 0.05) / (lo + 0.05)
    }

    #[test]
    fn palette_text_contrast_meets_4_5() {
        for dark in [false, true] {
            let p = palette(dark);
            for (name, fg, bg) in [
                ("text/bg", p.text, p.bg),
                ("weak/bg", p.weak, p.bg),
                ("white/accent", Color32::WHITE, p.accent),
            ] {
                let r = contrast(fg, bg);
                assert!(r >= 4.5, "dark={dark} {name}: contrast {r:.2} < 4.5");
            }
        }
    }
}
