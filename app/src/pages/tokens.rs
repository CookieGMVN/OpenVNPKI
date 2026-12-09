//! Tokens page (`Main.dc.html`): the waiting-request banner, the heading
//! with the plugged-in count, one collapsible section per certificate, and
//! the "token not listed?" hint.

use egui::collapsing_header::CollapsingState;
use egui::text::{LayoutJob, TextWrapping};
use egui::{
    Align, Button, Color32, CornerRadius, FontId, Frame, Grid, Layout, Margin, Painter, Pos2, Rect,
    RichText, Role, Sense, Stroke, TextFormat, Ui, WidgetInfo, pos2, vec2,
};
use ovnp_core::{CertInfo, PinState, TokenInfo};
use rust_i18n::t;
use time::macros::format_description;
use time::{OffsetDateTime, UtcOffset};

use super::{heading, note, rule, weak};
use crate::approval::{PendingApproval, display_origin, pin_state_label, pin_state_text};
use crate::fonts;
use crate::theme::{self, Palette};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokensAction {
    OpenSettings,
    /// Open the waiting request's dialog again.
    Review,
    /// Deny the waiting request from the banner.
    Deny,
    /// Save this certificate's DER to a file.
    Export(Box<CertInfo>),
    /// Open the Change PIN dialog for this token.
    ChangePin {
        serial: String,
        holder: String,
        device: String,
        /// The new PIN's `(min, max)` length in characters.
        pin_len: (usize, usize),
    },
}

/// A certificate with this many days left or fewer gets a warning.
const EXPIRY_WARNING_DAYS: i64 = 30;

/// `dd/mm/yyyy` in the local time zone.
pub fn date(t: OffsetDateTime, local: UtcOffset) -> String {
    t.to_offset(local)
        .format(format_description!("[day]/[month]/[year]"))
        .unwrap_or_default()
}

/// `54010a7f` → `54 01 0A 7F`.
fn spaced_serial(hex: &str) -> String {
    hex.as_bytes()
        .chunks(2)
        .map(|c| String::from_utf8_lossy(c).to_uppercase())
        .collect::<Vec<_>>()
        .join(" ")
}

/// The warning for a certificate's header line, if it needs one.
fn warning(cert: &CertInfo, pin: PinState, now: OffsetDateTime) -> Option<String> {
    let days = cert.days_left(now);
    let mut parts = Vec::new();
    if days < 0 {
        parts.push(t!("tokens.expired").into_owned());
    } else if days <= EXPIRY_WARNING_DAYS {
        parts.push(t!("tokens.expires_in", count = days).into_owned());
    }
    if pin != PinState::Ok {
        parts.push(pin_state_text(pin));
    }
    (!parts.is_empty()).then(|| parts.join(" · "))
}

pub fn show(
    ui: &mut Ui,
    tokens: &[TokenInfo],
    pending: Option<&PendingApproval>,
    local: UtcOffset,
) -> Option<TokensAction> {
    let pal = theme::current(ui);
    let mut action = None;

    if let Some(p) = pending {
        action = banner(ui, p, &pal);
        ui.add_space(22.0 - ui.spacing().item_spacing.y);
    }

    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 10.0;
        heading(ui, t!("tokens.title"));
        ui.label(weak(ui, t!("tokens.plugged_in", count = tokens.len())));
    });
    ui.add_space(8.0 - ui.spacing().item_spacing.y);

    let now = OffsetDateTime::now_utc();
    let spacing = ui.spacing().item_spacing.y;
    ui.spacing_mut().item_spacing.y = 0.0;
    rule(ui);
    let mut first = true;
    for token in tokens {
        for cert in &token.certs {
            let warn = warning(cert, token.pin_state, now);
            let default_open = first && warn.is_none();
            first = false;
            if let Some(a) = cert_section(ui, token, cert, warn, default_open, local, &pal) {
                action = Some(a);
            }
            rule(ui);
        }
    }
    ui.spacing_mut().item_spacing.y = spacing;

    ui.add_space(12.0 - spacing);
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

/// "<site> wants to sign <document> · 12 s ago" with Deny and Review…, in
/// the accent border on the pending background.
fn banner(ui: &mut Ui, p: &PendingApproval, pal: &Palette) -> Option<TokensAction> {
    let mut action = None;
    let secs = p.arrived.elapsed().as_secs();
    ui.ctx()
        .request_repaint_after(std::time::Duration::from_secs(1));
    Frame::new()
        .fill(pal.pending_bg)
        .stroke(Stroke::new(1.0, pal.accent))
        .corner_radius(theme::RADIUS)
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let strong = TextFormat::simple(fonts::semibold(theme::BODY), pal.strong);
                let plain = TextFormat::simple(FontId::proportional(theme::BODY), pal.text);
                let weak = TextFormat::simple(FontId::proportional(theme::BODY), pal.weak);
                let mut job = LayoutJob::default();
                job.append(display_origin(&p.req.request.origin), 0.0, strong.clone());
                job.append(&format!(" {} ", t!("banner.wants_to_sign")), 0.0, plain);
                job.append(&p.req.request.document.name, 0.0, strong);
                job.append(
                    &format!(" · {}", t!("banner.seconds_ago", count = secs)),
                    0.0,
                    weak,
                );
                // Room for both buttons (and the 16 px gap before them), so
                // the text wraps instead of running under them.
                let pad = 2.0 * ui.spacing().button_padding.x;
                let text_width = |text: String, font: FontId| {
                    ui.painter().layout_no_wrap(text, font, pal.text).size().x
                };
                let buttons_width = text_width(
                    t!("banner.review").into_owned(),
                    fonts::semibold(theme::BODY),
                ) + text_width(
                    t!("banner.deny").into_owned(),
                    FontId::proportional(theme::BODY),
                ) + 2.0 * pad
                    + 6.0
                    + 16.0;
                let text_area = (ui.available_width() - buttons_width).max(120.0);
                ui.allocate_ui_with_layout(
                    vec2(text_area, 26.0),
                    Layout::left_to_right(Align::Center),
                    |ui| ui.add(egui::Label::new(job).wrap()),
                );
                let rest = vec2(ui.available_width(), 26.0);
                ui.allocate_ui_with_layout(rest, Layout::right_to_left(Align::Center), |ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let review = Button::new(
                        RichText::new(t!("banner.review"))
                            .font(fonts::semibold(theme::BODY))
                            .color(Color32::WHITE),
                    )
                    .fill(pal.accent)
                    .min_size(vec2(0.0, 26.0));
                    if ui.add(review).clicked() {
                        action = Some(TokensAction::Review);
                    }
                    let deny = Button::new(RichText::new(t!("banner.deny")).size(theme::BODY))
                        .min_size(vec2(0.0, 26.0));
                    if ui.add_enabled(p.submitted.is_none(), deny).clicked() {
                        action = Some(TokensAction::Deny);
                    }
                });
            });
        });
    action
}

/// One certificate: a clickable header line, then the field grid when open.
fn cert_section(
    ui: &mut Ui,
    token: &TokenInfo,
    cert: &CertInfo,
    warn: Option<String>,
    default_open: bool,
    local: UtcOffset,
    pal: &Palette,
) -> Option<TokensAction> {
    let id = ui.make_persistent_id(("cert", &cert.id.0));
    let mut state = CollapsingState::load_with_default_open(ui.ctx(), id, default_open);
    let open = state.is_open();
    let header = header_line(ui, cert, warn.as_deref(), open, local, pal);
    if header.clicked() {
        state.toggle(ui);
    }
    let mut action = None;
    state.show_body_unindented(ui, |ui| {
        Frame::new()
            .inner_margin(Margin {
                left: 20,
                right: 0,
                top: 0,
                bottom: 12,
            })
            .show(ui, |ui| {
                action = cert_grid(ui, token, cert, local, pal);
            });
    });
    action
}

fn header_line(
    ui: &mut Ui,
    cert: &CertInfo,
    warn: Option<&str>,
    open: bool,
    local: UtcOffset,
    pal: &Palette,
) -> egui::Response {
    let width = ui.available_width();
    let (rect, response) = ui.allocate_exact_size(vec2(width, 38.0), Sense::click());
    let label = format!("{} — {}", cert.subject_cn, cert.issuer_cn);
    response.widget_info(|| WidgetInfo::labeled(Role::DisclosureTriangle, true, &label));
    if !ui.is_rect_visible(rect) {
        return response;
    }
    let painter = ui.painter();
    // Content sits 9 px from the top and 7 px from the bottom when open.
    let cy = if open {
        rect.top() + 9.0 + 10.0
    } else {
        rect.center().y
    };
    paint_chevron(
        painter,
        Rect::from_center_size(pos2(rect.left() + 7.0, cy), vec2(14.0, 14.0)),
        open,
        pal.weak,
    );

    let (right_text, right_font, right_color) = match warn {
        Some(w) => (w.to_owned(), fonts::semibold(theme::SMALL), pal.warn),
        None => (
            t!("tokens.valid_until", date = date(cert.not_after, local)).into_owned(),
            FontId::proportional(theme::SMALL),
            pal.weak,
        ),
    };
    let right = painter.layout_no_wrap(right_text, right_font, right_color);
    let right_pos = pos2(rect.right() - right.size().x, cy - right.size().y / 2.0);

    let left_x = rect.left() + 20.0;
    let mut job = LayoutJob::default();
    job.append(
        &cert.subject_cn,
        0.0,
        TextFormat::simple(fonts::semibold(theme::BODY), pal.strong),
    );
    job.append(
        &format!(" — {}", cert.issuer_cn),
        0.0,
        TextFormat::simple(FontId::proportional(theme::BODY), pal.weak),
    );
    job.wrap = TextWrapping::truncate_at_width((right_pos.x - 16.0 - left_x).max(40.0));
    let left = painter.layout_job(job);
    let left_pos = pos2(left_x, cy - left.size().y / 2.0);
    painter.galley(left_pos, left, pal.text);
    painter.galley(right_pos, right, right_color);
    if response.has_focus() {
        painter.rect_stroke(
            rect,
            CornerRadius::same(theme::RADIUS),
            Stroke::new(1.0, pal.sel_text),
            egui::StrokeKind::Inside,
        );
    }
    response
}

/// The canvas chevron: down when open, right when closed (24-unit paths).
fn paint_chevron(painter: &Painter, rect: Rect, open: bool, color: Color32) {
    let s = rect.width() / 24.0;
    let at = |x: f32, y: f32| Pos2::new(rect.left() + x * s, rect.top() + y * s);
    let points = if open {
        vec![at(6.0, 9.0), at(12.0, 15.0), at(18.0, 9.0)]
    } else {
        vec![at(9.0, 6.0), at(15.0, 12.0), at(9.0, 18.0)]
    };
    painter.add(egui::Shape::line(points, Stroke::new(2.0 * s, color)));
}

fn cert_grid(
    ui: &mut Ui,
    token: &TokenInfo,
    cert: &CertInfo,
    local: UtcOffset,
    pal: &Palette,
) -> Option<TokensAction> {
    let mut action = None;
    let mono = |s: String| RichText::new(s).font(fonts::mono(theme::NOTE));
    // Rows as tight as the canvas (`gap: 3px 14px`), not button height.
    ui.spacing_mut().interact_size.y = 18.0;
    Grid::new(("cert-grid", &cert.id.0))
        .num_columns(2)
        .min_col_width(130.0)
        .spacing([14.0, 3.0])
        .show(ui, |ui| {
            let row = |ui: &mut Ui, label: String, value: RichText| {
                ui.label(RichText::new(label).color(pal.weak));
                ui.label(value);
                ui.end_row();
            };
            row(
                ui,
                t!("tokens.device").into_owned(),
                RichText::new(device_name(token)),
            );
            if let Some(mst) = &cert.tax_code {
                row(ui, t!("tokens.tax_code").into_owned(), mono(mst.clone()));
            } else if let Some(id) = &cert.personal_id {
                row(ui, t!("tokens.personal_id").into_owned(), mono(id.clone()));
            }
            row(
                ui,
                t!("tokens.issuer").into_owned(),
                RichText::new(&cert.issuer_cn),
            );
            row(
                ui,
                t!("tokens.serial").into_owned(),
                mono(spaced_serial(&cert.serial_hex)),
            );

            ui.label(RichText::new(t!("tokens.valid")).color(pal.weak));
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 4.0;
                ui.label(format!(
                    "{} – {}",
                    date(cert.not_before, local),
                    date(cert.not_after, local)
                ));
                let days = cert.days_left(OffsetDateTime::now_utc());
                let (left, color) = if days < 0 {
                    (t!("tokens.expired_note"), pal.risk)
                } else if days <= EXPIRY_WARNING_DAYS {
                    (t!("tokens.days_left", count = days), pal.warn)
                } else {
                    (t!("tokens.days_left", count = days), pal.weak)
                };
                ui.label(RichText::new(left).color(color));
            });
            ui.end_row();

            let (pin, pin_color) = pin_state_label(token.pin_state, pal);
            let pin_color = if token.pin_state == PinState::Ok {
                pal.text
            } else {
                pin_color
            };
            row(
                ui,
                t!("tokens.pin").into_owned(),
                RichText::new(pin).color(pin_color),
            );

            ui.label("");
            ui.vertical(|ui| {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 6.0;
                    let button = |text| Button::new(text).min_size(vec2(0.0, 26.0));
                    let unlocked = token.pin_state != PinState::Locked;
                    // A Castle token is write-protected, but OVNP's
                    // bundled driver can change its user PIN.
                    let supported = !token.write_protected || token.castle;
                    let why_not = if !supported {
                        t!("change_pin.unsupported")
                    } else {
                        t!("change_pin.locked_hint")
                    };
                    let change = ui
                        .add_enabled(unlocked && supported, button(t!("tokens.change_pin")))
                        .on_disabled_hover_text(why_not);
                    if change.clicked() {
                        action = Some(TokensAction::ChangePin {
                            serial: token.serial.clone(),
                            holder: cert.subject_cn.clone(),
                            device: device_name(token),
                            pin_len: super::change_pin::pin_len(token),
                        });
                    }
                    if ui.add(button(t!("tokens.export_cert"))).clicked() {
                        action = Some(TokensAction::Export(Box::new(cert.clone())));
                    }
                });
            });
            ui.end_row();
        });
    action
}

/// The token's model, with its label when it has one.
fn device_name(token: &TokenInfo) -> String {
    if token.label.is_empty() {
        token.model.clone()
    } else {
        format!("{} ({})", token.model, token.label)
    }
}

/// The suggested file name for exporting `cert`: its common name with
/// anything unusual in a file name replaced.
pub fn certificate_file_name(cert: &CertInfo) -> String {
    let name: String = cert
        .subject_cn
        .chars()
        .map(|c| {
            if c.is_alphanumeric() || c == ' ' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("{}.cer", name.trim())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serial_is_spaced_uppercase_pairs() {
        assert_eq!(spaced_serial("54010a7f3c"), "54 01 0A 7F 3C");
    }

    fn token(pin_state: PinState) -> TokenInfo {
        TokenInfo {
            slot_id: 0,
            label: "OVNP PIN".into(),
            manufacturer: "SoftHSM project".into(),
            model: "SoftHSM v2".into(),
            serial: "S1".into(),
            module: "/x/libsofthsm2.so".into(),
            pin_state,
            certs: vec![crate::approval::tests::cert()],
            write_protected: false,
            castle: false,
        }
    }

    type Shown = (Vec<TokenInfo>, Option<TokensAction>);

    fn harness(t: TokenInfo) -> egui_kittest::Harness<'static, Shown> {
        let mut h = egui_kittest::Harness::builder()
            .with_size([700.0, 500.0])
            .build_ui_state(
                {
                    let mut fonts_ready = false;
                    move |ui, s: &mut Shown| {
                        if !fonts_ready {
                            // Fonts take effect from the next frame.
                            crate::fonts::install_fonts(ui.ctx());
                            theme::apply_theme(ui.ctx(), false);
                            fonts_ready = true;
                            return;
                        }
                        if let Some(a) = show(ui, &s.0, None, UtcOffset::UTC) {
                            s.1 = Some(a);
                        }
                    }
                },
                (vec![t], None),
            );
        h.run_steps(3);
        h
    }

    #[test]
    fn change_pin_opens_for_the_token() {
        use egui_kittest::kittest::Queryable;
        let _l = crate::test_locale("en");
        let mut h = harness(token(PinState::Ok));
        h.get_by_role_and_label(Role::Button, &t!("tokens.change_pin"))
            .click();
        h.run_steps(2);
        assert_eq!(
            h.state().1,
            Some(TokensAction::ChangePin {
                serial: "S1".into(),
                holder: "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
                device: "SoftHSM v2 (OVNP PIN)".into(),
                pin_len: (4, 64),
            })
        );
    }

    #[test]
    fn change_pin_is_off_while_the_pin_is_locked() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let _l = crate::test_locale("en");
        let mut h = harness(token(PinState::Locked));
        // A warning keeps the section closed: open it.
        h.get_by_role(Role::DisclosureTriangle).click();
        h.run_steps(3);
        let label = t!("tokens.change_pin");
        let b = h.get_by_role_and_label(Role::Button, &label);
        assert!(b.accesskit_node().is_disabled());
        b.click();
        h.run_steps(2);
        assert_eq!(h.state().1, None);
    }

    /// A Castle token from the bundled OpenSC is write-protected, but its
    /// driver can change the user PIN.
    #[test]
    fn change_pin_is_on_for_a_castle_token() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let _l = crate::test_locale("en");
        let mut h = harness(TokenInfo {
            write_protected: true,
            castle: true,
            ..token(PinState::Ok)
        });
        let label = t!("tokens.change_pin");
        let b = h.get_by_role_and_label(Role::Button, &label);
        assert!(!b.accesskit_node().is_disabled());
        b.click();
        h.run_steps(2);
        assert!(matches!(
            h.state().1,
            Some(TokensAction::ChangePin { pin_len, .. })
                if pin_len == ovnp_pkcs11::CASTLE_PIN_LEN
        ));
    }

    #[test]
    fn change_pin_is_off_on_a_write_protected_token() {
        use egui_kittest::kittest::{NodeT, Queryable};
        let _l = crate::test_locale("en");
        let mut h = harness(TokenInfo {
            write_protected: true,
            ..token(PinState::Ok)
        });
        let label = t!("tokens.change_pin");
        let b = h.get_by_role_and_label(Role::Button, &label);
        assert!(b.accesskit_node().is_disabled());
        b.click();
        h.run_steps(2);
        assert_eq!(h.state().1, None);
    }

    #[test]
    fn a_disabled_change_pin_says_why() {
        use egui_kittest::kittest::Queryable;
        let _l = crate::test_locale("en");
        let mut h = harness(TokenInfo {
            write_protected: true,
            ..token(PinState::Ok)
        });
        h.get_by_role_and_label(Role::Button, &t!("tokens.change_pin"))
            .hover();
        h.run_steps(30);
        assert!(h.query_by_label(&t!("change_pin.unsupported")).is_some());
        assert!(h.query_by_label(&t!("change_pin.locked_hint")).is_none());
    }

    #[test]
    fn warnings_from_expiry_and_pin_flags() {
        let _l = crate::test_locale("en");
        let c = crate::approval::tests::cert();
        let now = c.not_after - time::Duration::days(21) - time::Duration::hours(1);
        assert_eq!(
            warning(&c, PinState::CountLow, now).as_deref(),
            Some("expires in 21 days · Few PIN tries left")
        );
        let early = c.not_after - time::Duration::days(200);
        assert_eq!(warning(&c, PinState::Ok, early), None);
    }
}
