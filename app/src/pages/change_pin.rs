//! The Change PIN dialog: current PIN, new PIN twice, checked before
//! anything reaches the token. The app runs the change on a thread and
//! hands the result back with [`ChangePin::finish`].

use std::sync::Arc;
use std::sync::mpsc::Receiver;

use egui::{Align, Key, Layout, RichText, TextEdit, Ui};
use ovnp_core::{OvnpError, PinState, TokenInfo};
use rust_i18n::t;
use zeroize::Zeroizing;

use super::{note, weak};
use crate::approval::{CONTENT_WIDTH, DIALOG_WIDTH, fix_width, pin_state_label, title_strip};
use crate::fonts;
use crate::theme::{self, Palette};

/// Changes a token's user PIN: `(serial, current, new)`. The token worker
/// in the app, a stand-in in tests.
pub type PinChanger = Arc<dyn Fn(&str, &str, &str) -> Result<(), OvnpError> + Send + Sync>;

/// The shortest new PIN OVNP sends. Tokens sold in Vietnam take 4 or more.
pub const PIN_MIN_CHARS: usize = 4;
/// The longest new PIN, as in the sign dialog.
pub const PIN_MAX_CHARS: usize = 64;
/// The new-PIN lengths, in characters, for a token OVNP knows nothing
/// special about.
pub const DEFAULT_PIN_LEN: (usize, usize) = (PIN_MIN_CHARS, PIN_MAX_CHARS);

/// The new-PIN lengths `token` takes, as `(min, max)` characters. A Castle
/// token takes 8 to 16: the CA's software wants 8 or more, and its driver
/// handles 16 at most.
pub fn pin_len(token: &TokenInfo) -> (usize, usize) {
    if token.castle {
        ovnp_pkcs11::CASTLE_PIN_LEN
    } else {
        DEFAULT_PIN_LEN
    }
}

/// Bytes reserved up front so a typed PIN never moves (leaving a copy).
const PIN_CAPACITY: usize = PIN_MAX_CHARS * 4;

fn empty_pin() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(PIN_CAPACITY))
}

/// The dialog's state while it is open.
pub struct ChangePin {
    pub serial: String,
    /// The certificate holder the user clicked Change PIN under.
    pub holder: String,
    /// The token's model and label.
    pub device: String,
    pub current: Zeroizing<String>,
    pub new: Zeroizing<String>,
    pub again: Zeroizing<String>,
    /// The new PIN's `(min, max)` length in characters, from [`pin_len`].
    pub pin_len: (usize, usize),
    pub error: Option<String>,
    /// The worker's answer, while a change is running.
    pub waiting: Option<Receiver<Result<(), OvnpError>>>,
    /// The PIN was changed; only OK is left.
    pub done: bool,
    /// The token may or may not hold the new PIN; only OK is left, so the
    /// old PIN is never sent again by mistake.
    pub unclear: bool,
}

pub enum ChangePinResult {
    /// The fields passed the checks: run the change.
    Submit,
    Cancel,
    /// OK after a successful change.
    Close,
}

impl ChangePin {
    pub fn new(serial: String, holder: String, device: String) -> ChangePin {
        ChangePin {
            serial,
            holder,
            device,
            current: empty_pin(),
            new: empty_pin(),
            again: empty_pin(),
            pin_len: DEFAULT_PIN_LEN,
            error: None,
            waiting: None,
            done: false,
            unclear: false,
        }
    }

    pub fn busy(&self) -> bool {
        self.waiting.is_some()
    }

    /// Takes the worker's answer.
    pub fn finish(&mut self, result: Result<(), OvnpError>) {
        self.waiting = None;
        match result {
            Ok(()) => {
                self.current.clear();
                self.new.clear();
                self.again.clear();
                self.error = None;
                self.done = true;
            }
            Err(e) => {
                if matches!(e, OvnpError::PinChangeUnclear(_)) {
                    self.current.clear();
                    self.new.clear();
                    self.again.clear();
                    self.unclear = true;
                } else if e == OvnpError::PinIncorrect {
                    // A wrong current PIN is retyped; the new one stays.
                    self.current.clear();
                }
                self.error = Some(error_text(&e));
            }
        }
    }
}

/// The widget id of field `i` (current, new, again) for token `serial`.
pub fn field_id(serial: &str, i: usize) -> egui::Id {
    egui::Id::unique(("ovnp-change-pin", serial, i))
}

/// Drops egui's text-edit state (cursor, undo history, which holds copies
/// of what was typed) for the three fields.
pub fn forget_fields(ctx: &egui::Context, serial: &str) {
    ctx.data_mut(|d| {
        for i in 0..3 {
            d.remove::<egui::text_edit::TextEditState>(field_id(serial, i));
        }
    });
}

/// The checks made before anything is sent, with the message to show.
/// `pin_len` is the new PIN's `(min, max)` length in characters.
pub fn check(
    current: &str,
    new: &str,
    again: &str,
    (min, max): (usize, usize),
) -> Result<(), String> {
    if current.is_empty() || new.is_empty() || again.is_empty() {
        return Err(t!("change_pin.fill_all").into_owned());
    }
    if new != again {
        return Err(t!("change_pin.mismatch").into_owned());
    }
    if new == current {
        return Err(t!("change_pin.same").into_owned());
    }
    if !new.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(t!("change_pin.ascii").into_owned());
    }
    if !(min..=max).contains(&new.chars().count()) {
        return Err(t!("change_pin.length", min = min, max = max).into_owned());
    }
    Ok(())
}

/// The message for a change the token refused or that failed.
pub fn error_text(e: &OvnpError) -> String {
    match e {
        OvnpError::PinIncorrect => t!("change_pin.wrong"),
        OvnpError::PinLocked => t!("change_pin.locked"),
        OvnpError::PinNotAccepted => t!("change_pin.not_accepted"),
        OvnpError::TokenRemoved | OvnpError::NoSuchCert => t!("change_pin.removed"),
        OvnpError::Unsupported(_) => t!("change_pin.unsupported"),
        OvnpError::PinChangeUnclear(answer) => t!("change_pin.unclear", error = answer),
        OvnpError::Pkcs11(_) | OvnpError::TimestampFailed => {
            t!("change_pin.failed", error = e.to_string())
        }
    }
    .into_owned()
}

/// The dialog body, laid out like Add site: title strip, the token, the
/// three fields, then Cancel and Change. `pin` is the token's PIN state as
/// of this frame.
pub fn change_pin_modal(
    ui: &mut Ui,
    state: &mut ChangePin,
    pin: PinState,
    pal: &Palette,
) -> Option<ChangePinResult> {
    let mut result = None;
    let busy = state.busy();
    let locked = pin == PinState::Locked;
    fix_width(ui, DIALOG_WIDTH);
    ui.spacing_mut().item_spacing.y = 0.0;
    title_strip(ui, &t!("change_pin.title"), pal);
    let mut enter = false;
    egui::Frame::new()
        .inner_margin(egui::Margin::symmetric(16, 14))
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            ui.spacing_mut().item_spacing.y = 6.0;
            egui::Grid::new("change-pin-token")
                .num_columns(2)
                .min_col_width(110.0)
                .spacing([12.0, 4.0])
                .show(ui, |ui| {
                    ui.label(weak(ui, t!("change_pin.holder")));
                    ui.label(&state.holder);
                    ui.end_row();
                    ui.label(weak(ui, t!("change_pin.device")));
                    ui.label(&state.device);
                    ui.end_row();
                    if pin != PinState::Ok && !state.done && !state.unclear {
                        let (text, color) = pin_state_label(pin, pal);
                        ui.label(weak(ui, t!("tokens.pin")));
                        ui.label(RichText::new(text).color(color));
                        ui.end_row();
                    }
                });
            ui.add_space(6.0);
            if state.done {
                ui.label(RichText::new(t!("change_pin.done")).color(pal.text));
                return;
            }
            if state.unclear {
                // Set by `finish`, with the details in it.
                let text = state.error.clone().unwrap_or_default();
                ui.add(egui::Label::new(RichText::new(text).color(pal.warn)).wrap());
                return;
            }
            ui.add(egui::Label::new(note(ui, t!("change_pin.explain"))).wrap());
            ui.add_space(4.0);
            let enabled = !busy && !locked;
            egui::Grid::new("change-pin-fields")
                .num_columns(2)
                .min_col_width(110.0)
                .spacing([12.0, 6.0])
                .show(ui, |ui| {
                    let fields = [
                        (t!("change_pin.current"), &mut state.current),
                        (t!("change_pin.new"), &mut state.new),
                        (t!("change_pin.again"), &mut state.again),
                    ];
                    for (i, (label, value)) in fields.into_iter().enumerate() {
                        let label = ui.label(weak(ui, label));
                        let edit = ui
                            .add_enabled(
                                enabled,
                                TextEdit::singleline(&mut **value)
                                    .id(field_id(&state.serial, i))
                                    .password(true)
                                    .char_limit(PIN_MAX_CHARS)
                                    .font(fonts::mono(theme::NOTE))
                                    .desired_width(160.0),
                            )
                            .labelled_by(label.id);
                        if edit.changed() {
                            state.error = None;
                        }
                        // As in the sign dialog: with few tries left a stray
                        // Enter could lock the token, so only a click submits.
                        if pin == PinState::Ok
                            && edit.lost_focus()
                            && ui.input(|i| i.key_pressed(Key::Enter))
                        {
                            enter = true;
                        }
                        ui.end_row();
                    }
                });
            // A wrong PIN that used the last try locked the token.
            let message = if locked {
                Some(t!("change_pin.locked").into_owned())
            } else {
                state.error.clone()
            };
            if let Some(err) = message {
                ui.add(
                    egui::Label::new(RichText::new(err).size(theme::NOTE).color(pal.risk)).wrap(),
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
                if state.done || state.unclear {
                    if ui.add(button(t!("change_pin.ok"))).clicked() {
                        result = Some(ChangePinResult::Close);
                    }
                    return;
                }
                let label = if busy {
                    t!("change_pin.changing")
                } else {
                    t!("change_pin.change")
                };
                let change = ui.add_enabled(!busy && !locked, button(label)).clicked();
                if ui.add_enabled(!busy, button(t!("common.cancel"))).clicked() {
                    result = Some(ChangePinResult::Cancel);
                }
                if change || enter {
                    match check(&state.current, &state.new, &state.again, state.pin_len) {
                        Ok(()) => result = Some(ChangePinResult::Submit),
                        Err(e) => state.error = Some(e),
                    }
                }
            });
        });
    result
}

#[cfg(test)]
mod tests {
    use egui::accesskit::Role;
    use egui_kittest::Harness;
    use egui_kittest::kittest::{NodeT, Queryable};
    use rust_i18n::t;

    use super::*;
    use crate::theme;

    fn dialog() -> ChangePin {
        ChangePin::new(
            "S1".into(),
            "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
            "SoftHSM (OVNP PIN)".into(),
        )
    }

    #[test]
    fn checks_before_sending() {
        let _l = crate::test_locale("en");
        assert_eq!(check("1234", "5678", "5678", DEFAULT_PIN_LEN), Ok(()));
        assert_eq!(
            check("", "5678", "5678", DEFAULT_PIN_LEN),
            Err(t!("change_pin.fill_all").into_owned())
        );
        assert_eq!(
            check("1234", "5678", "", DEFAULT_PIN_LEN),
            Err(t!("change_pin.fill_all").into_owned())
        );
        assert_eq!(
            check("1234", "5678", "5679", DEFAULT_PIN_LEN),
            Err(t!("change_pin.mismatch").into_owned())
        );
        assert_eq!(
            check("1234", "1234", "1234", DEFAULT_PIN_LEN),
            Err(t!("change_pin.same").into_owned())
        );
        assert_eq!(
            check("1234", "567", "567", DEFAULT_PIN_LEN),
            Err(t!("change_pin.length", min = 4, max = 64).into_owned())
        );
        let long = "7".repeat(PIN_MAX_CHARS + 1);
        assert_eq!(
            check("1234", &long, &long, DEFAULT_PIN_LEN),
            Err(t!("change_pin.length", min = 4, max = 64).into_owned())
        );
        // The same accented letter can be different bytes on another
        // machine or keyboard: only printable ASCII, and no spaces.
        assert_eq!(
            check("1234", "ăâđê", "ăâđê", DEFAULT_PIN_LEN),
            Err(t!("change_pin.ascii").into_owned())
        );
        assert_eq!(
            check("1234", "12 34", "12 34", DEFAULT_PIN_LEN),
            Err(t!("change_pin.ascii").into_owned())
        );
        assert_eq!(check("1234", "Ab#9-x", "Ab#9-x", DEFAULT_PIN_LEN), Ok(()));
    }

    /// A Castle token takes 8 to 16 characters, and the message says so.
    #[test]
    fn checks_the_tokens_own_pin_lengths() {
        let _l = crate::test_locale("en");
        let castle = (8, 16);
        let length = t!("change_pin.length", min = 8, max = 16).into_owned();
        assert!(length.contains("8 to 16"), "{length}");
        assert_eq!(
            check("1234", "1234567", "1234567", castle),
            Err(length.clone())
        );
        assert_eq!(check("1234", "12345678", "12345678", castle), Ok(()));
        let sixteen = "7".repeat(16);
        assert_eq!(check("1234", &sixteen, &sixteen, castle), Ok(()));
        let long = "7".repeat(17);
        assert_eq!(check("1234", &long, &long, castle), Err(length));
    }

    #[test]
    fn a_castle_dialog_refuses_a_short_new_pin() {
        let _l = crate::test_locale("en");
        let mut d = ChangePin {
            pin_len: (8, 16),
            ..dialog()
        };
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("5678");
        let mut h = harness(d, PinState::Ok);
        click(&mut h, &t!("change_pin.change"));
        assert!(h.state().2.is_none(), "nothing is sent");
        let length = t!("change_pin.length", min = 8, max = 16);
        assert!(h.query_by_label(&length).is_some());
    }

    #[test]
    fn says_why_the_change_failed() {
        let _l = crate::test_locale("en");
        assert_eq!(error_text(&OvnpError::PinIncorrect), t!("change_pin.wrong"));
        assert_eq!(error_text(&OvnpError::PinLocked), t!("change_pin.locked"));
        assert_eq!(
            error_text(&OvnpError::PinNotAccepted),
            t!("change_pin.not_accepted")
        );
        assert_eq!(
            error_text(&OvnpError::TokenRemoved),
            t!("change_pin.removed")
        );
        assert_eq!(
            error_text(&OvnpError::Unsupported("C_SetPIN".into())),
            t!("change_pin.unsupported")
        );
        let other = error_text(&OvnpError::Pkcs11("CKR_DEVICE_ERROR".into()));
        assert!(other.contains("CKR_DEVICE_ERROR"), "{other}");
    }

    /// The details (the driver's answer, or a timeout) are the only clue
    /// to why a change went wrong.
    #[test]
    fn an_unclear_change_shows_the_drivers_answer() {
        for lang in ["en", "vi"] {
            let _l = crate::test_locale(lang);
            let text = error_text(&OvnpError::PinChangeUnclear("GeneralError".into()));
            assert!(text.contains("GeneralError"), "{lang}: {text}");
            assert!(!text.contains("%{"), "{lang}: {text}");
        }
    }

    #[test]
    fn a_wrong_current_pin_clears_only_that_field() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.current.push_str("0000");
        d.new.push_str("5678");
        d.again.push_str("5678");
        d.finish(Err(OvnpError::PinIncorrect));
        assert_eq!(d.current.as_str(), "");
        assert_eq!(d.new.as_str(), "5678");
        assert_eq!(d.again.as_str(), "5678");
        assert_eq!(d.error.as_deref(), Some(&*t!("change_pin.wrong")));
        assert!(!d.done);
    }

    #[test]
    fn a_refused_new_pin_keeps_the_current_one() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("5678");
        d.finish(Err(OvnpError::PinNotAccepted));
        assert_eq!(d.current.as_str(), "1234");
        assert_eq!(d.error.as_deref(), Some(&*t!("change_pin.not_accepted")));
    }

    #[test]
    fn an_unclear_outcome_offers_only_close() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("5678");
        d.finish(Err(OvnpError::PinChangeUnclear("timeout".into())));
        assert!(d.current.is_empty() && d.new.is_empty() && d.again.is_empty());
        let mut h = harness(d, PinState::Ok);
        let shown = error_text(&OvnpError::PinChangeUnclear("timeout".into()));
        assert!(h.query_by_label(&shown).is_some());
        assert_eq!(h.query_all_by_role(Role::PasswordInput).count(), 0);
        assert!(
            h.query_by_role_and_label(Role::Button, &t!("change_pin.change"))
                .is_none(),
            "it cannot be sent again"
        );
        click(&mut h, &t!("change_pin.ok"));
        assert!(matches!(h.state().2, Some(ChangePinResult::Close)));
    }

    #[test]
    fn a_wrong_pin_that_locked_the_token_says_locked() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.finish(Err(OvnpError::PinIncorrect));
        let h = harness(d, PinState::Locked);
        assert!(h.query_by_label(&t!("change_pin.locked")).is_some());
        assert!(h.query_by_label(&t!("change_pin.wrong")).is_none());
    }

    #[test]
    fn success_clears_every_field() {
        let mut d = dialog();
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("5678");
        d.finish(Ok(()));
        assert!(d.done);
        assert!(d.current.is_empty() && d.new.is_empty() && d.again.is_empty());
        assert_eq!(d.error, None);
    }

    type Shown = (ChangePin, PinState, Option<ChangePinResult>);

    fn harness(d: ChangePin, pin: PinState) -> Harness<'static, Shown> {
        let mut h = Harness::builder().with_size([480.0, 460.0]).build_ui_state(
            {
                let mut fonts_ready = false;
                move |ui, s: &mut Shown| {
                    if !fonts_ready {
                        crate::fonts::install_fonts(ui.ctx());
                        theme::apply_theme(ui.ctx(), false);
                        fonts_ready = true;
                        return;
                    }
                    let pal = theme::palette(false);
                    if let Some(r) = change_pin_modal(ui, &mut s.0, s.1, &pal) {
                        s.2 = Some(r);
                    }
                }
            },
            (d, pin, None),
        );
        h.run_steps(3);
        h
    }

    fn click(h: &mut Harness<'static, Shown>, label: &str) {
        h.get_by_role_and_label(Role::Button, label).click();
        h.run_steps(2);
    }

    #[test]
    fn shows_the_token_and_three_pin_fields() {
        let _l = crate::test_locale("en");
        let h = harness(dialog(), PinState::Ok);
        assert!(h.query_by_label("CÔNG TY TNHH GIẢI PHÁP ABC").is_some());
        assert!(h.query_by_label("SoftHSM (OVNP PIN)").is_some());
        assert_eq!(h.query_all_by_role(Role::PasswordInput).count(), 3);
        // A healthy PIN needs no state line.
        assert!(h.query_by_label(&t!("pin.ok")).is_none());
    }

    #[test]
    fn change_checks_the_fields_first() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("8765");
        let mut h = harness(d, PinState::Ok);
        click(&mut h, &t!("change_pin.change"));
        assert!(h.state().2.is_none(), "nothing is sent");
        assert!(h.query_by_label(&t!("change_pin.mismatch")).is_some());

        h.state_mut().0.again = Zeroizing::new("5678".into());
        h.run_steps(2);
        click(&mut h, &t!("change_pin.change"));
        assert!(matches!(h.state().2, Some(ChangePinResult::Submit)));
    }

    #[test]
    fn enter_submits_only_while_the_pin_is_ok() {
        let _l = crate::test_locale("en");
        for (pin, submits) in [(PinState::Ok, true), (PinState::FinalTry, false)] {
            let mut d = dialog();
            d.current.push_str("1234");
            d.new.push_str("5678");
            d.again.push_str("5678");
            let mut h = harness(d, pin);
            h.query_all_by_role(Role::PasswordInput)
                .last()
                .unwrap()
                .focus();
            h.run_steps(1);
            h.key_press(egui::Key::Enter);
            h.run_steps(2);
            assert_eq!(
                matches!(h.state().2, Some(ChangePinResult::Submit)),
                submits,
                "{pin:?}"
            );
        }
    }

    #[test]
    fn shows_a_pin_state_that_needs_care() {
        let _l = crate::test_locale("en");
        let h = harness(dialog(), PinState::FinalTry);
        assert!(h.query_by_label(&t!("pin.final_try")).is_some());
    }

    #[test]
    fn a_locked_pin_cannot_be_changed() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.current.push_str("1234");
        d.new.push_str("5678");
        d.again.push_str("5678");
        let mut h = harness(d, PinState::Locked);
        assert!(h.query_by_label(&t!("pin.locked")).is_some());
        click(&mut h, &t!("change_pin.change"));
        assert!(h.state().2.is_none());
        for field in h.query_all_by_role(Role::PasswordInput) {
            assert!(field.accesskit_node().is_disabled());
        }
    }

    #[test]
    fn while_changing_nothing_can_be_pressed() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        let (_tx, rx) = std::sync::mpsc::channel();
        d.waiting = Some(rx);
        let mut h = harness(d, PinState::Ok);
        let label = t!("change_pin.changing");
        let changing = h.get_by_role_and_label(Role::Button, &label);
        assert!(changing.accesskit_node().is_disabled());
        click(&mut h, &t!("common.cancel"));
        assert!(h.state().2.is_none(), "Cancel waits for the token");
    }

    #[test]
    fn after_success_only_ok_is_left() {
        let _l = crate::test_locale("en");
        let mut d = dialog();
        d.finish(Ok(()));
        let mut h = harness(d, PinState::Ok);
        assert!(h.query_by_label(&t!("change_pin.done")).is_some());
        assert_eq!(h.query_all_by_role(Role::PasswordInput).count(), 0);
        click(&mut h, &t!("change_pin.ok"));
        assert!(matches!(h.state().2, Some(ChangePinResult::Close)));
    }

    #[test]
    fn cancel_closes() {
        let _l = crate::test_locale("en");
        let mut h = harness(dialog(), PinState::Ok);
        click(&mut h, &t!("common.cancel"));
        assert!(matches!(h.state().2, Some(ChangePinResult::Cancel)));
    }
}
