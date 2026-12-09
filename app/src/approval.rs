//! The approval dialog (`SignRequest.dc.html`), the Connect prompt, and the
//! queue that shows them one at a time in arrival order.
//!
//! PIN hygiene: the PIN lives only in [`PendingApproval::pin`], a
//! `Zeroizing<String>` with room reserved up front so typing never
//! reallocates (and leaves copies behind). Sign moves that buffer into the
//! [`ApprovalDecision`]; Deny, cancel and wrong-PIN resets drop it, which
//! zeroes it. [`forget_pin_widget`] then clears egui's own text-edit state
//! (cursor and undo history) for the field.

use std::collections::VecDeque;
use std::fmt;
use std::time::{Duration, Instant};

use egui::{
    Align, Button, Color32, Frame, Grid, Id, Key, Layout, Margin, RichText, ScrollArea, TextEdit,
    Ui, text::LayoutJob, vec2,
};
use ovnp_core::{
    CertId, DetailLabel, DetailRow, DetailWarning, DocumentDetails, DocumentKind, LogEntry,
    Outcome, PinState,
};
use ovnp_gateway::{ApprovalDecision, ApprovalRequest, ConnectRequest};
use ovnp_store::RememberPin;
use rust_i18n::t;
use tokio::sync::oneshot;
use zeroize::Zeroizing;

use crate::fonts;
use crate::pages::rule;
use crate::theme::{self, Palette};

/// The most characters the PIN field accepts. Token PINs are far shorter.
const PIN_MAX_CHARS: usize = 64;
/// Bytes reserved up front: enough for the longest PIN in UTF-8, so the
/// buffer never moves (leaving a copy behind) while it is typed.
const PIN_CAPACITY: usize = PIN_MAX_CHARS * 4;

/// How long a submitted request may wait for its result before the dialog
/// gives up on it. Longer than the token worker's own 60 s reply timeout.
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(90);

/// How long keyboard input to a prompt is discarded after the window is
/// raised or a new prompt reaches the front: keystrokes meant for another
/// app must not land in the PIN field (or press Enter on it).
pub const INPUT_GUARD: Duration = Duration::from_millis(750);

/// Silent grants are off in M1. Every silent signature must raise a system
/// notification (protocol §9.3.3, `notify::notify_silent`), and on macOS
/// nobody has yet confirmed that it is actually delivered (an unsigned
/// binary may be refused without an error). The checkbox shows "coming in a
/// later version"; the gateway's silent path and revocation stay in place.
///
/// For that check only, a debug build started with
/// `OVNP_TEST_SILENT_GRANTS=1` turns them on. Release builds never do.
// TODO(M2): re-enable after a human verifies macOS notification delivery.
fn silent_grants_enabled() -> bool {
    use std::sync::OnceLock;
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        silent_grants_from(
            cfg!(debug_assertions),
            std::env::var("OVNP_TEST_SILENT_GRANTS").ok().as_deref(),
        )
    })
}

fn silent_grants_from(debug_build: bool, env: Option<&str>) -> bool {
    debug_build && env == Some("1")
}

fn empty_pin() -> Zeroizing<String> {
    Zeroizing::new(String::with_capacity(PIN_CAPACITY))
}

/// A sign request waiting for the user, plus what they have entered so far.
pub struct PendingApproval {
    pub req: ApprovalRequest,
    pub pin: Zeroizing<String>,
    /// The certificate shown in the read-only "Sign with" box: the one
    /// the site asked for. `ApprovalDecision` has no certificate field.
    pub cert_choice: CertId,
    /// "Remember the PIN for this token": asked per token, off until the
    /// user ticks it. Only offered when Settings allows remembering.
    pub remember: bool,
    /// How long Settings lets a PIN be remembered (`Never`: not at all).
    pub remember_mode: RememberPin,
    /// "Don't ask again for this site for 10 minutes".
    pub silent: bool,
    /// The site is set to "Ask every time" (Allowed sites): no silent grant.
    pub site_asks_every_time: bool,
    /// The user chose "Use a different PIN" although one is remembered.
    pub use_other_pin: bool,
    /// The gateway's error code from the previous try (`"pin_incorrect"`).
    pub error: Option<String>,
    pub arrived: Instant,
    /// Set when Sign was pressed: the dialog waits for the gateway's result.
    pub submitted: Option<Instant>,
    /// Put the cursor in the PIN field once this time has passed. Only set
    /// when the prompt reached the front of a focused, visible window.
    pub autofocus_at: Option<Instant>,
    /// The PDF written for "Open in Preview", kept until the dialog closes.
    #[cfg(target_os = "macos")]
    pub preview: Option<crate::preview::PreviewFile>,
    /// Preview could not be opened or the file not written.
    #[cfg(target_os = "macos")]
    pub preview_failed: bool,
}

/// Never prints the PIN, not even its length.
impl fmt::Debug for PendingApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PendingApproval")
            .field("req", &self.req)
            .field("pin", &"<redacted>")
            .field("cert_choice", &self.cert_choice)
            .field("remember", &self.remember)
            .field("remember_mode", &self.remember_mode)
            .field("silent", &self.silent)
            .field("site_asks_every_time", &self.site_asks_every_time)
            .field("use_other_pin", &self.use_other_pin)
            .field("error", &self.error)
            .field("submitted", &self.submitted.is_some())
            .finish()
    }
}

impl PendingApproval {
    pub fn new(req: ApprovalRequest, remember_mode: RememberPin) -> Self {
        PendingApproval {
            cert_choice: req.request.cert_id.clone(),
            error: req.previous_error.clone(),
            req,
            pin: empty_pin(),
            remember: false,
            remember_mode,
            silent: false,
            site_asks_every_time: false,
            use_other_pin: false,
            arrived: Instant::now(),
            submitted: None,
            autofocus_at: None,
            #[cfg(target_os = "macos")]
            preview: None,
            #[cfg(target_os = "macos")]
            preview_failed: false,
        }
    }

    pub fn id(&self) -> u64 {
        self.req.id
    }

    /// The gateway asks again under the same id (after a wrong PIN): keep
    /// the dialog and the user's choices, take the new reply channel and PIN
    /// state, and start the PIN over.
    fn update(&mut self, req: ApprovalRequest) {
        self.error = req.previous_error.clone();
        self.req = req;
        self.pin = empty_pin();
        self.submitted = None;
    }

    /// Takes the reply sender, leaving a closed one in its place.
    fn take_reply(&mut self) -> oneshot::Sender<ApprovalDecision> {
        let (closed, _) = oneshot::channel();
        std::mem::replace(&mut self.req.reply, closed)
    }

    /// Sign with the PIN the gateway remembers, rather than a typed one.
    fn uses_remembered(&self) -> bool {
        self.req.pin_remembered && !self.use_other_pin
    }

    /// "Don't ask again for 10 minutes" needs this token's PIN kept: either
    /// already remembered, or ticked to be remembered now.
    fn silent_possible(&self) -> bool {
        silent_grants_enabled()
            && self.remember_mode != RememberPin::Never
            && (self.remember || self.uses_remembered())
            && !self.site_asks_every_time
    }

    fn can_sign(&self) -> bool {
        self.submitted.is_none()
            && (self.uses_remembered() || !self.pin.is_empty())
            && self.req.pin_state != PinState::Locked
    }
}

pub enum Prompt {
    Approval(Box<PendingApproval>),
    Connect(ConnectRequest),
}

/// What became of a request that left the queue without the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Gone {
    /// The site withdrew its sign request (closed the connection).
    Withdrawn { origin: String },
    /// A submitted request ended with an outcome worth telling the user.
    Failed(Outcome),
}

/// Approvals and Connect prompts in arrival order. Only the front one is
/// shown. Every prompt is answered or found cancelled; none is dropped.
#[derive(Default)]
pub struct Prompts {
    items: VecDeque<Prompt>,
    /// The user put the front approval aside (Escape or a click outside);
    /// the Tokens banner brings it back. Only honoured while the front item
    /// is an unsubmitted approval; cleared when a prompt arrives or the
    /// front item changes. See [`Prompts::is_set_aside`].
    set_aside: bool,
    /// Approval ids whose PIN field must be cleared from egui memory.
    widget_resets: Vec<u64>,
    /// The front item when [`Prompts::front_changed`] last looked.
    last_front: Option<FrontKey>,
}

/// Identifies the front prompt, to notice when another one takes its place.
#[derive(Clone, Debug, PartialEq, Eq)]
enum FrontKey {
    Approval(u64),
    Connect(String),
}

impl Prompts {
    /// Adds a sign request, or updates the open one with the same id.
    /// Returns true if it is new (the window should come forward).
    pub fn push_approval(&mut self, req: ApprovalRequest, remember_mode: RememberPin) -> bool {
        let existing = self.items.iter_mut().find_map(|p| match p {
            Prompt::Approval(a) if a.id() == req.id => Some(a),
            _ => None,
        });
        if let Some(a) = existing {
            a.update(req);
            self.widget_resets.push(a.id());
            return false;
        }
        self.items
            .push_back(Prompt::Approval(Box::new(PendingApproval::new(
                req,
                remember_mode,
            ))));
        self.set_aside = false;
        true
    }

    pub fn push_connect(&mut self, req: ConnectRequest) {
        self.items.push_back(Prompt::Connect(req));
        self.set_aside = false;
    }

    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Sign requests waiting for an answer (the nav badge).
    pub fn waiting_signs(&self) -> usize {
        self.items
            .iter()
            .filter(|p| matches!(p, Prompt::Approval(_)))
            .count()
    }

    pub fn front(&self) -> Option<&Prompt> {
        self.items.front()
    }

    pub fn front_mut(&mut self) -> Option<&mut Prompt> {
        self.items.front_mut()
    }

    /// The oldest waiting sign request, for the Tokens banner.
    pub fn first_approval(&self) -> Option<&PendingApproval> {
        self.items.iter().find_map(|p| match p {
            Prompt::Approval(a) => Some(&**a),
            Prompt::Connect(_) => None,
        })
    }

    pub fn take_widget_resets(&mut self) -> Vec<u64> {
        std::mem::take(&mut self.widget_resets)
    }

    /// Whether the front prompt is hidden because the user set it aside.
    pub fn is_set_aside(&self) -> bool {
        self.set_aside
            && matches!(self.items.front(), Some(Prompt::Approval(a)) if a.submitted.is_none())
    }

    /// Puts the front approval aside (not a denial). The typed PIN is
    /// dropped; the user enters it again after Review….
    pub fn set_aside_front(&mut self) {
        let Some(Prompt::Approval(a)) = self.items.front_mut() else {
            return;
        };
        if a.submitted.is_some() {
            return;
        }
        a.pin = empty_pin();
        let id = a.id();
        self.widget_resets.push(id);
        self.set_aside = true;
    }

    /// Shows the set-aside approval again (the banner's Review…).
    pub fn review(&mut self) {
        self.set_aside = false;
    }

    fn front_key(&self) -> Option<FrontKey> {
        self.items.front().map(|p| match p {
            Prompt::Approval(a) => FrontKey::Approval(a.id()),
            Prompt::Connect(c) => FrontKey::Connect(c.origin.clone()),
        })
    }

    /// True once each time a different prompt has come to the front.
    pub fn front_changed(&mut self) -> bool {
        let key = self.front_key();
        if key == self.last_front {
            return false;
        }
        self.last_front = key;
        self.set_aside = false;
        self.last_front.is_some()
    }

    /// Starts the input guard for the front prompt: its PIN field gets the
    /// cursor only after the guard, and only if the window had focus.
    pub fn arm_guard(&mut self, now: Instant, window_focused: bool) {
        if let Some(Prompt::Approval(a)) = self.items.front_mut() {
            a.autofocus_at = window_focused.then_some(now + INPUT_GUARD);
        }
    }

    fn remove_at(&mut self, i: usize) -> Option<Prompt> {
        let p = self.items.remove(i)?;
        if i == 0 {
            self.set_aside = false;
        }
        if let Prompt::Approval(a) = &p {
            self.widget_resets.push(a.id());
        }
        Some(p)
    }

    /// Sends the user's decision for the front approval. An approved request
    /// stays open (controls disabled) until the gateway reports back; a
    /// denied one leaves the queue, and its PIN buffer is dropped.
    pub fn decide_front(&mut self, decision: ApprovalDecision) {
        let Some(Prompt::Approval(a)) = self.items.front_mut() else {
            return;
        };
        let approve = matches!(decision, ApprovalDecision::Approve { .. });
        let sent = a.take_reply().send(decision).is_ok();
        if approve && sent {
            a.submitted = Some(Instant::now());
            // The field is empty now; drop its undo history of the PIN.
            self.widget_resets.push(a.id());
        } else {
            // Denied, or the gateway already gave up (the decision and the
            // PIN inside it were dropped by the failed send).
            self.remove_at(0);
        }
    }

    /// Denies the oldest waiting sign request (the banner's Deny button).
    pub fn deny_first(&mut self) {
        let Some(i) = self
            .items
            .iter()
            .position(|p| matches!(p, Prompt::Approval(a) if a.submitted.is_none()))
        else {
            return;
        };
        if let Some(Prompt::Approval(mut a)) = self.remove_at(i) {
            let _ = a.take_reply().send(ApprovalDecision::Deny);
        }
    }

    /// Answers the front Connect prompt. Returns its origin.
    pub fn answer_connect(&mut self, allow: bool) -> Option<String> {
        if !matches!(self.items.front(), Some(Prompt::Connect(_))) {
            return None;
        }
        let Some(Prompt::Connect(c)) = self.remove_at(0) else {
            return None;
        };
        let _ = c.reply.send(allow);
        Some(c.origin)
    }

    /// Removes prompts nobody is waiting for any more: sign requests whose
    /// site went away, Connect prompts whose request was dropped, and
    /// submitted requests that never got a result.
    pub fn tick(&mut self, now: Instant) -> Vec<Gone> {
        let mut gone = Vec::new();
        let mut i = 0;
        while i < self.items.len() {
            let drop_it = match &self.items[i] {
                Prompt::Approval(a) => match a.submitted {
                    None if a.req.reply.is_closed() => {
                        gone.push(Gone::Withdrawn {
                            origin: a.req.request.origin.clone(),
                        });
                        true
                    }
                    None => false,
                    Some(at) => now.duration_since(at) > SUBMIT_TIMEOUT,
                },
                Prompt::Connect(c) => c.reply.is_closed(),
            };
            if drop_it {
                self.remove_at(i);
            } else {
                i += 1;
            }
        }
        gone
    }

    /// A request-log entry arrived. A final outcome for the submitted
    /// request closes its dialog. Signs are serialized by the gateway, so the
    /// entry is matched by origin, document and certificate.
    pub fn on_logged(&mut self, e: &LogEntry) -> Option<Gone> {
        if e.outcome == Outcome::WrongPin {
            return None; // the gateway asks again under the same id
        }
        let i = self.items.iter().position(|p| match p {
            Prompt::Approval(a) => {
                a.submitted.is_some()
                    && a.req.request.origin == e.origin
                    && e.document.as_deref() == Some(a.req.request.document.name.as_str())
                    && e.cert_label.as_deref() == Some(a.req.cert.subject_cn.as_str())
            }
            Prompt::Connect(_) => false,
        })?;
        self.remove_at(i);
        match &e.outcome {
            Outcome::Signed | Outcome::SignedSilently | Outcome::Denied => None,
            Outcome::Cancelled => Some(Gone::Withdrawn {
                origin: e.origin.clone(),
            }),
            other => Some(Gone::Failed(other.clone())),
        }
    }
}

/// The widget id of the PIN field for request `id`.
pub fn pin_widget_id(id: u64) -> Id {
    Id::unique(("ovnp-pin", id))
}

/// Drops egui's text-edit state (cursor, undo history) for a PIN field.
pub fn forget_pin_widget(ctx: &egui::Context, id: u64) {
    ctx.data_mut(|d| d.remove::<egui::text_edit::TextEditState>(pin_widget_id(id)));
}

/// `https://a.vn` shows as `a.vn`; any other scheme stays visible, so a
/// plain-http origin never looks like a secure one.
pub fn display_origin(origin: &str) -> &str {
    origin.strip_prefix("https://").unwrap_or(origin)
}

/// First and last four bytes in hex, in pairs: `3f9a 81c0 … 0be4 c21e`.
pub fn digest_preview(d: &[u8]) -> String {
    let pairs = |b: &[u8]| -> String {
        b.chunks(2)
            .map(|c| c.iter().map(|x| format!("{x:02x}")).collect::<String>())
            .collect::<Vec<_>>()
            .join(" ")
    };
    if d.len() <= 8 {
        return pairs(d);
    }
    format!("{} … {}", pairs(&d[..4]), pairs(&d[d.len() - 4..]))
}

/// The PIN state line for the dialog and the Tokens page, with its colour.
/// From token flags only: no counts are invented.
pub fn pin_state_label(state: PinState, pal: &Palette) -> (String, Color32) {
    let color = match state {
        PinState::Ok => pal.weak,
        PinState::CountLow | PinState::FinalTry => pal.warn,
        PinState::Locked => pal.risk,
    };
    (pin_state_text(state), color)
}

pub fn pin_state_text(state: PinState) -> String {
    match state {
        PinState::Ok => t!("pin.ok"),
        PinState::CountLow => t!("pin.count_low"),
        PinState::FinalTry => t!("pin.final_try"),
        PinState::Locked => t!("pin.locked"),
    }
    .into_owned()
}

/// The frame both prompts are drawn in: the window colour, a 1 px border
/// and the canvas's 6 px corners. Sections set their own padding.
pub fn modal_frame(pal: &Palette) -> Frame {
    Frame::new()
        .fill(pal.bg)
        .stroke(egui::Stroke::new(1.0, pal.stroke))
        .corner_radius(6)
        .inner_margin(Margin::ZERO)
}

/// The dialog's width, from the canvas (`SignRequest.dc.html`: 440 px).
pub(crate) const DIALOG_WIDTH: f32 = 440.0;
/// The width inside the 16 px side padding of the body and footer.
pub(crate) const CONTENT_WIDTH: f32 = DIALOG_WIDTH - 32.0;
const LABEL_COLUMN: f32 = 96.0;
const COLUMN_GAP: f32 = 12.0;
/// The width of the value column next to the labels.
const VALUE_WIDTH: f32 = CONTENT_WIDTH - LABEL_COLUMN - COLUMN_GAP;

/// Pins `ui` to exactly `width`. `Ui::set_width` only sets a minimum, so
/// long text would otherwise widen the dialog.
pub(crate) fn fix_width(ui: &mut Ui, width: f32) {
    ui.set_min_width(width);
    ui.set_max_width(width);
}

/// Shortens an origin until it fits `max_width` by cutting the start of the
/// host ("…ample.vn"). The end of a host names the site, so it must stay
/// visible: a site could otherwise push its real domain out of view with a
/// long prefix. A scheme ("http://") is kept in front of the "…".
fn elide_start(ui: &Ui, text: &str, font: &egui::FontId, max_width: f32) -> String {
    let width = |s: String| {
        ui.ctx()
            .fonts_mut(|f| f.layout_no_wrap(s, font.clone(), Color32::WHITE).size().x)
    };
    if width(text.to_owned()) <= max_width {
        return text.to_owned();
    }
    let (scheme, host) = match text.find("://") {
        Some(i) => text.split_at(i + 3),
        None => ("", text),
    };
    let chars: Vec<char> = host.chars().collect();
    let with_dots = |from: usize| format!("{scheme}…{}", chars[from..].iter().collect::<String>());
    // The smallest start index whose "…" + tail fits.
    let (mut lo, mut hi) = (1, chars.len());
    while lo < hi {
        let mid = (lo + hi) / 2;
        if width(with_dots(mid)) <= max_width {
            hi = mid;
        } else {
            lo = mid + 1;
        }
    }
    with_dots(lo)
}

/// The dialog's title strip: 8 × 14 padding and a rule under it.
pub(crate) fn title_strip(ui: &mut Ui, title: &str, pal: &Palette) {
    Frame::new()
        .inner_margin(Margin::symmetric(14, 8))
        .show(ui, |ui| {
            fix_width(ui, DIALOG_WIDTH - 28.0);
            ui.label(
                RichText::new(title)
                    .font(fonts::semibold(theme::BODY))
                    .color(pal.strong),
            );
        });
    ui.add_space(-ui.spacing().item_spacing.y);
    rule(ui);
}

/// "<origin> <rest>" with the origin in semibold. An origin too long for
/// one line loses its start, not its end (see [`elide_start`]); the full
/// origin shows on hover.
fn origin_line(ui: &mut Ui, origin: &str, rest: &str, pal: &Palette) {
    let font = fonts::semibold(theme::BODY);
    let full = display_origin(origin);
    let shown = elide_start(ui, full, &font, ui.available_width());
    let elided = shown != full;
    let mut job = LayoutJob::default();
    job.append(&shown, 0.0, egui::TextFormat::simple(font, pal.strong));
    job.append(
        &format!(" {rest}"),
        0.0,
        egui::TextFormat::simple(egui::FontId::proportional(theme::BODY), pal.text),
    );
    job.wrap.max_width = ui.available_width();
    let r = ui.label(job);
    if elided {
        r.on_hover_text(full);
    }
}

/// "This site does not use HTTPS." under the origin of a non-https site,
/// in both prompts. The origin line may shorten the host, so the scheme is
/// also said in words.
fn not_https_note(ui: &mut Ui, origin: &str, pal: &Palette) {
    if !origin.starts_with("https://") {
        ui.label(
            RichText::new(t!("connect.not_https"))
                .size(theme::NOTE)
                .color(pal.warn),
        );
    }
}

/// Lines of a long site-supplied value shown before it scrolls.
const VALUE_LINES: f32 = 4.0;
/// Room for the scroll bar next to a value that scrolls.
const SCROLL_GUTTER: f32 = 10.0;
/// The modal's height outside its scrolling body: title strip, footer and
/// some room above and below the dialog.
const OUTSIDE_BODY: f32 = 150.0;

/// A label and its value, top-aligned, in the label and value columns.
fn doc_row(ui: &mut Ui, label: String, pal: &Palette, value: impl FnOnce(&mut Ui)) {
    ui.horizontal_top(|ui| {
        ui.spacing_mut().item_spacing.x = COLUMN_GAP;
        let line = vec2(LABEL_COLUMN, ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(line, Layout::left_to_right(Align::Min), |ui| {
            fix_width(ui, LABEL_COLUMN);
            // A long label wraps inside its column and never pushes the
            // value over.
            ui.add(egui::Label::new(RichText::new(label).color(pal.weak)).wrap());
        });
        let line = vec2(VALUE_WIDTH, ui.spacing().interact_size.y);
        ui.allocate_ui_with_layout(line, Layout::top_down(Align::Min), |ui| {
            fix_width(ui, VALUE_WIDTH);
            value(ui);
        });
    });
}

/// Text the site wrote (document name, summary): always shown in full,
/// wrapped. Past [`VALUE_LINES`] lines it scrolls, with a scroll bar that
/// stays visible; it is never cut short, so nothing that decides consent
/// hides behind a tooltip.
fn site_text(ui: &mut Ui, id_salt: Id, text: &str) {
    let font = egui::FontId::proportional(theme::BODY);
    let color = ui.visuals().text_color();
    let galley = ui.ctx().fonts_mut(|f| {
        f.layout(
            text.to_owned(),
            font.clone(),
            color,
            VALUE_WIDTH - SCROLL_GUTTER,
        )
    });
    let rows = galley.rows.len();
    if rows as f32 <= VALUE_LINES {
        ui.add(egui::Label::new(RichText::new(text).font(font)).wrap());
        return;
    }
    // Exactly VALUE_LINES whole lines, so no line shows half cut.
    let height = galley.size().y / rows as f32 * VALUE_LINES;
    ui.scope(|ui| {
        // A solid bar, 10 px ([`SCROLL_GUTTER`]), shown even when the
        // pointer is elsewhere: it is what tells the user there is more.
        ui.spacing_mut().scroll = egui::style::ScrollStyle {
            // Drawn in the text colour: the widget colour is near white
            // on the light theme and the handle would not show.
            foreground_color: true,
            dormant_background_opacity: 0.1,
            dormant_handle_opacity: 0.4,
            ..egui::style::ScrollStyle::solid()
        };
        ScrollArea::vertical()
            .id_salt(id_salt)
            // The row leaves no height to fill, so the minimum decides.
            .min_scrolled_height(height)
            .max_height(height)
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(text).font(font)).wrap());
            });
    });
}

fn detail_label(label: DetailLabel) -> String {
    match label {
        DetailLabel::Document => t!("sign.document"),
        DetailLabel::Buyer => t!("sign.buyer"),
        DetailLabel::Amount => t!("sign.amount"),
        DetailLabel::FileName => t!("sign.file_name"),
        DetailLabel::Title => t!("sign.pdf_title"),
        DetailLabel::Pages => t!("sign.pages"),
        DetailLabel::Appearance => t!("sign.appearance"),
        DetailLabel::Timestamp | DetailLabel::TimestampDefault => t!("sign.timestamp"),
        DetailLabel::Sha256 => t!("sign.sha256"),
    }
    .into_owned()
}

/// What a row shows. The gateway sends PDF values without wording (so it
/// needs no locale); this words them. A value that is not in the expected
/// shape is shown as it came.
fn detail_value(row: &DetailRow, d: &DocumentDetails) -> String {
    let raw = || row.value.clone();
    match row.label {
        DetailLabel::Pages => match row.value.split_once('|') {
            Some((n, version)) if n.parse::<u32>().is_ok() => {
                let size = format_size(d.size_bytes);
                if n == "1" {
                    t!("sign.pages_value_one", size = size, version = version).into_owned()
                } else {
                    t!("sign.pages_value", n = n, size = size, version = version).into_owned()
                }
            }
            _ => raw(),
        },
        DetailLabel::Appearance => match row.value.split_once('|') {
            Some((page, key)) if page.parse::<u32>().is_ok() => match region_name(key) {
                Some(region) => format!("{}, {region}", t!("sign.page_n", n = page)),
                None => raw(),
            },
            _ => raw(),
        },
        DetailLabel::Timestamp if row.value.is_empty() => t!("sign.timestamp_none").into_owned(),
        DetailLabel::TimestampDefault => {
            format!("{} {}", row.value, t!("sign.timestamp_default"))
        }
        DetailLabel::Sha256 => short_hash(&row.value),
        _ => raw(),
    }
}

/// "9F2C…41AB": the first and last four characters.
fn short_hash(hex: &str) -> String {
    let chars: Vec<char> = hex.chars().collect();
    if chars.len() <= 8 {
        return hex.to_owned();
    }
    let head: String = chars[..4].iter().collect();
    let tail: String = chars[chars.len() - 4..].iter().collect();
    format!("{head}…{tail}")
}

fn region_name(key: &str) -> Option<String> {
    Some(
        match key {
            "top-left" => t!("sign.region.top-left"),
            "top" => t!("sign.region.top"),
            "top-right" => t!("sign.region.top-right"),
            "left" => t!("sign.region.left"),
            "center" => t!("sign.region.center"),
            "right" => t!("sign.region.right"),
            "bottom-left" => t!("sign.region.bottom-left"),
            "bottom" => t!("sign.region.bottom"),
            "bottom-right" => t!("sign.region.bottom-right"),
            _ => return None,
        }
        .into_owned(),
    )
}

/// "4.1 KB" (with a decimal comma in Vietnamese).
fn format_size(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else {
        let kb = format!("{:.1} KB", bytes as f64 / 1024.0);
        if rust_i18n::locale().starts_with("vi") {
            kb.replace('.', ",")
        } else {
            kb
        }
    }
}

/// "XML invoice, 4.1 KB", "PDF document, 312.0 KB".
fn document_format(d: &DocumentDetails) -> String {
    let size = format_size(d.size_bytes);
    match d.kind {
        DocumentKind::EInvoice => t!("sign.format_xml", size = size).into_owned(),
        DocumentKind::Pdf => t!("sign.format_pdf", size = size).into_owned(),
    }
}

fn warning_text(w: &DetailWarning) -> String {
    match w {
        DetailWarning::AlreadySigned { count: 1 } => t!("sign.already_signed_one").into_owned(),
        DetailWarning::AlreadySigned { count } => {
            t!("sign.already_signed", count = count).into_owned()
        }
        DetailWarning::BoxOverlapsSignature => t!("sign.box_overlaps").into_owned(),
        DetailWarning::SellerTaxCodeMismatch {
            invoice,
            certificate,
        } => {
            let certificate = certificate
                .clone()
                .unwrap_or_else(|| t!("sign.cert_no_tax_code").into_owned());
            t!(
                "sign.seller_mismatch",
                invoice = invoice,
                certificate = certificate
            )
            .into_owned()
        }
    }
}

/// The toast for a submitted request that failed (the dialog is already
/// closed by then). The log outcome carries the error's text, so the app
/// compares it, whole, with `OvnpError::TimestampFailed`'s own message.
pub fn failure_text(outcome: &Outcome) -> String {
    match outcome {
        Outcome::TokenRemoved => t!("toast.token_removed"),
        Outcome::Error(e) if e == &ovnp_core::OvnpError::PinLocked.to_string() => {
            t!("toast.pin_locked")
        }
        Outcome::Error(e) if e == &ovnp_core::OvnpError::TimestampFailed.to_string() => {
            t!("sign.timestamp_failed")
        }
        _ => t!("toast.failed"),
    }
    .into_owned()
}

/// The contents of the approval modal. Returns the user's decision; the
/// caller sends it. Sign stays disabled until a PIN is typed, and while the
/// token is locked or a submitted request is still running.
pub fn approval_modal(
    ui: &mut Ui,
    p: &mut PendingApproval,
    pal: &Palette,
) -> Option<ApprovalDecision> {
    let mut decision = None;
    let busy = p.submitted.is_some();
    fix_width(ui, DIALOG_WIDTH);
    ui.spacing_mut().item_spacing.y = 0.0;
    title_strip(ui, &t!("sign.title"), pal);

    // The body scrolls if it would not fit the window; the title and the
    // Deny/Sign footer always stay on screen.
    let body_max = (ui.ctx().content_rect().height() - OUTSIDE_BODY).max(120.0);
    ScrollArea::vertical()
        .id_salt(("sr-body", p.id()))
        .max_height(body_max)
        .auto_shrink([false, true])
        .show(ui, |ui| {
            Frame::new()
                .inner_margin(Margin::symmetric(16, 14))
                .show(ui, |ui| {
                    fix_width(ui, CONTENT_WIDTH);
                    ui.spacing_mut().item_spacing.y = 12.0;
                    origin_line(ui, &p.req.request.origin, &t!("sign.wants_you"), pal);
                    not_https_note(ui, &p.req.request.origin, pal);

                    let doc = &p.req.request.document;
                    let id = p.req.id;
                    let is_pdf = doc
                        .details
                        .as_ref()
                        .is_some_and(|d| d.kind == DocumentKind::Pdf);
                    ui.scope(|ui| {
                        // Rows as tight as the canvas (`gap: 3px`), not button height.
                        ui.spacing_mut().item_spacing.y = 3.0;
                        ui.spacing_mut().interact_size.y = 18.0;
                        if let Some(details) = &doc.details {
                            // OVNP read these from the document whose digest
                            // is signed; the site wrote none of them.
                            for (i, row) in details.rows.iter().enumerate() {
                                doc_row(ui, detail_label(row.label), pal, |ui| {
                                    site_text(
                                        ui,
                                        Id::unique(("sr-detail", id, i)),
                                        &detail_value(row, details),
                                    );
                                });
                            }
                            // A PDF's rows are the whole list: its SHA-256 row
                            // is the one hash, and the size is in Pages.
                            if details.kind != DocumentKind::Pdf {
                                doc_row(ui, t!("sign.format").into_owned(), pal, |ui| {
                                    ui.label(document_format(details));
                                });
                            }
                        } else {
                            doc_row(ui, t!("sign.document").into_owned(), pal, |ui| {
                                site_text(ui, Id::unique(("sr-name", id)), &doc.name);
                            });
                            if let Some(s) = doc.summary.as_deref().filter(|s| !s.is_empty()) {
                                doc_row(ui, t!("sign.summary").into_owned(), pal, |ui| {
                                    site_text(ui, Id::unique(("sr-summary", id)), s);
                                });
                            }
                            // A short type label ("xml", "pdf"): one line is
                            // enough. Monospace, so it reads as the site's
                            // label and not as a format OVNP worked out.
                            doc_row(ui, t!("sign.format").into_owned(), pal, |ui| {
                                ui.add(
                                    egui::Label::new(
                                        RichText::new(&doc.kind).font(fonts::mono(theme::SMALL)),
                                    )
                                    .truncate(),
                                );
                            });
                        }
                        if !is_pdf {
                            doc_row(ui, t!("sign.digest").into_owned(), pal, |ui| {
                                ui.label(
                                    RichText::new(digest_preview(&p.req.request.digest))
                                        .font(fonts::mono(theme::SMALL)),
                                );
                            });
                        }
                    });

                    // Who wrote the lines above: OVNP, or the site.
                    let provenance = if doc.details.is_some() {
                        t!("sign.read_by_ovnp")
                    } else {
                        t!("sign.described_by_site")
                    };
                    ui.add(egui::Label::new(RichText::new(provenance).color(pal.weak)).wrap());

                    #[cfg(target_os = "macos")]
                    preview_button(
                        ui,
                        doc.preview.as_deref(),
                        &mut p.preview,
                        &mut p.preview_failed,
                        pal,
                    );

                    for w in doc.details.iter().flat_map(|d| &d.warnings) {
                        ui.add(
                            egui::Label::new(RichText::new(warning_text(w)).color(pal.warn)).wrap(),
                        );
                    }

                    rule(ui);

                    let state = p.req.pin_state;
                    let mut submit = false;
                    ui.spacing_mut().interact_size.y = 26.0;
                    Grid::new(("sr-sign", p.id()))
                        .num_columns(2)
                        .min_col_width(LABEL_COLUMN)
                        .max_col_width(VALUE_WIDTH)
                        .spacing([COLUMN_GAP, 8.0])
                        .show(ui, |ui| {
                            let cert_label =
                                ui.label(RichText::new(t!("sign.sign_with")).color(pal.weak));
                            let cert = &p.req.cert;
                            let cert_text = format!("{} — {}", cert.subject_cn, cert.issuer_cn);
                            // Read-only in M1 (the site picks the certificate): a
                            // one-line box drawn like the canvas's select, not a
                            // combo box, which would size itself to a long name.
                            Frame::new()
                                .fill(pal.widget)
                                .stroke(egui::Stroke::new(1.0, pal.stroke))
                                .corner_radius(theme::RADIUS)
                                .inner_margin(Margin::symmetric(6, 3))
                                .show(ui, |ui| {
                                    // 1 px stroke and 6 px padding on each side.
                                    fix_width(ui, VALUE_WIDTH - 14.0);
                                    ui.set_min_height(18.0);
                                    let full = format!("{cert_text}\n{}", t!("sign.cert_fixed"));
                                    ui.add(
                                        egui::Label::new(
                                            RichText::new(&cert_text)
                                                .size(theme::CONTROL)
                                                .color(pal.text),
                                        )
                                        .truncate()
                                        .show_tooltip_when_elided(false),
                                    )
                                    .labelled_by(cert_label.id)
                                    .on_hover_text(full);
                                });
                            ui.end_row();

                            let pin_label = ui.label(RichText::new(t!("sign.pin")).color(pal.weak));
                            if p.uses_remembered() {
                                // No PIN field: the gateway holds the PIN. The
                                // user still approves by pressing Sign.
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    ui.label(
                                        RichText::new(t!("sign.pin_remembered"))
                                            .size(theme::CONTROL)
                                            .color(pal.text),
                                    )
                                    .labelled_by(pin_label.id);
                                    if ui
                                        .add_enabled(
                                            !busy,
                                            egui::Link::new(
                                                RichText::new(t!("sign.use_other_pin"))
                                                    .size(theme::NOTE),
                                            ),
                                        )
                                        .clicked()
                                    {
                                        p.use_other_pin = true;
                                    }
                                });
                                ui.end_row();
                            } else {
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 10.0;
                                    let enabled = !busy && state != PinState::Locked;
                                    let edit = ui
                                        .add_enabled(
                                            enabled,
                                            TextEdit::singleline(&mut *p.pin)
                                                .id(pin_widget_id(p.req.id))
                                                .password(true)
                                                .char_limit(PIN_MAX_CHARS)
                                                .font(fonts::mono(theme::NOTE))
                                                .desired_width(130.0),
                                        )
                                        .labelled_by(pin_label.id);
                                    // The cursor goes to the PIN field only when allowed
                                    // (see `autofocus_at`), once, and if nothing else
                                    // has focus.
                                    if let Some(at) = p.autofocus_at {
                                        let now = Instant::now();
                                        if now < at {
                                            ui.ctx().request_repaint_after(at - now);
                                        } else {
                                            p.autofocus_at = None;
                                            if enabled && ui.memory(|m| m.focused().is_none()) {
                                                edit.request_focus();
                                                // Focus alone does not scroll: in a short
                                                // window the field may be below the fold.
                                                edit.scroll_to_me(Some(Align::Center));
                                            }
                                        }
                                    }
                                    // With few tries left a stray Enter could lock the
                                    // token: then only a click on Sign submits.
                                    if state == PinState::Ok
                                        && edit.lost_focus()
                                        && ui.input(|i| i.key_pressed(Key::Enter))
                                    {
                                        submit = true;
                                    }
                                    if state != PinState::Ok {
                                        let (text, color) = pin_state_label(state, pal);
                                        ui.label(
                                            RichText::new(text).size(theme::NOTE).color(color),
                                        );
                                    }
                                });
                                ui.end_row();
                            }
                        });

                    if p.error.as_deref() == Some("pin_incorrect") {
                        ui.horizontal(|ui| {
                            ui.add_space(LABEL_COLUMN + 12.0);
                            ui.label(
                                RichText::new(t!("pin.incorrect"))
                                    .size(theme::NOTE)
                                    .color(pal.risk),
                            );
                        });
                    }

                    if p.remember_mode != RememberPin::Never && !p.uses_remembered() {
                        let text = match p.remember_mode {
                            RememberPin::UntilUnplug => t!("sign.remember_until_unplug"),
                            _ => t!("sign.remember_five_minutes"),
                        };
                        ui.add_enabled_ui(!busy, |ui| {
                            ui.checkbox(&mut p.remember, RichText::new(text).size(theme::CONTROL));
                        });
                    }

                    let silent_possible = p.silent_possible();
                    ui.add_enabled_ui(silent_possible && !busy, |ui| {
                        let mut silent = p.silent && silent_possible;
                        let r = ui.checkbox(
                            &mut silent,
                            RichText::new(t!("sign.dont_ask")).size(theme::CONTROL),
                        );
                        if r.changed() {
                            p.silent = silent;
                        }
                        if !silent_grants_enabled() {
                            r.on_disabled_hover_text(t!("common.coming_later"));
                        } else if p.remember_mode == RememberPin::Never {
                            r.on_disabled_hover_text(t!("sign.silent_needs_remember"));
                        } else if !p.remember && !p.uses_remembered() {
                            r.on_disabled_hover_text(t!("sign.silent_needs_tick"));
                        } else if p.site_asks_every_time {
                            r.on_disabled_hover_text(t!("sign.silent_site_asks"));
                        }
                    });

                    if submit && p.can_sign() {
                        decision = Some(approve(p));
                    }
                });
        });

    // Footer: Deny, then the accent Sign button, right-aligned.
    Frame::new()
        .inner_margin(Margin {
            left: 16,
            right: 16,
            top: 10,
            bottom: 14,
        })
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            let row = vec2(CONTENT_WIDTH, 28.0);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let sign_text = if busy {
                    t!("sign.signing")
                } else {
                    t!("sign.sign")
                };
                let sign = Button::new(
                    RichText::new(sign_text)
                        .font(fonts::semibold(theme::BODY))
                        .color(Color32::WHITE),
                )
                .fill(pal.accent)
                .min_size(vec2(0.0, 28.0));
                if ui.add_enabled(p.can_sign(), sign).clicked() {
                    decision = Some(approve(p));
                }
                if busy {
                    ui.spinner();
                }
                let deny = Button::new(RichText::new(t!("sign.deny")).size(theme::BODY))
                    .min_size(vec2(0.0, 28.0));
                if ui.add_enabled(!busy, deny).clicked() {
                    p.pin = empty_pin();
                    decision = Some(ApprovalDecision::Deny);
                }
            });
        });
    decision
}

/// "Open in Preview", for a document the gateway sent with its bytes: the
/// file is written on the first press and shown again on the next.
#[cfg(target_os = "macos")]
fn preview_button(
    ui: &mut Ui,
    bytes: Option<&[u8]>,
    file: &mut Option<crate::preview::PreviewFile>,
    failed: &mut bool,
    pal: &Palette,
) {
    let Some(bytes) = bytes else {
        return;
    };
    let button = Button::new(RichText::new(t!("sign.open_preview")).size(theme::BODY))
        .min_size(vec2(0.0, 28.0));
    if ui.add(button).clicked() {
        let shown = match &*file {
            Some(f) => f.show(),
            None => crate::preview::open(bytes).map(|f| *file = Some(f)),
        };
        *failed = shown.is_err();
        if let Err(e) = shown {
            eprintln!("ovnp: could not open Preview: {e}");
        }
    }
    if *failed {
        ui.label(RichText::new(t!("sign.preview_failed")).color(pal.warn));
    }
}

/// Moves the PIN buffer into the decision; `p.pin` starts over empty.
fn approve(p: &mut PendingApproval) -> ApprovalDecision {
    let silent_10min = p.silent && p.silent_possible();
    if p.uses_remembered() {
        p.pin = empty_pin();
        return ApprovalDecision::ApproveWithRememberedPin { silent_10min };
    }
    ApprovalDecision::Approve {
        pin: std::mem::replace(&mut p.pin, empty_pin()),
        remember: p.remember && p.remember_mode != RememberPin::Never,
        silent_10min,
    }
}

/// The Connect prompt: "<origin> wants to connect", what allowing means,
/// then Block and Allow. Returns `Some(true)` for Allow.
pub fn connect_modal(ui: &mut Ui, origin: &str, pal: &Palette) -> Option<bool> {
    let mut answer = None;
    fix_width(ui, DIALOG_WIDTH);
    ui.spacing_mut().item_spacing.y = 0.0;
    title_strip(ui, &t!("connect.title"), pal);
    Frame::new()
        .inner_margin(Margin::symmetric(16, 14))
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            ui.spacing_mut().item_spacing.y = 10.0;
            origin_line(ui, origin, &t!("connect.wants"), pal);
            not_https_note(ui, origin, pal);
            ui.add(
                egui::Label::new(
                    RichText::new(t!("connect.explain"))
                        .size(theme::NOTE)
                        .color(pal.weak),
                )
                .wrap(),
            );
        });
    Frame::new()
        .inner_margin(Margin {
            left: 16,
            right: 16,
            top: 6,
            bottom: 14,
        })
        .show(ui, |ui| {
            fix_width(ui, CONTENT_WIDTH);
            let row = vec2(CONTENT_WIDTH, 28.0);
            ui.allocate_ui_with_layout(row, Layout::right_to_left(Align::Center), |ui| {
                ui.spacing_mut().item_spacing.x = 8.0;
                let allow = Button::new(RichText::new(t!("connect.allow")).size(theme::BODY))
                    .min_size(vec2(0.0, 28.0));
                if ui.add(allow).clicked() {
                    answer = Some(true);
                }
                let block = Button::new(RichText::new(t!("connect.block")).size(theme::BODY))
                    .min_size(vec2(0.0, 28.0));
                if ui.add(block).clicked() {
                    answer = Some(false);
                }
            });
        });
    answer
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use egui::accesskit::Role;
    use egui_kittest::{
        Harness,
        kittest::{NodeT, Queryable},
    };
    use ovnp_core::{CertInfo, DigestAlg, DocumentMeta, KeyKind, SignRequest};
    use time::{Duration as TDuration, OffsetDateTime};

    pub const ORIGIN: &str = "https://einvoice.example.vn";

    pub fn cert() -> CertInfo {
        let now = OffsetDateTime::now_utc();
        CertInfo {
            id: CertId("S1:01".into()),
            subject_cn: "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
            organization: None,
            tax_code: Some("0101234567".into()),
            personal_id: None,
            issuer_cn: "VNPT-CA".into(),
            serial_hex: "54010a7f".into(),
            not_before: now - TDuration::days(30),
            not_after: now + TDuration::days(300),
            key: KeyKind::Rsa { bits: 2048 },
            sha256_fingerprint_hex: "00".into(),
            der: vec![0x30, 0x00],
        }
    }

    pub fn request(
        id: u64,
        pin_state: PinState,
    ) -> (ApprovalRequest, oneshot::Receiver<ApprovalDecision>) {
        let (reply, rx) = oneshot::channel();
        let req = ApprovalRequest {
            id,
            request: SignRequest {
                origin: ORIGIN.into(),
                cert_id: CertId("S1:01".into()),
                digest_alg: DigestAlg::Sha256,
                digest: (0u8..32).collect(),
                document: DocumentMeta {
                    name: "Hóa đơn GTGT #000185".into(),
                    kind: "xml".into(),
                    summary: None,
                    details: None,
                    preview: None,
                },
            },
            cert: cert(),
            token_serial: "S1".into(),
            pin_state,
            previous_error: None,
            pin_remembered: false,
            reply,
        };
        (req, rx)
    }

    fn connect(origin: &str) -> (ConnectRequest, oneshot::Receiver<bool>) {
        let (reply, rx) = oneshot::channel();
        (
            ConnectRequest {
                origin: origin.into(),
                reply,
            },
            rx,
        )
    }

    fn pending(state: PinState, mode: RememberPin) -> PendingApproval {
        let (req, rx) = request(1, state);
        std::mem::forget(rx); // keep the reply open for the test's lifetime
        PendingApproval::new(req, mode)
    }

    fn harness(p: PendingApproval) -> Harness<'static, PendingApproval> {
        let mut h = Harness::builder().with_size([480.0, 520.0]).build_ui_state(
            {
                let mut fonts_ready = false;
                move |ui, p: &mut PendingApproval| {
                    if !fonts_ready {
                        // Fonts take effect from the next frame.
                        crate::fonts::install_fonts(ui.ctx());
                        theme::apply_theme(ui.ctx(), false);
                        fonts_ready = true;
                        return;
                    }
                    let pal = theme::palette(false);
                    let _ = approval_modal(ui, p, &pal);
                }
            },
            p,
        );
        h.run_steps(3);
        h
    }

    /// Like [`harness`], but keeps the dialog's decision.
    type Decided = (PendingApproval, Option<ApprovalDecision>);
    fn deciding_harness(p: PendingApproval) -> Harness<'static, Decided> {
        let mut h = Harness::builder().with_size([480.0, 520.0]).build_ui_state(
            {
                let mut fonts_ready = false;
                move |ui, (p, decision): &mut Decided| {
                    if !fonts_ready {
                        crate::fonts::install_fonts(ui.ctx());
                        theme::apply_theme(ui.ctx(), false);
                        fonts_ready = true;
                        return;
                    }
                    let pal = theme::palette(false);
                    if let Some(d) = approval_modal(ui, p, &pal) {
                        *decision = Some(d);
                    }
                }
            },
            (p, None),
        );
        h.run_steps(3);
        h
    }

    /// Types `pin` into the PIN field and presses Enter.
    fn type_pin_and_enter(h: &mut Harness<'_, Decided>, pin: &str) {
        h.get_by_role(Role::PasswordInput).focus();
        h.run_steps(2);
        h.get_by_role(Role::PasswordInput).type_text(pin);
        h.run_steps(2);
        h.key_press(Key::Enter);
        h.run_steps(2);
    }

    /// A request whose document OVNP read itself (format-aware signing).
    fn read_by_ovnp(warnings: Vec<ovnp_core::DetailWarning>) -> PendingApproval {
        use ovnp_core::{DetailLabel, DetailRow, DocumentDetails, DocumentKind};
        let (mut req, rx) = request(1, PinState::Ok);
        std::mem::forget(rx);
        let row = |label, value: &str| DetailRow {
            label,
            value: value.into(),
        };
        req.request.document.name = "Hóa đơn giá trị gia tăng 1C26TAA #185".into();
        req.request.document.details = Some(DocumentDetails {
            kind: DocumentKind::EInvoice,
            size_bytes: 4198,
            rows: vec![
                row(
                    DetailLabel::Document,
                    "Hóa đơn giá trị gia tăng 1C26TAA #185",
                ),
                row(DetailLabel::Buyer, "CÔNG TY CP XYZ"),
                row(DetailLabel::Amount, "12.540.000 ₫"),
            ],
            warnings,
        });
        PendingApproval::new(req, RememberPin::Never)
    }

    #[test]
    fn shows_what_ovnp_read_from_the_document() {
        let _l = crate::test_locale("en");
        let h = harness(read_by_ovnp(vec![]));
        for text in [
            t!("sign.buyer").into_owned(),
            "CÔNG TY CP XYZ".into(),
            t!("sign.amount").into_owned(),
            "12.540.000 ₫".into(),
            "Hóa đơn giá trị gia tăng 1C26TAA #185".into(),
            t!("sign.format_xml", size = "4.1 KB").into_owned(),
        ] {
            assert!(h.query_by_label(&text).is_some(), "{text} missing");
        }
        assert!(h.query_by_label(&t!("sign.summary")).is_none());
    }

    /// A site using `/v1/sign` can word its description like an invoice
    /// OVNP read; the dialog says which one the user is looking at.
    #[test]
    fn says_who_described_the_document() {
        let _l = crate::test_locale("en");
        let read = t!("sign.read_by_ovnp").into_owned();
        let described = t!("sign.described_by_site").into_owned();
        let h = harness(read_by_ovnp(vec![]));
        assert!(h.query_by_label(&read).is_some(), "{read} missing");
        assert!(h.query_by_label(&described).is_none());
        let h = harness(pending(PinState::Ok, RememberPin::Never));
        assert!(
            h.query_by_label(&described).is_some(),
            "{described} missing"
        );
        assert!(h.query_by_label(&read).is_none());
    }

    #[test]
    fn warns_when_the_invoice_seller_is_someone_else() {
        let _l = crate::test_locale("en");
        let h = harness(read_by_ovnp(vec![
            ovnp_core::DetailWarning::SellerTaxCodeMismatch {
                invoice: "0101234567".into(),
                certificate: None,
            },
        ]));
        let warning = t!(
            "sign.seller_mismatch",
            invoice = "0101234567",
            certificate = t!("sign.cert_no_tax_code")
        );
        assert!(h.query_by_label(&warning).is_some(), "{warning} missing");
    }

    #[test]
    fn enter_submits_only_while_pin_state_is_ok() {
        let _l = crate::test_locale("en");
        let mut h = deciding_harness(pending(PinState::Ok, RememberPin::Never));
        type_pin_and_enter(&mut h, "123456");
        assert!(
            matches!(h.state().1, Some(ApprovalDecision::Approve { .. })),
            "Enter submits with tries to spare"
        );

        for state in [PinState::CountLow, PinState::FinalTry] {
            let mut h = deciding_harness(pending(state, RememberPin::Never));
            type_pin_and_enter(&mut h, "123456");
            assert!(h.state().1.is_none(), "Enter must not submit in {state:?}");
            assert_eq!(h.state().0.pin.as_str(), "123456");
            assert!(!sign_disabled_in(&h), "a click on Sign still works");
        }
    }

    fn sign_disabled_in(h: &Harness<'_, Decided>) -> bool {
        h.get_by_role_and_label(Role::Button, &t!("sign.sign"))
            .accesskit_node()
            .is_disabled()
    }

    fn sign_disabled(h: &Harness<'_, PendingApproval>) -> bool {
        h.get_by_role_and_label(Role::Button, &t!("sign.sign"))
            .accesskit_node()
            .is_disabled()
    }

    #[test]
    fn modal_sign_disabled_until_pin_entered() {
        let _l = crate::test_locale("en");
        let mut h = harness(pending(PinState::Ok, RememberPin::Never));
        assert!(sign_disabled(&h), "Sign must start disabled");
        h.get_by_role(Role::PasswordInput).focus();
        h.run_steps(2);
        h.get_by_role(Role::PasswordInput).type_text("123456");
        h.run_steps(3);
        assert!(!sign_disabled(&h), "Sign must enable once a PIN is typed");
        assert_eq!(h.state().pin.as_str(), "123456");
    }

    fn remembered(mode: RememberPin) -> PendingApproval {
        let mut p = pending(PinState::Ok, mode);
        p.req.pin_remembered = true;
        p
    }

    /// With a PIN remembered there is no PIN field: the dialog says the
    /// remembered PIN will be used, and Sign works without typing.
    /// Silent grants stay off, except in a debug build started with
    /// OVNP_TEST_SILENT_GRANTS=1, so a person can check the notification.
    #[test]
    fn silent_grants_only_in_debug_test_builds() {
        assert!(!silent_grants_from(false, Some("1")), "never in release");
        assert!(!silent_grants_from(true, None));
        assert!(!silent_grants_from(true, Some("0")));
        assert!(!silent_grants_from(true, Some("yes")));
        assert!(silent_grants_from(true, Some("1")));
    }

    fn remember_label(mode: RememberPin) -> String {
        match mode {
            RememberPin::UntilUnplug => t!("sign.remember_until_unplug"),
            _ => t!("sign.remember_five_minutes"),
        }
        .into_owned()
    }

    /// Remembering is asked per token, in the dialog: off until ticked,
    /// whatever Settings says. Settings only sets how long.
    #[test]
    fn remember_is_asked_per_token_and_off_by_default() {
        let _l = crate::test_locale("en");
        for mode in [RememberPin::FiveMinutes, RememberPin::UntilUnplug] {
            let mut h = deciding_harness(pending(PinState::Ok, mode));
            let label = remember_label(mode);
            let cb = h.get_by_role_and_label(Role::CheckBox, &label);
            assert!(!cb.accesskit_node().is_disabled(), "{mode:?}");
            type_pin_and_enter(&mut h, "123456");
            assert!(
                matches!(
                    h.state().1,
                    Some(ApprovalDecision::Approve {
                        remember: false,
                        ..
                    })
                ),
                "{mode:?}: not remembered unless ticked"
            );

            let mut h = deciding_harness(pending(PinState::Ok, mode));
            h.get_by_role_and_label(Role::CheckBox, &label).click();
            h.run_steps(2);
            type_pin_and_enter(&mut h, "123456");
            assert!(
                matches!(
                    h.state().1,
                    Some(ApprovalDecision::Approve { remember: true, .. })
                ),
                "{mode:?}: ticked, so remembered"
            );
        }
    }

    /// Settings "Never" turns remembering off: no checkbox in the dialog.
    #[test]
    fn no_remember_checkbox_when_settings_say_never() {
        let _l = crate::test_locale("en");
        let h = harness(pending(PinState::Ok, RememberPin::Never));
        assert!(
            h.query_by_label(&remember_label(RememberPin::FiveMinutes))
                .is_none()
        );
        assert!(
            h.query_by_label(&remember_label(RememberPin::UntilUnplug))
                .is_none()
        );
    }

    #[test]
    fn remembered_pin_signs_without_pin_field() {
        let _l = crate::test_locale("en");
        let mut h = deciding_harness(remembered(RememberPin::FiveMinutes));
        assert!(h.query_by_role(Role::PasswordInput).is_none());
        assert!(h.query_by_label(&t!("sign.pin_remembered")).is_some());
        assert!(!sign_disabled_in(&h), "Sign must be enabled without typing");
        h.get_by_role_and_label(Role::Button, &t!("sign.sign"))
            .click();
        h.run_steps(3);
        assert!(
            matches!(
                h.state().1,
                Some(ApprovalDecision::ApproveWithRememberedPin {
                    silent_10min: false
                })
            ),
            "{:?}",
            h.state().1
        );
    }

    /// "Use a different PIN" brings the PIN field back; the typed PIN is
    /// then sent as usual.
    #[test]
    fn use_different_pin_shows_pin_field() {
        let _l = crate::test_locale("en");
        let mut h = deciding_harness(remembered(RememberPin::FiveMinutes));
        h.get_by_label(&t!("sign.use_other_pin")).click();
        h.run_steps(3);
        assert!(sign_disabled_in(&h), "Sign waits for a typed PIN");
        type_pin_and_enter(&mut h, "123456");
        match &h.state().1 {
            Some(ApprovalDecision::Approve { pin, .. }) => assert_eq!(pin.as_str(), "123456"),
            other => panic!("expected a typed PIN, got {other:?}"),
        }
    }

    /// A re-ask after the remembered PIN was rejected asks for a PIN, even
    /// if the dialog showed the remembered-PIN line before.
    #[test]
    fn reask_without_remembered_pin_shows_field() {
        let _l = crate::test_locale("en");
        let mut p = remembered(RememberPin::FiveMinutes);
        let (mut again, rx) = request(1, PinState::CountLow);
        std::mem::forget(rx);
        again.previous_error = Some("pin_incorrect".into());
        p.update(again);
        let h = harness(p);
        assert!(h.query_by_role(Role::PasswordInput).is_some());
        assert!(h.query_by_label(&t!("sign.pin_remembered")).is_none());
    }

    #[test]
    fn silent_checkbox_disabled_when_remember_never() {
        let _l = crate::test_locale("en");
        let dont_ask = t!("sign.dont_ask").into_owned();
        let h = harness(pending(PinState::Ok, RememberPin::Never));
        let cb = h.get_by_role_and_label(Role::CheckBox, &dont_ask);
        assert!(cb.accesskit_node().is_disabled());
    }

    /// Silent grants are off in M1 (see `silent_grants_enabled`): the
    /// checkbox is disabled even with Remember PIN on, says it comes later,
    /// and no silent grant is ever requested.
    #[test]
    fn silent_checkbox_disabled_in_this_build() {
        let _l = crate::test_locale("en");
        let dont_ask = t!("sign.dont_ask").into_owned();
        for mode in [RememberPin::FiveMinutes, RememberPin::UntilUnplug] {
            let mut p = pending(PinState::Ok, mode);
            p.silent = true; // even if it were set somehow
            let mut h = harness(p);
            let cb = h.get_by_role_and_label(Role::CheckBox, &dont_ask);
            assert!(cb.accesskit_node().is_disabled(), "{mode:?}");
            cb.hover();
            h.run_steps(30);
            assert!(
                h.query_by_label(&t!("common.coming_later")).is_some(),
                "{mode:?}: tooltip"
            );
            h.state_mut().pin.push('1');
            h.state_mut().remember = true; // ticked for this token
            match approve(h.state_mut()) {
                ApprovalDecision::Approve {
                    remember,
                    silent_10min,
                    ..
                } => assert!(remember && !silent_10min, "{mode:?}"),
                other => panic!("expected Approve, got {other:?}"),
            }
        }
    }

    #[test]
    fn silent_never_sent_when_remember_off_or_site_asks_every_time() {
        let _l = crate::test_locale("en");
        let dont_ask = t!("sign.dont_ask").into_owned();
        let mut p = pending(PinState::Ok, RememberPin::Never);
        p.silent = true; // even if it were set somehow
        p.pin.push('1');
        assert!(matches!(
            approve(&mut p),
            ApprovalDecision::Approve {
                remember: false,
                silent_10min: false,
                ..
            }
        ));

        let mut p = pending(PinState::Ok, RememberPin::FiveMinutes);
        p.site_asks_every_time = true;
        p.silent = true;
        p.remember = true;
        let mut h = harness(p);
        let cb = h.get_by_role_and_label(Role::CheckBox, &dont_ask);
        assert!(cb.accesskit_node().is_disabled());
        h.state_mut().pin.push('1');
        assert!(matches!(
            approve(h.state_mut()),
            ApprovalDecision::Approve {
                remember: true,
                silent_10min: false,
                ..
            }
        ));
    }

    #[test]
    fn pin_state_labels() {
        let _l = crate::test_locale("en");
        for (state, key) in [
            (PinState::CountLow, "pin.count_low"),
            (PinState::FinalTry, "pin.final_try"),
        ] {
            let h = harness(pending(state, RememberPin::Never));
            assert!(h.query_by_label(&t!(key)).is_some(), "{key} missing");
            assert!(h.query_by_label(&t!("pin.locked")).is_none());
        }
        let mut p = pending(PinState::Locked, RememberPin::Never);
        p.pin.push_str("123456");
        let h = harness(p);
        assert!(h.query_by_label(&t!("pin.locked")).is_some());
        assert!(
            sign_disabled(&h),
            "Sign must stay disabled on a locked token"
        );
    }

    #[test]
    fn debug_output_redacts_pin() {
        let mut p = pending(PinState::Ok, RememberPin::Never);
        p.pin.push_str("987654");
        let s = format!("{p:?}");
        assert!(!s.contains("987654"), "{s}");
        assert!(s.contains("<redacted>"));
    }

    #[test]
    fn digest_preview_shows_first_and_last_four_bytes() {
        let d: Vec<u8> = (0u8..32).collect();
        assert_eq!(digest_preview(&d), "0001 0203 … 1c1d 1e1f");
    }

    #[test]
    fn connect_and_approval_queue_in_arrival_order() {
        let mut q = Prompts::default();
        let (c, mut crx) = connect("https://new.example.vn");
        q.push_connect(c);
        let (a, _arx) = request(1, PinState::Ok);
        assert!(q.push_approval(a, RememberPin::Never));
        assert_eq!(q.waiting_signs(), 1);
        assert!(matches!(q.front(), Some(Prompt::Connect(_))));

        assert_eq!(
            q.answer_connect(true).as_deref(),
            Some("https://new.example.vn")
        );
        assert_eq!(crx.try_recv(), Ok(true));
        assert!(matches!(q.front(), Some(Prompt::Approval(_))));
        // The front is an approval now, so there is no Connect to answer.
        assert_eq!(q.answer_connect(false), None);
        assert_eq!(q.len(), 1);
    }

    #[test]
    fn pending_closes_when_reply_dropped() {
        let mut q = Prompts::default();
        let (a, arx) = request(1, PinState::Ok);
        q.push_approval(a, RememberPin::Never);
        assert!(q.tick(Instant::now()).is_empty());
        drop(arx);
        let gone = q.tick(Instant::now());
        assert!(q.is_empty());
        assert_eq!(
            gone,
            vec![Gone::Withdrawn {
                origin: ORIGIN.into()
            }]
        );
        assert_eq!(q.take_widget_resets(), vec![1]);
    }

    #[test]
    fn dropped_connect_request_leaves_queue() {
        let mut q = Prompts::default();
        let (c, crx) = connect("https://new.example.vn");
        q.push_connect(c);
        drop(crx);
        assert!(q.tick(Instant::now()).is_empty());
        assert!(q.is_empty());
    }

    #[test]
    fn wrong_pin_reask_updates_open_dialog() {
        let mut q = Prompts::default();
        let (a, mut arx) = request(7, PinState::Ok);
        q.push_approval(a, RememberPin::FiveMinutes);
        let Some(Prompt::Approval(p)) = q.front_mut() else {
            panic!("approval expected")
        };
        p.pin.push_str("1111");
        p.silent = true;
        p.remember = true;
        let d = approve(p);
        q.decide_front(d);
        match arx.try_recv() {
            Ok(ApprovalDecision::Approve {
                pin,
                remember,
                silent_10min,
            }) => {
                assert_eq!(pin.as_str(), "1111");
                // Silent grants are off in M1.
                assert!(remember && !silent_10min);
            }
            other => panic!("expected Approve, got {other:?}"),
        }
        // Submitted: still open, and not mistaken for a withdrawn request.
        assert!(q.tick(Instant::now()).is_empty());
        assert_eq!(q.len(), 1);

        // A Connect arrives meanwhile; then the gateway asks again.
        let (c, _crx) = connect("https://other.example.vn");
        q.push_connect(c);
        let (mut again, _arx2) = request(7, PinState::CountLow);
        again.previous_error = Some("pin_incorrect".into());
        assert!(!q.push_approval(again, RememberPin::FiveMinutes));
        assert_eq!(q.len(), 2);
        let Some(Prompt::Approval(p)) = q.front() else {
            panic!("the re-asked approval must stay in front")
        };
        assert!(p.pin.is_empty());
        assert!(p.submitted.is_none());
        assert!(p.silent, "the user's choices survive the re-ask");
        assert_eq!(p.error.as_deref(), Some("pin_incorrect"));
        assert_eq!(p.req.pin_state, PinState::CountLow);
    }

    #[test]
    fn final_outcome_closes_submitted_dialog() {
        let mut q = Prompts::default();
        let (a, _arx) = request(3, PinState::Ok);
        q.push_approval(a, RememberPin::Never);
        let Some(Prompt::Approval(p)) = q.front_mut() else {
            panic!()
        };
        p.pin.push('1');
        let d = approve(p);
        q.decide_front(d);
        let entry = |outcome, cert_label: Option<&str>| LogEntry {
            at: OffsetDateTime::now_utc(),
            origin: ORIGIN.into(),
            action: ovnp_core::Action::Sign,
            document: Some("Hóa đơn GTGT #000185".into()),
            cert_label: cert_label.map(str::to_owned),
            outcome,
        };
        // A wrong PIN is not final; a waiting request's cancel has no cert.
        assert_eq!(
            q.on_logged(&entry(Outcome::WrongPin, Some(&cert().subject_cn))),
            None
        );
        assert_eq!(q.on_logged(&entry(Outcome::Cancelled, None)), None);
        assert_eq!(q.len(), 1);
        assert_eq!(
            q.on_logged(&entry(Outcome::TokenRemoved, Some(&cert().subject_cn))),
            Some(Gone::Failed(Outcome::TokenRemoved))
        );
        assert!(q.is_empty());
    }

    #[test]
    fn deny_drops_request_and_answers_deny() {
        let mut q = Prompts::default();
        let (a, mut arx) = request(4, PinState::Ok);
        q.push_approval(a, RememberPin::Never);
        q.deny_first();
        assert!(q.is_empty());
        assert!(matches!(arx.try_recv(), Ok(ApprovalDecision::Deny)));
    }

    #[test]
    fn set_aside_approval_does_not_hide_the_connect_behind_it() {
        // Approval A in front, Connect C behind it; Escape puts A aside.
        // Then A leaves (denied from the banner, or withdrawn): C must show.
        for withdraw in [false, true] {
            let mut q = Prompts::default();
            let (a, arx) = request(1, PinState::Ok);
            q.push_approval(a, RememberPin::Never);
            let (c, _crx) = connect("https://new.example.vn");
            q.push_connect(c);
            assert!(q.front_changed());
            let Some(Prompt::Approval(p)) = q.front_mut() else {
                panic!("approval expected in front")
            };
            p.pin.push_str("12");
            q.set_aside_front();
            assert!(q.is_set_aside());
            let Some(Prompt::Approval(p)) = q.front() else {
                panic!()
            };
            assert!(p.pin.is_empty(), "the typed PIN goes when set aside");
            assert_eq!(q.take_widget_resets(), vec![1]);

            if withdraw {
                drop(arx);
                assert_eq!(q.tick(Instant::now()).len(), 1);
            } else {
                q.deny_first();
            }
            assert!(matches!(q.front(), Some(Prompt::Connect(_))));
            assert!(!q.is_set_aside(), "withdraw={withdraw}: C must be visible");
            assert!(q.front_changed());
            assert!(!q.is_set_aside());
        }
    }

    #[test]
    fn set_aside_only_applies_to_an_unsubmitted_approval() {
        let mut q = Prompts::default();
        let (c, _crx) = connect("https://new.example.vn");
        q.push_connect(c);
        q.set_aside_front();
        assert!(!q.is_set_aside(), "a Connect prompt cannot be set aside");

        let mut q = Prompts::default();
        let (a, _arx) = request(2, PinState::Ok);
        q.push_approval(a, RememberPin::Never);
        q.set_aside_front();
        assert!(q.is_set_aside());
        q.review();
        assert!(!q.is_set_aside());
    }

    #[test]
    fn guard_arms_autofocus_only_for_a_focused_window() {
        let mut q = Prompts::default();
        let (a, _arx) = request(1, PinState::Ok);
        q.push_approval(a, RememberPin::Never);
        let now = Instant::now();
        q.arm_guard(now, false);
        let Some(Prompt::Approval(p)) = q.front() else {
            panic!()
        };
        assert_eq!(p.autofocus_at, None, "no cursor for a window in the back");
        q.arm_guard(now, true);
        let Some(Prompt::Approval(p)) = q.front() else {
            panic!()
        };
        assert_eq!(p.autofocus_at, Some(now + INPUT_GUARD));
    }

    /// Draws the approval prompt in the real `Modal` in a window of `size`
    /// and records the modal's rect.
    type Measured = (PendingApproval, egui::Rect);
    fn measured_harness(p: PendingApproval, size: [f32; 2]) -> Harness<'static, Measured> {
        type State = Measured;
        let mut h = Harness::builder().with_size(size).build_ui_state(
            {
                let mut fonts_ready = false;
                move |ui, (p, rect): &mut State| {
                    if !fonts_ready {
                        crate::fonts::install_fonts(ui.ctx());
                        theme::apply_theme(ui.ctx(), false);
                        fonts_ready = true;
                        return;
                    }
                    let pal = theme::palette(false);
                    let r = egui::Modal::new(Id::unique("test-approval"))
                        .frame(modal_frame(&pal))
                        .show(ui.ctx(), |ui| approval_modal(ui, p, &pal));
                    *rect = r.response.rect;
                }
            },
            (p, egui::Rect::NOTHING),
        );
        h.run_steps(3);
        h
    }

    #[test]
    fn long_names_do_not_widen_the_dialog() {
        let _l = crate::test_locale("vi");
        let long = "CÔNG TY TNHH GIẢI PHÁP CÔNG NGHỆ ".repeat(7);
        let long: String = long.chars().take(200).collect();
        let mut p = pending(PinState::Ok, RememberPin::Never);
        p.req.cert.subject_cn = long.clone();
        p.req.cert.issuer_cn = long.clone();
        p.req.request.document.name = long.clone();
        p.req.request.document.summary = Some(long.clone());
        p.req.request.origin = format!("https://{}.example.vn", "a".repeat(200));
        let h = measured_harness(p, [1600.0, 700.0]);
        let width = h.state().1.width();
        // The frame adds a 1 px border on each side and no margin.
        assert!(width >= DIALOG_WIDTH, "the dialog is {width} px wide");
        assert!(
            width <= DIALOG_WIDTH + 2.0,
            "the dialog is {width} px wide, more than {DIALOG_WIDTH} + 2"
        );
        // A long origin loses its start, so the site's domain stays in view.
        let origin_shown = h
            .query_all_by(|n| {
                n.role() == Role::Label
                    && n.value()
                        .is_some_and(|v| v.starts_with('…') && v.contains(".example.vn "))
            })
            .count();
        assert_eq!(origin_shown, 1, "the end of the origin must stay visible");
    }

    /// The site writes the document name and summary: all of it must be
    /// on screen (wrapped, scrollable when long), never cut short.
    #[test]
    fn site_text_wraps_in_full_and_dialog_fits_window() {
        let _l = crate::test_locale("vi");
        let text = |tag: &str| -> String {
            let s = format!("{tag} Hóa đơn GTGT số 000185 của CÔNG TY CP XYZ, tổng 12.540.000 đ; ");
            s.repeat(20).chars().take(600).collect()
        };
        let (name, summary) = (text("TÊN"), text("TÓM TẮT"));
        let mut p = pending(PinState::FinalTry, RememberPin::Never);
        p.error = Some("pin_incorrect".into());
        p.req.request.document.name = name.clone();
        p.req.request.document.summary = Some(summary.clone());
        let h = measured_harness(p, [860.0, 560.0]);
        let rect = h.state().1;
        assert!(
            (DIALOG_WIDTH..=DIALOG_WIDTH + 2.0).contains(&rect.width()),
            "width {}",
            rect.width()
        );
        assert!(rect.height() <= 560.0, "height {}", rect.height());
        assert!(rect.min.y >= 0.0 && rect.max.y <= 560.0, "{rect:?}");
        for full in [&name, &summary] {
            let node = h
                .query_all_by(|n| n.role() == Role::Label && n.value().as_deref() == Some(full))
                .next()
                .unwrap_or_else(|| panic!("no label holds the full text"));
            // Laid out on many lines (not one cut-short line); the rows
            // past the visible four are reached by scrolling.
            assert!(node.rect().height() > 100.0, "{:?}", node.rect());
        }
        // The footer stays on screen.
        let sign_label = t!("sign.sign").into_owned();
        let sign = h.get_by_role_and_label(Role::Button, &sign_label);
        assert!(sign.rect().max.y <= 560.0, "{:?}", sign.rect());

        // In a window too short for the body, the body scrolls and the
        // Deny/Sign footer is still on screen.
        let mut p = pending(PinState::FinalTry, RememberPin::Never);
        p.error = Some("pin_incorrect".into());
        p.req.request.document.name = name.clone();
        p.req.request.document.summary = Some(summary.clone());
        let h = measured_harness(p, [860.0, 400.0]);
        let rect = h.state().1;
        assert!(rect.min.y >= 0.0 && rect.max.y <= 400.0, "{rect:?}");
        let sign = h.get_by_role_and_label(Role::Button, &sign_label);
        assert!(sign.rect().max.y <= 400.0, "{:?}", sign.rect());
    }

    #[test]
    fn non_https_origin_is_marked_and_keeps_its_scheme() {
        let _l = crate::test_locale("en");
        let mut p = pending(PinState::Ok, RememberPin::Never);
        p.req.request.origin = format!("http://{}.example.vn", "a".repeat(200));
        let h = measured_harness(p, [860.0, 560.0]);
        assert!(
            h.query_by_label(&t!("connect.not_https")).is_some(),
            "the non-https marker is missing"
        );
        let origin_shown = h
            .query_all_by(|n| {
                n.role() == Role::Label
                    && n.value()
                        .is_some_and(|v| v.starts_with("http://…") && v.contains(".example.vn "))
            })
            .count();
        assert_eq!(origin_shown, 1, "scheme and domain must both stay visible");

        // An https origin gets no marker.
        let h = measured_harness(pending(PinState::Ok, RememberPin::Never), [860.0, 560.0]);
        assert!(h.query_by_label(&t!("connect.not_https")).is_none());
    }

    const SHA: &str = "9F2C4B1D7A0E33C85F6A91B2D4E7C0183A5B6C7D8E9F00112233445566778899";

    /// A PDF request as the gateway describes it (values per ruling R2).
    fn pdf_pending(timestamp: (DetailLabel, &str), preview: bool) -> PendingApproval {
        use ovnp_core::{DetailRow, DocumentDetails};
        let (mut req, rx) = request(1, PinState::Ok);
        std::mem::forget(rx);
        let row = |label, value: &str| DetailRow {
            label,
            value: value.into(),
        };
        let mut sha = SHA.to_owned();
        sha.replace_range(60.., "41AB");
        req.request.document.name = "hop-dong-12.pdf".into();
        req.request.document.kind = "pdf".into();
        req.request.document.details = Some(DocumentDetails {
            kind: DocumentKind::Pdf,
            size_bytes: 319_488,
            rows: vec![
                row(DetailLabel::FileName, "hop-dong-12.pdf"),
                row(DetailLabel::Title, "Hợp đồng mua bán số 12/2026"),
                row(DetailLabel::Pages, "4|1.7"),
                row(DetailLabel::Appearance, "1|bottom-right"),
                row(timestamp.0, timestamp.1),
                row(DetailLabel::Sha256, &sha),
            ],
            warnings: vec![DetailWarning::AlreadySigned { count: 1 }],
        });
        if preview {
            req.request.document.preview = Some(std::sync::Arc::from(&b"%PDF-1.7\n%made up"[..]));
        }
        PendingApproval::new(req, RememberPin::Never)
    }

    fn y_of(h: &Harness<'_, PendingApproval>, label: &str) -> f32 {
        h.query_by_label(label)
            .unwrap_or_else(|| panic!("{label} missing"))
            .rect()
            .min
            .y
    }

    /// In a window too short for the whole PDF dialog, the PIN field
    /// that takes the cursor is scrolled into view.
    #[test]
    fn autofocused_pin_field_is_scrolled_into_view() {
        let _l = crate::test_locale("en");
        let mut p = pdf_pending((DetailLabel::TimestampDefault, "tsa.ca.gov.vn"), false);
        p.autofocus_at = Some(Instant::now());
        let height = 300.0;
        let mut h = Harness::builder()
            .with_size([480.0, height])
            .build_ui_state(
                {
                    let mut fonts_ready = false;
                    move |ui, p: &mut PendingApproval| {
                        if !fonts_ready {
                            crate::fonts::install_fonts(ui.ctx());
                            theme::apply_theme(ui.ctx(), false);
                            fonts_ready = true;
                            return;
                        }
                        let pal = theme::palette(false);
                        let _ = approval_modal(ui, p, &pal);
                    }
                },
                p,
            );
        h.run_steps(12);
        let label = t!("sign.pin").into_owned();
        let pin = h.get_by_label(&label);
        let r = pin.rect();
        assert!(
            r.min.y >= 0.0 && r.max.y <= height,
            "PIN field at {r:?} is outside a window {height} high"
        );
    }

    #[test]
    fn pdf_dialog_shows_rows() {
        let _l = crate::test_locale("en");
        let h = harness(pdf_pending(
            (DetailLabel::TimestampDefault, "tsa.ca.gov.vn"),
            false,
        ));
        let texts = [
            t!("sign.file_name").into_owned(),
            "hop-dong-12.pdf".into(),
            t!("sign.pdf_title").into_owned(),
            "Hợp đồng mua bán số 12/2026".into(),
            t!("sign.pages").into_owned(),
            "4 pages · 312.0 KB · PDF 1.7".into(),
            t!("sign.appearance").into_owned(),
            "page 1, bottom right".into(),
            t!("sign.timestamp").into_owned(),
            "tsa.ca.gov.vn (default)".into(),
            t!("sign.sha256").into_owned(),
            "9F2C…41AB".into(),
        ];
        let ys: Vec<f32> = texts.iter().step_by(2).map(|t| y_of(&h, t)).collect();
        assert!(ys.windows(2).all(|w| w[0] < w[1]), "{ys:?}");
        for value in texts.iter().skip(1).step_by(2) {
            assert!(h.query_by_label(value).is_some(), "{value} missing");
        }
        assert!(
            h.query_by_label(SHA).is_none(),
            "the full hash is not shown"
        );
        // The PDF rows are the whole list: no generic Format or Digest row.
        for gone in [t!("sign.format"), t!("sign.digest")] {
            assert!(h.query_by_label(&gone).is_none(), "{gone} shown for a PDF");
        }
        let size = "312.0 KB";
        assert!(
            h.query_by_label(&t!("sign.format_pdf", size = size))
                .is_none()
        );
        let warn = t!("sign.already_signed_one").into_owned();
        assert!(h.query_by_label(&warn).is_some(), "{warn} missing");
    }

    #[test]
    fn pdf_dialog_in_vietnamese() {
        let _l = crate::test_locale("vi");
        let h = harness(pdf_pending(
            (DetailLabel::TimestampDefault, "tsa.ca.gov.vn"),
            false,
        ));
        for text in [
            "4 trang · 312,0 KB · PDF 1.7",
            "trang 1, góc dưới bên phải",
            "tsa.ca.gov.vn (mặc định)",
            "Tệp đã có 1 chữ ký. Chữ ký đó vẫn còn hiệu lực.",
        ] {
            assert!(h.query_by_label(text).is_some(), "{text} missing");
        }
    }

    #[test]
    fn pdf_timestamp_row_forms() {
        let _l = crate::test_locale("en");
        let h = harness(pdf_pending(
            (DetailLabel::Timestamp, "tsa.example.org"),
            false,
        ));
        assert!(h.query_by_label("tsa.example.org").is_some());
        assert!(h.query_by_label("tsa.example.org (default)").is_none());
        let h = harness(pdf_pending((DetailLabel::Timestamp, ""), false));
        assert!(h.query_by_label(&t!("sign.timestamp_none")).is_some());
    }

    #[test]
    fn pdf_values_never_panic_when_malformed() {
        let _l = crate::test_locale("en");
        let row = |label, value: &str| ovnp_core::DetailRow {
            label,
            value: value.into(),
        };
        let details = ovnp_core::DocumentDetails {
            kind: DocumentKind::Pdf,
            size_bytes: 10,
            rows: vec![],
            warnings: vec![],
        };
        assert_eq!(
            detail_value(&row(DetailLabel::Pages, "garbage"), &details),
            "garbage"
        );
        assert_eq!(
            detail_value(&row(DetailLabel::Pages, "x|1.7"), &details),
            "x|1.7"
        );
        assert_eq!(
            detail_value(&row(DetailLabel::Appearance, "2"), &details),
            "2"
        );
        assert_eq!(
            detail_value(&row(DetailLabel::Appearance, "2|elsewhere"), &details),
            "2|elsewhere"
        );
        assert_eq!(
            detail_value(&row(DetailLabel::Sha256, "ABCD"), &details),
            "ABCD"
        );
        assert_eq!(detail_value(&row(DetailLabel::Title, "—"), &details), "—");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn preview_button_only_with_bytes() {
        let _l = crate::test_locale("en");
        let label = t!("sign.open_preview").into_owned();
        let h = harness(pdf_pending((DetailLabel::Timestamp, ""), false));
        assert!(h.query_by_label(&label).is_none());
        let h = harness(read_by_ovnp(vec![]));
        assert!(h.query_by_label(&label).is_none());

        crate::preview::LAUNCHED.with(|l| l.borrow_mut().clear());
        let mut h = harness(pdf_pending((DetailLabel::Timestamp, ""), true));
        h.get_by_role_and_label(Role::Button, &label).click();
        h.run_steps(2);
        let path = h
            .state()
            .preview
            .as_ref()
            .expect("file made")
            .path()
            .to_path_buf();
        assert!(path.exists());
        // Pressing again shows the same file.
        h.get_by_role_and_label(Role::Button, &label).click();
        h.run_steps(2);
        let launched = crate::preview::LAUNCHED.with(|l| l.borrow().clone());
        assert_eq!(launched, vec![path.clone(), path.clone()]);
        // Closing the dialog deletes it.
        let mut p = std::mem::replace(h.state_mut(), pending(PinState::Ok, RememberPin::Never));
        assert!(path.exists());
        p.preview = None;
        assert!(!path.exists());
    }

    #[test]
    fn timestamp_failed_toast() {
        let _l = crate::test_locale("en");
        let failed = Outcome::Error(ovnp_core::OvnpError::TimestampFailed.to_string());
        assert_eq!(
            failure_text(&failed),
            t!("sign.timestamp_failed").into_owned()
        );
        let lookalike = Outcome::Error("PKCS#11 error: timestamp failed: Timeout".into());
        assert_eq!(failure_text(&lookalike), t!("toast.failed").into_owned());
        let other = Outcome::Error("PKCS#11 error: something else".into());
        assert_eq!(failure_text(&other), t!("toast.failed").into_owned());
    }
}
