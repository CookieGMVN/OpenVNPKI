//! Debug builds only: `OVNP_SCREENSHOT=out.png cargo run -p ovnp` renders a
//! few frames, saves one as PNG and quits. Optional overrides, none of which
//! are saved:
//! - `OVNP_SHOT_PAGE=tokens|requests|sites|settings`,
//!   `OVNP_SHOT_THEME=light|dark`, `OVNP_SHOT_LANG=en|vi`,
//!   `OVNP_SHOT_WAITING=n` (the nav badge);
//! - `OVNP_SHOT_PROMPT=approval|wrong_pin|connect|banner|invoice|pdf` stages a
//!   fake prompt (its reply goes nowhere; nothing can be signed through it);
//!   `invoice` is an XML e-invoice as `POST /v1/sign/xml` shows it, with what
//!   OVNP read from it and, with `OVNP_SHOT_MISMATCH=1`, a seller warning;
//!   `pdf` is a made-up PDF as `POST /v1/sign/pdf` shows it, with a few
//!   bytes for the Open in Preview button (pressing it opens that file);
//!   `OVNP_SHOT_SUMMARY=text` replaces the document summary;
//! - `OVNP_SHOT_PAUSED=1` pauses the gateway (the status bar says so);
//! - `OVNP_SHOT_ADD_SITE=text` opens the Add site dialog with `text`;
//! - `OVNP_SHOT_CHANGE_PIN=empty|mismatch|done` opens the Change PIN dialog
//!   for a made-up token (pressing Change reaches no token);
//! - `OVNP_SHOT_HIDE=1` closes the window (which hides it) after 10 frames;
//! - `OVNP_SHOT_ON_PROMPT=1` waits for a real prompt to be on screen for 20
//!   frames before saving (the hidden-window spike).

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use egui::{Theme, ViewportCommand};
use ovnp_core::{
    CertId, CertInfo, DetailLabel, DetailRow, DetailWarning, DigestAlg, DocumentDetails,
    DocumentKind, DocumentMeta, KeyKind, PinState, SignRequest, TokenInfo,
};
use ovnp_gateway::{ApprovalDecision, ApprovalRequest, ConnectRequest};
use time::OffsetDateTime;
use tokio::sync::oneshot;

use crate::app::Page;

/// A prompt put straight into the queue.
pub enum Staged {
    Approval {
        req: Box<ApprovalRequest>,
        set_aside: bool,
    },
    Connect(ConnectRequest),
}

pub struct Shot {
    path: PathBuf,
    page: Option<Page>,
    theme: Option<Theme>,
    lang: Option<String>,
    pub waiting: Option<usize>,
    pub paused: bool,
    pub add_site: Option<String>,
    pub change_pin: Option<String>,
    prompt: Option<String>,
    hide: bool,
    on_prompt: bool,
    frames: u32,
    prompt_frames: u32,
    started: Instant,
    requested: bool,
    saved: Arc<AtomicBool>,
    /// Keeps staged replies open so the prompts are not seen as withdrawn.
    held_approvals: Vec<oneshot::Receiver<ApprovalDecision>>,
    held_connects: Vec<oneshot::Receiver<bool>>,
}

const TIMEOUT: Duration = Duration::from_secs(90);

fn unix_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or_default()
}

impl Shot {
    pub fn from_env() -> Option<Shot> {
        let path = std::env::var_os("OVNP_SCREENSHOT")?.into();
        let var = |k: &str| std::env::var(k).ok();
        Some(Shot {
            path,
            page: var("OVNP_SHOT_PAGE").and_then(|p| match p.as_str() {
                "tokens" => Some(Page::Tokens),
                "requests" => Some(Page::Requests),
                "sites" => Some(Page::Sites),
                "settings" => Some(Page::Settings),
                _ => None,
            }),
            theme: var("OVNP_SHOT_THEME").and_then(|t| match t.as_str() {
                "light" => Some(Theme::Light),
                "dark" => Some(Theme::Dark),
                _ => None,
            }),
            lang: var("OVNP_SHOT_LANG"),
            waiting: var("OVNP_SHOT_WAITING").and_then(|n| n.parse().ok()),
            paused: var("OVNP_SHOT_PAUSED").is_some(),
            add_site: var("OVNP_SHOT_ADD_SITE"),
            change_pin: var("OVNP_SHOT_CHANGE_PIN"),
            prompt: var("OVNP_SHOT_PROMPT"),
            hide: var("OVNP_SHOT_HIDE").is_some(),
            on_prompt: var("OVNP_SHOT_ON_PROMPT").is_some(),
            frames: 0,
            prompt_frames: 0,
            started: Instant::now(),
            requested: false,
            saved: Arc::new(AtomicBool::new(false)),
            held_approvals: Vec::new(),
            held_connects: Vec::new(),
        })
    }

    pub fn apply(&self, ctx: &egui::Context, page: &mut Page) {
        if let Some(p) = self.page {
            *page = p;
        }
        if let Some(t) = self.theme {
            ctx.set_theme(t);
        }
        if let Some(l) = &self.lang {
            rust_i18n::set_locale(l);
        }
    }

    /// Whether closing the window should quit (rather than hide) now.
    pub fn allows_close(&self) -> bool {
        !self.hide || self.done()
    }

    fn done(&self) -> bool {
        self.saved.load(Ordering::SeqCst) || self.started.elapsed() > TIMEOUT
    }

    /// The fake prompt asked for by `OVNP_SHOT_PROMPT`, using the first
    /// certificate on a plugged-in token when there is one.
    pub fn staged_prompt(&mut self, tokens: &[TokenInfo]) -> Option<Staged> {
        let kind = self.prompt.clone()?;
        let origin = "https://einvoice.example.vn".to_string();
        if kind == "connect" {
            let (reply, rx) = oneshot::channel();
            self.held_connects.push(rx);
            return Some(Staged::Connect(ConnectRequest {
                origin: "https://hoadon.example.vn".into(),
                reply,
            }));
        }
        let found = tokens
            .iter()
            .find_map(|t| Some((t.certs.first()?.clone(), t.serial.clone())));
        let (cert, serial) = found.unwrap_or_else(|| (sample_cert(), "S1".into()));
        let (reply, rx) = oneshot::channel();
        self.held_approvals.push(rx);
        let wrong = kind == "wrong_pin";
        let document = if kind == "invoice" {
            invoice_document()
        } else if kind == "pdf" {
            pdf_document()
        } else {
            DocumentMeta {
                name: "Hóa đơn GTGT #000185".into(),
                kind: "xml".into(),
                summary: Some(
                    std::env::var("OVNP_SHOT_SUMMARY")
                        .unwrap_or_else(|_| "CÔNG TY CP XYZ · 12.540.000 ₫".into()),
                ),
                details: None,
                preview: None,
            }
        };
        let req = ApprovalRequest {
            id: 1,
            request: SignRequest {
                origin,
                cert_id: cert.id.clone(),
                digest_alg: DigestAlg::Sha256,
                digest: vec![
                    0x3f, 0x9a, 0x81, 0xc0, 0x77, 0xd2, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70,
                    0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02, 0x03, 0x04, 0x05,
                    0x06, 0x07, 0x0b, 0xe4, 0xc2, 0x1e,
                ],
                document,
            },
            cert,
            token_serial: serial,
            pin_state: if wrong {
                PinState::CountLow
            } else {
                PinState::Ok
            },
            previous_error: wrong.then(|| "pin_incorrect".into()),
            pin_remembered: kind == "remembered",
            reply,
        };
        Some(Staged::Approval {
            req: Box::new(req),
            set_aside: kind == "banner",
        })
    }

    pub fn tick(&mut self, ctx: &egui::Context, prompt_open: bool) {
        self.frames += 1;
        if self.hide && self.frames == 10 {
            eprintln!("ovnp-shot: closing the window at {} ms", unix_ms());
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        if prompt_open {
            self.prompt_frames += 1;
            if self.prompt_frames == 1 {
                eprintln!("ovnp-shot: prompt first painted at {} ms", unix_ms());
            }
        }
        let ready = if self.on_prompt {
            self.prompt_frames >= 20
        } else {
            self.frames >= 20
        };
        if ready && !self.requested {
            self.requested = true;
            let (path, saved) = (self.path.clone(), Arc::clone(&self.saved));
            ctx.request_screenshot(move |img| {
                let [w, h] = img.resolution();
                let bytes: Vec<u8> = img
                    .pixels()
                    .iter()
                    .flat_map(|c| c.to_srgba_unmultiplied())
                    .collect();
                if let Err(e) =
                    image::save_buffer(&path, &bytes, w as u32, h as u32, image::ColorType::Rgba8)
                {
                    eprintln!("ovnp: screenshot failed: {e}");
                }
                saved.store(true, Ordering::SeqCst);
            });
        }
        if self.done() {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        ctx.request_repaint();
    }
}

/// The sample invoice from `crates/xmldsig/tests/data`, as the gateway
/// describes it after reading it.
fn invoice_document() -> DocumentMeta {
    let name = "Hóa đơn giá trị gia tăng 1C26TAA #185";
    let row = |label, value: &str| DetailRow {
        label,
        value: value.into(),
    };
    let warnings = if std::env::var_os("OVNP_SHOT_MISMATCH").is_some() {
        vec![DetailWarning::SellerTaxCodeMismatch {
            invoice: "0109998887".into(),
            certificate: Some("0101234567".into()),
        }]
    } else {
        Vec::new()
    };
    DocumentMeta {
        name: name.into(),
        kind: "xml".into(),
        summary: None,
        details: Some(DocumentDetails {
            kind: DocumentKind::EInvoice,
            size_bytes: 1299,
            rows: vec![
                row(DetailLabel::Document, name),
                row(DetailLabel::Buyer, "CÔNG TY CP XYZ"),
                row(DetailLabel::Amount, "12.540.000 ₫"),
            ],
            warnings,
        }),
        preview: None,
    }
}

/// A made-up contract, as the gateway describes a PDF after reading it.
fn pdf_document() -> DocumentMeta {
    let row = |label, value: &str| DetailRow {
        label,
        value: value.into(),
    };
    DocumentMeta {
        name: "hop-dong-12.pdf".into(),
        kind: "pdf".into(),
        summary: None,
        details: Some(DocumentDetails {
            kind: DocumentKind::Pdf,
            size_bytes: 319_488,
            rows: vec![
                row(DetailLabel::FileName, "hop-dong-12.pdf"),
                row(DetailLabel::Title, "Hợp đồng mua bán số 12/2026"),
                row(DetailLabel::Pages, "4|1.7"),
                row(DetailLabel::Appearance, "1|bottom-right"),
                row(DetailLabel::TimestampDefault, "tsa.ca.gov.vn"),
                row(
                    DetailLabel::Sha256,
                    "9F2C4B1D7A0E33C85F6A91B2D4E7C0183A5B6C7D8E9F001122334455667741AB",
                ),
            ],
            warnings: vec![DetailWarning::AlreadySigned { count: 1 }],
        }),
        preview: Some(Arc::from(
            &b"%PDF-1.7\n% made-up sample for a screenshot\n"[..],
        )),
    }
}

fn sample_cert() -> CertInfo {
    let now = OffsetDateTime::now_utc();
    CertInfo {
        id: CertId("S1:01".into()),
        subject_cn: "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
        organization: None,
        tax_code: Some("0101234567".into()),
        personal_id: None,
        issuer_cn: "VNPT-CA".into(),
        serial_hex: "54010a7f3c91e208".into(),
        not_before: now - time::Duration::days(270),
        not_after: now + time::Duration::days(284),
        key: KeyKind::Rsa { bits: 2048 },
        sha256_fingerprint_hex: String::new(),
        der: Vec::new(),
    }
}

/// The Change PIN dialog for `OVNP_SHOT_CHANGE_PIN`, on a made-up token.
pub fn change_pin(look: &str) -> crate::pages::change_pin::ChangePin {
    use crate::pages::change_pin::{ChangePin, check};
    let mut d = ChangePin::new(
        "ovnp-shot".into(),
        "CÔNG TY TNHH GIẢI PHÁP ABC".into(),
        "SoftHSM v2 (OVNP Test)".into(),
    );
    match look {
        "mismatch" => {
            d.current.push_str("123456");
            d.new.push_str("246810");
            d.again.push_str("246801");
            d.error = check(&d.current, &d.new, &d.again, d.pin_len).err();
        }
        "done" => d.finish(Ok(())),
        _ => {}
    }
    d
}
