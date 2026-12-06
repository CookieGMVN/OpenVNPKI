//! Debug builds only: `OVNP_SCREENSHOT=out.png cargo run -p ovnp` renders a
//! few frames, saves one as PNG and quits. Optional overrides, none of which
//! are saved: `OVNP_SHOT_PAGE=tokens|requests|sites|settings`,
//! `OVNP_SHOT_THEME=light|dark`, `OVNP_SHOT_LANG=en|vi`, `OVNP_SHOT_WAITING=n`.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use egui::{Theme, ViewportCommand};

use crate::app::Page;

pub struct Shot {
    path: PathBuf,
    page: Option<Page>,
    theme: Option<Theme>,
    lang: Option<String>,
    pub waiting: Option<usize>,
    frames: u32,
    saved: Arc<AtomicBool>,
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
            frames: 0,
            saved: Arc::new(AtomicBool::new(false)),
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

    pub fn tick(&mut self, ctx: &egui::Context) {
        self.frames += 1;
        if self.frames == 20 {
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
        if self.saved.load(Ordering::SeqCst) || self.frames > 600 {
            ctx.send_viewport_cmd(ViewportCommand::Close);
        }
        ctx.request_repaint();
    }
}
