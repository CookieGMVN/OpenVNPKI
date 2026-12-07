//! The tray (menu bar) icon and its menu (`Tray.dc.html`): a status line,
//! "Review request…" while a sign request waits, Open, Pause and Quit.
//!
//! Menu clicks arrive on a channel through `MenuEvent::set_event_handler`,
//! which also wakes egui, so the menu works while the window is hidden.

use std::sync::Arc;
use std::sync::mpsc::{Receiver, channel};

use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{Icon, TrayIcon, TrayIconBuilder};

const TRAY_PNG: &[u8] = include_bytes!("../assets/tray-32.png");

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrayAction {
    Review,
    Open,
    TogglePause,
    Quit,
}

/// What the menu should say; compared with what it says now so the native
/// menu is only touched on a change.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TrayView {
    pub status: String,
    /// The "Review request from …" label while a sign request waits.
    pub review: Option<String>,
    pub open: String,
    pub pause: String,
    /// Pause/Resume does something only when there is a gateway.
    pub pause_enabled: bool,
    pub quit: String,
}

pub struct Tray {
    _icon: TrayIcon,
    menu: Menu,
    status: MenuItem,
    review: MenuItem,
    review_rule: PredefinedMenuItem,
    open: MenuItem,
    pause: MenuItem,
    quit: MenuItem,
    shown: TrayView,
    events: Receiver<MenuEvent>,
}

fn icon() -> Result<Icon, String> {
    let img = image::load_from_memory(TRAY_PNG)
        .map_err(|e| e.to_string())?
        .into_rgba8();
    let (w, h) = img.dimensions();
    Icon::from_rgba(img.into_raw(), w, h).map_err(|e| e.to_string())
}

/// Creates the tray icon. Call on the main thread once the event loop runs
/// (eframe's app-creation closure).
pub fn build_tray(ctx: egui::Context) -> Result<Tray, String> {
    let status = MenuItem::new("", false, None);
    let review = MenuItem::new("", true, None);
    let review_rule = PredefinedMenuItem::separator();
    let open = MenuItem::new("", true, None);
    // Off like `TrayView::default()`; `update` turns it on with a gateway.
    let pause = MenuItem::new("", false, None);
    let quit = MenuItem::new("", true, None);
    let menu = Menu::new();
    menu.append_items(&[
        &status,
        &PredefinedMenuItem::separator(),
        &open,
        &pause,
        &quit,
    ])
    .map_err(|e| e.to_string())?;

    let builder = TrayIconBuilder::new()
        .with_menu(Box::new(menu.clone()))
        .with_tooltip("OpenVNPKI");
    // A template image: macOS draws it from its alpha channel in the menu
    // bar's own colour, light or dark.
    #[cfg(target_os = "macos")]
    let builder = builder.with_icon_templated(icon()?);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.with_icon(icon()?);
    let tray_icon = builder.build().map_err(|e| e.to_string())?;

    let (tx, events) = channel();
    MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
        let _ = tx.send(event);
        ctx.request_repaint();
    })));

    Ok(Tray {
        _icon: tray_icon,
        menu,
        status,
        review,
        review_rule,
        open,
        pause,
        quit,
        shown: TrayView::default(),
        events,
    })
}

impl Tray {
    /// Menu clicks since the last call.
    pub fn actions(&self) -> Vec<TrayAction> {
        self.events
            .try_iter()
            .filter_map(|e| {
                if e.id == *self.review.id() {
                    Some(TrayAction::Review)
                } else if e.id == *self.open.id() {
                    Some(TrayAction::Open)
                } else if e.id == *self.pause.id() {
                    Some(TrayAction::TogglePause)
                } else if e.id == *self.quit.id() {
                    Some(TrayAction::Quit)
                } else {
                    None
                }
            })
            .collect()
    }

    /// Brings the menu in line with `view`.
    pub fn update(&mut self, view: TrayView) {
        if view == self.shown {
            return;
        }
        let old = std::mem::replace(&mut self.shown, view);
        let new = &self.shown;
        for (item, before, after) in [
            (&self.status, &old.status, &new.status),
            (&self.open, &old.open, &new.open),
            (&self.pause, &old.pause, &new.pause),
            (&self.quit, &old.quit, &new.quit),
        ] {
            if before != after {
                item.set_text(after);
            }
        }
        if old.pause_enabled != new.pause_enabled {
            self.pause.set_enabled(new.pause_enabled);
        }
        match (&old.review, &new.review) {
            (None, Some(text)) => {
                self.review.set_text(text);
                // After the status line and its separator.
                if let Err(e) = self
                    .menu
                    .insert_items(&[&self.review, &self.review_rule], 2)
                {
                    eprintln!("ovnp: tray menu: {e}");
                }
            }
            (Some(_), None) => {
                let _ = self.menu.remove(&self.review);
                let _ = self.menu.remove(&self.review_rule);
            }
            (Some(a), Some(b)) if a != b => self.review.set_text(b),
            _ => {}
        }
    }
}
