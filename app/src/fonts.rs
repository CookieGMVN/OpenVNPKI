//! Embedded fonts: Be Vietnam Pro for the UI, JetBrains Mono for codes,
//! serials and ports. Both are under the SIL Open Font License; the licence
//! texts sit next to the files in `assets/fonts/`.

use std::sync::Arc;

use egui::{FontData, FontDefinitions, FontFamily, FontId};

const UI_REGULAR: &[u8] = include_bytes!("../assets/fonts/BeVietnamPro-Regular.ttf");
const UI_SEMIBOLD: &[u8] = include_bytes!("../assets/fonts/BeVietnamPro-SemiBold.ttf");
const MONO: &[u8] = include_bytes!("../assets/fonts/JetBrainsMono-Regular.ttf");

/// Family name for the semibold UI face. egui has no font weights, so the
/// semibold face is its own family.
const SEMIBOLD: &str = "semibold";

pub fn install_fonts(ctx: &egui::Context) {
    let mut fonts = FontDefinitions::default();
    for (name, bytes) in [
        ("BeVietnamPro-Regular", UI_REGULAR),
        ("BeVietnamPro-SemiBold", UI_SEMIBOLD),
        ("JetBrainsMono-Regular", MONO),
    ] {
        fonts
            .font_data
            .insert(name.to_owned(), Arc::new(FontData::from_static(bytes)));
    }

    // egui's bundled fonts stay behind ours as glyph fallbacks.
    let fallback = fonts
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "BeVietnamPro-Regular".to_owned());
    fonts
        .families
        .entry(FontFamily::Monospace)
        .or_default()
        .insert(0, "JetBrainsMono-Regular".to_owned());
    let mut semibold = vec![
        "BeVietnamPro-SemiBold".to_owned(),
        "BeVietnamPro-Regular".to_owned(),
    ];
    semibold.extend(fallback);
    fonts
        .families
        .insert(FontFamily::Name(SEMIBOLD.into()), semibold);

    ctx.set_fonts(fonts);
}

/// The semibold UI face at `size`.
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name(SEMIBOLD.into()))
}

/// JetBrains Mono at `size`.
pub fn mono(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
