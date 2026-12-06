//! OVNP desktop app: the egui shell around the token worker.

mod app;
mod approval;
#[cfg(debug_assertions)]
mod debug_shot;
mod fonts;
mod nav;
mod pages;
mod status_bar;
mod theme;
mod wiring;

rust_i18n::i18n!("locales", fallback = "en");

const ICON_PNG: &[u8] = include_bytes!("../assets/icon-256.png");

/// The settings directory. Debug builds accept `OVNP_CONFIG_DIR` so manual
/// tests can use a throwaway one.
fn config_dir() -> std::path::PathBuf {
    #[cfg(debug_assertions)]
    if let Some(dir) = std::env::var_os("OVNP_CONFIG_DIR") {
        return dir.into();
    }
    ovnp_store::default_config_dir()
}

fn main() -> eframe::Result {
    // Before any other thread exists (see `init_local_offset`).
    app::init_local_offset();
    let store = match ovnp_store::Store::open(&config_dir()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("ovnp: cannot open settings: {e}");
            std::process::exit(1);
        }
    };

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("OpenVNPKI")
        .with_inner_size([860.0, 560.0])
        .with_resizable(false)
        .with_maximize_button(false);
    match eframe::icon_data::from_png_bytes(ICON_PNG) {
        Ok(icon) => viewport = viewport.with_icon(icon),
        Err(e) => eprintln!("ovnp: bad embedded icon: {e}"),
    }
    let options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    eframe::run_native(
        "OpenVNPKI",
        options,
        Box::new(move |cc| {
            let runtime = wiring::start_runtime(&store, cc.egui_ctx.clone());
            Ok(Box::new(app::OvnpApp::new(&cc.egui_ctx, store, runtime)))
        }),
    )
}

/// The rust-i18n locale is global: tests that depend on it hold this guard.
#[cfg(test)]
static LOCALE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Serializes a locale-dependent test and switches to `lang`.
#[cfg(test)]
pub fn test_locale(lang: &str) -> std::sync::MutexGuard<'static, ()> {
    let guard = LOCALE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    rust_i18n::set_locale(lang);
    guard
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    fn flatten(prefix: &str, v: &serde_yaml_ng::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_yaml_ng::Value::Mapping(m) => {
                for (k, v) in m {
                    let k = k.as_str().expect("string key");
                    let key = if prefix.is_empty() {
                        k.to_owned()
                    } else {
                        format!("{prefix}.{k}")
                    };
                    flatten(&key, v, out);
                }
            }
            _ => {
                out.insert(prefix.to_owned());
            }
        }
    }

    fn keys(src: &str) -> BTreeSet<String> {
        let v: serde_yaml_ng::Value = serde_yaml_ng::from_str(src).expect("valid yaml");
        let mut out = BTreeSet::new();
        flatten("", &v, &mut out);
        out.remove("_version");
        out
    }

    const EN: &str = include_str!("../locales/en.yml");
    const VI: &str = include_str!("../locales/vi.yml");

    #[test]
    fn locales_have_same_keys() {
        let en = keys(EN);
        let vi = keys(VI);
        assert!(!en.is_empty());
        let only_en: Vec<_> = en.difference(&vi).collect();
        let only_vi: Vec<_> = vi.difference(&en).collect();
        assert!(
            only_en.is_empty() && only_vi.is_empty(),
            "only in en: {only_en:?}, only in vi: {only_vi:?}"
        );
    }

    #[test]
    fn no_emoji_in_locales() {
        for (name, src) in [("en.yml", EN), ("vi.yml", VI)] {
            for (i, c) in src.chars().enumerate() {
                let u = c as u32;
                assert!(
                    !(0x1F300..=0x1FAFF).contains(&u) && !(0x2600..=0x27BF).contains(&u),
                    "{name}: emoji-range char {c:?} (U+{u:04X}) at char {i}"
                );
            }
        }
    }
}
