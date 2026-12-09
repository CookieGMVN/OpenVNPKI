//! OVNP desktop app: the egui shell around the token worker.

mod app;
mod approval;
#[cfg(debug_assertions)]
mod debug_shot;
mod dialogs;
mod fonts;
mod login_item;
mod nav;
mod notify;
mod pages;
#[cfg(target_os = "macos")]
mod preview;
// Used from the controller and Settings page added in later tasks.
#[allow(dead_code, unused_imports)]
mod safari;
mod status_bar;
mod theme;
mod tray;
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

/// Window options. On macOS OVNP runs as an accessory app: no Dock icon
/// and no menu bar of its own; it lives in the tray (menu bar extra).
fn native_options(viewport: egui::ViewportBuilder) -> eframe::NativeOptions {
    #[allow(unused_mut)]
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    #[cfg(target_os = "macos")]
    {
        options.event_loop_builder = Some(Box::new(|builder| {
            use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS};
            builder.with_activation_policy(ActivationPolicy::Accessory);
        }));
    }
    options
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

    // An installed app keeps the LaunchAgent in step with the setting, so it
    // follows the app when it moves. A binary run from a build folder
    // (`cargo run`, debug or release) leaves it alone.
    if let (Some(dir), Ok(exe)) = (login_item::launch_agents_dir(), std::env::current_exe())
        && login_item::in_app_bundle(&exe)
        && let Err(e) = login_item::apply(&dir, store.settings().start_at_login, &exe)
    {
        eprintln!("ovnp: could not update start at login: {e}");
    }
    // Started at login: stay in the tray until the user opens the window.
    let background = std::env::args().any(|a| a == login_item::BACKGROUND_ARG);

    let mut viewport = egui::ViewportBuilder::default()
        .with_title("OpenVNPKI")
        .with_inner_size([860.0, 560.0])
        .with_resizable(false)
        .with_maximize_button(false)
        .with_visible(!background);
    match eframe::icon_data::from_png_bytes(ICON_PNG) {
        Ok(icon) => viewport = viewport.with_icon(icon),
        Err(e) => eprintln!("ovnp: bad embedded icon: {e}"),
    }
    let options = native_options(viewport);
    eframe::run_native(
        "OpenVNPKI",
        options,
        Box::new(move |cc| {
            let runtime = wiring::start_runtime(&store, cc.egui_ctx.clone());
            let tray = match tray::build_tray(cc.egui_ctx.clone()) {
                Ok(tray) => Some(tray),
                Err(e) => {
                    eprintln!("ovnp: no tray icon: {e}");
                    None
                }
            };
            Ok(Box::new(app::OvnpApp::new(
                &cc.egui_ctx,
                store,
                runtime,
                tray,
            )))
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

#[cfg(all(test, target_os = "macos"))]
mod dock_tests {
    /// OVNP lives in the menu bar: on macOS it starts as an accessory app,
    /// so it has no Dock icon (the window still opens from the tray).
    #[test]
    fn macos_starts_without_dock_icon() {
        let options = super::native_options(egui::ViewportBuilder::default());
        assert!(options.event_loop_builder.is_some());
    }
}
