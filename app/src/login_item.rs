//! "Start OpenVNPKI when I log in": a per-user LaunchAgent on macOS.

use std::io;
use std::path::{Path, PathBuf};

/// The LaunchAgent label and file name.
pub const LABEL: &str = "vn.openvnpki.ovnp";
/// Passed by the LaunchAgent: start with the window hidden (tray only).
pub const BACKGROUND_ARG: &str = "--background";

/// `~/Library/LaunchAgents` on macOS; `None` elsewhere.
// TODO(M3): Windows (Run registry key) and Linux (XDG autostart).
pub fn launch_agents_dir() -> Option<PathBuf> {
    if cfg!(target_os = "macos") {
        std::env::var_os("HOME").map(|home| PathBuf::from(home).join("Library/LaunchAgents"))
    } else {
        None
    }
}

pub fn plist_path(dir: &Path) -> PathBuf {
    dir.join(format!("{LABEL}.plist"))
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

/// The LaunchAgent that starts `exe` in the background at login.
pub fn plist(exe: &Path) -> String {
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>{LABEL}</string>
  <key>ProgramArguments</key>
  <array>
    <string>{}</string>
    <string>{BACKGROUND_ARG}</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>ProcessType</key>
  <string>Interactive</string>
</dict>
</plist>
"#,
        xml_escape(&exe.to_string_lossy())
    )
}

/// Writes (enabled) or removes (disabled) the LaunchAgent in `dir`.
/// Removing one that is not there is not an error.
pub fn apply(dir: &Path, enabled: bool, exe: &Path) -> io::Result<()> {
    let path = plist_path(dir);
    if enabled {
        let want = plist(exe);
        if std::fs::read_to_string(&path).is_ok_and(|have| have == want) {
            return Ok(());
        }
        std::fs::create_dir_all(dir)?;
        std::fs::write(&path, want)
    } else {
        match std::fs::remove_file(&path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
            other => other,
        }
    }
}

/// True if `exe` runs from inside a macOS `.app` bundle. Only then does
/// startup rewrite the LaunchAgent: a binary run from a build folder must
/// not point the login item at itself.
pub fn in_app_bundle(exe: &Path) -> bool {
    exe.to_string_lossy().contains(".app/Contents/MacOS/")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_agent_written_and_removed_in_given_dir() {
        let home = tempfile::tempdir().unwrap();
        let dir = home.path().join("Library/LaunchAgents");
        let exe = Path::new("/Applications/Open VNPKI.app/Contents/MacOS/ovnp&x");
        apply(&dir, true, exe).unwrap();
        let text = std::fs::read_to_string(plist_path(&dir)).unwrap();
        assert!(
            text.contains("<string>vn.openvnpki.ovnp</string>"),
            "{text}"
        );
        assert!(
            text.contains(
                "<string>/Applications/Open VNPKI.app/Contents/MacOS/ovnp&amp;x</string>"
            ),
            "{text}"
        );
        assert!(text.contains("<string>--background</string>"));
        assert!(text.contains("<key>RunAtLoad</key>\n  <true/>"));
        assert_eq!(
            plist_path(&dir).file_name().unwrap(),
            "vn.openvnpki.ovnp.plist"
        );

        apply(&dir, false, exe).unwrap();
        assert!(!plist_path(&dir).exists());
        // Removing again is fine.
        apply(&dir, false, exe).unwrap();
    }

    #[test]
    fn only_executables_inside_an_app_bundle_count() {
        for exe in [
            "/Applications/OpenVNPKI.app/Contents/MacOS/ovnp",
            "/Users/a/Applications/Open VNPKI.app/Contents/MacOS/ovnp",
        ] {
            assert!(in_app_bundle(Path::new(exe)), "{exe}");
        }
        for exe in [
            "/Users/a/openvnpki/target/release/ovnp",
            "/Users/a/openvnpki/target/debug/ovnp",
            "/Applications/OpenVNPKI.app/ovnp",
            "/Users/a/my.app.tools/ovnp",
            "C:\\Program Files\\OVNP\\ovnp.exe",
        ] {
            assert!(!in_app_bundle(Path::new(exe)), "{exe}");
        }
    }

    #[test]
    fn launch_agents_dir_is_under_home_on_macos() {
        if cfg!(target_os = "macos") {
            let dir = launch_agents_dir().unwrap();
            assert!(dir.ends_with("Library/LaunchAgents"), "{dir:?}");
        } else {
            assert!(launch_agents_dir().is_none());
        }
    }
}
