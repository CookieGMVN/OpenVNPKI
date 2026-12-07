use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleSource {
    /// OVNP's own OpenSC build, inside the app bundle.
    Bundled,
    System,
    Custom,
}

/// File name of the OpenSC build (with the Feitian Castle emulator) that
/// ships inside the app, in `Contents/Frameworks`.
pub const BUNDLED_MODULE_FILE: &str = "opensc-castle-pkcs11.so";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModuleInfo {
    pub path: PathBuf,
    pub source: ModuleSource,
}

/// Well-known PKCS#11 module locations for the current OS.
pub fn known_module_paths() -> Vec<PathBuf> {
    let paths: &[&str] = if cfg!(target_os = "macos") {
        &[
            "/opt/homebrew/lib/opensc-pkcs11.so",
            "/usr/local/lib/opensc-pkcs11.so",
            "/Library/OpenSC/lib/opensc-pkcs11.so",
            "/usr/local/lib/libeTPkcs11.dylib",
        ]
    } else if cfg!(target_os = "windows") {
        &[
            r"C:\Windows\System32\opensc-pkcs11.dll",
            r"C:\Windows\System32\eTPKCS11.dll",
        ]
    } else {
        &[
            "/usr/lib/x86_64-linux-gnu/opensc-pkcs11.so",
            "/usr/lib/opensc-pkcs11.so",
            "/usr/lib/libeTPkcs11.so",
        ]
    };
    paths.iter().map(PathBuf::from).collect()
}

/// Where the bundled OpenSC sits for the app binary at `exe`
/// (`…/X.app/Contents/MacOS/ovnp`), or `None` outside an app bundle.
pub fn bundled_module_path(exe: &Path) -> Option<PathBuf> {
    let macos = exe.parent()?;
    let contents = macos.parent()?;
    if macos.file_name()? != "MacOS" || contents.file_name()? != "Contents" {
        return None;
    }
    Some(contents.join("Frameworks").join(BUNDLED_MODULE_FILE))
}

/// `bundled_module_path` for the running binary, with symlinks resolved:
/// started through a link, `exe` is the link, not the file in the bundle.
pub fn bundled_module_for_exe(exe: &Path) -> Option<PathBuf> {
    let real = std::fs::canonicalize(exe).unwrap_or_else(|_| exe.to_path_buf());
    bundled_module_path(&real)
}

fn is_bundled_copy(path: &Path) -> bool {
    path.file_name().is_some_and(|n| n == BUNDLED_MODULE_FILE)
}

fn is_opensc(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("opensc-pkcs11"))
}

/// Modules that exist on disk: the bundled OpenSC, known system paths, then
/// user-supplied custom paths. Missing files and duplicates are dropped.
pub fn discover_modules(custom: &[PathBuf]) -> Vec<ModuleInfo> {
    let bundled = std::env::current_exe()
        .ok()
        .and_then(|exe| bundled_module_for_exe(&exe));
    discover_from(bundled, &known_module_paths(), custom)
}

/// `discover_modules` with the bundled path and known paths given. When the
/// bundled OpenSC exists, a system OpenSC is not loaded: two OpenSC stacks
/// talking to one card can reset each other's secure-messaging session.
/// Neither is another copy of the bundled module the user added by hand
/// (the adapter's docs used to say to); any other OpenSC they added is.
pub fn discover_from(
    bundled: Option<PathBuf>,
    known: &[PathBuf],
    custom: &[PathBuf],
) -> Vec<ModuleInfo> {
    let bundled = bundled.filter(|p| p.is_file());
    let have_bundled = bundled.is_some();
    let mut out: Vec<ModuleInfo> = Vec::new();
    let candidates = bundled
        .into_iter()
        .map(|p| (p, ModuleSource::Bundled))
        .chain(
            known
                .iter()
                .filter(|p| !(have_bundled && is_opensc(p)))
                .cloned()
                .map(|p| (p, ModuleSource::System)),
        )
        .chain(
            custom
                .iter()
                .filter(|p| !(have_bundled && is_bundled_copy(p)))
                .cloned()
                .map(|p| (p, ModuleSource::Custom)),
        );
    for (path, source) in candidates {
        if path.is_file() && !out.iter().any(|m| m.path == path) {
            out.push(ModuleInfo { path, source });
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discover_keeps_existing_custom_and_drops_missing() {
        let f = tempfile::NamedTempFile::new().unwrap();
        let mods = discover_modules(&[f.path().to_path_buf(), "/no/such.so".into()]);
        assert!(
            mods.iter()
                .any(|m| m.path == f.path() && m.source == ModuleSource::Custom)
        );
        assert!(!mods.iter().any(|m| m.path.as_os_str() == "/no/such.so"));
    }

    #[test]
    fn the_bundled_module_sits_in_the_app_frameworks_folder() {
        let exe = Path::new("/Applications/OpenVNPKI.app/Contents/MacOS/ovnp");
        assert_eq!(
            bundled_module_path(exe),
            Some(PathBuf::from(
                "/Applications/OpenVNPKI.app/Contents/Frameworks/opensc-castle-pkcs11.so"
            ))
        );
        // A bare binary (cargo run) has no bundle around it.
        assert_eq!(bundled_module_path(Path::new("ovnp")), None);
    }

    /// Two OpenSC stacks talking to one ePass2003 reset each other's
    /// secure-messaging session, so the bundled OpenSC replaces the system
    /// one. Other drivers and the user's own libraries stay.
    #[test]
    fn the_bundled_module_replaces_system_opensc() {
        let dir = tempfile::tempdir().unwrap();
        let file = |name: &str| {
            let p = dir.path().join(name);
            std::fs::write(&p, b"").unwrap();
            p
        };
        let bundled = file("opensc-castle-pkcs11.so");
        let system_opensc = file("opensc-pkcs11.so");
        let vendor = file("libeTPkcs11.dylib");
        let mine = file("libmine.dylib");
        let known = vec![system_opensc.clone(), vendor.clone()];

        let mods = discover_from(Some(bundled.clone()), &known, std::slice::from_ref(&mine));
        let listed: Vec<_> = mods.iter().map(|m| (&m.path, &m.source)).collect();
        assert_eq!(
            listed,
            [
                (&bundled, &ModuleSource::Bundled),
                (&vendor, &ModuleSource::System),
                (&mine, &ModuleSource::Custom),
            ]
        );

        // Added by hand, system OpenSC is still loaded.
        let mods = discover_from(
            Some(bundled.clone()),
            &known,
            std::slice::from_ref(&system_opensc),
        );
        assert!(
            mods.iter()
                .any(|m| m.path == system_opensc && m.source == ModuleSource::Custom)
        );

        // Without the bundled file, nothing changes.
        let gone = dir.path().join("missing").join("opensc-castle-pkcs11.so");
        let mods = discover_from(Some(gone), &known, &[]);
        assert_eq!(mods.len(), 2);
        assert_eq!(mods[0].path, system_opensc);
    }

    /// The adapter README used to say to add the module by hand. That
    /// copy would be a second OpenSC next to the bundled one.
    #[test]
    fn a_hand_added_copy_of_the_bundled_module_is_not_loaded() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("app")).unwrap();
        std::fs::create_dir_all(dir.path().join("out")).unwrap();
        let bundled = dir.path().join("app").join(BUNDLED_MODULE_FILE);
        let copy = dir.path().join("out").join(BUNDLED_MODULE_FILE);
        std::fs::write(&bundled, b"").unwrap();
        std::fs::write(&copy, b"").unwrap();

        let mods = discover_from(Some(bundled.clone()), &[], std::slice::from_ref(&copy));
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].path, bundled);

        // Without a bundled module, the copy is the user's OpenSC.
        let mods = discover_from(None, &[], std::slice::from_ref(&copy));
        assert_eq!(mods.len(), 1);
        assert_eq!(mods[0].path, copy);
    }

    #[test]
    fn a_symlinked_binary_still_finds_the_bundled_module() {
        let dir = tempfile::tempdir().unwrap();
        let macos = dir.path().join("OpenVNPKI.app/Contents/MacOS");
        std::fs::create_dir_all(&macos).unwrap();
        std::fs::write(macos.join("ovnp"), b"").unwrap();
        let link = dir.path().join("ovnp");
        std::os::unix::fs::symlink(macos.join("ovnp"), &link).unwrap();
        let expected = std::fs::canonicalize(dir.path())
            .unwrap()
            .join("OpenVNPKI.app/Contents/Frameworks")
            .join(BUNDLED_MODULE_FILE);
        assert_eq!(bundled_module_for_exe(&link), Some(expected));
    }

    /// scripts/package-macos.sh (used by make-dev-app.sh and the release
    /// workflow) copies the module under this name.
    #[test]
    fn the_bundle_script_uses_the_same_file_name() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/package-macos.sh");
        let text = std::fs::read_to_string(script).unwrap();
        assert!(text.contains(&format!("Contents/Frameworks/{BUNDLED_MODULE_FILE}")));
    }

    #[test]
    fn known_paths_include_homebrew_opensc_on_macos() {
        #[cfg(target_os = "macos")]
        assert!(known_module_paths().contains(&"/opt/homebrew/lib/opensc-pkcs11.so".into()));
    }
}
