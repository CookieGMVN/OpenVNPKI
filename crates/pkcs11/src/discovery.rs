use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModuleSource {
    System,
    Custom,
}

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

/// Modules that exist on disk: known system paths first, then user-supplied
/// custom paths. Missing files and duplicates are dropped.
pub fn discover_modules(custom: &[PathBuf]) -> Vec<ModuleInfo> {
    let mut out: Vec<ModuleInfo> = Vec::new();
    let candidates = known_module_paths()
        .into_iter()
        .map(|p| (p, ModuleSource::System))
        .chain(custom.iter().cloned().map(|p| (p, ModuleSource::Custom)));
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
    fn known_paths_include_homebrew_opensc_on_macos() {
        #[cfg(target_os = "macos")]
        assert!(known_module_paths().contains(&"/opt/homebrew/lib/opensc-pkcs11.so".into()));
    }
}
