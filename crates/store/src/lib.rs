//! Persistence for OVNP: settings, allowed/blocked sites and the request log.

mod log;
mod settings;
mod sites;

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

pub use log::RequestLog;
pub use settings::{HttpsNotice, Language, RememberPin, Settings, ThemePref, valid_tsa_url};
pub use sites::{AllowedSite, BlockedSite, MAX_BLOCKED, SiteKind, Sites, normalize_origin};

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("built-in sites cannot be removed")]
    Builtin,
    #[error("invalid origin")]
    InvalidOrigin,
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
}

/// Platform config directory for OVNP.
pub fn default_config_dir() -> PathBuf {
    directories::ProjectDirs::from("vn", "OpenVNPKI", "OVNP")
        .map(|d| d.config_dir().to_path_buf())
        .unwrap_or_else(|| PathBuf::from(".ovnp"))
}

/// Mode with the group and other bits cleared. Never adds owner bits: a
/// directory the user made read-only stays read-only.
#[cfg(unix)]
fn without_group_other(mode: u32) -> u32 {
    mode & !0o077
}

/// Removing access from something that already exists is best effort: a
/// directory or file the user cannot chmod (owned by root after a `sudo`
/// run, an immutable flag, a filesystem without modes) keeps working as it
/// did before, with a warning.
#[cfg(unix)]
fn warn_not_tightened(path: &Path, e: &std::io::Error) {
    eprintln!(
        "ovnp: cannot remove group and other access from {}: {e}",
        path.display()
    );
}

/// Creates `dir` if needed (0700) and removes group and other access from
/// an existing one (Unix).
pub(crate) fn secure_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        let mode = fs::metadata(dir)?.permissions().mode();
        if mode & 0o077 != 0 {
            let tightened = fs::Permissions::from_mode(without_group_other(mode));
            if let Err(e) = fs::set_permissions(dir, tightened) {
                warn_not_tightened(dir, &e);
            }
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)?;
    Ok(())
}

/// New files opened through these options are owner-only (0600, Unix).
pub(crate) fn owner_only(opts: &mut fs::OpenOptions) -> &mut fs::OpenOptions {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts
}

/// Removes group and other access from an open file at `path` (Unix): the
/// mode given at creation does not change a file that already exists.
pub(crate) fn tighten_file(f: &fs::File, path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let tightened = f.metadata().and_then(|m| {
            let mode = m.permissions().mode();
            if mode & 0o077 == 0 {
                return Ok(());
            }
            f.set_permissions(fs::Permissions::from_mode(without_group_other(mode)))
        });
        if let Err(e) = tightened {
            warn_not_tightened(path, &e);
        }
    }
    #[cfg(not(unix))]
    let _ = (f, path);
}

/// Writes `bytes` to `path` atomically: temp file in the same dir, fsync,
/// rename. The directory and the file end up owner-only.
pub(crate) fn atomic_write(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    let dir = path.parent().unwrap_or(Path::new("."));
    secure_dir(dir)?;
    let mut tmp_name = path.file_name().unwrap_or_default().to_os_string();
    tmp_name.push(".tmp");
    let tmp = dir.join(tmp_name);
    {
        let mut f = owner_only(
            fs::OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true),
        )
        .open(&tmp)?;
        tighten_file(&f, &tmp);
        f.write_all(bytes)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

/// Writes a private file (such as a key) atomically, owner-only.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), StoreError> {
    atomic_write(path, bytes)
}

/// Loads JSON from `path`. Missing file gives `None`; a corrupt file is moved
/// to `<name>.bad` and also gives `None`.
fn load_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, StoreError> {
    let bytes = match fs::read(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    match serde_json::from_slice(&bytes) {
        Ok(v) => Ok(Some(v)),
        Err(_) => {
            let mut bad = path.file_name().unwrap_or_default().to_os_string();
            bad.push(".bad");
            fs::rename(path, path.with_file_name(bad))?;
            Ok(None)
        }
    }
}

pub struct Store {
    dir: PathBuf,
    settings: Settings,
    sites: Sites,
}

impl Store {
    pub fn open(dir: &Path) -> Result<Store, StoreError> {
        secure_dir(dir)?;
        let settings = load_json::<Settings>(&dir.join("settings.json"))?.unwrap_or_default();
        let mut sites = load_json::<Sites>(&dir.join("sites.json"))?.unwrap_or_default();
        let before = sites.clone();
        sites.normalize();
        sites.ensure_builtins();
        sites.trim_blocked();
        let store = Store {
            dir: dir.to_path_buf(),
            settings,
            sites,
        };
        if !dir.join("sites.json").exists() || store.sites != before {
            store.write_sites()?;
        }
        Ok(store)
    }

    /// The directory the store keeps its files in.
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn save_settings(&mut self, s: Settings) -> Result<(), StoreError> {
        atomic_write(
            &self.dir.join("settings.json"),
            &serde_json::to_vec_pretty(&s)?,
        )?;
        self.settings = s;
        Ok(())
    }

    pub fn sites(&self) -> &Sites {
        &self.sites
    }

    pub fn save_sites(&mut self, mut s: Sites) -> Result<(), StoreError> {
        s.ensure_builtins();
        self.sites = s;
        self.write_sites()
    }

    fn write_sites(&self) -> Result<(), StoreError> {
        atomic_write(
            &self.dir.join("sites.json"),
            &serde_json::to_vec_pretty(&self.sites)?,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn open() -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    #[cfg(unix)]
    fn mode(p: &Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(p: &Path, m: u32) {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(m)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn new_store_dir_and_files_are_owner_only() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sub");
        let mut s = Store::open(&dir).unwrap();
        s.save_settings(Settings::default()).unwrap();
        s.save_sites(Sites::default()).unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("settings.json")), 0o600);
        assert_eq!(mode(&dir.join("sites.json")), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn existing_loose_permissions_are_tightened() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sub");
        fs::create_dir(&dir).unwrap();
        set_mode(&dir, 0o755);
        fs::write(dir.join("sites.json"), r#"{"allowed":[],"blocked":[]}"#).unwrap();
        set_mode(&dir.join("sites.json"), 0o644);
        let mut s = Store::open(&dir).unwrap();
        s.save_sites(s.sites().clone()).unwrap();
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&dir.join("sites.json")), 0o600);
    }

    /// Sets or clears a BSD file flag the owner may set without root
    /// (`uchg`, `uappnd`); either makes chmod fail with EPERM.
    #[cfg(target_os = "macos")]
    pub(crate) fn chflags(flag: &str, p: &Path) {
        let ok = std::process::Command::new("chflags")
            .arg(flag)
            .arg(p)
            .status()
            .unwrap()
            .success();
        assert!(ok, "chflags {flag}");
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn open_works_when_the_dir_cannot_be_tightened() {
        let d = tempfile::tempdir().unwrap();
        let dir = d.path().join("sub");
        drop(Store::open(&dir).unwrap());
        set_mode(&dir, 0o755);
        chflags("uchg", &dir);
        let opened = Store::open(&dir);
        chflags("nouchg", &dir);
        assert!(opened.is_ok(), "{:?}", opened.err());
    }

    #[test]
    fn open_trims_oversized_blocked_list() {
        let d = tempfile::tempdir().unwrap();
        let t0 = time::OffsetDateTime::UNIX_EPOCH;
        let mut sites = Sites::default();
        for i in 0..250 {
            sites.blocked.push(sites::BlockedSite {
                origin: format!("https://s{i}.example"),
                last_attempt: t0 + time::Duration::seconds(i),
                document: None,
                user_denied: false,
            });
        }
        fs::write(
            d.path().join("sites.json"),
            serde_json::to_vec(&sites).unwrap(),
        )
        .unwrap();
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.sites().blocked.len(), sites::MAX_BLOCKED);
        assert!(
            !s.sites()
                .blocked
                .iter()
                .any(|b| b.origin == "https://s49.example")
        );
        assert!(
            s.sites()
                .blocked
                .iter()
                .any(|b| b.origin == "https://s50.example")
        );
    }

    #[test]
    fn defaults_include_builtin_sites() {
        let (_d, s) = open();
        assert!(s.sites().is_allowed("https://thuedientu.gdt.gov.vn"));
        assert!(s.sites().is_allowed("https://dichvucong.gov.vn"));
    }

    #[test]
    fn builtin_cannot_be_removed() {
        let (_d, mut s) = open();
        let mut sites = s.sites().clone();
        assert!(matches!(
            sites.remove("https://dichvucong.gov.vn"),
            Err(StoreError::Builtin)
        ));
        s.save_sites(sites).unwrap();
    }

    #[test]
    fn missing_builtin_is_restored_on_open() {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("sites.json"),
            r#"{"allowed":[],"blocked":[]}"#,
        )
        .unwrap();
        let s = Store::open(d.path()).unwrap();
        assert!(s.sites().is_allowed("https://dichvucong.gov.vn"));
    }

    fn site(origin: &str, ask: bool) -> String {
        format!(
            r#"{{"origin":"{origin}","kind":"website","builtin":false,"ask_every_time":{ask},"added":"2026-11-02"}}"#
        )
    }

    fn blocked(origin: &str, denied: bool) -> String {
        format!(
            r#"{{"origin":"{origin}","last_attempt":"2026-11-02T00:00:00Z","user_denied":{denied}}}"#
        )
    }

    fn open_with(allowed: &[String], blocked: &[String]) -> (tempfile::TempDir, Store) {
        let d = tempfile::tempdir().unwrap();
        fs::write(
            d.path().join("sites.json"),
            format!(
                r#"{{"allowed":[{}],"blocked":[{}]}}"#,
                allowed.join(","),
                blocked.join(",")
            ),
        )
        .unwrap();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    fn mine(s: &Store) -> Vec<&sites::AllowedSite> {
        s.sites().allowed.iter().filter(|a| !a.builtin).collect()
    }

    #[test]
    fn a_hand_edited_origin_never_becomes_allowed() {
        // Never matched a request before, so dropping it allows nothing new,
        // and rewriting it could undo the user's own block.
        let (_d, s) = open_with(
            &[
                site("HTTPS://A.vn", false),
                site("https://dichvucong.gov.vn@evil.example", false),
                site("not an origin", false),
            ],
            &[blocked("https://a.vn", true)],
        );
        assert!(mine(&s).is_empty(), "{:?}", mine(&s));
        assert!(!s.sites().is_allowed("https://a.vn"));
        assert!(!s.sites().is_allowed("https://evil.example"));
        assert!(
            s.sites()
                .blocked
                .iter()
                .any(|b| b.origin == "https://a.vn" && b.user_denied)
        );
    }

    #[test]
    fn duplicate_entries_keep_the_stricter_choice() {
        let (_d, s) = open_with(
            &[site("https://a.vn", false), site("https://a.vn", true)],
            &[
                blocked("https://b.vn", false),
                blocked("https://b.vn", true),
            ],
        );
        let a = mine(&s);
        assert_eq!(a.len(), 1);
        assert!(a[0].ask_every_time, "asking every time wins");
        let b: Vec<_> = s
            .sites()
            .blocked
            .iter()
            .filter(|b| b.origin == "https://b.vn")
            .collect();
        assert_eq!(b.len(), 1);
        assert!(b[0].user_denied, "the user's denial wins");
    }

    #[test]
    fn blocked_origins_from_disk_are_normalized() {
        let (d, s) = open_with(
            &[site("https://ok.vn", false)],
            &[
                blocked("HTTP://Bad.Example/", false),
                blocked("null", false),
                // The working allowed entry stays allowed, as before.
                blocked("HTTPS://OK.vn", false),
            ],
        );
        let b: Vec<_> = s
            .sites()
            .blocked
            .iter()
            .map(|b| b.origin.as_str())
            .collect();
        assert_eq!(b, ["http://bad.example"]);
        assert!(s.sites().is_allowed("https://ok.vn"));
        let again = Store::open(d.path()).unwrap();
        assert_eq!(again.sites(), s.sites());
    }

    #[test]
    fn corrupt_sites_fall_back_and_keep_backup() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("sites.json"), "{").unwrap();
        let s = Store::open(d.path()).unwrap();
        assert!(s.sites().is_allowed("https://dichvucong.gov.vn"));
        assert!(d.path().join("sites.json.bad").exists());
    }

    #[test]
    fn settings_roundtrip_and_atomic_write() {
        let d = tempfile::tempdir().unwrap();
        let mut s = Store::open(d.path()).unwrap();
        let new = Settings {
            language: Language::Vi,
            theme: ThemePref::Dark,
            port: 12345,
            custom_modules: vec![PathBuf::from("/x/y.so")],
            remember_pin: RememberPin::FiveMinutes,
            ..Settings::default()
        };
        s.save_settings(new.clone()).unwrap();
        let s2 = Store::open(d.path()).unwrap();
        assert_eq!(s2.settings(), &new);
        let tmps: Vec<_> = fs::read_dir(d.path())
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| e.file_name().to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(tmps.is_empty());
    }

    #[test]
    fn start_at_login_is_off_by_default() {
        assert!(!Settings::default().start_at_login);
        // A settings file without the key gets the default too.
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("settings.json"), r#"{"port":52080}"#).unwrap();
        assert!(!Store::open(d.path()).unwrap().settings().start_at_login);
    }

    #[test]
    fn corrupt_settings_fall_back_to_default_and_keep_backup() {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("settings.json"), "{").unwrap();
        let s = Store::open(d.path()).unwrap();
        assert_eq!(s.settings(), &Settings::default());
        assert!(d.path().join("settings.json.bad").exists());
    }

    #[test]
    fn site_allow_block_flow() {
        let (_d, s) = open();
        let mut sites = s.sites().clone();
        let t = time::OffsetDateTime::UNIX_EPOCH;
        sites.block("HTTPS://Evil.example:443/x", Some("doc".into()), t);
        assert_eq!(sites.blocked.len(), 1);
        assert_eq!(sites.blocked[0].origin, "https://evil.example");
        sites
            .allow("https://evil.example", SiteKind::Website)
            .unwrap();
        assert!(sites.blocked.is_empty());
        assert!(sites.is_allowed("https://EVIL.example"));
        sites
            .allow("https://evil.example", SiteKind::Website)
            .unwrap();
        assert_eq!(
            sites
                .allowed
                .iter()
                .filter(|a| a.origin == "https://evil.example")
                .count(),
            1
        );
        sites.block("https://evil.example", None, t);
        assert!(sites.blocked.is_empty());
        assert!(matches!(
            sites.allow("null", SiteKind::Website),
            Err(StoreError::InvalidOrigin)
        ));
        sites.remove("https://evil.example").unwrap();
        assert!(!sites.is_allowed("https://evil.example"));
    }
}
