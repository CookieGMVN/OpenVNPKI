//! Trusting the local HTTPS certificate in the user's login keychain.
//!
//! Order matters when turning it off: trust must be removed *before* the
//! certificate is deleted. On macOS, `security delete-certificate` leaves the
//! user-domain trust setting behind: afterwards nothing in Keychain Access
//! can remove it, yet `verify-cert` still passes and Safari still connects.
//! So a certificate is deleted only once `verify-cert` says it isn't trusted.
//!
//! `security` prints its messages in the Mac's own language, whatever the
//! environment says, so no decision here reads them. Trust is read back from
//! `verify-cert`'s exit status, and whether a certificate is in the keychain
//! comes from `find-certificate`. The one exception is telling a cancelled
//! password dialog from a failure, which only picks between saying nothing
//! and showing the error: on a Mac in another language a cancel shows up as
//! an error, and the checks around it still keep the keychain safe.
//!
//! The decisions are plain functions over [`Security`], tested with a
//! scripted fake. `SecurityCli` only runs the commands.

// Only `SecurityCli` (macOS) uses most of this outside tests.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use ovnp_gateway::https::cert_info;
use time::{OffsetDateTime, UtcOffset};

/// The host names the trust is limited to.
pub const HOSTS: [&str; 2] = ["127.0.0.1", "localhost"];

#[derive(Debug, PartialEq, Eq)]
pub enum KeychainError {
    /// The user dismissed the macOS password / Touch ID dialog.
    Cancelled,
    Failed(String),
}

pub trait Keychain: Send + Sync {
    /// Trust `cert` for SSL on 127.0.0.1 and localhost (one macOS prompt).
    /// If that doesn't work, the certificate isn't left in the keychain.
    fn trust(&self, cert: &Path) -> Result<(), KeychainError>;
    /// Whether `cert` is trusted for both host names. Never prompts.
    fn is_trusted(&self, cert: &Path) -> bool;
    /// Whether the keychain holds an OVNP certificate other than `current_sha1`.
    fn has_leftovers(&self, current_sha1: Option<&str>) -> bool;
    /// Remove trust, then the certificate, for every OVNP certificate in the
    /// keychain plus `known_pems`.
    fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError>;
}

pub fn trust_args(cert: &Path, keychain: &Path) -> Vec<OsString> {
    let mut v: Vec<OsString> = [
        "add-trusted-cert",
        "-r",
        "trustRoot",
        "-p",
        "ssl",
        "-s",
        "127.0.0.1",
        "-s",
        "localhost",
        "-k",
    ]
    .into_iter()
    .map(OsString::from)
    .collect();
    v.push(keychain.as_os_str().to_owned());
    v.push(cert.as_os_str().to_owned());
    v
}

/// `security verify-cert` for `cert` on `host`, as of `date` (see
/// [`check_date`]) or now.
pub fn verify_args(cert: &Path, host: &str, date: Option<&str>) -> Vec<OsString> {
    let mut v: Vec<OsString> = vec!["verify-cert".into(), "-c".into(), cert.into()];
    v.extend(["-p", "ssl", "-s", host, "-L", "-q"].map(OsString::from));
    if let Some(d) = date {
        v.extend(["-d", d].map(OsString::from));
    }
    v
}

/// A date inside the certificate's validity, in the GMT
/// `YYYY-MM-DD-hh:mm:ss` form `verify-cert -d` takes: now if the certificate
/// is valid now, otherwise the middle of its validity. Checked at any other
/// time an expired certificate never verifies, so it would look untrusted
/// even with its trust setting still in place.
pub fn check_date(
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    now: OffsetDateTime,
) -> String {
    let at = if not_before < now && now < not_after {
        now
    } else {
        not_before + (not_after - not_before) / 2_i32
    };
    let at = at.to_offset(UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}-{:02}:{:02}:{:02}",
        at.year(),
        u8::from(at.month()),
        at.day(),
        at.hour(),
        at.minute(),
        at.second()
    )
}

/// Whether a `verify-cert` exit status leaves room for the certificate being
/// trusted. Only exit 1 means "not trusted"; anything else (a usage error,
/// a process that didn't run) can't tell, so it counts as trusted and
/// nothing gets deleted on the strength of it.
pub fn may_be_trusted(status: Option<i32>) -> bool {
    status != Some(1)
}

/// Turns a `security` result into ours. Only picks how a failure is told:
/// a cancel is said quietly, anything else as an error.
pub fn classify(status: Option<i32>, stderr: &str) -> Result<(), KeychainError> {
    let said = |fallback: String| {
        let s = stderr.trim();
        KeychainError::Failed(if s.is_empty() {
            fallback
        } else {
            s.to_string()
        })
    };
    match status {
        Some(0) => Ok(()),
        // English only: on a Mac in another language a cancel is a failure.
        Some(_) if stderr.contains("canceled by the user") => Err(KeychainError::Cancelled),
        Some(n) => Err(said(format!("exit code {n}"))),
        None => Err(said("security was killed".into())),
    }
}

/// Parses `find-certificate -a -Z -p` output into (SHA-1, PEM) pairs. Each
/// certificate is printed as hash lines ("SHA-256 hash: …", "SHA-1 hash: …")
/// followed by its PEM block; anything else is skipped.
pub fn split_find_output(s: &str) -> Vec<(String, String)> {
    let mut res = Vec::new();
    let mut sha: Option<String> = None;
    let mut pem = String::new();
    let mut in_pem = false;
    for line in s.lines() {
        if let Some(h) = line.strip_prefix("SHA-1 hash:") {
            sha = Some(h.trim().to_ascii_uppercase());
        } else if line.starts_with("-----BEGIN CERTIFICATE-----") {
            in_pem = true;
            pem.clear();
            pem.push_str(line);
            pem.push('\n');
        } else if in_pem {
            pem.push_str(line);
            pem.push('\n');
            if line.starts_with("-----END CERTIFICATE-----") {
                in_pem = false;
                if let Some(h) = sha.take() {
                    res.push((h, std::mem::take(&mut pem)));
                }
            }
        }
    }
    res
}

/// One finished `security` run.
#[derive(Clone, Debug)]
pub struct Ran {
    pub status: Option<i32>,
    pub stderr: String,
}

/// The `security` commands behind [`trust_with`] and [`remove_all_with`].
pub trait Security {
    /// `add-trusted-cert` into the login keychain. Prompts.
    fn add_trust(&mut self, cert: &Path) -> Ran;
    /// `verify-cert`'s exit status (see [`verify_args`]). Never prompts.
    fn verify(&mut self, cert: &Path, host: &str, date: Option<&str>) -> Option<i32>;
    /// `remove-trusted-cert`. Prompts.
    fn remove_trust(&mut self, cert: &Path) -> Ran;
    /// `delete-certificate -Z` from the login keychain. Doesn't prompt.
    fn delete(&mut self, sha1: &str) -> Ran;
    /// OVNP's certificates in the login keychain, as (SHA-1, PEM).
    fn find(&mut self) -> Result<Vec<(String, String)>, String>;
    /// A file holding `pem`, for the commands that take one.
    fn file_for(&mut self, pem: &str) -> Result<PathBuf, String>;
}

/// Trusts `cert`. `add-trusted-cert` puts the certificate in the keychain
/// before it sets the trust, so when the user cancels (or it fails) the
/// certificate is deleted again, unless it ended up trusted after all.
pub fn trust_with(
    sec: &mut impl Security,
    cert: &Path,
    now: OffsetDateTime,
) -> Result<(), KeychainError> {
    let ran = sec.add_trust(cert);
    let res = classify(ran.status, &ran.stderr);
    if res.is_err() {
        take_back(sec, cert, now);
    }
    res
}

/// Deletes `cert` from the keychain after a failed `add-trusted-cert`, if
/// it's there and not trusted. Best effort: one left behind shows up in
/// Settings as a leftover.
fn take_back(sec: &mut impl Security, cert: &Path, now: OffsetDateTime) {
    let Ok(info) = std::fs::read_to_string(cert)
        .map_err(|e| e.to_string())
        .and_then(|pem| cert_info(&pem).map_err(|e| e.to_string()))
    else {
        return;
    };
    let in_keychain = sec
        .find()
        .is_ok_and(|found| found.iter().any(|(sha, _)| *sha == info.sha1_hex));
    let date = check_date(info.not_before, info.not_after, now);
    if in_keychain && !may_be_trusted_anywhere(sec, cert, Some(&date)) {
        let _ = sec.delete(&info.sha1_hex);
    }
}

/// Whether `cert` may be trusted for either host as of `date`. Without a
/// date there's no telling, so it counts as trusted.
fn may_be_trusted_anywhere(sec: &mut impl Security, cert: &Path, date: Option<&str>) -> bool {
    let Some(date) = date else {
        return true;
    };
    HOSTS
        .iter()
        .any(|host| may_be_trusted(sec.verify(cert, host, Some(date))))
}

/// Removes the trust and then the certificate for every OVNP certificate in
/// the keychain plus `known_pems` (which may no longer be in it). A
/// certificate that may still be trusted is never deleted. A cancel stops
/// everything; any other failure is reported at the end, after the rest.
pub fn remove_all_with(
    sec: &mut impl Security,
    known_pems: &[String],
    now: OffsetDateTime,
) -> Result<(), KeychainError> {
    let mut failures = Vec::new();
    let found = sec.find().unwrap_or_else(|e| {
        failures.push(e);
        Vec::new()
    });
    let in_keychain: BTreeSet<String> = found.iter().map(|(sha, _)| sha.clone()).collect();
    let mut all: BTreeMap<String, String> = found.into_iter().collect();
    for pem in known_pems {
        if let Ok(info) = cert_info(pem) {
            all.entry(info.sha1_hex).or_insert_with(|| pem.clone());
        }
    }
    for (sha, pem) in &all {
        match remove_one(sec, sha, pem, in_keychain.contains(sha), now) {
            Ok(()) => {}
            Err(KeychainError::Cancelled) => return Err(KeychainError::Cancelled),
            Err(KeychainError::Failed(e)) => failures.push(e),
        }
    }
    failures.dedup();
    if failures.is_empty() {
        Ok(())
    } else {
        Err(KeychainError::Failed(failures.join("; ")))
    }
}

/// Removes one certificate's trust if it may have any, then deletes the
/// certificate if it's in the keychain and its trust is gone.
fn remove_one(
    sec: &mut impl Security,
    sha1: &str,
    pem: &str,
    in_keychain: bool,
    now: OffsetDateTime,
) -> Result<(), KeychainError> {
    let file = sec.file_for(pem).map_err(KeychainError::Failed)?;
    let date = cert_info(pem)
        .ok()
        .map(|i| check_date(i.not_before, i.not_after, now));
    if may_be_trusted_anywhere(sec, &file, date.as_deref()) {
        let ran = sec.remove_trust(&file);
        let res = classify(ran.status, &ran.stderr);
        // Whatever it said: only the trust itself decides.
        if may_be_trusted_anywhere(sec, &file, date.as_deref()) {
            return Err(res.err().unwrap_or_else(|| {
                KeychainError::Failed("the certificate is still trusted".into())
            }));
        }
    }
    if in_keychain {
        let ran = sec.delete(sha1);
        classify(ran.status, &ran.stderr)?;
    }
    Ok(())
}

#[cfg(target_os = "macos")]
pub use cli::SecurityCli;

#[cfg(target_os = "macos")]
mod cli {
    use super::*;
    use ovnp_gateway::https::COMMON_NAME;
    use std::process::Command;

    /// The login keychain, through `/usr/bin/security`.
    pub struct SecurityCli;

    /// One round of `security` calls. Keeps the temporary certificate files
    /// it wrote until it's dropped.
    #[derive(Default)]
    struct Cli {
        files: Vec<tempfile::NamedTempFile>,
    }

    fn login_keychain() -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        home.join("Library/Keychains/login.keychain-db")
    }

    struct Out {
        status: Option<i32>,
        stdout: String,
        stderr: String,
    }

    fn security(args: &[OsString]) -> Out {
        match Command::new("/usr/bin/security").args(args).output() {
            Ok(o) => Out {
                status: o.status.code(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            },
            Err(e) => Out {
                status: None,
                stdout: String::new(),
                stderr: format!("cannot run security: {e}"),
            },
        }
    }

    fn ran(args: &[OsString]) -> Ran {
        let o = security(args);
        Ran {
            status: o.status,
            stderr: o.stderr,
        }
    }

    impl Security for Cli {
        fn add_trust(&mut self, cert: &Path) -> Ran {
            ran(&trust_args(cert, &login_keychain()))
        }

        fn verify(&mut self, cert: &Path, host: &str, date: Option<&str>) -> Option<i32> {
            security(&verify_args(cert, host, date)).status
        }

        fn remove_trust(&mut self, cert: &Path) -> Ran {
            ran(&["remove-trusted-cert".into(), cert.into()])
        }

        fn delete(&mut self, sha1: &str) -> Ran {
            ran(&[
                "delete-certificate".into(),
                "-Z".into(),
                sha1.into(),
                login_keychain().into_os_string(),
            ])
        }

        fn find(&mut self) -> Result<Vec<(String, String)>, String> {
            let args: Vec<OsString> = ["find-certificate", "-a", "-c", COMMON_NAME, "-Z", "-p"]
                .into_iter()
                .map(OsString::from)
                .chain([login_keychain().into_os_string()])
                .collect();
            let out = security(&args);
            match classify(out.status, &out.stderr) {
                Ok(()) => Ok(split_find_output(&out.stdout)),
                Err(KeychainError::Failed(e)) => Err(e),
                Err(KeychainError::Cancelled) => Err(out.stderr.trim().to_string()),
            }
        }

        fn file_for(&mut self, pem: &str) -> Result<PathBuf, String> {
            let mut file = tempfile::Builder::new()
                .suffix(".pem")
                .tempfile()
                .map_err(|e| e.to_string())?;
            std::io::Write::write_all(&mut file, pem.as_bytes()).map_err(|e| e.to_string())?;
            let path = file.path().to_path_buf();
            self.files.push(file);
            Ok(path)
        }
    }

    impl Keychain for SecurityCli {
        fn trust(&self, cert: &Path) -> Result<(), KeychainError> {
            trust_with(&mut Cli::default(), cert, OffsetDateTime::now_utc())
        }

        fn is_trusted(&self, cert: &Path) -> bool {
            let mut cli = Cli::default();
            HOSTS
                .iter()
                .all(|host| cli.verify(cert, host, None) == Some(0))
        }

        fn has_leftovers(&self, current_sha1: Option<&str>) -> bool {
            Cli::default()
                .find()
                .unwrap_or_default()
                .iter()
                .any(|(sha, _)| Some(sha.as_str()) != current_sha1)
        }

        fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError> {
            remove_all_with(&mut Cli::default(), known_pems, OffsetDateTime::now_utc())
        }
    }
}

#[cfg(test)]
pub use fake::FakeKeychain;

#[cfg(test)]
mod fake {
    use super::*;
    use std::sync::Mutex;
    use std::sync::mpsc::Receiver;

    pub struct FakeKeychain {
        pub trust_result: Mutex<Result<(), KeychainError>>,
        pub trusted: Mutex<bool>,
        pub leftovers: Mutex<bool>,
        pub remove_result: Mutex<Result<(), KeychainError>>,
        pub calls: Mutex<Vec<String>>,
        /// When set, `trust` waits for a message (or the sender dropping) first.
        pub trust_gate: Mutex<Option<Receiver<()>>>,
        /// When set, `remove_all` waits for a message (or the sender dropping) first.
        pub remove_gate: Mutex<Option<Receiver<()>>>,
        /// The `known_pems` of every `remove_all` call, in order.
        pub removed_pems: Mutex<Vec<Vec<String>>>,
    }

    impl Default for FakeKeychain {
        fn default() -> Self {
            FakeKeychain {
                trust_result: Mutex::new(Ok(())),
                trusted: Mutex::new(true),
                leftovers: Mutex::new(false),
                remove_result: Mutex::new(Ok(())),
                calls: Mutex::new(Vec::new()),
                trust_gate: Mutex::new(None),
                remove_gate: Mutex::new(None),
                removed_pems: Mutex::new(Vec::new()),
            }
        }
    }

    impl FakeKeychain {
        pub fn calls(&self) -> Vec<String> {
            self.calls.lock().unwrap().clone()
        }
        fn log(&self, s: impl Into<String>) {
            self.calls.lock().unwrap().push(s.into());
        }
        fn clone_err(r: &Result<(), KeychainError>) -> Result<(), KeychainError> {
            match r {
                Ok(()) => Ok(()),
                Err(KeychainError::Cancelled) => Err(KeychainError::Cancelled),
                Err(KeychainError::Failed(s)) => Err(KeychainError::Failed(s.clone())),
            }
        }
    }

    impl Keychain for FakeKeychain {
        fn trust(&self, cert: &Path) -> Result<(), KeychainError> {
            self.log(format!("trust {}", cert.display()));
            let gate = self.trust_gate.lock().unwrap().take();
            if let Some(rx) = gate {
                let _ = rx.recv();
            }
            let r = Self::clone_err(&self.trust_result.lock().unwrap());
            if r.is_ok() {
                *self.trusted.lock().unwrap() = true;
            }
            r
        }
        fn is_trusted(&self, cert: &Path) -> bool {
            self.log(format!("is_trusted {}", cert.display()));
            *self.trusted.lock().unwrap()
        }
        fn has_leftovers(&self, current_sha1: Option<&str>) -> bool {
            self.log(format!("has_leftovers {current_sha1:?}"));
            *self.leftovers.lock().unwrap()
        }
        fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError> {
            self.log(format!("remove_all {}", known_pems.len()));
            self.removed_pems.lock().unwrap().push(known_pems.to_vec());
            let gate = self.remove_gate.lock().unwrap().take();
            if let Some(rx) = gate {
                let _ = rx.recv();
            }
            let r = Self::clone_err(&self.remove_result.lock().unwrap());
            if r.is_ok() {
                *self.trusted.lock().unwrap() = false;
                *self.leftovers.lock().unwrap() = false;
            }
            r
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::path::PathBuf;
        use std::sync::Arc;

        #[test]
        fn fake_logs_calls_and_gates_trust() {
            let k = Arc::new(FakeKeychain::default());
            let (tx, rx) = std::sync::mpsc::channel();
            *k.trust_gate.lock().unwrap() = Some(rx);
            let k2 = k.clone();
            let h = std::thread::spawn(move || k2.trust(&PathBuf::from("/c.pem")));
            tx.send(()).unwrap();
            assert_eq!(h.join().unwrap(), Ok(()));
            *k.remove_result.lock().unwrap() = Err(KeychainError::Cancelled);
            assert_eq!(k.remove_all(&[]), Err(KeychainError::Cancelled));
            assert_eq!(k.calls(), vec!["trust /c.pem", "remove_all 0"]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovnp_gateway::https;
    use time::Duration;
    use time::macros::datetime;

    const EN_CANCEL_ADD: &str =
        "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.\n";
    const EN_CANCEL_RM: &str =
        "SecTrustSettingsRemoveTrustSettings: The authorization was canceled by the user.";
    /// -60006 on a Mac set to Vietnamese.
    const VI_CANCEL_RM: &str =
        "SecTrustSettingsRemoveTrustSettings: Lệnh ủy quyền bị người dùng hủy.";
    /// -25300 on a Mac set to Vietnamese.
    const VI_NOT_FOUND_RM: &str = "SecTrustSettingsRemoveTrustSettings: Không thể tìm thấy mục được chỉ định trong chuỗi khóa.";
    const EN_NOT_FOUND_RM: &str = "SecTrustSettingsRemoveTrustSettings: The specified item could not be found in the keychain.";

    fn now() -> OffsetDateTime {
        datetime!(2026-12-09 12:00 UTC)
    }

    /// A real certificate made at `made`, and its SHA-1.
    fn cert(made: OffsetDateTime) -> (String, String) {
        let pem = https::generate(made).unwrap().cert_pem;
        let sha = https::cert_info(&pem).unwrap().sha1_hex;
        (sha, pem)
    }

    /// A scripted `security`. Certificates are known by SHA-1; the files it
    /// hands out are named after it.
    #[derive(Default)]
    struct Script {
        /// The login keychain: (SHA-1, PEM).
        keychain: Vec<(String, String)>,
        /// SHA-1s trusted for both hosts.
        trusted: BTreeSet<String>,
        /// What `remove-trusted-cert` does, by SHA-1: exit status, stderr,
        /// and whether the trust is really gone afterwards. Default: works.
        remove: BTreeMap<String, (i32, &'static str, bool)>,
        /// What `add-trusted-cert` does: exit status, stderr, and whether the
        /// trust is set afterwards. Default: works.
        add: Option<(i32, &'static str, bool)>,
        /// What `delete-certificate` does, by SHA-1. Default: works.
        delete: BTreeMap<String, (i32, &'static str)>,
        find_fails: bool,
        calls: Vec<String>,
    }

    impl Script {
        fn sha_of(&self, cert: &Path) -> String {
            match cert.strip_prefix("/certs") {
                Ok(name) => name.display().to_string(),
                Err(_) => {
                    let pem = std::fs::read_to_string(cert).unwrap();
                    https::cert_info(&pem).unwrap().sha1_hex
                }
            }
        }
        fn calls_like(&self, start: &str) -> Vec<String> {
            self.calls
                .iter()
                .filter(|c| c.starts_with(start))
                .cloned()
                .collect()
        }
        fn removed_trust(&self) -> Vec<String> {
            self.calls_like("remove-trust ")
        }
        fn deleted(&self) -> Vec<String> {
            self.calls_like("delete ")
        }
    }

    impl Security for Script {
        fn add_trust(&mut self, cert: &Path) -> Ran {
            let sha = self.sha_of(cert);
            self.calls.push(format!("add-trust {sha}"));
            let pem = std::fs::read_to_string(cert).unwrap();
            self.keychain.push((sha.clone(), pem));
            let (status, stderr, trusted) = self.add.unwrap_or((0, "", true));
            if trusted {
                self.trusted.insert(sha);
            }
            Ran {
                status: Some(status),
                stderr: stderr.into(),
            }
        }
        fn verify(&mut self, cert: &Path, host: &str, date: Option<&str>) -> Option<i32> {
            let sha = self.sha_of(cert);
            self.calls
                .push(format!("verify {sha} {host} {}", date.unwrap_or("now")));
            Some(if self.trusted.contains(&sha) { 0 } else { 1 })
        }
        fn remove_trust(&mut self, cert: &Path) -> Ran {
            let sha = self.sha_of(cert);
            self.calls.push(format!("remove-trust {sha}"));
            let (status, stderr, gone) = self.remove.get(&sha).copied().unwrap_or((0, "", true));
            if gone {
                self.trusted.remove(&sha);
            }
            Ran {
                status: Some(status),
                stderr: stderr.into(),
            }
        }
        fn delete(&mut self, sha1: &str) -> Ran {
            self.calls.push(format!("delete {sha1}"));
            let (status, stderr) = self.delete.get(sha1).copied().unwrap_or((0, ""));
            if status == 0 {
                self.keychain.retain(|(s, _)| s != sha1);
            }
            Ran {
                status: Some(status),
                stderr: stderr.into(),
            }
        }
        fn find(&mut self) -> Result<Vec<(String, String)>, String> {
            self.calls.push("find".into());
            if self.find_fails {
                return Err("keychain unreadable".into());
            }
            Ok(self.keychain.clone())
        }
        fn file_for(&mut self, pem: &str) -> Result<PathBuf, String> {
            let sha = https::cert_info(pem).unwrap().sha1_hex;
            Ok(PathBuf::from("/certs").join(sha))
        }
    }

    #[test]
    fn trust_args_limit_to_ssl() {
        let a = trust_args(Path::new("/c.pem"), Path::new("/k.keychain-db"));
        let want: Vec<OsString> = [
            "add-trusted-cert",
            "-r",
            "trustRoot",
            "-p",
            "ssl",
            "-s",
            "127.0.0.1",
            "-s",
            "localhost",
            "-k",
            "/k.keychain-db",
            "/c.pem",
        ]
        .into_iter()
        .map(OsString::from)
        .collect();
        assert_eq!(a, want);
    }

    #[test]
    fn verify_args_with_and_without_a_date() {
        let os = |v: &[&str]| v.iter().map(OsString::from).collect::<Vec<_>>();
        assert_eq!(
            verify_args(Path::new("/c.pem"), "localhost", None),
            os(&[
                "verify-cert",
                "-c",
                "/c.pem",
                "-p",
                "ssl",
                "-s",
                "localhost",
                "-L",
                "-q"
            ])
        );
        assert_eq!(
            verify_args(
                Path::new("/c.pem"),
                "127.0.0.1",
                Some("2026-12-09-12:00:00")
            ),
            os(&[
                "verify-cert",
                "-c",
                "/c.pem",
                "-p",
                "ssl",
                "-s",
                "127.0.0.1",
                "-L",
                "-q",
                "-d",
                "2026-12-09-12:00:00"
            ])
        );
    }

    #[test]
    fn check_date_is_inside_the_validity() {
        let nb = datetime!(2026-01-01 00:00 UTC);
        let na = datetime!(2026-01-11 00:00 UTC);
        // Valid now: now.
        assert_eq!(
            check_date(nb, na, datetime!(2026-01-03 04:05:06 UTC)),
            "2026-01-03-04:05:06"
        );
        // Expired, or not valid yet: the middle.
        assert_eq!(
            check_date(nb, na, datetime!(2027-06-01 00:00 UTC)),
            "2026-01-06-00:00:00"
        );
        assert_eq!(
            check_date(nb, na, datetime!(2025-06-01 00:00 UTC)),
            "2026-01-06-00:00:00"
        );
        assert_eq!(check_date(nb, na, na), "2026-01-06-00:00:00");
        // Always in GMT.
        assert_eq!(
            check_date(nb, na, datetime!(2026-01-03 09:00 +07:00)),
            "2026-01-03-02:00:00"
        );
    }

    #[test]
    fn only_exit_1_means_not_trusted() {
        assert!(may_be_trusted(Some(0)));
        assert!(!may_be_trusted(Some(1)));
        assert!(may_be_trusted(Some(2)));
        assert!(may_be_trusted(None));
    }

    #[test]
    fn classify_tells_cancel_from_failure() {
        assert_eq!(
            classify(Some(1), EN_CANCEL_ADD),
            Err(KeychainError::Cancelled)
        );
        assert_eq!(
            classify(Some(1), EN_CANCEL_RM),
            Err(KeychainError::Cancelled)
        );
        // Other languages can't be told apart: a failure, said as macOS said it.
        assert_eq!(
            classify(Some(1), VI_CANCEL_RM),
            Err(KeychainError::Failed(VI_CANCEL_RM.into()))
        );
        assert_eq!(
            classify(Some(1), "  boom \n"),
            Err(KeychainError::Failed("boom".into()))
        );
        assert_eq!(
            classify(Some(3), " \n"),
            Err(KeychainError::Failed("exit code 3".into()))
        );
        assert_eq!(classify(Some(0), "noise"), Ok(()));
        assert!(matches!(classify(None, ""), Err(KeychainError::Failed(e)) if !e.is_empty()));
    }

    #[test]
    fn find_output_pairs_each_hash_with_its_pem() {
        let out = "\
SHA-256 hash: 1111111111111111111111111111111111111111111111111111111111111111
SHA-1 hash: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
-----BEGIN CERTIFICATE-----
MIIBfirst
-----END CERTIFICATE-----
SHA-256 hash: 2222222222222222222222222222222222222222222222222222222222222222
SHA-1 hash: BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB
-----BEGIN CERTIFICATE-----
MIIBsecond
line2
-----END CERTIFICATE-----
";
        assert_eq!(
            split_find_output(out),
            vec![
                (
                    "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".to_string(),
                    "-----BEGIN CERTIFICATE-----\nMIIBfirst\n-----END CERTIFICATE-----\n"
                        .to_string()
                ),
                (
                    "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB".to_string(),
                    "-----BEGIN CERTIFICATE-----\nMIIBsecond\nline2\n-----END CERTIFICATE-----\n"
                        .to_string()
                ),
            ]
        );
        // No match: no output, exit 0.
        assert!(split_find_output("").is_empty());
    }

    #[test]
    fn trusted_certificate_loses_trust_then_is_deleted() {
        let (a, pem) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem)],
            trusted: [a.clone()].into(),
            ..Script::default()
        };
        assert_eq!(remove_all_with(&mut s, &[], now()), Ok(()));
        let date = "2026-12-09-12:00:00";
        assert_eq!(
            s.calls,
            vec![
                "find".to_string(),
                format!("verify {a} 127.0.0.1 {date}"),
                format!("remove-trust {a}"),
                format!("verify {a} 127.0.0.1 {date}"),
                format!("verify {a} localhost {date}"),
                format!("delete {a}"),
            ]
        );
    }

    #[test]
    fn untrusted_certificate_in_keychain_is_deleted_without_a_prompt() {
        let (a, pem) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem)],
            ..Script::default()
        };
        assert_eq!(remove_all_with(&mut s, &[], now()), Ok(()));
        assert!(s.removed_trust().is_empty());
        assert_eq!(s.deleted(), vec![format!("delete {a}")]);
    }

    #[test]
    fn untrusted_known_pem_not_in_keychain_needs_nothing() {
        let (_, pem) = cert(now());
        let mut s = Script::default();
        assert_eq!(remove_all_with(&mut s, &[pem], now()), Ok(()));
        assert!(s.removed_trust().is_empty());
        assert!(s.deleted().is_empty());
    }

    #[test]
    fn trusted_known_pem_not_in_keychain_loses_trust_only() {
        let (a, pem) = cert(now());
        let mut s = Script {
            trusted: [a.clone()].into(),
            ..Script::default()
        };
        assert_eq!(remove_all_with(&mut s, &[pem], now()), Ok(()));
        assert_eq!(s.removed_trust(), vec![format!("remove-trust {a}")]);
        assert!(s.deleted().is_empty());
    }

    #[test]
    fn known_pem_also_in_keychain_is_handled_once() {
        let (a, pem) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem.clone())],
            trusted: [a.clone()].into(),
            ..Script::default()
        };
        assert_eq!(remove_all_with(&mut s, &[pem], now()), Ok(()));
        assert_eq!(s.removed_trust(), vec![format!("remove-trust {a}")]);
        assert_eq!(s.deleted(), vec![format!("delete {a}")]);
    }

    #[test]
    fn english_cancel_stops_quietly_and_keeps_the_certificate() {
        let (a, pem) = cert(now());
        let (b, pem_b) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem), (b.clone(), pem_b)],
            trusted: [a.clone(), b.clone()].into(),
            remove: [
                (a.clone(), (1, EN_CANCEL_RM, false)),
                (b.clone(), (1, EN_CANCEL_RM, false)),
            ]
            .into(),
            ..Script::default()
        };
        assert_eq!(
            remove_all_with(&mut s, &[], now()),
            Err(KeychainError::Cancelled)
        );
        // Stopped at the first one.
        assert_eq!(s.removed_trust().len(), 1);
        assert!(s.deleted().is_empty());
    }

    #[test]
    fn vietnamese_cancel_is_a_failure_and_keeps_the_certificate() {
        let (a, pem) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem)],
            trusted: [a.clone()].into(),
            remove: [(a.clone(), (1, VI_CANCEL_RM, false))].into(),
            ..Script::default()
        };
        assert_eq!(
            remove_all_with(&mut s, &[], now()),
            Err(KeychainError::Failed(VI_CANCEL_RM.into()))
        );
        assert!(s.deleted().is_empty());
    }

    #[test]
    fn error_text_after_trust_is_gone_does_not_matter() {
        // remove-trusted-cert complains (in either language), but verify-cert
        // says the trust is gone: delete.
        for text in [EN_NOT_FOUND_RM, VI_NOT_FOUND_RM] {
            let (a, pem) = cert(now());
            let mut s = Script {
                keychain: vec![(a.clone(), pem)],
                trusted: [a.clone()].into(),
                remove: [(a.clone(), (1, text, true))].into(),
                ..Script::default()
            };
            assert_eq!(remove_all_with(&mut s, &[], now()), Ok(()));
            assert_eq!(s.deleted(), vec![format!("delete {a}")]);
        }
    }

    #[test]
    fn still_trusted_after_a_clean_exit_is_not_deleted() {
        let (a, pem) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem)],
            trusted: [a.clone()].into(),
            remove: [(a.clone(), (0, "", false))].into(),
            ..Script::default()
        };
        assert!(matches!(
            remove_all_with(&mut s, &[], now()),
            Err(KeychainError::Failed(_))
        ));
        assert!(s.deleted().is_empty());
    }

    #[test]
    fn one_failure_does_not_stop_the_others() {
        let (a, pem_a) = cert(now());
        let (b, pem_b) = cert(now());
        let (c, pem_c) = cert(now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem_a), (b.clone(), pem_b), (c.clone(), pem_c)],
            trusted: [a.clone(), b.clone(), c.clone()].into(),
            remove: [(a.clone(), (1, VI_CANCEL_RM, false))].into(),
            delete: [(b.clone(), (1, ""))].into(),
            ..Script::default()
        };
        let got = remove_all_with(&mut s, &[], now());
        let Err(KeychainError::Failed(msg)) = got else {
            panic!("{got:?}")
        };
        assert!(msg.contains(VI_CANCEL_RM), "{msg}");
        assert!(msg.contains("exit code 1"), "{msg}");
        // All three were tried; only the one still trusted was not deleted.
        assert_eq!(s.removed_trust().len(), 3);
        let mut deleted = s.deleted();
        deleted.sort();
        let mut want = vec![format!("delete {b}"), format!("delete {c}")];
        want.sort();
        assert_eq!(deleted, want);
        assert!(s.trusted.contains(&a));
        assert!(s.keychain.iter().any(|(sha, _)| *sha == a));
    }

    #[test]
    fn expired_certificate_is_checked_inside_its_validity() {
        let made = now() - Duration::days(https::VALID_DAYS + 10);
        let (a, pem) = cert(made);
        let info = https::cert_info(&pem).unwrap();
        let date = check_date(info.not_before, info.not_after, now());
        let mut s = Script {
            keychain: vec![(a.clone(), pem)],
            trusted: [a.clone()].into(),
            ..Script::default()
        };
        assert_eq!(remove_all_with(&mut s, &[], now()), Ok(()));
        assert!(s.calls.contains(&format!("verify {a} 127.0.0.1 {date}")));
        assert!(s.calls_like("verify").iter().all(|c| c.ends_with(&date)));
        assert_eq!(s.removed_trust(), vec![format!("remove-trust {a}")]);
        assert_eq!(s.deleted(), vec![format!("delete {a}")]);
    }

    #[test]
    fn unreadable_keychain_still_removes_known_trust_and_says_so() {
        let (a, pem) = cert(now());
        let mut s = Script {
            trusted: [a.clone()].into(),
            find_fails: true,
            ..Script::default()
        };
        assert_eq!(
            remove_all_with(&mut s, &[pem], now()),
            Err(KeychainError::Failed("keychain unreadable".into()))
        );
        assert_eq!(s.removed_trust(), vec![format!("remove-trust {a}")]);
        assert!(s.deleted().is_empty());
    }

    /// A certificate file on disk, for `trust_with`.
    fn cert_file(dir: &Path) -> (String, PathBuf) {
        let (sha, pem) = cert(now());
        let path = dir.join("c.pem");
        std::fs::write(&path, pem).unwrap();
        (sha, path)
    }

    #[test]
    fn trust_that_works_leaves_the_certificate() {
        let d = tempfile::tempdir().unwrap();
        let (a, path) = cert_file(d.path());
        let mut s = Script::default();
        assert_eq!(trust_with(&mut s, &path, now()), Ok(()));
        assert_eq!(s.calls, vec![format!("add-trust {a}")]);
        assert!(s.keychain.iter().any(|(sha, _)| *sha == a));
    }

    #[test]
    fn cancelled_trust_takes_the_certificate_back_out() {
        for (text, want) in [
            (EN_CANCEL_ADD, KeychainError::Cancelled),
            (
                "SecTrustSettingsSetTrustSettings: Lệnh ủy quyền bị người dùng hủy.",
                KeychainError::Failed(
                    "SecTrustSettingsSetTrustSettings: Lệnh ủy quyền bị người dùng hủy.".into(),
                ),
            ),
            ("", KeychainError::Failed("exit code 1".into())),
        ] {
            let d = tempfile::tempdir().unwrap();
            let (a, path) = cert_file(d.path());
            let mut s = Script {
                add: Some((1, text, false)),
                ..Script::default()
            };
            assert_eq!(trust_with(&mut s, &path, now()), Err(want));
            assert_eq!(s.deleted(), vec![format!("delete {a}")]);
            assert!(s.keychain.is_empty());
        }
    }

    #[test]
    fn failed_trust_never_deletes_a_trusted_certificate() {
        let d = tempfile::tempdir().unwrap();
        let (_, path) = cert_file(d.path());
        let mut s = Script {
            add: Some((1, "odd", true)),
            ..Script::default()
        };
        assert_eq!(
            trust_with(&mut s, &path, now()),
            Err(KeychainError::Failed("odd".into()))
        );
        assert!(s.deleted().is_empty());
        assert_eq!(s.keychain.len(), 1);
    }

    #[test]
    fn failed_trust_without_the_certificate_in_keychain_deletes_nothing() {
        let d = tempfile::tempdir().unwrap();
        let (_, path) = cert_file(d.path());
        let mut s = Script {
            add: Some((1, EN_CANCEL_ADD, false)),
            ..Script::default()
        };
        // As if macOS stopped before adding it.
        struct NoAdd(Script);
        impl Security for NoAdd {
            fn add_trust(&mut self, cert: &Path) -> Ran {
                let r = self.0.add_trust(cert);
                self.0.keychain.clear();
                r
            }
            fn verify(&mut self, c: &Path, h: &str, d: Option<&str>) -> Option<i32> {
                self.0.verify(c, h, d)
            }
            fn remove_trust(&mut self, c: &Path) -> Ran {
                self.0.remove_trust(c)
            }
            fn delete(&mut self, sha1: &str) -> Ran {
                self.0.delete(sha1)
            }
            fn find(&mut self) -> Result<Vec<(String, String)>, String> {
                self.0.find()
            }
            fn file_for(&mut self, pem: &str) -> Result<PathBuf, String> {
                self.0.file_for(pem)
            }
        }
        let mut s = NoAdd(std::mem::take(&mut s));
        assert_eq!(
            trust_with(&mut s, &path, now()),
            Err(KeychainError::Cancelled)
        );
        assert!(s.0.deleted().is_empty());
    }
}
