//! Trusting the local HTTPS certificate in the user's login keychain.
//!
//! Order matters when turning it off: trust must be removed *before* the
//! certificate is deleted. On macOS, `security delete-certificate` leaves the
//! user-domain trust setting behind: afterwards nothing in Keychain Access
//! can remove it, yet `verify-cert` still passes and Safari still connects.
//! So `remove_all` removes trust first and deletes only after that worked.

use std::ffi::OsString;
use std::path::Path;

#[derive(Debug, PartialEq, Eq)]
pub enum KeychainError {
    /// The user dismissed the macOS password / Touch ID dialog.
    Cancelled,
    Failed(String),
}

pub trait Keychain: Send + Sync {
    /// Trust `cert` for SSL on 127.0.0.1 and localhost (one macOS prompt).
    fn trust(&self, cert: &Path) -> Result<(), KeychainError>;
    /// Whether `cert` is trusted for both host names. Never prompts.
    fn is_trusted(&self, cert: &Path) -> bool;
    /// Whether the keychain holds an OVNP certificate other than `current_sha1`.
    fn has_leftovers(&self, current_sha1: Option<&str>) -> bool;
    /// Remove trust, then the certificate, for every OVNP certificate in the
    /// keychain plus `known_pems`.
    fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError>;
}

// Only `SecurityCli` (macOS) uses it outside tests.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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

// Only `SecurityCli` (macOS) uses it outside tests.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn classify(status: Option<i32>, stderr: &str) -> Result<(), KeychainError> {
    match status {
        Some(0) => Ok(()),
        Some(_) if stderr.contains("canceled by the user") => Err(KeychainError::Cancelled),
        Some(_) => Err(KeychainError::Failed(stderr.trim().to_string())),
        None => Err(KeychainError::Failed("security was killed".into())),
    }
}

/// What to do with a certificate after `remove-trusted-cert` ran on it.
// Only `SecurityCli` (macOS) uses it outside tests.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
#[derive(Debug, PartialEq, Eq)]
pub enum RemovalStep {
    Delete,
    StopCancelled,
    StopFailed(String),
}

// Only `SecurityCli` (macOS) uses it outside tests.
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
pub fn after_trust_removal(status: Option<i32>, stderr: &str) -> RemovalStep {
    match classify(status, stderr) {
        Ok(()) => RemovalStep::Delete,
        Err(KeychainError::Cancelled) => RemovalStep::StopCancelled,
        // No trust setting existed, so nothing can be stranded.
        Err(KeychainError::Failed(_)) if stderr.contains("could not be found") => {
            RemovalStep::Delete
        }
        Err(KeychainError::Failed(e)) => RemovalStep::StopFailed(e),
    }
}

#[cfg(target_os = "macos")]
pub use cli::SecurityCli;

#[cfg(target_os = "macos")]
mod cli {
    use super::*;
    use ovnp_gateway::https::{COMMON_NAME, cert_info};
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::process::Command;

    pub struct SecurityCli;

    struct Out {
        status: Option<i32>,
        stdout: String,
        stderr: String,
    }

    fn security(args: &[OsString]) -> Result<Out, KeychainError> {
        let o = Command::new("/usr/bin/security")
            .args(args)
            .env("LC_ALL", "C")
            .env("LANG", "C")
            .output()
            .map_err(|e| KeychainError::Failed(format!("cannot run security: {e}")))?;
        Ok(Out {
            status: o.status.code(),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        })
    }

    fn login_keychain() -> PathBuf {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        home.join("Library/Keychains/login.keychain-db")
    }

    /// OVNP's certificates in the login keychain: (sha1, pem). Empty on error.
    fn ours_in_keychain() -> Vec<(String, String)> {
        let args: Vec<OsString> = ["find-certificate", "-a", "-c", COMMON_NAME, "-Z", "-p"]
            .into_iter()
            .map(OsString::from)
            .chain([login_keychain().into_os_string()])
            .collect();
        let Ok(out) = security(&args) else {
            return Vec::new();
        };
        if out.status != Some(0) {
            return Vec::new();
        }
        split_find_output(&out.stdout)
    }

    /// Parse `find-certificate -Z -p` output: "SHA-1 hash: X" lines, each
    /// followed by a PEM block (attribute lines are only printed without -p
    /// on some versions, so we just pair each hash with the next PEM).
    fn split_find_output(s: &str) -> Vec<(String, String)> {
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

    fn verify(cert: &Path, host: &str) -> bool {
        let args: Vec<OsString> = vec![
            "verify-cert".into(),
            "-c".into(),
            cert.as_os_str().to_owned(),
            "-p".into(),
            "ssl".into(),
            "-s".into(),
            host.into(),
            "-L".into(),
            "-q".into(),
        ];
        security(&args).is_ok_and(|o| o.status == Some(0))
    }

    impl Keychain for SecurityCli {
        fn trust(&self, cert: &Path) -> Result<(), KeychainError> {
            let out = security(&trust_args(cert, &login_keychain()))?;
            classify(out.status, &out.stderr)
        }

        fn is_trusted(&self, cert: &Path) -> bool {
            verify(cert, "127.0.0.1") && verify(cert, "localhost")
        }

        fn has_leftovers(&self, current_sha1: Option<&str>) -> bool {
            ours_in_keychain()
                .iter()
                .any(|(sha, _)| Some(sha.as_str()) != current_sha1)
        }

        fn remove_all(&self, known_pems: &[String]) -> Result<(), KeychainError> {
            let mut all: BTreeMap<String, String> = BTreeMap::new();
            for (sha, pem) in ours_in_keychain() {
                all.insert(sha, pem);
            }
            for pem in known_pems {
                if let Ok(info) = cert_info(pem) {
                    all.entry(info.sha1_hex).or_insert_with(|| pem.clone());
                }
            }
            for (sha, pem) in all {
                let mut file = tempfile::Builder::new()
                    .suffix(".pem")
                    .tempfile()
                    .map_err(|e| KeychainError::Failed(e.to_string()))?;
                std::io::Write::write_all(&mut file, pem.as_bytes())
                    .map_err(|e| KeychainError::Failed(e.to_string()))?;
                // Unconditional: an expired certificate fails verify-cert,
                // but its trust setting is still there.
                let out = security(&["remove-trusted-cert".into(), file.path().into()])?;
                match after_trust_removal(out.status, &out.stderr) {
                    RemovalStep::Delete => {}
                    RemovalStep::StopCancelled => return Err(KeychainError::Cancelled),
                    RemovalStep::StopFailed(e) => return Err(KeychainError::Failed(e)),
                }
                // Only now: deleting first would strand the trust setting.
                let out = security(&[
                    "delete-certificate".into(),
                    "-Z".into(),
                    sha.clone().into(),
                    login_keychain().into_os_string(),
                ])?;
                // Not in the keychain (e.g. only a known pem): fine.
                if out.status != Some(0) && !out.stderr.contains("could not be found") {
                    classify(out.status, &out.stderr)?;
                }
            }
            Ok(())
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
        fn classify_tells_cancel_from_failure() {
            let add =
                "SecTrustSettingsSetTrustSettings: The authorization was canceled by the user.\n";
            let rm =
                "SecTrustSettingsRemoveTrustSettings: The authorization was canceled by the user.";
            assert_eq!(classify(Some(1), add), Err(KeychainError::Cancelled));
            assert_eq!(classify(Some(1), rm), Err(KeychainError::Cancelled));
            assert_eq!(
                classify(Some(1), "  boom \n"),
                Err(KeychainError::Failed("boom".into()))
            );
            assert_eq!(classify(Some(0), "noise"), Ok(()));
            assert!(matches!(classify(None, ""), Err(KeychainError::Failed(_))));
        }

        #[test]
        fn after_trust_removal_table() {
            let nf = "SecTrustSettingsRemoveTrustSettings: The specified item could not be found in the keychain.";
            let cn =
                "SecTrustSettingsRemoveTrustSettings: The authorization was canceled by the user.";
            assert_eq!(after_trust_removal(Some(0), ""), RemovalStep::Delete);
            assert_eq!(after_trust_removal(Some(1), nf), RemovalStep::Delete);
            assert_eq!(after_trust_removal(Some(1), cn), RemovalStep::StopCancelled);
            assert_eq!(
                after_trust_removal(Some(1), "something else"),
                RemovalStep::StopFailed("something else".into())
            );
            assert!(matches!(
                after_trust_removal(None, ""),
                RemovalStep::StopFailed(_)
            ));
        }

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
