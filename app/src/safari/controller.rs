//! Turning Safari support on, renewing it and turning it off.
//!
//! Every keychain change can show the macOS password dialog, which blocks, so
//! it runs on a helper thread and reports back through a channel with a
//! repaint, like `dialogs.rs`. Only one job runs at a time; clicks meanwhile
//! do nothing. `refresh` and `recheck` are the only places that set the TLS
//! switch.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::sync::{Arc, PoisonError, RwLock};

use ovnp_gateway::TlsSwitch;
use ovnp_gateway::https::{self, CERT_FILE, CertInfo};
use time::OffsetDateTime;

use super::keychain::{Keychain, KeychainError};
use super::{SafariState, state};

/// How a finished job went.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafariOutcome {
    TurnedOn,
    Renewed,
    /// Turned off, or leftovers removed from the keychain.
    TurnedOff,
    /// The user dismissed the macOS password dialog.
    Cancelled,
    Failed(String),
}

pub struct SafariSupport {
    dir: PathBuf,
    keychain: Arc<dyn Keychain>,
    tls: TlsSwitch,
    ctx: egui::Context,
    state: SafariState,
    cert: Option<CertInfo>,
    job: Option<Receiver<SafariOutcome>>,
}

impl SafariSupport {
    /// Starts as off; call [`refresh`](Self::refresh) to read the real state.
    pub fn new(
        dir: PathBuf,
        keychain: Arc<dyn Keychain>,
        tls: TlsSwitch,
        ctx: egui::Context,
    ) -> Self {
        SafariSupport {
            dir,
            keychain,
            tls,
            ctx,
            state: SafariState::Off { leftovers: false },
            cert: None,
            job: None,
        }
    }

    /// Works the state out from the files and the keychain, and serves HTTPS
    /// only when it is on (or expiring). Asks the keychain a few questions;
    /// none of them prompts. For opening Settings and the end of a change.
    pub fn refresh(&mut self, now: OffsetDateTime) {
        self.read(now, true);
    }

    /// Like [`refresh`](Self::refresh), but with no certificate files it
    /// asks the keychain nothing and keeps the leftovers Settings last found.
    /// For start-up and the daily check, so nobody who never turned Safari
    /// support on runs `security` in the background.
    pub fn recheck(&mut self, now: OffsetDateTime) {
        self.read(now, false);
    }

    fn read(&mut self, now: OffsetDateTime, ask_leftovers: bool) {
        if !self.busy() {
            // Left behind by a quit while the password dialog was up.
            let _ = https::delete_pending(&self.dir);
        }
        let mut info = None;
        let mut config = None;
        let files = match https::load(&self.dir) {
            Ok(Some(pair)) => {
                info = https::cert_info(&pair.cert_pem).ok();
                config = https::server_config(&pair).ok();
                true
            }
            Ok(None) => false,
            // There, but unreadable.
            Err(_) => true,
        };
        let readable = info.is_some() && config.is_some();
        let trusted = readable && self.keychain.is_trusted(&self.dir.join(CERT_FILE));
        let leftovers = if files || ask_leftovers {
            self.keychain
                .has_leftovers(info.as_ref().map(|i| i.sha1_hex.as_str()))
        } else {
            matches!(self.state, SafariState::Off { leftovers: true })
        };
        self.state = if files && info.is_none() {
            SafariState::NotTrusted
        } else {
            state(info.as_ref(), readable, trusted, leftovers, now)
        };
        let serve = matches!(
            self.state,
            SafariState::On { .. } | SafariState::Expiring { .. }
        );
        set(&self.tls, if serve { config } else { None });
        self.cert = info;
    }

    pub fn state(&self) -> &SafariState {
        &self.state
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn cert_info(&self) -> Option<&CertInfo> {
        self.cert.as_ref()
    }

    /// Makes a new certificate and trusts it. Also "Turn on again…" and
    /// "Renew…": the current pair keeps being served until the new one is
    /// trusted, and stays if the user cancels.
    pub fn turn_on(&mut self) {
        if self.busy() {
            return;
        }
        let renewing = matches!(https::load(&self.dir), Ok(Some(_)));
        let pending = https::generate(OffsetDateTime::now_utc())
            .and_then(|c| https::save_pending(&self.dir, &c));
        let pending = match pending {
            Ok(p) => p,
            Err(e) => {
                let _ = https::delete_pending(&self.dir);
                let msg = e.to_string();
                self.spawn(move |_, _| SafariOutcome::Failed(msg));
                return;
            }
        };
        self.spawn(move |kc, dir| {
            let res = kc.trust(&pending);
            let res = res.map_err(|e| match e {
                KeychainError::Cancelled => SafariOutcome::Cancelled,
                KeychainError::Failed(e) => SafariOutcome::Failed(e),
            });
            let res = res.and_then(|()| {
                https::promote_pending(&dir).map_err(|e| SafariOutcome::Failed(e.to_string()))
            });
            match res {
                Ok(()) if renewing => SafariOutcome::Renewed,
                Ok(()) => SafariOutcome::TurnedOn,
                Err(out) => {
                    let _ = https::delete_pending(&dir);
                    out
                }
            }
        });
    }

    /// Stops serving HTTPS and deletes both files right away, then removes
    /// OVNP's certificates and their trust from the keychain.
    pub fn turn_off(&mut self) {
        if self.busy() {
            return;
        }
        let known: Vec<String> = std::fs::read_to_string(self.dir.join(CERT_FILE))
            .ok()
            .into_iter()
            .collect();
        set(&self.tls, None);
        let deleted = https::delete(&self.dir).map_err(|e| e.to_string());
        let _ = https::delete_pending(&self.dir);
        // A file that could not be deleted is reported first: it may still be
        // served after the next refresh, so "cancelled" would mislead.
        self.spawn(move |kc, _| match (deleted, kc.remove_all(&known)) {
            (Err(e), _) | (Ok(()), Err(KeychainError::Failed(e))) => SafariOutcome::Failed(e),
            (Ok(()), Err(KeychainError::Cancelled)) => SafariOutcome::Cancelled,
            (Ok(()), Ok(())) => SafariOutcome::TurnedOff,
        });
    }

    /// Finishes a cleanup the user cancelled earlier.
    pub fn remove_leftovers(&mut self) {
        if self.busy() {
            return;
        }
        self.spawn(|kc, _| match kc.remove_all(&[]) {
            Ok(()) => SafariOutcome::TurnedOff,
            Err(KeychainError::Cancelled) => SafariOutcome::Cancelled,
            Err(KeychainError::Failed(e)) => SafariOutcome::Failed(e),
        });
    }

    /// The outcome of a job that finished since the last call, after
    /// refreshing the state. Never blocks.
    pub fn poll(&mut self, now: OffsetDateTime) -> Option<SafariOutcome> {
        let got = match self.job.as_ref()?.try_recv() {
            Ok(out) => out,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => SafariOutcome::Failed("the job stopped".into()),
        };
        self.finish(got, now)
    }

    /// For tests: blocks until the running job ends.
    #[cfg(test)]
    pub fn wait(&mut self, now: OffsetDateTime) -> Option<SafariOutcome> {
        let got = self
            .job
            .as_ref()?
            .recv()
            .unwrap_or_else(|_| SafariOutcome::Failed("the job stopped".into()));
        self.finish(got, now)
    }

    fn finish(&mut self, out: SafariOutcome, now: OffsetDateTime) -> Option<SafariOutcome> {
        self.job = None;
        self.refresh(now);
        Some(out)
    }

    fn spawn<F>(&mut self, work: F)
    where
        F: FnOnce(&dyn Keychain, PathBuf) -> SafariOutcome + Send + 'static,
    {
        let (tx, rx) = channel();
        let kc = self.keychain.clone();
        let dir = self.dir.clone();
        let ctx = self.ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work(kc.as_ref(), dir));
            ctx.request_repaint();
        });
        self.job = Some(rx);
    }
}

/// Swaps what the gateway serves new connections with.
fn set<T>(switch: &RwLock<Option<T>>, value: Option<T>) {
    *switch.write().unwrap_or_else(PoisonError::into_inner) = value;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safari::keychain::{FakeKeychain, KeychainError};
    use ovnp_gateway::https::{self, CERT_FILE, PENDING_CERT_FILE};
    use std::sync::mpsc::channel;

    fn now() -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }

    struct Rig {
        dir: tempfile::TempDir,
        kc: Arc<FakeKeychain>,
        tls: TlsSwitch,
        s: SafariSupport,
    }

    fn rig() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let kc = Arc::new(FakeKeychain::default());
        let tls = TlsSwitch::default();
        let s = SafariSupport::new(
            dir.path().to_path_buf(),
            kc.clone(),
            tls.clone(),
            egui::Context::default(),
        );
        Rig { dir, kc, tls, s }
    }

    impl Rig {
        fn serving(&self) -> bool {
            self.tls.read().unwrap().is_some()
        }
        /// The https-*.pem files in the directory, sorted.
        fn files(&self) -> Vec<String> {
            let mut v: Vec<String> = std::fs::read_dir(self.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|n| n.starts_with("https-") && n.ends_with(".pem"))
                .collect();
            v.sort();
            v
        }
        fn cert_bytes(&self) -> Vec<u8> {
            std::fs::read(self.dir.path().join(CERT_FILE)).unwrap()
        }
        fn trust_calls(&self) -> usize {
            self.kc
                .calls()
                .iter()
                .filter(|c| c.starts_with("trust "))
                .count()
        }
        fn turned_on(&mut self) {
            self.s.refresh(now());
            self.s.turn_on();
            assert_eq!(self.s.wait(now()), Some(SafariOutcome::TurnedOn));
        }
    }

    fn current_pair() -> Vec<String> {
        vec!["https-cert.pem".into(), "https-key.pem".into()]
    }

    #[test]
    fn turn_on_trusts_and_serves() {
        let mut r = rig();
        r.s.refresh(now());
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert!(!r.serving());

        r.s.turn_on();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOn));
        assert!(matches!(r.s.state(), SafariState::On { .. }));
        assert!(r.serving());
        assert!(!r.s.busy());
        let pending = r.dir.path().join(PENDING_CERT_FILE);
        assert!(
            r.kc.calls()
                .contains(&format!("trust {}", pending.display()))
        );
        assert_eq!(r.files(), current_pair());
        assert!(r.s.cert_info().is_some());
    }

    #[test]
    fn cancelled_turn_on_keeps_nothing() {
        let mut r = rig();
        *r.kc.trusted.lock().unwrap() = false;
        *r.kc.trust_result.lock().unwrap() = Err(KeychainError::Cancelled);
        r.s.refresh(now());
        r.s.turn_on();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::Cancelled));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert!(r.files().is_empty(), "{:?}", r.files());
        assert!(!r.serving());
        assert!(r.s.cert_info().is_none());
    }

    #[test]
    fn failed_trust_keeps_nothing() {
        let mut r = rig();
        *r.kc.trust_result.lock().unwrap() = Err(KeychainError::Failed("boom".into()));
        r.s.refresh(now());
        r.s.turn_on();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::Failed("boom".into())));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert!(r.files().is_empty(), "{:?}", r.files());
        assert!(!r.serving());
    }

    #[test]
    fn cancelled_renew_keeps_old_certificate() {
        let mut r = rig();
        r.turned_on();
        let before = r.cert_bytes();
        let state = r.s.state().clone();
        let sha = r.s.cert_info().unwrap().sha1_hex.clone();

        *r.kc.trust_result.lock().unwrap() = Err(KeychainError::Cancelled);
        r.s.turn_on();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::Cancelled));
        assert_eq!(r.cert_bytes(), before);
        assert!(r.serving());
        assert_eq!(r.s.state(), &state);
        assert_eq!(r.s.cert_info().unwrap().sha1_hex, sha);
        assert_eq!(r.files(), current_pair());
    }

    #[test]
    fn renew_replaces_files() {
        let mut r = rig();
        r.turned_on();
        let old = r.s.cert_info().unwrap().sha1_hex.clone();

        r.s.turn_on();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::Renewed));
        assert_ne!(r.s.cert_info().unwrap().sha1_hex, old);
        assert_eq!(r.files(), current_pair());
        assert!(matches!(r.s.state(), SafariState::On { .. }));
        assert!(r.serving());
        // The old certificate's trust is left for Turn off to clean up.
        assert!(r.kc.removed_pems.lock().unwrap().is_empty());
    }

    #[test]
    fn turn_off_stops_serving_before_keychain() {
        let mut r = rig();
        r.turned_on();
        let pem = String::from_utf8(r.cert_bytes()).unwrap();

        let (tx, rx) = channel();
        *r.kc.remove_gate.lock().unwrap() = Some(rx);
        r.s.turn_off();
        // The keychain call is still blocked here.
        assert!(r.s.busy());
        assert!(!r.serving());
        assert!(r.files().is_empty(), "{:?}", r.files());

        tx.send(()).unwrap();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOff));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert!(!r.serving());
        assert_eq!(*r.kc.removed_pems.lock().unwrap(), vec![vec![pem]]);
    }

    #[test]
    fn turn_off_without_a_certificate_passes_no_pems() {
        let mut r = rig();
        *r.kc.leftovers.lock().unwrap() = true;
        r.s.refresh(now());
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: true });
        r.s.turn_off();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOff));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert_eq!(
            *r.kc.removed_pems.lock().unwrap(),
            vec![Vec::<String>::new()]
        );
    }

    #[test]
    fn cancelled_cleanup_offers_leftovers() {
        let mut r = rig();
        r.turned_on();
        *r.kc.remove_result.lock().unwrap() = Err(KeychainError::Cancelled);
        *r.kc.leftovers.lock().unwrap() = true;
        r.s.turn_off();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::Cancelled));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: true });
        assert!(!r.serving());
        assert!(r.files().is_empty(), "{:?}", r.files());
    }

    #[test]
    fn remove_leftovers_cleans_the_keychain() {
        let mut r = rig();
        *r.kc.leftovers.lock().unwrap() = true;
        r.s.refresh(now());
        r.s.remove_leftovers();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOff));
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        assert_eq!(
            *r.kc.removed_pems.lock().unwrap(),
            vec![Vec::<String>::new()]
        );
    }

    #[test]
    fn untrusted_files_are_not_served() {
        let mut r = rig();
        let c = https::generate(now()).unwrap();
        https::save_pending(r.dir.path(), &c).unwrap();
        https::promote_pending(r.dir.path()).unwrap();

        r.s.refresh(now());
        assert!(matches!(r.s.state(), SafariState::On { .. }));
        assert!(r.serving());

        *r.kc.trusted.lock().unwrap() = false;
        r.s.refresh(now());
        assert_eq!(r.s.state(), &SafariState::NotTrusted);
        assert!(!r.serving());
    }

    #[test]
    fn unreadable_files_are_not_served() {
        let mut r = rig();
        std::fs::write(r.dir.path().join(CERT_FILE), "garbage").unwrap();
        std::fs::write(r.dir.path().join(https::KEY_FILE), "garbage").unwrap();
        r.s.refresh(now());
        assert_eq!(r.s.state(), &SafariState::NotTrusted);
        assert!(!r.serving());
        assert!(r.s.cert_info().is_none());
    }

    #[test]
    fn recheck_without_files_asks_the_keychain_nothing() {
        let mut r = rig();
        *r.kc.leftovers.lock().unwrap() = true;
        r.s.recheck(now());
        assert!(r.kc.calls().is_empty(), "{:?}", r.kc.calls());
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });

        // Opening Settings asks; a recheck after that keeps what it found.
        r.s.refresh(now());
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: true });
        let asked = r.kc.calls().len();
        r.s.recheck(now());
        assert_eq!(r.kc.calls().len(), asked);
        assert_eq!(r.s.state(), &SafariState::Off { leftovers: true });
    }

    #[test]
    fn recheck_with_files_reads_the_trust() {
        let mut r = rig();
        let c = https::generate(now()).unwrap();
        https::save_pending(r.dir.path(), &c).unwrap();
        https::promote_pending(r.dir.path()).unwrap();
        r.s.recheck(now());
        assert!(matches!(r.s.state(), SafariState::On { .. }));
        assert!(r.serving());
        assert!(r.kc.calls().iter().any(|c| c.starts_with("is_trusted ")));

        *r.kc.trusted.lock().unwrap() = false;
        r.s.recheck(now());
        assert_eq!(r.s.state(), &SafariState::NotTrusted);
        assert!(!r.serving());
    }

    #[test]
    fn refresh_sweeps_stale_pending_files() {
        // As after quitting while the password dialog was up.
        for full in [true, false] {
            let mut r = rig();
            let c = https::generate(now()).unwrap();
            https::save_pending(r.dir.path(), &c).unwrap();
            assert_eq!(r.files().len(), 2);
            if full {
                r.s.refresh(now());
            } else {
                r.s.recheck(now());
            }
            assert!(r.files().is_empty(), "{:?}", r.files());
            assert_eq!(r.s.state(), &SafariState::Off { leftovers: false });
        }
    }

    #[test]
    fn refresh_while_busy_keeps_the_pending_files() {
        let mut r = rig();
        r.s.refresh(now());
        let (tx, rx) = channel();
        *r.kc.trust_gate.lock().unwrap() = Some(rx);
        r.s.turn_on();
        r.s.refresh(now());
        r.s.recheck(now());
        assert!(r.dir.path().join(PENDING_CERT_FILE).exists());
        tx.send(()).unwrap();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOn));
        assert_eq!(r.files(), current_pair());
    }

    #[test]
    fn busy_ignores_a_second_click() {
        let mut r = rig();
        r.s.refresh(now());
        let (tx, rx) = channel();
        *r.kc.trust_gate.lock().unwrap() = Some(rx);
        r.s.turn_on();
        assert!(r.s.busy());
        r.s.turn_on();
        r.s.turn_off();
        r.s.remove_leftovers();
        assert_eq!(r.s.poll(now()), None);
        tx.send(()).unwrap();
        assert_eq!(r.s.wait(now()), Some(SafariOutcome::TurnedOn));
        assert_eq!(r.trust_calls(), 1);
        assert!(r.kc.removed_pems.lock().unwrap().is_empty());
        assert!(!r.s.busy());
        assert_eq!(r.s.poll(now()), None);
    }
}
