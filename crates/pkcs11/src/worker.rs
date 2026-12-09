//! The token worker: one thread owns every PKCS#11 context, polls for tokens,
//! and performs all token I/O on behalf of [`TokenHandle`].

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cryptoki::context::{CInitializeArgs, CInitializeFlags, Pkcs11};
use cryptoki::error::{Error as P11Error, RvError};
use cryptoki::mechanism::Mechanism;
use cryptoki::object::{Attribute, AttributeType, ObjectClass};
use cryptoki::session::{Session, UserType};
use cryptoki::slot::Slot;
use cryptoki::types::AuthPin;
use ovnp_core::{CertId, CertInfo, DigestAlg, KeyKind, OvnpError, PinState, SignResult, TokenInfo};
use x509_parser::prelude::{FromDer, X509Certificate};
use zeroize::Zeroizing;

use crate::cert::parse_cert;
use crate::discovery::{ModuleInfo, ModuleSource};

/// DER prefix of a SHA-256 `DigestInfo`; the 32-byte digest follows.
const SHA256_DIGEST_INFO: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenEvent {
    /// A token appeared or its state (PIN counters, certificates) changed.
    Changed,
    /// A token with this serial is gone.
    Removed { serial: String },
}

/// The PIN-related bits of a token's flags (`CKF_USER_PIN_*`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PinFlags {
    pub count_low: bool,
    pub final_try: bool,
    pub locked: bool,
}

/// Pure mapping from token flags to the PIN state OVNP shows.
pub fn pin_state_from_flags(flags: PinFlags) -> PinState {
    if flags.locked {
        PinState::Locked
    } else if flags.final_try {
        PinState::FinalTry
    } else if flags.count_low {
        PinState::CountLow
    } else {
        PinState::Ok
    }
}

/// Refuse to attempt a login that cannot succeed, so a locked token never
/// burns a try (or shows a misleading "wrong PIN").
pub fn precheck(pin_state: PinState) -> Result<(), OvnpError> {
    match pin_state {
        PinState::Locked => Err(OvnpError::PinLocked),
        PinState::Ok | PinState::CountLow | PinState::FinalTry => Ok(()),
    }
}

/// Refuse to send a PIN to a token that has no user PIN to check it against
/// (`CKF_USER_PIN_INITIALIZED` clear), such as an emulation that exposes
/// certificates only. Such a token cannot sign, and a PIN sent to an unknown
/// login scheme could use up a try, so the sign path stops before `C_Login`.
///
/// `Unsupported` rather than `NoSuchCert`: the certificate is there (it is
/// listed and can be exported), only signing with it is not possible. The
/// gateway reports it as `internal`, the protocol's code for other failures.
pub fn require_user_pin(user_pin_initialized: bool) -> Result<(), OvnpError> {
    if user_pin_initialized {
        Ok(())
    } else {
        Err(OvnpError::Unsupported(
            "token has no user PIN, so it cannot sign".into(),
        ))
    }
}

enum Request {
    Sign {
        cert: CertId,
        alg: DigestAlg,
        digest: Vec<u8>,
        pin: Zeroizing<String>,
        reply: Sender<Result<SignResult, OvnpError>>,
    },
    Export {
        cert: CertId,
        reply: Sender<Result<Vec<u8>, OvnpError>>,
    },
    ChangePin {
        serial: String,
        old: Zeroizing<String>,
        new: Zeroizing<String>,
        reply: Sender<Result<(), OvnpError>>,
    },
    SetModules(Vec<ModuleInfo>),
}

#[derive(Default)]
struct Shared {
    tokens: Vec<TokenInfo>,
    subscribers: Vec<Sender<TokenEvent>>,
}

/// Cheap, cloneable front for the worker thread.
#[derive(Clone)]
pub struct TokenHandle {
    tx: Sender<Request>,
    shared: Arc<Mutex<Shared>>,
}

impl TokenHandle {
    /// The cached snapshot from the most recent scan.
    pub fn tokens(&self) -> Vec<TokenInfo> {
        self.shared.lock().expect("shared lock").tokens.clone()
    }

    /// Signs a SHA-256 `digest` with the key behind `cert`. The PIN is used
    /// for one login and is never logged or stored.
    pub fn sign(
        &self,
        cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(Request::Sign {
                cert: cert.clone(),
                alg,
                digest: digest.to_vec(),
                pin: Zeroizing::new(pin.to_owned()),
                reply,
            })
            .map_err(|_| worker_gone())?;
        wait(&rx)
    }

    pub fn export_cert(&self, cert: &CertId) -> Result<Vec<u8>, OvnpError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(Request::Export {
                cert: cert.clone(),
                reply,
            })
            .map_err(|_| worker_gone())?;
        wait(&rx)
    }

    /// Changes the user PIN of the token with this serial from `old` to
    /// `new`. A wrong `old` costs one try, as a login would; a locked token
    /// is refused without a call. Neither PIN is logged or stored.
    pub fn change_pin(&self, serial: &str, old: &str, new: &str) -> Result<(), OvnpError> {
        let (reply, rx) = mpsc::channel();
        self.tx
            .send(Request::ChangePin {
                serial: serial.to_owned(),
                old: Zeroizing::new(old.to_owned()),
                new: Zeroizing::new(new.to_owned()),
                reply,
            })
            .map_err(|_| worker_gone())?;
        pin_change_reply(rx.recv_timeout(REPLY_TIMEOUT))
    }

    /// A new event stream; each call gets its own receiver.
    pub fn subscribe(&self) -> Receiver<TokenEvent> {
        let (tx, rx) = mpsc::channel();
        self.shared
            .lock()
            .expect("shared lock")
            .subscribers
            .push(tx);
        rx
    }

    pub fn set_modules(&self, modules: Vec<ModuleInfo>) {
        let _ = self.tx.send(Request::SetModules(modules));
    }
}

/// How long `sign` and `export_cert` wait for the worker before giving up.
/// A timeout does not unstick the worker: a blocked driver call can keep the
/// worker thread busy long after the caller has returned.
const REPLY_TIMEOUT: Duration = Duration::from_secs(60);

fn wait<T>(rx: &Receiver<Result<T, OvnpError>>) -> Result<T, OvnpError> {
    match rx.recv_timeout(REPLY_TIMEOUT) {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout) => Err(OvnpError::Pkcs11("timeout".into())),
        Err(RecvTimeoutError::Disconnected) => Err(worker_gone()),
    }
}

/// The worker's answer to a PIN change. Once the request is sent, only a
/// missing answer leaves the outcome unknown: the worker itself reports an
/// unclear `C_SetPIN` as such, and its other failures come before the PIN
/// is sent.
fn pin_change_reply(
    answer: Result<Result<(), OvnpError>, RecvTimeoutError>,
) -> Result<(), OvnpError> {
    match answer {
        Ok(r) => r,
        Err(RecvTimeoutError::Timeout) => Err(OvnpError::PinChangeUnclear("timeout".into())),
        Err(RecvTimeoutError::Disconnected) => {
            Err(OvnpError::PinChangeUnclear("token worker stopped".into()))
        }
    }
}

fn worker_gone() -> OvnpError {
    OvnpError::Pkcs11("token worker stopped".into())
}

/// Starts the `ovnp-token-worker` thread and blocks until its first scan is
/// done, so [`TokenHandle::tokens`] is populated on return.
pub fn spawn_worker(modules: Vec<ModuleInfo>, poll: Duration) -> TokenHandle {
    let (tx, rx) = mpsc::channel();
    let shared = Arc::new(Mutex::new(Shared::default()));
    let (ready_tx, ready_rx) = mpsc::channel();
    let worker_shared = Arc::clone(&shared);
    std::thread::Builder::new()
        .name("ovnp-token-worker".into())
        .spawn(move || {
            let mut w = Worker {
                modules: Vec::new(),
                shared: worker_shared,
                retry: HashSet::new(),
                seen: Vec::new(),
            };
            w.set_modules(modules);
            w.scan();
            let _ = ready_tx.send(());
            w.run(rx, poll);
        })
        .expect("spawn token worker thread");
    let _ = ready_rx.recv();
    TokenHandle { tx, shared }
}

struct Loaded {
    info: ModuleInfo,
    ctx: Pkcs11,
}

struct Worker {
    modules: Vec<Loaded>,
    shared: Arc<Mutex<Shared>>,
    /// Tokens whose certificate read failed; retried on the next scan.
    retry: HashSet<SlotKey>,
    /// Every token slot the last scan saw, before dedupe; slot events are
    /// matched against it.
    seen: Vec<SlotKey>,
}

impl Worker {
    fn run(&mut self, rx: Receiver<Request>, poll: Duration) {
        loop {
            match rx.recv_timeout(poll) {
                Ok(Request::Sign {
                    cert,
                    alg,
                    digest,
                    pin,
                    reply,
                }) => {
                    let result = self.sign(&cert, alg, &digest, &pin);
                    let pin_failed =
                        matches!(result, Err(OvnpError::PinIncorrect | OvnpError::PinLocked));
                    if pin_failed {
                        // Refresh counters before replying, so a caller that
                        // reads `tokens()` right after sees FinalTry/Locked,
                        // and subscribers get `Changed`.
                        self.scan();
                    }
                    let _ = reply.send(result);
                }
                Ok(Request::Export { cert, reply }) => {
                    let _ = reply.send(self.export(&cert));
                }
                Ok(Request::ChangePin {
                    serial,
                    old,
                    new,
                    reply,
                }) => {
                    let result = self.change_pin(&serial, &old, &new);
                    // Fresh counters before the answer, whatever it is: a
                    // change can lower them, or reset them.
                    self.scan();
                    let _ = reply.send(result);
                }
                Ok(Request::SetModules(m)) => {
                    self.set_modules(m);
                    self.scan();
                }
                Err(RecvTimeoutError::Timeout) => self.scan(),
                Err(RecvTimeoutError::Disconnected) => return,
            }
        }
    }

    fn set_modules(&mut self, modules: Vec<ModuleInfo>) {
        let mut loaded = Vec::new();
        for info in modules {
            match load(&info) {
                Ok(ctx) => loaded.push(Loaded { info, ctx }),
                Err(e) => eprintln!("ovnp: cannot load {}: {e}", info.path.display()),
            }
        }
        self.modules = loaded;
    }

    fn snapshot(&self) -> Vec<TokenInfo> {
        self.shared.lock().expect("shared lock").tokens.clone()
    }

    /// Re-reads slots, reusing cached certificates for tokens already seen,
    /// then publishes the snapshot and notifies subscribers of any change.
    fn scan(&mut self) {
        let old = self.snapshot();
        // Slot events catch a token pulled and put back between two polls,
        // which the serial diff alone cannot see. Modules without slot-event
        // support report nothing here.
        let mut slot_events: Vec<(PathBuf, u64)> = Vec::new();
        for m in &self.modules {
            let ids = drain_slot_events(
                || m.ctx.get_slot_event().ok().flatten().map(|s| s.id()),
                MAX_SLOT_EVENTS,
            );
            slot_events.extend(ids.into_iter().map(|id| (m.info.path.clone(), id)));
        }
        let replugged = replugged(&self.seen, &slot_events);
        let mut seen: Vec<TokenInfo> = Vec::new();
        for m in &self.modules {
            let Ok(slots) = m.ctx.get_slots_with_token() else {
                continue;
            };
            for slot in slots {
                let Ok(ti) = m.ctx.get_token_info(slot) else {
                    continue;
                };
                // SoftHSM (and some drivers) expose an empty slot with an
                // uninitialized token; it is not something to show or sign with.
                if !ti.token_initialized() {
                    continue;
                }
                seen.push(TokenInfo {
                    slot_id: slot.id(),
                    label: ti.label().trim().to_owned(),
                    manufacturer: ti.manufacturer_id().trim().to_owned(),
                    model: ti.model().trim().to_owned(),
                    serial: ti.serial_number().trim().to_owned(),
                    module: m.info.path.clone(),
                    pin_state: pin_state_from_flags(PinFlags {
                        count_low: ti.user_pin_count_low(),
                        final_try: ti.user_pin_final_try(),
                        locked: ti.user_pin_locked(),
                    }),
                    certs: Vec::new(),
                    write_protected: ti.write_protected(),
                    castle: castle_pin_change(ti.model(), &m.info.source),
                });
            }
        }
        let modules = &self.modules;
        let assembled = assemble(
            seen,
            &old,
            &self.retry,
            &replugged,
            |path| {
                modules
                    .iter()
                    .find(|m| m.info.path == path)
                    .map_or(1, |m| module_rank(&m.info))
            },
            |t| {
                let Some(m) = modules.iter().find(|m| m.info.path == t.module) else {
                    return Ok(Vec::new());
                };
                read_certs(&m.ctx, Slot::try_from(t.slot_id)?, &t.serial)
            },
        );
        let new = assembled.tokens;
        self.retry = assembled.retry;
        self.seen = assembled.seen;
        if new == old && replugged.is_empty() {
            return;
        }
        let events = diff_events(&old, &new, &replugged);
        let mut shared = self.shared.lock().expect("shared lock");
        shared.tokens = new;
        for ev in events {
            shared.subscribers.retain(|s| s.send(ev.clone()).is_ok());
        }
    }

    fn locate(&self, cert: &CertId) -> Result<(&Loaded, TokenInfo, CertInfo, Vec<u8>), OvnpError> {
        let (token, info, cka_id) = find_cert(&self.snapshot(), cert)?;
        let module = self
            .modules
            .iter()
            .find(|m| m.info.path == token.module)
            .ok_or(OvnpError::TokenRemoved)?;
        Ok((module, token, info, cka_id))
    }

    fn export(&self, cert: &CertId) -> Result<Vec<u8>, OvnpError> {
        Ok(self.locate(cert)?.2.der)
    }

    fn sign(
        &self,
        cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError> {
        // Validate everything we can before touching the token.
        match alg {
            DigestAlg::Sha256 if digest.len() != 32 => {
                return Err(OvnpError::Unsupported(format!(
                    "SHA-256 digest must be 32 bytes, got {}",
                    digest.len()
                )));
            }
            DigestAlg::Sha256 => {}
        }
        let (module, token, info, cka_id) = self.locate(cert)?;
        let spki = spki_of(&info.der)?;

        // The snapshot may be a poll interval old: confirm the same token is
        // still in the slot and judge the PIN state by fresh flags.
        let slot = Slot::try_from(token.slot_id).map_err(map_err)?;
        let fresh = module.ctx.get_token_info(slot).map_err(map_err)?;
        if fresh.serial_number().trim() != token.serial {
            return Err(OvnpError::TokenRemoved);
        }
        // No session and no login on a token without a user PIN.
        require_user_pin(fresh.user_pin_initialized())?;
        precheck(pin_state_from_flags(PinFlags {
            count_low: fresh.user_pin_count_low(),
            final_try: fresh.user_pin_final_try(),
            locked: fresh.user_pin_locked(),
        }))?;

        let session = module.ctx.open_rw_session(slot).map_err(map_err)?;
        let result = sign_in_session(&session, &info.key, &cka_id, digest, pin);
        // Always log out and close, whatever happened above.
        let _ = session.logout();
        drop(session);
        Ok(SignResult {
            signature: result?,
            certificate_der: info.der,
            public_key_spki: spki,
        })
    }
}

/// What a fresh `C_GetTokenInfo` says, for the checks before `C_SetPIN`.
pub struct FreshToken<'a> {
    pub serial: &'a str,
    pub user_pin_initialized: bool,
    pub flags: PinFlags,
    /// `ulMinPinLen` / `ulMaxPinLen` in bytes; 0 when the token does not say.
    pub min_pin_len: usize,
    pub max_pin_len: usize,
    /// `CKF_WRITE_PROTECTED`. Changing the PIN is a write.
    pub write_protected: bool,
    /// See [`castle_pin_change`].
    pub castle: bool,
}

/// The model OVNP's bundled OpenSC reports for a Feitian Castle token, whose
/// user PIN its patched epass2003 driver can change.
pub const CASTLE_MODEL: &str = "ePass2003 Castle";

/// New PIN length for a Castle token, in bytes, inclusive: the CA's own
/// software wants at least 8, OpenSC's epass2003 driver handles at most 16.
pub const CASTLE_PIN_LEN: (usize, usize) = (8, 16);

/// Whether a token is a Castle token whose PIN OVNP may change although it
/// is write-protected: only when OVNP's bundled OpenSC serves it, since
/// another OpenSC build may report the same model without the driver fix.
pub fn castle_pin_change(model: &str, source: &ModuleSource) -> bool {
    *source == ModuleSource::Bundled && model.trim() == CASTLE_MODEL
}

/// Whether a PIN change for token `asked` may be sent, with a new PIN of
/// `new_len` bytes. Nothing that fails here reaches the token.
pub fn pin_change_allowed(
    asked: &str,
    fresh: &FreshToken<'_>,
    new_len: usize,
) -> Result<(), OvnpError> {
    if fresh.serial.trim() != asked {
        return Err(OvnpError::TokenRemoved);
    }
    require_user_pin(fresh.user_pin_initialized)?;
    if fresh.write_protected && !fresh.castle {
        return Err(OvnpError::Unsupported(
            "this token is write-protected".into(),
        ));
    }
    precheck(pin_state_from_flags(fresh.flags))?;
    let (min, max) = if fresh.castle {
        CASTLE_PIN_LEN
    } else {
        (fresh.min_pin_len, fresh.max_pin_len)
    };
    let too_short = min > 0 && new_len < min;
    let too_long = max > 0 && new_len > max;
    if too_short || too_long {
        return Err(OvnpError::PinNotAccepted);
    }
    Ok(())
}

impl Worker {
    fn change_pin(&self, serial: &str, old: &str, new: &str) -> Result<(), OvnpError> {
        let token = self
            .shared
            .lock()
            .expect("shared lock")
            .tokens
            .iter()
            .find(|t| t.serial == serial)
            .cloned()
            .ok_or(OvnpError::TokenRemoved)?;
        let module = self
            .modules
            .iter()
            .find(|m| m.info.path == token.module)
            .ok_or(OvnpError::TokenRemoved)?;
        let slot = Slot::try_from(token.slot_id).map_err(map_err)?;
        let fresh = module.ctx.get_token_info(slot).map_err(map_err)?;
        pin_change_allowed(
            serial,
            &FreshToken {
                serial: fresh.serial_number(),
                user_pin_initialized: fresh.user_pin_initialized(),
                flags: PinFlags {
                    count_low: fresh.user_pin_count_low(),
                    final_try: fresh.user_pin_final_try(),
                    locked: fresh.user_pin_locked(),
                },
                min_pin_len: fresh.min_pin_length(),
                max_pin_len: fresh.max_pin_length(),
                write_protected: fresh.write_protected(),
                castle: castle_pin_change(fresh.model(), &module.info.source),
            },
            new.len(),
        )?;
        // No login: C_SetPIN in a public session changes the user PIN and
        // checks the old one itself, so a wrong one costs a single try.
        let session = module.ctx.open_rw_session(slot).map_err(map_err)?;
        let old = AuthPin::from(Zeroizing::new(old.to_owned()).as_str());
        let new = AuthPin::from(Zeroizing::new(new.to_owned()).as_str());
        let result = session.set_pin(&old, &new).map_err(map_set_pin_err);
        drop(session);
        result
    }
}

/// What a failed `C_SetPIN` means. Only answers that say the PIN was not
/// changed are reported as such; anything else, unplugging included, may
/// have come after the token took the new PIN.
fn map_set_pin_err(e: P11Error) -> OvnpError {
    match e {
        P11Error::Pkcs11(RvError::PinIncorrect, _) => OvnpError::PinIncorrect,
        P11Error::Pkcs11(RvError::PinLocked, _) => OvnpError::PinLocked,
        P11Error::Pkcs11(RvError::PinLenRange | RvError::PinInvalid, _) => {
            OvnpError::PinNotAccepted
        }
        // Refused before the PIN was looked at. Never fall back to logging
        // in: that would be a second PIN check.
        P11Error::Pkcs11(
            RvError::FunctionNotSupported
            | RvError::UserNotLoggedIn
            | RvError::SessionReadOnly
            | RvError::TokenWriteProtected,
            _,
        ) => OvnpError::Unsupported("this token's driver cannot change the PIN here".into()),
        other => OvnpError::PinChangeUnclear(map_err(other).to_string()),
    }
}

/// A token as one module sees it in one slot: module path, slot id, serial.
type SlotKey = (PathBuf, u64, String);

fn slot_key(t: &TokenInfo) -> SlotKey {
    (t.module.clone(), t.slot_id, t.serial.clone())
}

/// One poll's result: the snapshot to publish, the token slots to match
/// slot events against next time, and the certificate reads to retry.
struct Assembled {
    tokens: Vec<TokenInfo>,
    seen: Vec<SlotKey>,
    retry: HashSet<SlotKey>,
}

/// Builds the snapshot from the tokens found this poll (`seen`, without
/// certificates). Duplicates are dropped first, so only the kept copy of a
/// token is read. Certificates are reused from `old` unless the read failed
/// last time or the token was re-plugged; otherwise `read` is called. Every
/// slot in `seen`, kept or not, is remembered for matching slot events: the
/// dropped module may be the only one that reports them.
fn assemble<E: std::fmt::Display>(
    seen: Vec<TokenInfo>,
    old: &[TokenInfo],
    retry: &HashSet<SlotKey>,
    replugged: &[String],
    rank: impl Fn(&Path) -> u8,
    mut read: impl FnMut(&TokenInfo) -> Result<Vec<CertInfo>, E>,
) -> Assembled {
    let seen_keys = seen.iter().map(slot_key).collect();
    let kept = dedupe_by_serial(seen, rank);
    let mut next_retry = HashSet::new();
    let mut tokens = Vec::with_capacity(kept.len());
    for mut t in kept {
        let key = slot_key(&t);
        let cached = old.iter().find(|o| slot_key(o) == key);
        t.certs = match cached {
            Some(o) if !retry.contains(&key) && !replugged.contains(&t.serial) => o.certs.clone(),
            _ => match read(&t) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("ovnp: cannot read certificates on slot {}: {e}", t.slot_id);
                    next_retry.insert(key);
                    Vec::new()
                }
            },
        };
        tokens.push(t);
    }
    Assembled {
        tokens,
        seen: seen_keys,
        retry: next_retry,
    }
}

/// Most slot events read from one module per poll, so a driver that keeps
/// reporting events cannot stall the poll.
const MAX_SLOT_EVENTS: usize = 16;

/// Calls `next` until it reports no event, at most `cap` times.
fn drain_slot_events(mut next: impl FnMut() -> Option<u64>, cap: usize) -> Vec<u64> {
    let mut ids = Vec::new();
    while ids.len() < cap {
        match next() {
            Some(id) => ids.push(id),
            None => break,
        }
    }
    ids
}

/// Serials of tokens in `seen` whose module and slot had an event.
fn replugged(seen: &[SlotKey], events: &[(PathBuf, u64)]) -> Vec<String> {
    let mut serials: Vec<String> = Vec::new();
    for (module, slot_id, serial) in seen {
        let hit = events
            .iter()
            .any(|(m, slot)| m == module && slot == slot_id);
        if hit && !serials.contains(serial) {
            serials.push(serial.clone());
        }
    }
    serials
}

/// What subscribers hear: `Removed` for each old serial that is gone or was
/// re-plugged (once each), then `Changed` if anything new appeared or a
/// token was re-plugged.
fn diff_events(old: &[TokenInfo], new: &[TokenInfo], replugged: &[String]) -> Vec<TokenEvent> {
    let mut events: Vec<TokenEvent> = Vec::new();
    for o in old {
        let gone = !new.iter().any(|n| n.serial == o.serial);
        let removed = TokenEvent::Removed {
            serial: o.serial.clone(),
        };
        if (gone || replugged.contains(&o.serial)) && !events.contains(&removed) {
            events.push(removed);
        }
    }
    if !replugged.is_empty() || new.iter().any(|n| !old.contains(n)) {
        events.push(TokenEvent::Changed);
    }
    events
}

/// Preference when two modules expose the same token, lower first: a
/// library the user added, then other drivers (a CA's own), then OpenSC,
/// bundled or not. A hand-built `opensc-castle-pkcs11` found outside the
/// bundle is not OpenSC here.
fn module_rank(info: &ModuleInfo) -> u8 {
    let opensc = info
        .path
        .file_name()
        .and_then(|n| n.to_str())
        .is_some_and(|n| n.starts_with("opensc-pkcs11"));
    match info.source {
        ModuleSource::Custom => 0,
        ModuleSource::Bundled => 2,
        ModuleSource::System if opensc => 2,
        ModuleSource::System => 1,
    }
}

/// One entry per token serial: the copy from the best-ranked module (the
/// first on a tie), in the order serials first appear. Tokens with an empty
/// serial cannot be told apart, so they are all kept.
fn dedupe_by_serial(tokens: Vec<TokenInfo>, rank: impl Fn(&Path) -> u8) -> Vec<TokenInfo> {
    let mut kept: Vec<TokenInfo> = Vec::with_capacity(tokens.len());
    for t in tokens {
        if t.serial.is_empty() {
            kept.push(t);
            continue;
        }
        match kept.iter_mut().find(|k| k.serial == t.serial) {
            Some(k) if rank(&t.module) < rank(&k.module) => *k = t,
            Some(_) => {}
            None => kept.push(t),
        }
    }
    kept
}

/// Resolves a cert id against a snapshot. A serial that is no longer present
/// means the token went away; a malformed id or unknown cert is `NoSuchCert`.
fn find_cert(
    tokens: &[TokenInfo],
    cert: &CertId,
) -> Result<(TokenInfo, CertInfo, Vec<u8>), OvnpError> {
    let (serial, hex) = cert.0.rsplit_once(':').ok_or(OvnpError::NoSuchCert)?;
    let cka_id = from_hex(hex).ok_or(OvnpError::NoSuchCert)?;
    let token = tokens
        .iter()
        .find(|t| t.serial == serial)
        .ok_or(OvnpError::TokenRemoved)?;
    let info = token
        .certs
        .iter()
        .find(|c| &c.id == cert)
        .ok_or(OvnpError::NoSuchCert)?;
    Ok((token.clone(), info.clone(), cka_id))
}

fn sign_in_session(
    session: &Session,
    key: &KeyKind,
    cka_id: &[u8],
    digest: &[u8],
    pin: &str,
) -> Result<Vec<u8>, OvnpError> {
    let secret = AuthPin::from(Zeroizing::new(pin.to_owned()).as_str());
    session
        .login(UserType::User, Some(&secret))
        .map_err(map_err)?;
    let handle = session
        .find_objects(&[
            Attribute::Class(ObjectClass::PRIVATE_KEY),
            Attribute::Id(cka_id.to_vec()),
        ])
        .map_err(map_err)?
        .into_iter()
        .next()
        .ok_or(OvnpError::NoSuchCert)?;
    match key {
        KeyKind::Rsa { .. } => {
            let mut data = SHA256_DIGEST_INFO.to_vec();
            data.extend_from_slice(digest);
            session.sign(&Mechanism::RsaPkcs, handle, &data)
        }
        KeyKind::EcP256 => session.sign(&Mechanism::Ecdsa, handle, digest),
    }
    .map_err(map_err)
}

fn load(info: &ModuleInfo) -> Result<Pkcs11, P11Error> {
    let ctx = Pkcs11::new(&info.path)?;
    match ctx.initialize(CInitializeArgs::new(CInitializeFlags::OS_LOCKING_OK)) {
        Ok(()) | Err(P11Error::Pkcs11(RvError::CryptokiAlreadyInitialized, _)) => Ok(ctx),
        Err(e) => Err(e),
    }
}

/// Reads all certificates on a token. Private keys are usually invisible
/// before login, so certificates are listed on their own; the key is looked
/// up by `CKA_ID` at sign time.
fn read_certs(ctx: &Pkcs11, slot: Slot, serial: &str) -> Result<Vec<CertInfo>, P11Error> {
    let session = ctx.open_ro_session(slot)?;
    let objects = session.find_objects(&[Attribute::Class(ObjectClass::CERTIFICATE)])?;
    let mut certs = Vec::new();
    for obj in objects {
        let attrs = session.get_attributes(obj, &[AttributeType::Id, AttributeType::Value])?;
        let (mut id, mut der) = (None, None);
        for a in attrs {
            match a {
                Attribute::Id(v) => id = Some(v),
                Attribute::Value(v) => der = Some(v),
                _ => {}
            }
        }
        let (Some(id), Some(der)) = (id, der) else {
            continue;
        };
        if let Ok(info) = parse_cert(&der, CertId::new(serial, &id)) {
            certs.push(info);
        }
    }
    Ok(certs)
}

fn spki_of(der: &[u8]) -> Result<Vec<u8>, OvnpError> {
    let (_, cert) = X509Certificate::from_der(der)
        .map_err(|e| OvnpError::Unsupported(format!("bad certificate: {e}")))?;
    Ok(cert.subject_pki.raw.to_vec())
}

fn from_hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn map_err(e: P11Error) -> OvnpError {
    match e {
        P11Error::Pkcs11(rv, _) => match rv {
            RvError::PinIncorrect => OvnpError::PinIncorrect,
            RvError::PinLocked => OvnpError::PinLocked,
            RvError::DeviceRemoved
            | RvError::TokenNotPresent
            | RvError::TokenNotRecognized
            | RvError::SlotIdInvalid
            | RvError::SessionHandleInvalid => OvnpError::TokenRemoved,
            other => OvnpError::Pkcs11(format!("{other:?}")),
        },
        // Library-level failures carry no secrets, but keep the text short.
        other => OvnpError::Pkcs11(format!("{other}")),
    }
}

#[cfg(test)]
mod pin_change_tests {
    use cryptoki::context::Function;

    use super::*;

    fn fresh() -> FreshToken<'static> {
        FreshToken {
            serial: "S1",
            user_pin_initialized: true,
            flags: PinFlags::default(),
            min_pin_len: 4,
            max_pin_len: 16,
            write_protected: false,
            castle: false,
        }
    }

    /// A write-protected token that is not a Castle token from the bundled
    /// OpenSC: its driver may check the PIN and then fail before writing,
    /// leaving the outcome unclear.
    #[test]
    fn a_write_protected_token_is_refused_before_the_pin_is_sent() {
        let read_only = FreshToken {
            write_protected: true,
            ..fresh()
        };
        assert!(matches!(
            pin_change_allowed("S1", &read_only, 6),
            Err(OvnpError::Unsupported(_))
        ));
    }

    #[test]
    fn castle_pin_change_needs_bundled_and_model() {
        assert!(castle_pin_change(
            "ePass2003 Castle",
            &ModuleSource::Bundled
        ));
        assert!(castle_pin_change(
            "ePass2003 Castle  ",
            &ModuleSource::Bundled
        ));
        assert!(!castle_pin_change(
            "PKCS#15 emulated",
            &ModuleSource::Bundled
        ));
        assert!(!castle_pin_change(
            "ePass2003 Castle",
            &ModuleSource::System
        ));
        assert!(!castle_pin_change(
            "ePass2003 Castle",
            &ModuleSource::Custom
        ));
    }

    fn castle() -> FreshToken<'static> {
        FreshToken {
            write_protected: true,
            castle: true,
            min_pin_len: 4,
            max_pin_len: 16,
            ..fresh()
        }
    }

    #[test]
    fn a_castle_token_may_change_its_pin() {
        assert_eq!(pin_change_allowed("S1", &castle(), 8), Ok(()));
    }

    /// The CA's own software wants at least 8 characters, whatever the
    /// token reports (4); OpenSC's epass2003 driver handles at most 16.
    #[test]
    fn castle_new_pin_out_of_range_is_refused() {
        for len in [7, 17] {
            assert_eq!(
                pin_change_allowed("S1", &castle(), len),
                Err(OvnpError::PinNotAccepted),
                "length {len}"
            );
        }
        assert_eq!(pin_change_allowed("S1", &castle(), 16), Ok(()));
    }

    /// The same model string from a user's own OpenSC build is not trusted:
    /// only OVNP's bundled module carries the Castle PIN change.
    #[test]
    fn castle_model_from_another_module_is_refused() {
        let other = FreshToken {
            castle: false,
            ..castle()
        };
        assert!(matches!(
            pin_change_allowed("S1", &other, 8),
            Err(OvnpError::Unsupported(_))
        ));
    }

    /// Only a missing answer leaves the outcome unknown. The worker's own
    /// failures before `C_SetPIN` (token info, opening the session) mean
    /// the PIN was not sent, so the dialog must not say "try the new PIN".
    #[test]
    fn only_a_missing_answer_makes_a_pin_change_unclear() {
        let before_send = OvnpError::Pkcs11("CKR_DEVICE_ERROR".into());
        assert_eq!(
            pin_change_reply(Ok(Err(before_send.clone()))),
            Err(before_send)
        );
        assert_eq!(pin_change_reply(Ok(Ok(()))), Ok(()));
        assert!(matches!(
            pin_change_reply(Err(RecvTimeoutError::Timeout)),
            Err(OvnpError::PinChangeUnclear(_))
        ));
        assert!(matches!(
            pin_change_reply(Err(RecvTimeoutError::Disconnected)),
            Err(OvnpError::PinChangeUnclear(_))
        ));
    }

    #[test]
    fn a_pin_change_is_sent_only_to_the_same_healthy_token() {
        assert_eq!(pin_change_allowed("S1", &fresh(), 6), Ok(()));
        assert_eq!(
            pin_change_allowed("S2", &fresh(), 6),
            Err(OvnpError::TokenRemoved)
        );
        let no_pin = FreshToken {
            user_pin_initialized: false,
            ..fresh()
        };
        assert!(matches!(
            pin_change_allowed("S1", &no_pin, 6),
            Err(OvnpError::Unsupported(_))
        ));
        let locked = FreshToken {
            flags: PinFlags {
                locked: true,
                ..PinFlags::default()
            },
            ..fresh()
        };
        assert_eq!(
            pin_change_allowed("S1", &locked, 6),
            Err(OvnpError::PinLocked)
        );
        // A final try is still allowed: the user was warned in the dialog.
        let last = FreshToken {
            flags: PinFlags {
                final_try: true,
                ..PinFlags::default()
            },
            ..fresh()
        };
        assert_eq!(pin_change_allowed("S1", &last, 6), Ok(()));
    }

    #[test]
    fn a_new_pin_outside_the_tokens_lengths_is_never_sent() {
        assert_eq!(
            pin_change_allowed("S1", &fresh(), 3),
            Err(OvnpError::PinNotAccepted)
        );
        assert_eq!(
            pin_change_allowed("S1", &fresh(), 17),
            Err(OvnpError::PinNotAccepted)
        );
        // Zero means the token does not say.
        let unknown = FreshToken {
            min_pin_len: 0,
            max_pin_len: 0,
            ..fresh()
        };
        assert_eq!(pin_change_allowed("S1", &unknown, 40), Ok(()));
    }

    #[test]
    fn set_pin_answers() {
        let e = |rv| map_set_pin_err(P11Error::Pkcs11(rv, Function::SetPIN));
        assert_eq!(e(RvError::PinIncorrect), OvnpError::PinIncorrect);
        assert_eq!(e(RvError::PinLocked), OvnpError::PinLocked);
        assert_eq!(e(RvError::PinLenRange), OvnpError::PinNotAccepted);
        assert_eq!(e(RvError::PinInvalid), OvnpError::PinNotAccepted);
        // Refusals that never reached the PIN: nothing changed.
        for rv in [
            RvError::FunctionNotSupported,
            RvError::UserNotLoggedIn,
            RvError::SessionReadOnly,
            RvError::TokenWriteProtected,
        ] {
            assert!(matches!(e(rv), OvnpError::Unsupported(_)), "{rv:?}");
        }
        // Anything else, unplugging included, may have happened after
        // the token took the new PIN.
        for rv in [
            RvError::DeviceRemoved,
            RvError::DeviceError,
            RvError::GeneralError,
        ] {
            assert!(matches!(e(rv), OvnpError::PinChangeUnclear(_)), "{rv:?}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn token_at(serial: &str, module: &str) -> TokenInfo {
        TokenInfo {
            serial: serial.into(),
            module: PathBuf::from(module),
            ..fake_token()
        }
    }

    fn rank_by_name(p: &std::path::Path) -> u8 {
        match p.to_str().unwrap() {
            "/x/mine.so" => 0,
            "/x/opensc-pkcs11.so" => 2,
            _ => 1,
        }
    }

    #[test]
    fn dedupe_prefers_custom_then_vendor_then_opensc() {
        let tokens = vec![
            token_at("S1", "/x/opensc-pkcs11.so"),
            token_at("S1", "/x/vendor.dylib"),
            token_at("S1", "/x/mine.so"),
        ];
        let kept = dedupe_by_serial(tokens, rank_by_name);
        assert_eq!(kept.len(), 1);
        assert_eq!(kept[0].module, PathBuf::from("/x/mine.so"));
        let kept = dedupe_by_serial(
            vec![
                token_at("S1", "/x/opensc-pkcs11.so"),
                token_at("S1", "/x/vendor.dylib"),
            ],
            rank_by_name,
        );
        assert_eq!(kept[0].module, PathBuf::from("/x/vendor.dylib"));
    }

    #[test]
    fn dedupe_keeps_distinct_serials_in_order() {
        let tokens = vec![
            token_at("S1", "/x/a.so"),
            token_at("S2", "/x/a.so"),
            token_at("S1", "/x/b.so"),
        ];
        let kept = dedupe_by_serial(tokens, rank_by_name);
        let serials: Vec<_> = kept.iter().map(|t| t.serial.as_str()).collect();
        assert_eq!(serials, ["S1", "S2"]);
        assert_eq!(
            kept[0].module,
            PathBuf::from("/x/a.so"),
            "tie keeps the first"
        );
    }

    #[test]
    fn dedupe_keeps_tokens_with_empty_serial() {
        let tokens = vec![token_at("", "/x/a.so"), token_at("", "/x/b.so")];
        assert_eq!(dedupe_by_serial(tokens, rank_by_name).len(), 2);
    }

    #[test]
    fn castle_adapter_is_not_ranked_as_opensc() {
        use crate::discovery::ModuleSource;
        let info = |p: &str, source| ModuleInfo {
            path: PathBuf::from(p),
            source,
        };
        assert_eq!(
            module_rank(&info("/x/opensc-castle-pkcs11.so", ModuleSource::System)),
            1
        );
        assert_eq!(
            module_rank(&info("/x/opensc-castle-pkcs11.so", ModuleSource::Custom)),
            0
        );
        assert_eq!(
            module_rank(&info(
                "/opt/homebrew/lib/opensc-pkcs11.so",
                ModuleSource::System
            )),
            2
        );
    }

    /// The bundled OpenSC is OpenSC: a CA's own driver and a library the
    /// user added still win for a token they both serve.
    #[test]
    fn the_bundled_module_ranks_as_opensc() {
        use crate::discovery::ModuleSource;
        let bundled = ModuleInfo {
            path: PathBuf::from("/A.app/Contents/Frameworks/opensc-castle-pkcs11.so"),
            source: ModuleSource::Bundled,
        };
        let vendor = ModuleInfo {
            path: PathBuf::from("/x/vendor.dylib"),
            source: ModuleSource::System,
        };
        assert_eq!(module_rank(&bundled), 2);
        assert!(module_rank(&vendor) < module_rank(&bundled));
    }

    #[test]
    fn slot_event_drain_stops_at_cap() {
        assert_eq!(drain_slot_events(|| Some(1), 16).len(), 16);
    }

    #[test]
    fn slot_event_drain_stops_at_none() {
        let mut events = vec![Some(1u64), Some(2), None].into_iter();
        assert_eq!(drain_slot_events(|| events.next().flatten(), 16), [1, 2]);
    }

    fn token_on(serial: &str, module: &str, slot: u64) -> TokenInfo {
        TokenInfo {
            slot_id: slot,
            ..token_at(serial, module)
        }
    }

    #[test]
    fn replug_on_same_slot_reports_removed_even_if_unchanged() {
        let old = vec![token_on("S1", "/m.so", 3)];
        let new = old.clone();
        let events = [(PathBuf::from("/m.so"), 3)];
        let keys: Vec<SlotKey> = old.iter().map(slot_key).collect();
        let replugged = replugged(&keys, &events);
        assert_eq!(replugged, ["S1"]);
        assert_eq!(
            diff_events(&old, &new, &replugged),
            [
                TokenEvent::Removed {
                    serial: "S1".into()
                },
                TokenEvent::Changed
            ]
        );
    }

    #[test]
    fn event_on_other_slot_or_module_is_ignored() {
        let old = [token_on("S1", "/m.so", 3)];
        let events = [(PathBuf::from("/m.so"), 4), (PathBuf::from("/n.so"), 3)];
        let keys: Vec<SlotKey> = old.iter().map(slot_key).collect();
        assert!(replugged(&keys, &events).is_empty());
    }

    /// The same token through OpenSC (slot 0) and a vendor driver (slot 3),
    /// as one poll finds it, before certificates are read.
    fn seen_twice() -> Vec<TokenInfo> {
        let bare = |module, slot| TokenInfo {
            certs: Vec::new(),
            ..token_on("S1", module, slot)
        };
        vec![bare("/x/opensc-pkcs11.so", 0), bare("/x/vendor.dylib", 3)]
    }

    #[test]
    fn duplicated_token_is_not_read_again_once_cached() {
        let old = [token_on("S1", "/x/vendor.dylib", 3)];
        let mut reads = 0;
        let a = assemble(
            seen_twice(),
            &old,
            &HashSet::new(),
            &[],
            rank_by_name,
            |_| {
                reads += 1;
                Ok::<_, String>(Vec::new())
            },
        );
        assert_eq!(reads, 0, "only the kept copy is read, and it is cached");
        assert_eq!(a.tokens, old);
    }

    #[test]
    fn slot_event_from_the_dropped_module_counts_as_replug() {
        let a = assemble(
            seen_twice(),
            &[],
            &HashSet::new(),
            &[],
            rank_by_name,
            |_| Ok::<_, String>(Vec::new()),
        );
        assert_eq!(a.tokens.len(), 1);
        let events = [(PathBuf::from("/x/opensc-pkcs11.so"), 0)];
        assert_eq!(replugged(&a.seen, &events), ["S1"]);
    }

    #[test]
    fn diff_events_without_replug_matches_old_behaviour() {
        let s1 = vec![token_on("S1", "/m.so", 3)];
        let s2 = vec![token_on("S2", "/m.so", 4)];
        let both = vec![s1[0].clone(), s2[0].clone()];
        assert_eq!(
            diff_events(&both, &s2, &[]),
            [TokenEvent::Removed {
                serial: "S1".into()
            }]
        );
        assert_eq!(diff_events(&s1, &both, &[]), [TokenEvent::Changed]);
        assert!(diff_events(&s1, &s1, &[]).is_empty());
    }

    #[test]
    fn replugged_token_missing_now_is_removed_once() {
        let old = vec![token_on("S1", "/m.so", 3)];
        let replugged = vec!["S1".to_string()];
        assert_eq!(
            diff_events(&old, &[], &replugged),
            [
                TokenEvent::Removed {
                    serial: "S1".into()
                },
                TokenEvent::Changed
            ]
        );
    }

    #[test]
    fn locked_token_is_refused_without_login() {
        assert_eq!(precheck(PinState::Locked), Err(OvnpError::PinLocked));
        assert_eq!(precheck(PinState::FinalTry), Ok(()));
        assert_eq!(precheck(PinState::CountLow), Ok(()));
        assert_eq!(precheck(PinState::Ok), Ok(()));
    }

    #[test]
    fn token_without_user_pin_is_refused_before_login() {
        let Err(OvnpError::Unsupported(msg)) = require_user_pin(false) else {
            panic!("a token without a user PIN must be refused");
        };
        assert!(msg.contains("no user PIN"), "{msg}");
        assert_eq!(require_user_pin(true), Ok(()));
    }

    #[test]
    fn flags_map_to_pin_state() {
        let f = |count_low, final_try, locked| {
            pin_state_from_flags(PinFlags {
                count_low,
                final_try,
                locked,
            })
        };
        assert_eq!(f(false, false, false), PinState::Ok);
        assert_eq!(f(true, false, false), PinState::CountLow);
        assert_eq!(f(true, true, false), PinState::FinalTry);
        assert_eq!(f(true, true, true), PinState::Locked);
    }

    fn fake_token() -> TokenInfo {
        TokenInfo {
            slot_id: 0,
            label: "t".into(),
            manufacturer: String::new(),
            model: String::new(),
            serial: "S1".into(),
            module: PathBuf::from("/m"),
            pin_state: PinState::Ok,
            certs: vec![CertInfo {
                id: CertId::new("S1", &[1]),
                subject_cn: String::new(),
                organization: None,
                tax_code: None,
                personal_id: None,
                issuer_cn: String::new(),
                serial_hex: String::new(),
                not_before: time::OffsetDateTime::UNIX_EPOCH,
                not_after: time::OffsetDateTime::UNIX_EPOCH,
                key: KeyKind::EcP256,
                sha256_fingerprint_hex: String::new(),
                der: vec![],
            }],
            write_protected: false,
            castle: false,
        }
    }

    #[test]
    fn find_cert_distinguishes_removed_from_unknown() {
        let tokens = vec![fake_token()];
        assert!(find_cert(&tokens, &CertId::new("S1", &[1])).is_ok());
        let err = |id: &str| find_cert(&tokens, &CertId(id.into())).unwrap_err();
        assert_eq!(err("S1:02"), OvnpError::NoSuchCert);
        assert_eq!(err("S1:zz"), OvnpError::NoSuchCert);
        assert_eq!(err("garbage"), OvnpError::NoSuchCert);
        assert_eq!(err("GONE:01"), OvnpError::TokenRemoved);
        assert_eq!(
            find_cert(&[], &CertId::new("S1", &[1])).unwrap_err(),
            OvnpError::TokenRemoved
        );
    }

    #[test]
    fn rv_errors_map_to_ovnp_errors() {
        use cryptoki::context::Function;
        let m = |rv| map_err(P11Error::Pkcs11(rv, Function::Login));
        assert_eq!(m(RvError::PinIncorrect), OvnpError::PinIncorrect);
        assert_eq!(m(RvError::PinLocked), OvnpError::PinLocked);
        for rv in [
            RvError::DeviceRemoved,
            RvError::TokenNotPresent,
            RvError::TokenNotRecognized,
            RvError::SlotIdInvalid,
            RvError::SessionHandleInvalid,
        ] {
            assert_eq!(m(rv), OvnpError::TokenRemoved);
        }
        assert!(matches!(m(RvError::GeneralError), OvnpError::Pkcs11(_)));
    }

    #[test]
    fn hex_decoding() {
        assert_eq!(from_hex("01ab"), Some(vec![1, 0xab]));
        assert_eq!(from_hex(""), Some(vec![]));
        assert_eq!(from_hex("0"), None);
        assert_eq!(from_hex("zz"), None);
    }
}
