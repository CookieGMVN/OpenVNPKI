//! In-memory session policy: remembered PINs and silent signing grants.

use std::collections::HashMap;
use std::sync::Arc;

use ovnp_core::CertId;
use ovnp_store::RememberPin;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const PIN_TTL: Duration = Duration::minutes(5);
const GRANT_TTL: Duration = Duration::minutes(10);

pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

struct StoredPin {
    pin: Zeroizing<String>,
    /// `None` means until unplug (no time-based expiry).
    expires: Option<OffsetDateTime>,
}

struct Grant {
    token_serial: String,
    expires: OffsetDateTime,
}

/// Holds secrets, so deliberately has no `Debug` impl.
pub struct SessionPolicy {
    clock: Arc<dyn Clock>,
    pins: HashMap<String, StoredPin>,
    grants: HashMap<(String, CertId), Grant>,
}

impl SessionPolicy {
    pub fn new(clock: Arc<dyn Clock>) -> Self {
        Self {
            clock,
            pins: HashMap::new(),
            grants: HashMap::new(),
        }
    }

    /// Drops expired PINs and every grant recorded under them.
    fn purge_expired(&mut self) {
        let now = self.clock.now();
        self.pins.retain(|_, p| p.expires.is_none_or(|at| now < at));
        let pins = &self.pins;
        self.grants
            .retain(|_, g| pins.contains_key(&g.token_serial));
    }

    /// Replacing (or declining to keep) a PIN ends all grants made under the
    /// previous one: a new PIN does not carry old silent-signing consent.
    pub fn remember_pin(&mut self, token_serial: &str, pin: Zeroizing<String>, mode: RememberPin) {
        self.purge_expired();
        self.grants.retain(|_, g| g.token_serial != token_serial);
        let expires = match mode {
            RememberPin::Never => {
                self.pins.remove(token_serial);
                return;
            }
            RememberPin::FiveMinutes => Some(self.clock.now() + PIN_TTL),
            RememberPin::UntilUnplug => None,
        };
        self.pins
            .insert(token_serial.to_string(), StoredPin { pin, expires });
    }

    pub fn pin_for(&self, token_serial: &str) -> Option<Zeroizing<String>> {
        let stored = self.pins.get(token_serial)?;
        match stored.expires {
            Some(at) if self.clock.now() >= at => None,
            _ => Some(stored.pin.clone()),
        }
    }

    pub fn forget_token(&mut self, token_serial: &str) {
        self.purge_expired();
        self.pins.remove(token_serial);
        self.grants.retain(|_, g| g.token_serial != token_serial);
    }

    /// Holds the PINs already remembered to `mode`, so a shorter setting
    /// takes effect at once. Never lengthens a PIN's time.
    pub fn limit_to(&mut self, mode: RememberPin) {
        match mode {
            RememberPin::Never => self.forget_all(),
            RememberPin::FiveMinutes => {
                let latest = self.clock.now() + PIN_TTL;
                for p in self.pins.values_mut() {
                    p.expires = Some(p.expires.map_or(latest, |at| at.min(latest)));
                }
            }
            RememberPin::UntilUnplug => {}
        }
    }

    pub fn forget_all(&mut self) {
        self.pins.clear();
        self.grants.clear();
    }

    /// Grants silent signing for `(origin, cert)` for 10 minutes. Returns
    /// false (and does nothing) unless the cert's token has a remembered PIN.
    pub fn grant_silent(&mut self, origin: &str, cert: &CertId) -> bool {
        self.purge_expired();
        let Some(serial) = cert.token_serial() else {
            return false;
        };
        if self.pin_for(serial).is_none() {
            return false;
        }
        let expires = self.clock.now() + GRANT_TTL;
        self.grants.insert(
            (origin.to_string(), cert.clone()),
            Grant {
                token_serial: serial.to_string(),
                expires,
            },
        );
        true
    }

    /// Ends every silent grant for `origin` (the user removed or blocked
    /// the site, set it to ask every time, or allowed it anew). Remembered
    /// PINs and other origins' grants stay.
    pub fn revoke_origin(&mut self, origin: &str) {
        self.grants.retain(|(o, _), _| o != origin);
    }

    pub fn silent_allowed(&self, origin: &str, cert: &CertId, token_serial: &str) -> bool {
        let Some(grant) = self.grants.get(&(origin.to_string(), cert.clone())) else {
            return false;
        };
        self.clock.now() < grant.expires
            && grant.token_serial == token_serial
            && self.pin_for(token_serial).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    struct FakeClock(Arc<Mutex<OffsetDateTime>>);

    impl Clock for FakeClock {
        fn now(&self) -> OffsetDateTime {
            *self.0.lock().unwrap()
        }
    }

    fn setup() -> (SessionPolicy, Arc<Mutex<OffsetDateTime>>) {
        let t = Arc::new(Mutex::new(OffsetDateTime::UNIX_EPOCH));
        (SessionPolicy::new(Arc::new(FakeClock(t.clone()))), t)
    }

    fn advance(t: &Arc<Mutex<OffsetDateTime>>, d: Duration) {
        *t.lock().unwrap() += d;
    }

    fn pin(s: &str) -> Zeroizing<String> {
        Zeroizing::new(s.to_string())
    }

    #[test]
    fn five_minute_pin_expires() {
        let (mut p, t) = setup();
        p.remember_pin("S1", pin("1234"), RememberPin::FiveMinutes);
        advance(&t, Duration::seconds(4 * 60 + 59));
        assert_eq!(p.pin_for("S1").as_deref().map(String::as_str), Some("1234"));
        advance(&t, Duration::seconds(2));
        assert!(p.pin_for("S1").is_none());
    }

    #[test]
    fn until_unplug_pin_cleared_by_forget_token() {
        let (mut p, t) = setup();
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        advance(&t, Duration::hours(1));
        assert!(p.pin_for("S1").is_some());
        p.forget_token("S1");
        assert!(p.pin_for("S1").is_none());
    }

    #[test]
    fn a_shorter_mode_limits_pins_already_held() {
        let (mut p, t) = setup();
        let c1 = CertId::new("S1", &[1]);
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        advance(&t, Duration::hours(1));
        p.limit_to(RememberPin::FiveMinutes);
        advance(&t, Duration::seconds(4 * 60 + 59));
        assert!(p.pin_for("S1").is_some());
        advance(&t, Duration::seconds(2));
        assert!(p.pin_for("S1").is_none(), "five minutes from the change");
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn limiting_never_lengthens_a_pin() {
        let (mut p, t) = setup();
        p.remember_pin("S1", pin("1234"), RememberPin::FiveMinutes);
        advance(&t, Duration::minutes(4));
        p.limit_to(RememberPin::FiveMinutes);
        p.limit_to(RememberPin::UntilUnplug);
        advance(&t, Duration::seconds(61));
        assert!(p.pin_for("S1").is_none());
    }

    #[test]
    fn limiting_to_never_forgets_everything() {
        let (mut p, _t) = setup();
        let c1 = CertId::new("S1", &[1]);
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        p.limit_to(RememberPin::Never);
        assert!(p.pin_for("S1").is_none());
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn never_mode_stores_nothing() {
        let (mut p, _t) = setup();
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        p.remember_pin("S1", pin("1234"), RememberPin::Never);
        assert!(p.pin_for("S1").is_none());
    }

    #[test]
    fn grant_requires_remembered_pin() {
        let (mut p, _t) = setup();
        let c1 = CertId::new("S1", &[1]);
        assert!(!p.grant_silent("https://a.vn", &c1));
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn grant_is_scoped_to_origin_and_cert_and_lasts_10_minutes() {
        let (mut p, t) = setup();
        let c1 = CertId::new("S1", &[1]);
        let c2 = CertId::new("S1", &[2]);
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        assert!(!p.silent_allowed("https://a.vn", &c2, "S1"));
        assert!(!p.silent_allowed("https://b.vn", &c1, "S1"));
        assert!(!p.silent_allowed("https://a.vn", &c1, "S2"));
        advance(&t, Duration::seconds(9 * 60 + 59));
        assert!(p.silent_allowed("https://a.vn", &c1, "S1"));
        advance(&t, Duration::seconds(2));
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn revoke_origin_drops_only_that_origins_grants() {
        let (mut p, _t) = setup();
        let c1 = CertId::new("S1", &[1]);
        let c2 = CertId::new("S1", &[2]);
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        assert!(p.grant_silent("https://a.vn", &c2));
        assert!(p.grant_silent("https://b.vn", &c1));
        p.revoke_origin("https://a.vn");
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
        assert!(!p.silent_allowed("https://a.vn", &c2, "S1"));
        assert!(p.silent_allowed("https://b.vn", &c1, "S1"));
        assert!(p.pin_for("S1").is_some());
    }

    #[test]
    fn grant_dies_with_pin() {
        let (mut p, _t) = setup();
        let c1 = CertId::new("S1", &[1]);
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        p.forget_token("S1");
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
        // Re-remembering the PIN must not resurrect the dropped grant.
        p.remember_pin("S1", pin("1234"), RememberPin::UntilUnplug);
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn grant_not_resurrected_after_pin_expiry_and_re_remember() {
        let (mut p, t) = setup();
        let c1 = CertId::new("S1", &[1]);
        p.remember_pin("S1", pin("1234"), RememberPin::FiveMinutes);
        assert!(p.grant_silent("https://a.vn", &c1));
        advance(&t, Duration::seconds(5 * 60 + 1));
        p.remember_pin("S1", pin("1234"), RememberPin::FiveMinutes);
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
    }

    #[test]
    fn forget_token_leaves_other_tokens_intact() {
        let (mut p, _t) = setup();
        let c1 = CertId::new("S1", &[1]);
        let c2 = CertId::new("S2", &[1]);
        p.remember_pin("S1", pin("1111"), RememberPin::UntilUnplug);
        p.remember_pin("S2", pin("2222"), RememberPin::UntilUnplug);
        assert!(p.grant_silent("https://a.vn", &c1));
        assert!(p.grant_silent("https://a.vn", &c2));
        p.forget_token("S1");
        assert!(p.pin_for("S1").is_none());
        assert!(!p.silent_allowed("https://a.vn", &c1, "S1"));
        assert!(p.pin_for("S2").is_some());
        assert!(p.silent_allowed("https://a.vn", &c2, "S2"));
    }
}
