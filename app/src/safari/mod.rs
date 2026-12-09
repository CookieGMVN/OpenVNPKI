//! Safari support: the rules for what the Settings row shows and when an
//! expiry notice is due (pure functions here), the keychain, and the
//! controller that turns it on and off.

mod controller;
pub mod keychain;

pub use controller::{SafariOutcome, SafariSupport};

use ovnp_gateway::https::CertInfo;
use ovnp_store::HttpsNotice;
use time::{Date, Duration, OffsetDateTime};

/// A certificate this close to expiry (or closer) is "expiring" and gets renewed.
pub const RENEW_WITHIN_DAYS: i64 = 30;
/// Days before expiry at which a notice goes out.
pub const NOTICE_DAYS: [u8; 2] = [30, 7];

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SafariState {
    Off { leftovers: bool },
    On { until: Date },
    Expiring { until: Date },
    NotTrusted,
}

pub fn state(
    cert: Option<&CertInfo>,
    readable: bool,
    trusted: bool,
    leftovers: bool,
    now: OffsetDateTime,
) -> SafariState {
    let Some(c) = cert else {
        return SafariState::Off { leftovers };
    };
    if !readable || !trusted || c.not_after <= now {
        return SafariState::NotTrusted;
    }
    let until = c.not_after.date();
    if c.not_after - now <= Duration::days(RENEW_WITHIN_DAYS) {
        SafariState::Expiring { until }
    } else {
        SafariState::On { until }
    }
}

/// The notice to send now, if any: the smallest threshold reached that is
/// smaller than the one already sent for this same certificate.
pub fn due_notice(
    not_after: OffsetDateTime,
    now: OffsetDateTime,
    sent: Option<&HttpsNotice>,
) -> Option<u8> {
    if not_after <= now {
        return None;
    }
    let left = not_after - now;
    let already = sent
        .filter(|n| n.not_after == not_after.unix_timestamp())
        .map(|n| n.sent_days);
    let due = NOTICE_DAYS
        .iter()
        .copied()
        .filter(|d| left <= Duration::days(i64::from(*d)))
        .min()?;
    match already {
        Some(a) if a <= due => None,
        _ => Some(due),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn now() -> OffsetDateTime {
        datetime!(2027-01-01 00:00 UTC)
    }
    fn c(days: i64) -> CertInfo {
        CertInfo {
            not_before: now() - Duration::days(1),
            not_after: now() + Duration::days(days),
            sha1_hex: "AA".into(),
        }
    }

    #[test]
    fn state_table() {
        let n = now();
        assert_eq!(
            state(None, true, true, false, n),
            SafariState::Off { leftovers: false }
        );
        assert_eq!(
            state(None, true, true, true, n),
            SafariState::Off { leftovers: true }
        );
        assert_eq!(
            state(Some(&c(400)), false, true, false, n),
            SafariState::NotTrusted
        );
        assert_eq!(
            state(Some(&c(400)), true, false, false, n),
            SafariState::NotTrusted
        );
        assert_eq!(
            state(Some(&c(-1)), true, true, false, n),
            SafariState::NotTrusted
        );
        assert_eq!(
            state(Some(&c(31)), true, true, false, n),
            SafariState::On {
                until: c(31).not_after.date()
            }
        );
        assert_eq!(
            state(Some(&c(30)), true, true, false, n),
            SafariState::Expiring {
                until: c(30).not_after.date()
            }
        );
    }

    #[test]
    fn due_notice_table() {
        let n = now();
        let at = |d: i64| n + Duration::days(d);
        let rec = |d: i64, sent: u8| HttpsNotice {
            not_after: at(d).unix_timestamp(),
            sent_days: sent,
        };
        assert_eq!(due_notice(at(40), n, None), None);
        assert_eq!(due_notice(at(30), n, None), Some(30));
        assert_eq!(due_notice(at(30), n, Some(&rec(30, 30))), None);
        assert_eq!(due_notice(at(7), n, Some(&rec(7, 30))), Some(7));
        assert_eq!(due_notice(at(7), n, Some(&rec(7, 7))), None);
        assert_eq!(due_notice(at(5), n, None), Some(7));
        assert_eq!(due_notice(at(30), n, Some(&rec(99, 7))), Some(30));
        assert_eq!(due_notice(at(-1), n, None), None);
    }
}
