use std::collections::HashSet;

use serde::{Deserialize, Serialize};
use time::{Date, OffsetDateTime};
use url::Url;

use crate::StoreError;

time::serde::format_description!(date_fmt, Date, "[year]-[month]-[day]");

const BUILTIN_ORIGINS: [&str; 2] = ["https://thuedientu.gdt.gov.vn", "https://dichvucong.gov.vn"];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SiteKind {
    Website,
    DesktopApp,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowedSite {
    pub origin: String,
    pub kind: SiteKind,
    pub builtin: bool,
    pub ask_every_time: bool,
    #[serde(with = "date_fmt")]
    pub added: Date,
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub last_request: Option<OffsetDateTime>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedSite {
    pub origin: String,
    #[serde(with = "time::serde::rfc3339")]
    pub last_attempt: OffsetDateTime,
    #[serde(default)]
    pub document: Option<String>,
    /// The user said no to this origin. Such entries are never dropped to
    /// make room: only automatic ones count against [`MAX_BLOCKED`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub user_denied: bool,
}

/// Most automatically blocked origins kept. A page can mint endless
/// subdomains, so the list is capped; the automatic entry with the oldest
/// attempt goes first. Origins the user denied are never dropped. A dropped
/// origin is unknown again, never allowed.
pub const MAX_BLOCKED: usize = 200;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Sites {
    pub allowed: Vec<AllowedSite>,
    pub blocked: Vec<BlockedSite>,
}

/// Reduces an origin to `scheme://host[:port]`, lowercase, default port dropped.
/// Only http/https with a host are accepted.
pub fn normalize_origin(s: &str) -> Option<String> {
    let url = Url::parse(s.trim()).ok()?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    // `url` lowercases scheme and host and already drops default ports.
    Some(match url.port() {
        Some(p) => format!("{scheme}://{host}:{p}"),
        None => format!("{scheme}://{host}"),
    })
}

impl Sites {
    pub(crate) fn ensure_builtins(&mut self) {
        let today = OffsetDateTime::now_utc().date();
        for origin in BUILTIN_ORIGINS {
            match self.allowed.iter_mut().find(|a| a.origin == origin) {
                Some(a) => a.builtin = true,
                None => self.allowed.push(AllowedSite {
                    origin: origin.to_string(),
                    kind: SiteKind::Website,
                    builtin: true,
                    ask_every_time: false,
                    added: today,
                    last_request: None,
                }),
            }
        }
        self.blocked
            .retain(|b| !BUILTIN_ORIGINS.contains(&b.origin.as_str()));
    }

    /// Cleans up site lists read from disk, which may have been edited by
    /// hand. An allowed origin counts only as written in normal form: one
    /// that is not never matched a request, and rewriting it could undo a
    /// block or turn `https://a.vn@evil.example` into an allowed site, so it
    /// is dropped. Blocked origins are rewritten (blocking more is safe).
    /// Duplicates merge, keeping "ask every time" and the user's denial.
    /// A site both allowed and blocked stays allowed, as before.
    pub fn normalize(&mut self) {
        let mut allowed: Vec<AllowedSite> = Vec::new();
        for a in std::mem::take(&mut self.allowed) {
            if normalize_origin(&a.origin).as_deref() != Some(a.origin.as_str()) {
                continue;
            }
            match allowed.iter_mut().find(|k| k.origin == a.origin) {
                Some(k) => k.ask_every_time |= a.ask_every_time,
                None => allowed.push(a),
            }
        }
        let names: HashSet<String> = allowed.iter().map(|a| a.origin.clone()).collect();
        let mut blocked: Vec<BlockedSite> = Vec::new();
        for mut b in std::mem::take(&mut self.blocked) {
            let Some(o) = normalize_origin(&b.origin) else {
                continue;
            };
            if names.contains(&o) {
                continue;
            }
            b.origin = o;
            match blocked.iter_mut().find(|k| k.origin == b.origin) {
                Some(k) => {
                    k.user_denied |= b.user_denied;
                    if b.last_attempt > k.last_attempt {
                        k.last_attempt = b.last_attempt;
                        k.document = b.document;
                    }
                }
                None => blocked.push(b),
            }
        }
        self.allowed = allowed;
        self.blocked = blocked;
    }

    pub fn is_allowed(&self, origin: &str) -> bool {
        normalize_origin(origin).is_some_and(|o| self.allowed.iter().any(|a| a.origin == o))
    }

    pub fn allow(&mut self, origin: &str, kind: SiteKind) -> Result<(), StoreError> {
        let o = normalize_origin(origin).ok_or(StoreError::InvalidOrigin)?;
        self.blocked.retain(|b| b.origin != o);
        if self.allowed.iter().any(|a| a.origin == o) {
            return Ok(());
        }
        self.allowed.push(AllowedSite {
            origin: o,
            kind,
            builtin: false,
            ask_every_time: false,
            added: OffsetDateTime::now_utc().date(),
            last_request: None,
        });
        Ok(())
    }

    pub fn remove(&mut self, origin: &str) -> Result<(), StoreError> {
        let o = normalize_origin(origin).ok_or(StoreError::InvalidOrigin)?;
        if self.allowed.iter().any(|a| a.origin == o && a.builtin) {
            return Err(StoreError::Builtin);
        }
        self.allowed.retain(|a| a.origin != o);
        Ok(())
    }

    /// Records a blocked attempt. Does nothing for allowed or invalid origins.
    pub fn block(&mut self, origin: &str, document: Option<String>, at: OffsetDateTime) {
        let Some(o) = normalize_origin(origin) else {
            return;
        };
        if self.allowed.iter().any(|a| a.origin == o) {
            return;
        }
        match self.blocked.iter_mut().find(|b| b.origin == o) {
            Some(b) => {
                b.last_attempt = at;
                b.document = document;
            }
            None => {
                self.blocked.push(BlockedSite {
                    origin: o,
                    last_attempt: at,
                    document,
                    user_denied: false,
                });
                self.trim_blocked();
            }
        }
    }

    /// Records that the user said no to `origin`. Does nothing for allowed
    /// or invalid origins.
    pub fn deny_by_user(&mut self, origin: &str, at: OffsetDateTime) {
        let Some(o) = normalize_origin(origin) else {
            return;
        };
        self.block(&o, None, at);
        if let Some(b) = self.blocked.iter_mut().find(|b| b.origin == o) {
            b.user_denied = true;
        }
        self.trim_blocked();
    }

    /// Drops the oldest automatic entries until the list holds at most
    /// [`MAX_BLOCKED`] entries, or only user denials are left.
    pub fn trim_blocked(&mut self) {
        while self.blocked.len() > MAX_BLOCKED {
            let Some(oldest) = self
                .blocked
                .iter()
                .enumerate()
                .filter(|(_, b)| !b.user_denied)
                .min_by_key(|(_, b)| b.last_attempt)
                .map(|(i, _)| i)
            else {
                break;
            };
            self.blocked.remove(oldest);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fill_blocked(sites: &mut Sites, n: usize) -> OffsetDateTime {
        let t0 = OffsetDateTime::UNIX_EPOCH;
        for i in 0..n {
            sites.block(
                &format!("https://s{i}.example"),
                None,
                t0 + time::Duration::seconds(i as i64),
            );
        }
        t0
    }

    #[test]
    fn block_drops_oldest_beyond_cap() {
        let mut sites = Sites::default();
        let t0 = fill_blocked(&mut sites, MAX_BLOCKED);
        sites.block(
            "https://new.example",
            None,
            t0 + time::Duration::seconds(1000),
        );
        assert_eq!(sites.blocked.len(), MAX_BLOCKED);
        assert!(
            !sites
                .blocked
                .iter()
                .any(|b| b.origin == "https://s0.example")
        );
        assert!(
            sites
                .blocked
                .iter()
                .any(|b| b.origin == "https://new.example")
        );
    }

    #[test]
    fn reblocking_existing_origin_does_not_evict() {
        let mut sites = Sites::default();
        let t0 = fill_blocked(&mut sites, MAX_BLOCKED);
        sites.block(
            "https://s5.example",
            None,
            t0 + time::Duration::seconds(1000),
        );
        assert_eq!(sites.blocked.len(), MAX_BLOCKED);
        assert!(
            sites
                .blocked
                .iter()
                .any(|b| b.origin == "https://s0.example")
        );
    }

    #[test]
    fn eviction_never_allows() {
        let mut sites = Sites::default();
        sites.ensure_builtins();
        let allowed = sites.allowed.clone();
        let t0 = fill_blocked(&mut sites, MAX_BLOCKED + 5);
        let _ = t0;
        assert_eq!(sites.allowed, allowed);
        assert!(!sites.is_allowed("https://s0.example"));
    }

    #[test]
    fn user_denial_survives_a_flood_of_automatic_blocks() {
        let mut sites = Sites::default();
        let t0 = OffsetDateTime::UNIX_EPOCH;
        sites.deny_by_user("https://denied.example", t0);
        fill_blocked(&mut sites, MAX_BLOCKED * 2);
        assert!(
            sites
                .blocked
                .iter()
                .any(|b| b.origin == "https://denied.example")
        );
        assert_eq!(sites.blocked.len(), MAX_BLOCKED);
    }

    #[test]
    fn refused_attempt_keeps_the_user_denial_mark() {
        let mut sites = Sites::default();
        let t0 = OffsetDateTime::UNIX_EPOCH;
        sites.deny_by_user("https://denied.example", t0);
        sites.block(
            "https://denied.example",
            None,
            t0 + time::Duration::seconds(5),
        );
        let b = &sites.blocked[0];
        assert!(b.user_denied);
        assert_eq!(b.last_attempt, t0 + time::Duration::seconds(5));
    }

    #[test]
    fn origin_normalization() {
        assert_eq!(
            normalize_origin("HTTPS://Einvoice.Example.vn:443/path").as_deref(),
            Some("https://einvoice.example.vn")
        );
        assert_eq!(
            normalize_origin("http://localhost:8000").as_deref(),
            Some("http://localhost:8000")
        );
        assert_eq!(
            normalize_origin("http://localhost:80").as_deref(),
            Some("http://localhost")
        );
        assert_eq!(normalize_origin("null"), None);
        assert_eq!(normalize_origin(""), None);
        assert_eq!(normalize_origin("file:///x"), None);
        assert_eq!(normalize_origin("ftp://example.com"), None);
        assert_eq!(
            normalize_origin("https://a.vn/p?q=1#f").as_deref(),
            Some("https://a.vn")
        );
    }
}
