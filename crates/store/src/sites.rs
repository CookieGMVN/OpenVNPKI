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
}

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
            None => self.blocked.push(BlockedSite {
                origin: o,
                last_attempt: at,
                document,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
