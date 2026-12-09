use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    #[default]
    System,
    Vi,
    En,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemePref {
    #[default]
    System,
    Light,
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RememberPin {
    #[default]
    Never,
    FiveMinutes,
    UntilUnplug,
}

/// The last expiry notice sent about the local HTTPS certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpsNotice {
    /// Unix seconds of the certificate's expiry, i.e. which certificate this is about.
    pub not_after: i64,
    /// The smallest notice sent so far (30 or 7).
    pub sent_days: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub language: Language,
    pub theme: ThemePref,
    pub start_at_login: bool,
    pub remember_pin: RememberPin,
    pub port: u16,
    pub custom_modules: Vec<PathBuf>,
    pub ask_unknown_sites: bool,
    pub log_raw: bool,
    /// The timestamp server for PDF signatures; `None` uses the default.
    pub tsa_url: Option<String>,
    pub https_notice: Option<HttpsNotice>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            language: Language::System,
            theme: ThemePref::System,
            // Off until the user turns it on: a login item is not something
            // to add behind their back.
            start_at_login: false,
            remember_pin: RememberPin::Never,
            port: 52080,
            custom_modules: Vec::new(),
            ask_unknown_sites: true,
            log_raw: false,
            tsa_url: None,
            https_notice: None,
        }
    }
}

/// Whether `s` can be saved as the timestamp server: an http or https
/// address with a host and no user name or password.
pub fn valid_tsa_url(s: &str) -> bool {
    let Ok(u) = url::Url::parse(s.trim()) else {
        return false;
    };
    matches!(u.scheme(), "http" | "https")
        && u.host_str().is_some_and(|h| !h.is_empty())
        && u.username().is_empty()
        && u.password().is_none()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_tsa_url_table() {
        for (s, ok) in [
            ("http://tsa.ca.gov.vn", true),
            ("https://x.vn/tsa", true),
            ("  https://x.vn/tsa \n", true),
            ("ftp://x", false),
            ("http://u:p@x", false),
            ("http://u@x", false),
            ("tsa.ca.gov.vn", false),
            ("http://", false),
            ("", false),
        ] {
            assert_eq!(valid_tsa_url(s), ok, "{s:?}");
        }
    }

    #[test]
    fn old_settings_file_has_no_https_notice() {
        let s: Settings = serde_json::from_str(r#"{"port":52080}"#).unwrap();
        assert_eq!(s.https_notice, None);
    }

    #[test]
    fn old_settings_file_loads() {
        let s: Settings = serde_json::from_str(r#"{"port":52080}"#).unwrap();
        assert_eq!(s.tsa_url, None);
    }
}
