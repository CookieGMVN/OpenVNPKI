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
        }
    }
}
