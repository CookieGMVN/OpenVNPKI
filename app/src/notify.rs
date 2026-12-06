//! System notifications. Every signature made under a silent grant raises
//! one (protocol §9.3.3); the app falls back to a toast and raises its
//! window when the system refuses to show it.

use std::sync::Arc;

use rust_i18n::t;

use crate::approval::display_origin;

/// Shows the silent-signature notification for `(origin, document)`.
/// Injectable so tests can record calls or simulate a failure.
pub type Notifier = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

/// The site-written document name is cut to this many characters.
const DOCUMENT_CHARS: usize = 80;

/// The real notifier.
pub fn system_notifier() -> Notifier {
    Arc::new(notify_silent)
}

/// Title and body of the silent-signature notification. The document name
/// comes from the site: control characters are dropped and it is shortened.
pub fn silent_text(origin: &str, document: &str) -> (String, String) {
    let mut doc: String = document.chars().filter(|c| !c.is_control()).collect();
    if doc.chars().count() > DOCUMENT_CHARS {
        doc = doc.chars().take(DOCUMENT_CHARS - 1).collect::<String>() + "…";
    }
    let title = t!("notify.silent_title").into_owned();
    let body = t!(
        "notify.silent_body",
        origin = display_origin(origin),
        document = doc
    )
    .into_owned();
    (title, body)
}

/// Tells the user a signature was made without a dialog. Blocking: call it
/// off the UI thread. Errors carry no PIN (there is none here).
pub fn notify_silent(origin: &str, document: &str) -> Result<(), String> {
    let (title, body) = silent_text(origin, document);
    let mut n = notify_rust::Notification::new();
    n.appname("OpenVNPKI").summary(&title).body(&body);
    show(&n)
}

#[cfg(target_os = "macos")]
fn show(n: &notify_rust::Notification) -> Result<(), String> {
    // On macOS `show()` defers the send to the handle's drop and discards its
    // error; scheduling for "now" sends at once and reports failures.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or_default();
    n.schedule_raw(now).map(drop).map_err(|e| e.to_string())
}

#[cfg(not(target_os = "macos"))]
fn show(n: &notify_rust::Notification) -> Result<(), String> {
    n.show().map(drop).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn silent_text_names_site_and_document() {
        let _l = crate::test_locale("en");
        let (title, body) = silent_text("https://einvoice.example.vn", "Hóa đơn\n#000185");
        assert!(!title.is_empty());
        assert!(body.contains("einvoice.example.vn"), "{body}");
        assert!(!body.contains("https://"), "{body}");
        assert!(body.contains("Hóa đơn#000185"), "{body}");
    }

    #[test]
    fn silent_text_shortens_long_documents() {
        let _l = crate::test_locale("en");
        let long = "x".repeat(500);
        let (_, body) = silent_text("https://a.vn", &long);
        assert!(body.contains(&format!("{}…", "x".repeat(DOCUMENT_CHARS - 1))));
        assert!(!body.contains(&"x".repeat(DOCUMENT_CHARS)));
    }
}
