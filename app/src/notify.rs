//! System notifications. Every signature made under a silent grant raises
//! one (protocol §9.3.3); the app falls back to a toast and raises its
//! window when the system refuses to show it. Plain notices (title and body)
//! carry the rest, such as the Safari support renewal reminder.

use std::path::Path;
use std::sync::Arc;

use rust_i18n::t;

use crate::approval::display_origin;

/// Shows the silent-signature notification for `(origin, document)`.
/// Injectable so tests can record calls or simulate a failure.
pub type Notifier = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

/// Shows a plain notice: `(title, body)`. Blocking, like [`Notifier`];
/// injectable so tests can record calls.
pub type Notice = Arc<dyn Fn(&str, &str) -> Result<(), String> + Send + Sync>;

/// The site-written document name is cut to this many characters.
const DOCUMENT_CHARS: usize = 80;

/// The real notifier. On macOS it first gives notifications OVNP's own
/// identity when running from the `.app` (see [`notification_app_id`]).
pub fn system_notifier() -> Notifier {
    #[cfg(target_os = "macos")]
    set_app_identity();
    Arc::new(notify_silent)
}

/// The real plain notice, under the same identity as [`system_notifier`].
pub fn system_notice() -> Notice {
    #[cfg(target_os = "macos")]
    set_app_identity();
    Arc::new(|title, body| {
        let mut n = notify_rust::Notification::new();
        n.appname("OpenVNPKI").summary(title).body(body);
        show(&n)
    })
}

/// The bundle id notifications are sent under: OVNP's own when it runs from
/// its `.app`. Without one, the notification library falls back to another
/// app's identity (Finder or Terminal), and macOS never lists OVNP under
/// Notifications.
pub fn notification_app_id(exe: &Path) -> Option<&'static str> {
    crate::login_item::in_app_bundle(exe).then_some(crate::login_item::LABEL)
}

/// Must run before the first notification; the library allows it once, so
/// later calls do nothing.
#[cfg(target_os = "macos")]
fn set_app_identity() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let Ok(exe) = std::env::current_exe() else {
            return;
        };
        if let Some(id) = notification_app_id(&exe)
            && let Err(e) = notify_rust::set_application(id)
        {
            eprintln!("ovnp: notifications: cannot use {id}: {e}");
        }
    });
}

/// A site-written document name made fit to show in one line: control
/// characters dropped, cut to [`DOCUMENT_CHARS`] characters.
pub fn clean_document(document: &str) -> String {
    let doc: String = document.chars().filter(|c| !c.is_control()).collect();
    if doc.chars().count() > DOCUMENT_CHARS {
        doc.chars().take(DOCUMENT_CHARS - 1).collect::<String>() + "…"
    } else {
        doc
    }
}

/// Title and body of the silent-signature notification. The document name
/// comes from the site, so it goes through [`clean_document`].
pub fn silent_text(origin: &str, document: &str) -> (String, String) {
    let doc = clean_document(document);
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

    /// From its `.app`, OVNP sends notifications under its own bundle id, so
    /// macOS lists it under Notifications. A bare build-folder binary has no
    /// identity of its own, so the library default stays.
    #[test]
    fn notifications_use_own_identity_only_inside_app_bundle() {
        use std::path::Path;
        assert_eq!(
            notification_app_id(Path::new("/Applications/OpenVNPKI.app/Contents/MacOS/ovnp")),
            Some("vn.openvnpki.ovnp")
        );
        assert_eq!(
            notification_app_id(Path::new("/Users/a/openvnpki/target/debug/ovnp")),
            None
        );
    }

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
    fn clean_document_drops_controls_and_shortens() {
        assert_eq!(clean_document("a\nb\tc"), "abc");
        let long = clean_document(&"ạ".repeat(500));
        assert_eq!(long.chars().count(), DOCUMENT_CHARS);
        assert!(long.ends_with('…'));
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
