use std::time::Duration;

use std::path::PathBuf;

use egui_kittest::{
    Harness,
    kittest::{NodeT, Queryable},
};
use ovnp_core::{Action, PinState};
use ovnp_gateway::{ConnectRequest, TlsSwitch};
use tokio::sync::oneshot;

use crate::safari::keychain::{FakeKeychain, Keychain};

use super::*;
use crate::approval::tests::request;

#[test]
fn language_follows_system_then_setting() {
    assert_eq!(ui_language(Language::System, Some("vi-VN")), "vi");
    assert_eq!(ui_language(Language::System, Some("en-US")), "en");
    assert_eq!(ui_language(Language::En, Some("vi-VN")), "en");
}

struct Fixture {
    harness: Harness<'static, OvnpApp>,
    gateway: mpsc::Sender<GatewayEvent>,
    sites: Arc<RwLock<Sites>>,
    remember_mode: Arc<RwLock<RememberPin>>,
    tsa_url: Arc<RwLock<Option<String>>>,
    policy: Arc<Mutex<SessionPolicy>>,
    /// Every module list handed to the token worker.
    modules: Arc<Mutex<Vec<Vec<ovnp_pkcs11::ModuleInfo>>>>,
    /// Every (origin, document) the notifier was asked to show.
    notified: Arc<Mutex<Vec<(String, String)>>>,
    launch_agents: PathBuf,
    /// The keychain Safari support uses (offered on macOS only).
    keychain: Arc<FakeKeychain>,
    /// What the gateway would serve HTTPS with.
    tls: TlsSwitch,
    /// Every (title, body) sent as a plain notice.
    notices: Arc<Mutex<Vec<(String, String)>>>,
    dir: tempfile::TempDir,
    _home: tempfile::TempDir,
}

#[derive(Default)]
struct Options {
    /// Serve a real gateway (on a free port) instead of a test sender.
    real_gateway: bool,
    notify_fails: bool,
    extra_sites: Vec<&'static str>,
    settings: Option<Settings>,
    /// The session policy's and the app's clock (the system clock by default).
    clock: Option<Arc<dyn ovnp_gateway::Clock>>,
    /// Start from this settings directory, as after a restart. Its saved
    /// settings are kept unless `settings` is given.
    dir: Option<tempfile::TempDir>,
}

/// A clock the test moves by hand.
struct TestClock(Mutex<OffsetDateTime>);

impl ovnp_gateway::Clock for TestClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

fn app() -> Fixture {
    app_with(Options::default())
}

fn en_settings() -> Settings {
    Settings {
        language: Language::En,
        theme: ThemePref::Light,
        ..Settings::default()
    }
}

fn app_with(opts: Options) -> Fixture {
    let restart = opts.dir.is_some();
    let dir = opts.dir.unwrap_or_else(|| tempfile::tempdir().unwrap());
    let home = tempfile::tempdir().unwrap();
    let mut store = Store::open(dir.path()).unwrap();
    if !restart || opts.settings.is_some() {
        store
            .save_settings(opts.settings.unwrap_or_else(en_settings))
            .unwrap();
    }
    let mut sites = store.sites().clone();
    for origin in &opts.extra_sites {
        sites.allow(origin, SiteKind::Website).unwrap();
    }
    store.save_sites(sites.clone()).unwrap();
    let tokens = ovnp_pkcs11::spawn_worker(Vec::new(), Duration::from_secs(60));
    let (mut rt, gateway) = if opts.real_gateway {
        let rt = Runtime::with_gateway(tokens, sites, dir.path());
        (rt, mpsc::channel(1).0)
    } else {
        Runtime::detached(tokens, sites)
    };
    if let Some(clock) = opts.clock {
        rt.policy = Arc::new(Mutex::new(SessionPolicy::new(Arc::clone(&clock))));
        rt.clock = clock;
    }
    let keychain = Arc::new(FakeKeychain::default());
    rt.keychain = cfg!(target_os = "macos").then(|| Arc::clone(&keychain) as Arc<dyn Keychain>);
    let notices = Arc::new(Mutex::new(Vec::new()));
    let sent = Arc::clone(&notices);
    rt.notice = Arc::new(move |title: &str, body: &str| {
        sent.lock()
            .unwrap()
            .push((title.to_owned(), body.to_owned()));
        Ok(())
    });
    let tls = Arc::clone(&rt.tls);
    let modules = Arc::new(Mutex::new(Vec::new()));
    let m = Arc::clone(&modules);
    rt.set_modules = Arc::new(move |list| m.lock().unwrap().push(list));
    let notified = Arc::new(Mutex::new(Vec::new()));
    let n = Arc::clone(&notified);
    let fails = opts.notify_fails;
    rt.notifier = Arc::new(move |origin: &str, document: &str| {
        n.lock()
            .unwrap()
            .push((origin.to_owned(), document.to_owned()));
        if fails {
            Err("notifications are off".into())
        } else {
            Ok(())
        }
    });
    let launch_agents = home.path().join("Library/LaunchAgents");
    rt.launch_agents = Some(launch_agents.clone());
    let sites = Arc::clone(&rt.sites);
    let remember_mode = Arc::clone(&rt.remember_mode);
    let tsa_url = Arc::clone(&rt.tsa_url);
    let policy = Arc::clone(&rt.policy);
    let harness = Harness::builder()
        .with_size([860.0, 560.0])
        .build_eframe(move |cc| OvnpApp::new(&cc.egui_ctx, store, rt, None));
    Fixture {
        harness,
        gateway,
        sites,
        remember_mode,
        tsa_url,
        policy,
        modules,
        notified,
        launch_agents,
        keychain,
        tls,
        notices,
        dir,
        _home: home,
    }
}

fn goto(f: &mut Fixture, page: Page) {
    f.harness.state_mut().page = page;
    f.harness.run_steps(3);
}

fn button<'h>(h: &'h Harness<'_, OvnpApp>, label: &'h str) -> egui_kittest::Node<'h> {
    h.get_by_role_and_label(egui::accesskit::Role::Button, label)
}

/// Runs frames until `done` holds (helper threads deliver results).
fn run_until(f: &mut Fixture, mut done: impl FnMut(&OvnpApp) -> bool) {
    for _ in 0..100 {
        f.harness.run_steps(1);
        if done(f.harness.state()) {
            return;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    panic!("condition not reached");
}

/// Waits out the input guard of a prompt that just arrived.
fn pass_guard(f: &mut Fixture) {
    std::thread::sleep(INPUT_GUARD + Duration::from_millis(50));
    f.harness.run_steps(3);
}

fn focus_pin(f: &mut Fixture) {
    f.harness
        .get_by_role(egui::accesskit::Role::PasswordInput)
        .focus();
    f.harness.run_steps(2);
}

fn pin_focused(f: &Fixture) -> bool {
    f.harness
        .get_by_role(egui::accesskit::Role::PasswordInput)
        .is_focused()
}

fn set_window_focused(f: &mut Fixture, focused: bool) {
    f.harness
        .input_mut()
        .viewports
        .get_mut(&egui::ViewportId::ROOT)
        .unwrap()
        .focused = Some(focused);
}

fn banner_labels(h: &Harness<'_, OvnpApp>) -> Vec<String> {
    let wants = format!(" {} ", t!("banner.wants_to_sign"));
    h.query_all_by(|n| {
        n.role() == egui::accesskit::Role::Label && n.value().is_some_and(|v| v.contains(&wants))
    })
    .filter_map(|n| n.accesskit_node().value())
    .collect()
}

#[test]
fn banner_shows_only_with_pending() {
    let _l = crate::test_locale("en");
    let mut f = app();
    f.harness.run_steps(3);
    assert!(banner_labels(&f.harness).is_empty());

    let (req, _rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    let labels = banner_labels(&f.harness);
    assert_eq!(labels.len(), 1, "{labels:?}");
    assert!(labels[0].contains("einvoice.example.vn"), "{labels:?}");
    assert!(!labels[0].contains("https://"), "{labels:?}");
    assert_eq!(f.harness.state().waiting_requests(), 1);
}

#[test]
fn pending_closes_when_reply_dropped_with_toast() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (req, rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    assert_eq!(f.harness.state().prompts.len(), 1);
    drop(rx); // the site closed the connection
    f.harness.run_steps(2);
    let app = f.harness.state();
    assert!(app.prompts.is_empty());
    let expected = t!("toast.cancelled", origin = "einvoice.example.vn").into_owned();
    assert!(
        app.toasts.iter().any(|t| t.text == expected),
        "missing toast {expected:?}"
    );
}

#[test]
fn connect_answer_is_persisted_and_sent() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (reply, mut rx) = oneshot::channel();
    let origin = "https://new.example.vn".to_string();
    f.gateway
        .try_send(GatewayEvent::Connect(ConnectRequest {
            origin: origin.clone(),
            reply,
        }))
        .unwrap();
    f.harness.run_steps(3);
    f.harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &t!("connect.allow"))
        .click();
    f.harness.run_steps(3);
    assert_eq!(rx.try_recv(), Ok(true));
    assert!(f.sites.read().unwrap().is_allowed(&origin));
    let reopened = Store::open(f.dir.path()).unwrap();
    assert!(reopened.sites().is_allowed(&origin), "sites.json not saved");
    assert!(f.harness.state().prompts.is_empty());
}

#[test]
fn connect_block_is_persisted() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (reply, mut rx) = oneshot::channel();
    let origin = "https://bad.example.vn".to_string();
    f.gateway
        .try_send(GatewayEvent::Connect(ConnectRequest {
            origin: origin.clone(),
            reply,
        }))
        .unwrap();
    f.harness.run_steps(3);
    f.harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &t!("connect.block"))
        .click();
    f.harness.run_steps(3);
    assert_eq!(rx.try_recv(), Ok(false));
    let reopened = Store::open(f.dir.path()).unwrap();
    assert!(reopened.sites().blocked.iter().any(|b| b.origin == origin));
}

#[test]
fn logged_blocked_saves_sites() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let origin = "https://evil.example.vn";
    // What the gateway does before it logs a Blocked attempt.
    f.sites
        .write()
        .unwrap()
        .block(origin, None, OffsetDateTime::now_utc());
    f.gateway
        .try_send(GatewayEvent::Logged(LogEntry {
            at: OffsetDateTime::now_utc(),
            origin: origin.into(),
            action: Action::ListCertificates,
            document: None,
            cert_label: None,
            outcome: Outcome::Blocked,
        }))
        .unwrap();
    f.harness.run_steps(2);
    let reopened = Store::open(f.dir.path()).unwrap();
    assert!(reopened.sites().blocked.iter().any(|b| b.origin == origin));
    assert_eq!(f.harness.state().recent.len(), 1);
}

#[test]
fn wrong_pin_keeps_dialog_open_with_error() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (req, mut rx) = request(5, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    pass_guard(&mut f);
    focus_pin(&mut f);
    f.harness
        .get_by_role(egui::accesskit::Role::PasswordInput)
        .type_text("000000");
    f.harness.run_steps(2);
    f.harness
        .get_by_role_and_label(egui::accesskit::Role::Button, &t!("sign.sign"))
        .click();
    f.harness.run_steps(2);
    assert!(matches!(
        rx.try_recv(),
        Ok(ApprovalDecision::Approve { .. })
    ));
    assert_eq!(
        f.harness.state().prompts.len(),
        1,
        "dialog stays while signing"
    );

    let (mut again, _rx2) = request(5, PinState::FinalTry);
    again.previous_error = Some("pin_incorrect".into());
    f.gateway.try_send(GatewayEvent::Approval(again)).unwrap();
    f.harness.run_steps(3);
    assert!(f.harness.query_by_label(&t!("pin.incorrect")).is_some());
    assert!(f.harness.query_by_label(&t!("pin.final_try")).is_some());
    let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
        panic!("dialog closed")
    };
    assert!(p.pin.is_empty());
}

#[test]
fn pin_field_gets_cursor_only_after_guard_in_focused_window() {
    let _l = crate::test_locale("en");
    let mut f = app();
    set_window_focused(&mut f, true);
    f.harness.run_steps(2);
    let (req, _rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    assert!(
        !pin_focused(&f),
        "no cursor in the PIN field within the guard"
    );
    pass_guard(&mut f);
    assert!(pin_focused(&f), "cursor once the guard is over");
}

#[test]
fn pin_field_gets_no_cursor_when_prompt_arrives_in_background() {
    let _l = crate::test_locale("en");
    let mut f = app();
    set_window_focused(&mut f, false);
    f.harness.run_steps(2);
    let (req, _rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    // The raise gives the window focus, but the user was elsewhere.
    set_window_focused(&mut f, true);
    pass_guard(&mut f);
    assert!(!pin_focused(&f), "the user must click into the PIN field");
}

#[test]
fn keys_within_guard_are_dropped_not_buffered() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (req, mut rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    // Even with the field focused, typing and Enter within the guard
    // do nothing.
    focus_pin(&mut f);
    f.harness
        .get_by_role(egui::accesskit::Role::PasswordInput)
        .type_text("123456");
    f.harness.key_press(egui::Key::Enter);
    f.harness.run_steps(2);
    let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
        panic!("dialog closed")
    };
    assert!(p.pin.is_empty(), "text within the guard must be dropped");
    assert!(rx.try_recv().is_err(), "nothing submitted");

    pass_guard(&mut f);
    assert!(f.harness.state().prompts.front().is_some());
    let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
        panic!("dialog closed")
    };
    assert!(p.pin.is_empty(), "dropped input does not arrive later");
    focus_pin(&mut f);
    f.harness
        .get_by_role(egui::accesskit::Role::PasswordInput)
        .type_text("123456");
    f.harness.run_steps(2);
    let Some(Prompt::Approval(p)) = f.harness.state().prompts.front() else {
        panic!("dialog closed")
    };
    assert_eq!(p.pin.as_str(), "123456", "typing works after the guard");
}

#[test]
fn connect_behind_set_aside_approval_shows_once_approval_leaves() {
    let _l = crate::test_locale("en");
    let allow = t!("connect.allow").into_owned();
    for withdraw in [false, true] {
        let mut f = app();
        let (req, rx) = request(1, PinState::Ok);
        f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
        let (reply, _crx) = oneshot::channel();
        let connect = ConnectRequest {
            origin: "https://new.example.vn".into(),
            reply,
        };
        f.gateway.try_send(GatewayEvent::Connect(connect)).unwrap();
        f.harness.run_steps(3);
        pass_guard(&mut f);

        f.harness.key_press(egui::Key::Escape);
        f.harness.run_steps(3);
        assert!(f.harness.state().prompts.is_set_aside());
        assert!(f.harness.query_by_label(&allow).is_none());

        if withdraw {
            drop(rx);
        } else {
            f.harness
                .get_by_role_and_label(egui::accesskit::Role::Button, &t!("banner.deny"))
                .click();
        }
        f.harness.run_steps(3);
        assert!(
            matches!(f.harness.state().prompts.front(), Some(Prompt::Connect(_))),
            "withdraw={withdraw}"
        );
        assert!(
            f.harness.query_by_label(&allow).is_some(),
            "withdraw={withdraw}: the Connect prompt must be visible"
        );
    }
}

#[test]
fn remove_builtin_button_disabled() {
    let _l = crate::test_locale("en");
    let mut f = app_with(Options {
        extra_sites: vec!["https://einvoice.example.vn"],
        ..Options::default()
    });
    goto(&mut f, Page::Sites);
    let builtin = t!("sites.remove_site", site = "thuedientu.gdt.gov.vn").into_owned();
    let own = t!("sites.remove_site", site = "einvoice.example.vn").into_owned();
    assert!(button(&f.harness, &builtin).accesskit_node().is_disabled());
    assert!(!button(&f.harness, &own).accesskit_node().is_disabled());
    assert!(
        f.harness
            .query_by_label(&t!("sites.count", count = 3))
            .is_some()
    );

    button(&f.harness, &own).click();
    f.harness.run_steps(3);
    assert!(
        !f.sites
            .read()
            .unwrap()
            .is_allowed("https://einvoice.example.vn")
    );
    let reopened = Store::open(f.dir.path()).unwrap();
    assert!(!reopened.sites().is_allowed("https://einvoice.example.vn"));
    // The header count follows the rows.
    assert!(
        f.harness
            .query_by_label(&t!("sites.count", count = 2))
            .is_some()
    );
    assert!(f.harness.query_by_label(&own).is_none());
}

#[test]
fn add_site_modal_validates_and_adds() {
    let _l = crate::test_locale("en");
    let mut f = app();
    goto(&mut f, Page::Sites);
    button(&f.harness, &t!("sites.add")).click();
    f.harness.run_steps(3);
    let field = f.harness.get_by_role(egui::accesskit::Role::TextInput);
    field.focus();
    f.harness.run_steps(1);
    f.harness
        .get_by_role(egui::accesskit::Role::TextInput)
        .type_text("ftp://files.example.vn");
    f.harness.run_steps(2);
    button(&f.harness, &t!("sites.add_button")).click();
    f.harness.run_steps(3);
    assert!(f.harness.query_by_label(&t!("sites.add_invalid")).is_some());
    assert_eq!(f.sites.read().unwrap().allowed.len(), 2);

    f.harness.state_mut().add_site.as_mut().unwrap().text = "HoaDon.example.vn".into();
    f.harness.run_steps(2);
    button(&f.harness, &t!("sites.add_button")).click();
    f.harness.run_steps(3);
    assert!(f.harness.state().add_site.is_none(), "dialog closes");
    assert!(
        f.sites
            .read()
            .unwrap()
            .is_allowed("https://hoadon.example.vn")
    );
    let reopened = Store::open(f.dir.path()).unwrap();
    let added = reopened
        .sites()
        .allowed
        .iter()
        .find(|a| a.origin == "https://hoadon.example.vn")
        .expect("saved");
    assert_eq!(added.kind, SiteKind::Website);
    assert!(
        f.harness
            .query_by_label(&t!("sites.count", count = 3))
            .is_some()
    );
}

#[test]
fn settings_change_persists_and_applies() {
    let _l = crate::test_locale("en");
    let mut f = app();
    goto(&mut f, Page::Settings);
    f.harness.get_by_value(&t!("settings.pin_never")).click();
    f.harness.run_steps(3);
    f.harness
        .get_by_label(&t!("settings.pin_five_minutes"))
        .click();
    f.harness.run_steps(3);
    let reopened = Store::open(f.dir.path()).unwrap();
    assert_eq!(reopened.settings().remember_pin, RememberPin::FiveMinutes);
    assert_eq!(*f.remember_mode.read().unwrap(), RememberPin::FiveMinutes);

    // "Ask about unknown sites" reaches the gateway at once too.
    goto(&mut f, Page::Sites);
    f.harness.get_by_label(&t!("sites.ask_unknown")).click();
    f.harness.run_steps(3);
    assert!(!f.harness.state().ask_unknown.load(Ordering::SeqCst));
    assert!(
        !Store::open(f.dir.path())
            .unwrap()
            .settings()
            .ask_unknown_sites
    );
}

#[test]
fn a_shorter_remember_setting_limits_pins_already_held() {
    if !wiring::LOCK_CLEARING {
        return; // Remember PIN is held at Never here.
    }
    let clock = Arc::new(TestClock(Mutex::new(OffsetDateTime::now_utc())));
    let mut f = app_with(Options {
        clock: Some(clock.clone()),
        settings: Some(Settings {
            language: Language::En,
            theme: ThemePref::Light,
            remember_pin: RememberPin::UntilUnplug,
            ..Settings::default()
        }),
        ..Options::default()
    });
    f.policy.lock().unwrap().remember_pin(
        "S1",
        zeroize::Zeroizing::new("1234".into()),
        RememberPin::UntilUnplug,
    );
    let mut new = f.harness.state().store.settings().clone();
    new.remember_pin = RememberPin::FiveMinutes;
    f.harness.state_mut().save_settings(new);
    *clock.0.lock().unwrap() += time::Duration::minutes(6);
    assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
}

#[test]
fn tray_pause_is_off_without_a_gateway() {
    let _l = crate::test_locale("en");
    let f = app();
    assert!(!f.harness.state().tray_view().pause_enabled);
    let f = app_with(Options {
        real_gateway: true,
        ..Options::default()
    });
    assert!(f.harness.state().tray_view().pause_enabled);
}

#[test]
fn the_pin_limit_applies_even_when_the_saved_setting_is_stale() {
    // After a failed save the store still says FiveMinutes while
    // UntilUnplug is in effect; choosing FiveMinutes again must still limit.
    if !wiring::LOCK_CLEARING {
        return; // Remember PIN is held at Never here.
    }
    let clock = Arc::new(TestClock(Mutex::new(OffsetDateTime::now_utc())));
    let mut f = app_with(Options {
        clock: Some(clock.clone()),
        settings: Some(Settings {
            language: Language::En,
            theme: ThemePref::Light,
            remember_pin: RememberPin::FiveMinutes,
            ..Settings::default()
        }),
        ..Options::default()
    });
    *f.remember_mode.write().unwrap() = RememberPin::UntilUnplug;
    f.policy.lock().unwrap().remember_pin(
        "S1",
        zeroize::Zeroizing::new("1234".into()),
        RememberPin::UntilUnplug,
    );
    let same = f.harness.state().store.settings().clone();
    f.harness.state_mut().save_settings(same);
    *clock.0.lock().unwrap() += time::Duration::minutes(6);
    assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
}

#[test]
fn custom_module_added_triggers_rescan() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let lib = tempfile::Builder::new().suffix(".so").tempfile().unwrap();
    let tx = f.harness.state().dialogs.sender();
    tx.send(DialogResult::Library(lib.path().to_path_buf()))
        .unwrap();
    f.harness.run_steps(3);
    let calls = f.modules.lock().unwrap().clone();
    let last = calls.last().expect("set_modules was called");
    assert!(last.iter().any(|m| m.path == lib.path()), "{last:?}");
    let reopened = Store::open(f.dir.path()).unwrap();
    assert_eq!(
        reopened.settings().custom_modules,
        vec![lib.path().to_path_buf()]
    );
    // Adding the same library again does not list it twice.
    tx.send(DialogResult::Library(lib.path().to_path_buf()))
        .unwrap();
    f.harness.run_steps(3);
    let reopened = Store::open(f.dir.path()).unwrap();
    assert_eq!(reopened.settings().custom_modules.len(), 1);
}

#[test]
fn port_field_validates_saves_and_says_when_it_applies() {
    let _l = crate::test_locale("en");
    let mut f = app();
    goto(&mut f, Page::Settings);
    let set_port = |f: &mut Fixture, text: &str| {
        f.harness.state_mut().settings_page_port(text);
        f.harness.run_steps(1);
        f.harness
            .get_all_by_role(egui::accesskit::Role::TextInput)
            .next()
            .unwrap()
            .focus();
        f.harness.run_steps(1);
        f.harness.key_press(egui::Key::Enter);
        f.harness.run_steps(3);
    };
    set_port(&mut f, "80");
    assert!(
        f.harness
            .query_by_label(&t!("settings.port_invalid"))
            .is_some()
    );
    assert_eq!(Store::open(f.dir.path()).unwrap().settings().port, 52080);

    set_port(&mut f, "53000");
    assert!(
        f.harness
            .query_by_label(&t!("settings.port_invalid"))
            .is_none()
    );
    assert_eq!(Store::open(f.dir.path()).unwrap().settings().port, 53000);
    assert!(
        f.harness
            .query_by_label(&t!("settings.port_restart"))
            .is_some()
    );
}

#[test]
fn invalid_tsa_url_not_saved() {
    let _l = crate::test_locale("en");
    let mut f = app();
    goto(&mut f, Page::Settings);
    let set_tsa = |f: &mut Fixture, text: &str| {
        f.harness.state_mut().settings_page_tsa(text);
        f.harness.run_steps(1);
        f.harness
            .get_all_by_role(egui::accesskit::Role::TextInput)
            .nth(1)
            .unwrap()
            .focus();
        f.harness.run_steps(1);
        f.harness.key_press(egui::Key::Enter);
        f.harness.run_steps(3);
    };
    set_tsa(&mut f, "ftp://x");
    assert!(
        f.harness
            .query_by_label(&t!("settings.tsa_invalid"))
            .is_some()
    );
    assert_eq!(Store::open(f.dir.path()).unwrap().settings().tsa_url, None);
    assert_eq!(*f.tsa_url.read().unwrap(), None);

    set_tsa(&mut f, " https://tsa.example.vn/tsa ");
    assert!(
        f.harness
            .query_by_label(&t!("settings.tsa_invalid"))
            .is_none()
    );
    let want = Some("https://tsa.example.vn/tsa".to_owned());
    assert_eq!(Store::open(f.dir.path()).unwrap().settings().tsa_url, want);
    assert_eq!(*f.tsa_url.read().unwrap(), want);

    set_tsa(&mut f, "");
    assert_eq!(Store::open(f.dir.path()).unwrap().settings().tsa_url, None);
    assert_eq!(*f.tsa_url.read().unwrap(), None);
}

#[test]
fn silent_signature_raises_notification() {
    let _l = crate::test_locale("en");
    let mut f = app();
    f.gateway
        .try_send(GatewayEvent::SilentSigned {
            origin: "https://einvoice.example.vn".into(),
            document: "Hóa đơn #000185".into(),
        })
        .unwrap();
    let notified = Arc::clone(&f.notified);
    run_until(&mut f, |_| !notified.lock().unwrap().is_empty());
    assert_eq!(
        *f.notified.lock().unwrap(),
        vec![(
            "https://einvoice.example.vn".to_string(),
            "Hóa đơn #000185".to_string()
        )]
    );
    f.harness.run_steps(3);
    assert!(f.harness.state().toasts.is_empty(), "no fallback needed");
}

#[test]
fn notification_failure_shows_toast_and_raises_window() {
    let _l = crate::test_locale("en");
    let mut f = app_with(Options {
        notify_fails: true,
        ..Options::default()
    });
    f.harness.run_steps(2);
    assert!(f.harness.state().guard_until.is_none());
    f.gateway
        .try_send(GatewayEvent::SilentSigned {
            origin: "https://einvoice.example.vn".into(),
            document: "Hóa đơn #000185".into(),
        })
        .unwrap();
    run_until(&mut f, |app| !app.toasts.is_empty());
    let expected = t!(
        "toast.silent_signed",
        origin = "einvoice.example.vn",
        document = "Hóa đơn #000185"
    )
    .into_owned();
    let app = f.harness.state();
    assert!(
        app.toasts.iter().any(|t| t.text == expected),
        "missing toast {expected:?}"
    );
    assert!(app.guard_until.is_some(), "the window was raised");
}

/// The fallback toast shows the site-written document name the same
/// way the notification does: no control characters, shortened.
#[test]
fn notification_failure_toast_cleans_document_name() {
    let _l = crate::test_locale("en");
    let mut f = app_with(Options {
        notify_fails: true,
        ..Options::default()
    });
    let document = format!("Hóa\nđơn {}", "x".repeat(500));
    f.gateway
        .try_send(GatewayEvent::SilentSigned {
            origin: "https://einvoice.example.vn".into(),
            document: document.clone(),
        })
        .unwrap();
    run_until(&mut f, |app| !app.toasts.is_empty());
    let expected = t!(
        "toast.silent_signed",
        origin = "einvoice.example.vn",
        document = crate::notify::clean_document(&document)
    )
    .into_owned();
    let app = f.harness.state();
    assert!(
        app.toasts.iter().any(|t| t.text == expected),
        "missing toast {expected:?}"
    );
    assert!(app.toasts.iter().all(|t| !t.text.contains('\n')));
    assert!(
        app.toasts
            .iter()
            .all(|t| !t.text.contains(&"x".repeat(100)))
    );
}

#[test]
fn settings_save_failure_shows_toast() {
    use std::os::unix::fs::PermissionsExt;
    let _l = crate::test_locale("en");
    let mut f = app();
    f.harness.run_steps(2);
    let dir = f.dir.path().to_path_buf();
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
    let new = Settings {
        theme: ThemePref::Dark,
        ..f.harness.state().store.settings().clone()
    };
    f.harness.state_mut().save_settings(new);
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let expected = t!("toast.settings_save_failed").into_owned();
    assert!(
        f.harness.state().toasts.iter().any(|t| t.text == expected),
        "missing toast"
    );
}

#[test]
fn start_at_login_writes_launch_agent_in_given_dir() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let plist = crate::login_item::plist_path(&f.launch_agents);
    goto(&mut f, Page::Settings);
    // Off by default; switching it on writes the agent, off removes it.
    assert!(!f.harness.state().store.settings().start_at_login);
    assert!(!plist.exists());
    let label = t!("settings.start_at_login").into_owned();
    f.harness.get_by_label(&label).click();
    f.harness.run_steps(3);
    if cfg!(target_os = "macos") {
        let text = std::fs::read_to_string(&plist).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(text.contains(&*exe.to_string_lossy()), "{text}");
    }
    f.harness.get_by_label(&label).click();
    f.harness.run_steps(3);
    assert!(!plist.exists());
}

#[test]
fn pause_stops_gateway_and_resume_restarts_on_saved_port() {
    let _l = crate::test_locale("en");
    let free = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = free.local_addr().unwrap().port();
    drop(free);
    let mut f = app_with(Options {
        real_gateway: true,
        settings: Some(Settings {
            language: Language::En,
            theme: ThemePref::Light,
            port,
            ..Settings::default()
        }),
        ..Options::default()
    });
    f.harness.run_steps(2);
    let GatewayStatus::Listening(addr) = f.harness.state().gateway_status() else {
        panic!("gateway not listening")
    };
    f.harness.state_mut().on_tray(TrayAction::TogglePause);
    f.harness.run_steps(3);
    assert_eq!(f.harness.state().gateway_status(), GatewayStatus::Paused);
    assert!(f.harness.query_by_label(&t!("status.paused")).is_some());
    assert!(std::net::TcpStream::connect(addr).is_err());

    f.harness.state_mut().on_tray(TrayAction::TogglePause);
    f.harness.run_steps(3);
    let GatewayStatus::Listening(again) = f.harness.state().gateway_status() else {
        panic!("gateway did not resume")
    };
    assert_eq!(again.port(), port);
    assert!(std::net::TcpStream::connect(again).is_ok());
}

#[test]
fn tray_review_brings_set_aside_request_back_with_guard() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (req, _rx) = request(1, PinState::Ok);
    f.gateway.try_send(GatewayEvent::Approval(req)).unwrap();
    f.harness.run_steps(3);
    pass_guard(&mut f);
    f.harness.key_press(egui::Key::Escape);
    f.harness.run_steps(3);
    assert!(f.harness.state().prompts.is_set_aside());
    assert!(f.harness.state().guard_until.is_none());

    f.harness.state_mut().on_tray(TrayAction::Review);
    f.harness.run_steps(2);
    assert!(!f.harness.state().prompts.is_set_aside());
    assert!(f.harness.state().guard_until.is_some(), "input guard armed");
    assert_eq!(
        f.harness.state().tray_view().review,
        Some(t!("tray.review", origin = "einvoice.example.vn").into_owned())
    );
}

#[test]
fn tray_quit_forgets_pins_and_quits() {
    let _l = crate::test_locale("en");
    let mut f = app();
    f.policy.lock().unwrap().remember_pin(
        "S1",
        zeroize::Zeroizing::new("123456".into()),
        RememberPin::UntilUnplug,
    );
    f.harness.state_mut().on_tray(TrayAction::Quit);
    assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
    assert!(f.harness.state().quitting);
}

/// A remembered PIN for token "S1" and silent grants for `origins`.
fn grant(f: &Fixture, origins: &[&str]) -> ovnp_core::CertId {
    let cert = ovnp_core::CertId::new("S1", &[1]);
    let mut p = f.policy.lock().unwrap();
    p.remember_pin(
        "S1",
        zeroize::Zeroizing::new("123456".into()),
        RememberPin::UntilUnplug,
    );
    for origin in origins {
        assert!(p.grant_silent(origin, &cert));
    }
    cert
}

#[test]
fn removing_a_site_revokes_its_silent_grants() {
    let _l = crate::test_locale("en");
    let origin = "https://einvoice.example.vn";
    let mut f = app_with(Options {
        extra_sites: vec![origin],
        ..Options::default()
    });
    let cert = grant(&f, &[origin, "https://dichvucong.gov.vn"]);
    goto(&mut f, Page::Sites);
    let remove = t!("sites.remove_site", site = "einvoice.example.vn").into_owned();
    button(&f.harness, &remove).click();
    f.harness.run_steps(3);
    let p = f.policy.lock().unwrap();
    assert!(
        !p.silent_allowed(origin, &cert, "S1"),
        "grant outlived Remove"
    );
    assert!(p.silent_allowed("https://dichvucong.gov.vn", &cert, "S1"));
    assert!(p.pin_for("S1").is_some());
}

#[test]
fn ask_every_time_revokes_silent_grants() {
    let _l = crate::test_locale("en");
    let origin = "https://einvoice.example.vn";
    let mut f = app_with(Options {
        extra_sites: vec![origin],
        ..Options::default()
    });
    let cert = grant(&f, &[origin]);
    goto(&mut f, Page::Sites);
    let name = t!("sites.ask_for", site = "einvoice.example.vn").into_owned();
    f.harness
        .get_by_role_and_label(egui::accesskit::Role::CheckBox, &name)
        .click();
    f.harness.run_steps(3);
    assert!(
        f.sites
            .read()
            .unwrap()
            .allowed
            .iter()
            .any(|a| a.origin == origin && a.ask_every_time)
    );
    assert!(!f.policy.lock().unwrap().silent_allowed(origin, &cert, "S1"));
}

#[test]
fn connect_block_revokes_silent_grants() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let origin = "https://old.example.vn";
    let cert = grant(&f, &[origin]);
    let (reply, _rx) = oneshot::channel();
    f.gateway
        .try_send(GatewayEvent::Connect(ConnectRequest {
            origin: origin.into(),
            reply,
        }))
        .unwrap();
    f.harness.run_steps(3);
    button(&f.harness, &t!("connect.block")).click();
    f.harness.run_steps(3);
    assert!(!f.policy.lock().unwrap().silent_allowed(origin, &cert, "S1"));
}

/// Opens the Change PIN dialog for token "S1" with the fields filled in.
fn open_change_pin(f: &mut Fixture, current: &str, new: &str) {
    use crate::pages::change_pin::ChangePin;
    let mut d = ChangePin::new("S1".into(), "Holder".into(), "SoftHSM v2 (OVNP PIN)".into());
    d.current.push_str(current);
    d.new.push_str(new);
    d.again.push_str(new);
    f.harness.state_mut().change_pin = Some(d);
    f.harness.run_steps(3);
}

fn remember_s1(f: &Fixture) {
    f.policy.lock().unwrap().remember_pin(
        "S1",
        zeroize::Zeroizing::new("1234".into()),
        RememberPin::UntilUnplug,
    );
}

#[test]
fn change_pin_runs_off_the_ui_thread_and_forgets_the_old_pin() {
    let _l = crate::test_locale("en");
    let mut f = app();
    remember_s1(&f);
    let calls = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&calls);
    let ui_thread = std::thread::current().id();
    f.harness.state_mut().pin_changer = Arc::new(move |serial: &str, old: &str, new: &str| {
        assert_ne!(
            std::thread::current().id(),
            ui_thread,
            "not on the UI thread"
        );
        seen.lock()
            .unwrap()
            .push((serial.to_owned(), old.to_owned(), new.to_owned()));
        Ok(())
    });
    open_change_pin(&mut f, "1234", "5678");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.done)
    });
    assert_eq!(
        *calls.lock().unwrap(),
        vec![("S1".to_owned(), "1234".to_owned(), "5678".to_owned())]
    );
    assert!(
        f.policy.lock().unwrap().pin_for("S1").is_none(),
        "old PIN forgotten"
    );
    f.harness.run_steps(2);
    assert!(f.harness.query_by_label(&t!("change_pin.done")).is_some());
    button(&f.harness, &t!("change_pin.ok")).click();
    f.harness.run_steps(3);
    assert!(f.harness.state().change_pin.is_none(), "OK closes");
}

#[test]
fn change_pin_shows_why_it_failed() {
    let _l = crate::test_locale("en");
    // The real worker, with no token plugged in.
    let mut f = app();
    open_change_pin(&mut f, "1234", "5678");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.error.is_some())
    });
    f.harness.run_steps(2);
    assert!(
        f.harness
            .query_by_label(&t!("change_pin.removed"))
            .is_some()
    );
    assert!(!f.harness.state().change_pin.as_ref().unwrap().done);
}

#[test]
fn an_unclear_failure_still_forgets_the_remembered_pin() {
    // The token may have taken the new PIN before the error: a remembered
    // old PIN could then cost a try on the next silent signature.
    let _l = crate::test_locale("en");
    let mut f = app();
    remember_s1(&f);
    f.harness.state_mut().pin_changer =
        Arc::new(|_: &str, _: &str, _: &str| Err(ovnp_core::OvnpError::Pkcs11("timeout".into())));
    open_change_pin(&mut f, "1234", "5678");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.error.is_some())
    });
    assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
}

#[test]
fn escape_does_not_close_change_pin_while_the_token_works() {
    let _l = crate::test_locale("en");
    let mut f = app();
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    f.harness.state_mut().pin_changer = Arc::new(move |_: &str, _: &str, _: &str| {
        let _ = wait.lock().unwrap().recv();
        Ok(())
    });
    open_change_pin(&mut f, "1234", "5678");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.busy())
    });
    f.harness.key_press(egui::Key::Escape);
    f.harness.run_steps(3);
    assert!(f.harness.state().change_pin.is_some());
    release.send(()).unwrap();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.done)
    });

    // Once done, Escape closes it.
    f.harness.key_press(egui::Key::Escape);
    f.harness.run_steps(3);
    assert!(f.harness.state().change_pin.is_none());
}

#[test]
fn the_remembered_pin_is_forgotten_before_the_token_is_asked() {
    // A silent signature during the change would otherwise use the old PIN
    // against a token that may already have the new one, costing a try.
    let _l = crate::test_locale("en");
    let mut f = app();
    remember_s1(&f);
    let (release, wait) = std::sync::mpsc::channel::<()>();
    let wait = Mutex::new(wait);
    f.harness.state_mut().pin_changer = Arc::new(move |_: &str, _: &str, _: &str| {
        let _ = wait.lock().unwrap().recv();
        Ok(())
    });
    open_change_pin(&mut f, "1234", "5678");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.busy())
    });
    assert!(f.policy.lock().unwrap().pin_for("S1").is_none());
    release.send(()).unwrap();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.done)
    });
}

fn no_field_state(f: &Fixture) -> bool {
    let ctx = f.harness.ctx.clone();
    (0..3).all(|i| {
        egui::text_edit::TextEditState::load(&ctx, crate::pages::change_pin::field_id("S1", i))
            .is_none()
    })
}

fn type_current_pin(f: &mut Fixture, text: &str) {
    let first = f
        .harness
        .query_all_by_role(egui::accesskit::Role::PasswordInput)
        .next()
        .unwrap();
    first.focus();
    f.harness.run_steps(1);
    f.harness
        .query_all_by_role(egui::accesskit::Role::PasswordInput)
        .next()
        .unwrap()
        .type_text(text);
    f.harness.run_steps(2);
}

#[test]
fn typed_pins_leave_no_undo_history_behind() {
    let _l = crate::test_locale("en");
    let mut f = app();
    f.harness.state_mut().pin_changer = Arc::new(|_: &str, _: &str, _: &str| Ok(()));
    open_change_pin(&mut f, "", "5678");
    type_current_pin(&mut f, "1234");
    assert!(!no_field_state(&f), "egui keeps state while typing");
    button(&f.harness, &t!("change_pin.change")).click();
    run_until(&mut f, |app| {
        app.change_pin.as_ref().is_some_and(|d| d.done)
    });
    f.harness.run_steps(2);
    assert!(no_field_state(&f), "gone once the token answered");

    // Cancel too.
    open_change_pin(&mut f, "", "5678");
    type_current_pin(&mut f, "1234");
    button(&f.harness, &t!("common.cancel")).click();
    f.harness.run_steps(3);
    assert!(f.harness.state().change_pin.is_none());
    assert!(no_field_state(&f));
}

fn label_shown(f: &Fixture, text: &str) -> bool {
    f.harness.query_by_label(text).is_some()
}

/// The Safari support row, offered on macOS only.
#[cfg(target_os = "macos")]
mod safari_row {
    use ovnp_gateway::https;
    use ovnp_store::HttpsNotice;

    use super::*;
    use crate::safari::SafariState;

    /// Puts a certificate that expires `days` after `now` in `dir`, as the
    /// current pair. Returns what the app reads from it.
    fn place_cert(dir: &std::path::Path, now: OffsetDateTime, days: i64) -> https::CertInfo {
        // Valid from a day before the given time, for VALID_DAYS days.
        let made = now - time::Duration::days(https::VALID_DAYS - 1 - days);
        let cert = https::generate(made).unwrap();
        https::save_pending(dir, &cert).unwrap();
        https::promote_pending(dir).unwrap();
        https::cert_info(&cert.cert_pem).unwrap()
    }

    /// Waits for the notice thread to deliver `n` notices, then makes sure no
    /// more arrive.
    fn expect_notices(f: &Fixture, n: usize) {
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while f.notices.lock().unwrap().len() < n {
            assert!(std::time::Instant::now() < deadline, "notice not sent");
            std::thread::sleep(Duration::from_millis(10));
        }
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(f.notices.lock().unwrap().len(), n);
    }

    fn saved_notice(f: &Fixture) -> Option<HttpsNotice> {
        Store::open(f.dir.path())
            .unwrap()
            .settings()
            .https_notice
            .clone()
    }

    /// Leaves Settings and opens it again, which re-reads Safari support.
    fn reopen_settings(f: &mut Fixture) {
        goto(f, Page::Tokens);
        goto(f, Page::Settings);
    }

    fn safari_busy(app: &OvnpApp) -> bool {
        app.safari.as_ref().is_some_and(|s| s.busy())
    }

    fn expiry_date(f: &Fixture) -> String {
        let pem = std::fs::read_to_string(f.dir.path().join(https::CERT_FILE)).unwrap();
        let info = https::cert_info(&pem).unwrap();
        tokens::date(info.not_after, local_offset())
    }

    /// The reminder that Safari is not recommended stays up whatever the state.
    #[test]
    fn safari_row_shows_reminder_in_every_state() {
        for (lang, language) in [("en", Language::En), ("vi", Language::Vi)] {
            let _l = crate::test_locale(lang);
            let mut f = app_with(Options {
                settings: Some(Settings {
                    language,
                    ..en_settings()
                }),
                ..Options::default()
            });
            let reminder = t!("settings.safari_reminder").into_owned();
            let check = |f: &Fixture, line: Option<String>, buttons: &[&str]| {
                assert!(label_shown(f, &reminder), "{lang}: reminder missing");
                if let Some(line) = line {
                    assert!(label_shown(f, &line), "{lang}: {line:?} missing");
                }
                for key in buttons {
                    let text = t!(*key).into_owned();
                    assert!(!button(&f.harness, &text).accesskit_node().is_disabled());
                }
            };

            goto(&mut f, Page::Settings);
            assert!(label_shown(&f, &t!("settings.safari")));
            check(&f, None, &["settings.safari_turn_on"]);

            *f.keychain.leftovers.lock().unwrap() = true;
            reopen_settings(&mut f);
            check(
                &f,
                Some(t!("settings.safari_leftovers").into_owned()),
                &[
                    "settings.safari_turn_on",
                    "settings.safari_remove_leftovers",
                ],
            );
            *f.keychain.leftovers.lock().unwrap() = false;

            let now = OffsetDateTime::now_utc();
            place_cert(f.dir.path(), now, 100);
            reopen_settings(&mut f);
            let on = t!("settings.safari_on", date = expiry_date(&f)).into_owned();
            check(&f, Some(on), &["settings.safari_turn_off"]);

            place_cert(f.dir.path(), now, 20);
            reopen_settings(&mut f);
            let expiring = t!("settings.safari_expiring", date = expiry_date(&f)).into_owned();
            check(
                &f,
                Some(expiring),
                &["settings.safari_renew", "settings.safari_turn_off"],
            );

            *f.keychain.trusted.lock().unwrap() = false;
            reopen_settings(&mut f);
            check(
                &f,
                Some(t!("settings.safari_not_trusted").into_owned()),
                &["settings.safari_turn_on_again", "settings.safari_turn_off"],
            );
        }
    }

    /// With Safari support never turned on, start-up and the daily check
    /// don't run `security` at all; opening Settings does.
    #[test]
    fn safari_off_leaves_the_keychain_alone_until_settings() {
        let _l = crate::test_locale("en");
        let start = OffsetDateTime::now_utc();
        let clock = Arc::new(TestClock(Mutex::new(start)));
        let mut f = app_with(Options {
            clock: Some(Arc::clone(&clock) as Arc<dyn ovnp_gateway::Clock>),
            ..Options::default()
        });
        f.harness.run_steps(2);
        assert!(f.harness.state().last_safari_check.is_some());
        assert!(f.keychain.calls().is_empty(), "{:?}", f.keychain.calls());

        // The next day's check.
        *clock.0.lock().unwrap() = start + time::Duration::days(1);
        f.harness.run_steps(2);
        assert_eq!(
            f.harness.state().last_safari_check,
            Some(start + time::Duration::days(1))
        );
        assert!(f.keychain.calls().is_empty(), "{:?}", f.keychain.calls());

        goto(&mut f, Page::Settings);
        assert_eq!(f.keychain.calls(), vec!["has_leftovers None".to_string()]);
    }

    #[test]
    fn safari_turn_on_from_settings() {
        let _l = crate::test_locale("en");
        let mut f = app();
        goto(&mut f, Page::Settings);
        assert!(f.tls.read().unwrap().is_none());
        button(&f.harness, &t!("settings.safari_turn_on")).click();
        f.harness.run_steps(1);
        run_until(&mut f, |app| !safari_busy(app));
        f.harness.run_steps(2);
        let on = t!("settings.safari_on", date = expiry_date(&f)).into_owned();
        assert!(label_shown(&f, &on), "missing {on:?}");
        assert!(f.tls.read().unwrap().is_some(), "HTTPS not served");
        assert!(f.harness.state().toasts.is_empty());

        // And off again.
        button(&f.harness, &t!("settings.safari_turn_off")).click();
        f.harness.run_steps(1);
        run_until(&mut f, |app| !safari_busy(app));
        f.harness.run_steps(2);
        assert!(f.tls.read().unwrap().is_none());
        assert!(!f.dir.path().join(https::CERT_FILE).exists());
        assert!(
            !button(&f.harness, &t!("settings.safari_turn_on"))
                .accesskit_node()
                .is_disabled()
        );
    }

    #[test]
    fn safari_failure_shows_toast() {
        use crate::safari::keychain::KeychainError;
        let _l = crate::test_locale("en");
        let mut f = app();
        *f.keychain.trust_result.lock().unwrap() = Err(KeychainError::Failed("boom".into()));
        goto(&mut f, Page::Settings);
        button(&f.harness, &t!("settings.safari_turn_on")).click();
        f.harness.run_steps(1);
        run_until(&mut f, |app| !safari_busy(app));
        let expected = t!("toast.safari_failed", error = "boom").into_owned();
        assert!(
            f.harness.state().toasts.iter().any(|t| t.text == expected),
            "missing toast {expected:?}"
        );
        assert!(f.tls.read().unwrap().is_none());
    }

    #[test]
    fn safari_buttons_disabled_while_waiting() {
        let _l = crate::test_locale("en");
        let mut f = app();
        goto(&mut f, Page::Settings);
        let (tx, rx) = std::sync::mpsc::channel();
        *f.keychain.trust_gate.lock().unwrap() = Some(rx);
        let turn_on = t!("settings.safari_turn_on").into_owned();
        button(&f.harness, &turn_on).click();
        f.harness.run_steps(3);
        assert!(safari_busy(f.harness.state()));
        assert!(label_shown(&f, &t!("settings.safari_waiting")));
        assert!(button(&f.harness, &turn_on).accesskit_node().is_disabled());

        tx.send(()).unwrap();
        run_until(&mut f, |app| !safari_busy(app));
        f.harness.run_steps(2);
        assert!(!label_shown(&f, &t!("settings.safari_waiting")));

        // Turning off waits for macOS too.
        let (tx, rx) = std::sync::mpsc::channel();
        *f.keychain.remove_gate.lock().unwrap() = Some(rx);
        let turn_off = t!("settings.safari_turn_off").into_owned();
        button(&f.harness, &turn_off).click();
        f.harness.run_steps(3);
        assert!(label_shown(&f, &t!("settings.safari_waiting")));
        assert!(button(&f.harness, &turn_off).accesskit_node().is_disabled());
        tx.send(()).unwrap();
        run_until(&mut f, |app| !safari_busy(app));
    }

    #[test]
    fn expiry_check_notifies_once_per_threshold() {
        let _l = crate::test_locale("en");
        let start = OffsetDateTime::now_utc();
        let clock = Arc::new(TestClock(Mutex::new(start)));
        let dir = tempfile::tempdir().unwrap();
        let info = place_cert(dir.path(), start, 29);
        let opts = |dir, settings| Options {
            dir: Some(dir),
            settings,
            clock: Some(Arc::clone(&clock) as Arc<dyn ovnp_gateway::Clock>),
            ..Options::default()
        };

        // The check at start sends the 30-day notice.
        let mut f = app_with(opts(dir, Some(en_settings())));
        f.harness.run_steps(2);
        expect_notices(&f, 1);
        let expected = (
            t!("notify.safari_renew_title").into_owned(),
            t!("notify.safari_renew_body").into_owned(),
        );
        assert_eq!(f.notices.lock().unwrap()[0], expected);
        let sent = |days| HttpsNotice {
            not_after: info.not_after.unix_timestamp(),
            sent_days: days,
        };
        assert_eq!(saved_notice(&f), Some(sent(30)));

        // Checking again sends nothing.
        f.harness.state_mut().check_safari_expiry(start);
        f.harness.run_steps(2);
        expect_notices(&f, 1);

        // Nor does a restart.
        let Fixture { dir, .. } = f;
        let mut f = app_with(opts(dir, None));
        f.harness.run_steps(2);
        expect_notices(&f, 0);

        // 23 days later (6 left), the daily check sends the 7-day notice.
        *clock.0.lock().unwrap() = start + time::Duration::days(23);
        f.harness.run_steps(2);
        expect_notices(&f, 1);
        assert_eq!(f.notices.lock().unwrap()[0], expected);
        assert_eq!(saved_notice(&f), Some(sent(7)));

        // An hour later is not a new day: the check does not run again.
        let checked = f.harness.state().last_safari_check;
        *clock.0.lock().unwrap() = start + time::Duration::days(23) + time::Duration::hours(1);
        f.harness.run_steps(2);
        assert_eq!(f.harness.state().last_safari_check, checked);
    }

    #[test]
    fn expiry_check_stops_https_after_expiry() {
        let _l = crate::test_locale("en");
        let start = OffsetDateTime::now_utc();
        let clock = Arc::new(TestClock(Mutex::new(start)));
        let dir = tempfile::tempdir().unwrap();
        let info = place_cert(dir.path(), start, 100);
        let mut f = app_with(Options {
            dir: Some(dir),
            settings: Some(en_settings()),
            clock: Some(Arc::clone(&clock) as Arc<dyn ovnp_gateway::Clock>),
            ..Options::default()
        });
        f.harness.run_steps(2);
        assert!(f.tls.read().unwrap().is_some(), "served at start");
        assert!(matches!(
            f.harness.state().safari.as_ref().unwrap().state(),
            SafariState::On { .. }
        ));

        let later = info.not_after + time::Duration::hours(1);
        *clock.0.lock().unwrap() = later;
        f.harness.state_mut().check_safari_expiry(later);
        assert!(f.tls.read().unwrap().is_none(), "still served after expiry");
        goto(&mut f, Page::Settings);
        assert!(label_shown(&f, &t!("settings.safari_not_trusted")));
        expect_notices(&f, 0);
        assert_eq!(saved_notice(&f), None);
    }
}

#[cfg(not(target_os = "macos"))]
#[test]
fn no_safari_row_elsewhere() {
    let _l = crate::test_locale("en");
    let mut f = app();
    goto(&mut f, Page::Settings);
    assert!(f.harness.state().safari.is_none());
    assert!(!label_shown(&f, &t!("settings.safari")));
    assert!(!label_shown(&f, &t!("settings.safari_reminder")));
    // Nothing asks the keychain, serves HTTPS or sends a renewal notice.
    assert!(f.keychain.calls().is_empty());
    assert!(f.tls.read().unwrap().is_none());
    assert!(f.notices.lock().unwrap().is_empty());
}
