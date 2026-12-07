//! Change PIN against SoftHSM, on a throwaway token of its own: the shared
//! fixture token must keep its PIN for the tests running beside this one.
//! This file is its own test binary, so its own process, so it can point
//! SoftHSM at its own token directory. Skips without `SOFTHSM2_MODULE`.

use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use ovnp_core::OvnpError;
use ovnp_pkcs11::{ModuleInfo, ModuleSource, TokenHandle, spawn_worker};

const LABEL: &str = "OVNP PIN";

/// A fresh SoftHSM token with user PIN 123456 and the worker that sees it.
fn throwaway_token(dir: &std::path::Path) -> Option<(TokenHandle, String)> {
    let module = std::env::var("SOFTHSM2_MODULE").ok()?;
    let util = std::env::var("SOFTHSM2_UTIL").unwrap_or("/opt/homebrew/bin/softhsm2-util".into());
    let conf = dir.join("softhsm2.conf");
    std::fs::create_dir_all(dir.join("tokens")).unwrap();
    std::fs::write(
        &conf,
        format!(
            "directories.tokendir = {}\nobjectstore.backend = file\nlog.level = ERROR\n",
            dir.join("tokens").display()
        ),
    )
    .unwrap();
    let status = Command::new(util)
        .env("SOFTHSM2_CONF", &conf)
        .args(["--init-token", "--free", "--label", LABEL])
        .args(["--so-pin", "12345678", "--pin", "123456"])
        .output()
        .expect("softhsm2-util runs");
    assert!(status.status.success(), "{status:?}");
    // SAFETY: this binary has a single test, and nothing else reads the
    // environment while it is set, before SoftHSM is loaded.
    unsafe { std::env::set_var("SOFTHSM2_CONF", &conf) };
    let h = spawn_worker(
        vec![ModuleInfo {
            path: PathBuf::from(module),
            source: ModuleSource::Custom,
        }],
        Duration::from_millis(200),
    );
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(t) = h.tokens().into_iter().find(|t| t.label == LABEL) {
            return Some((h, t.serial));
        }
        assert!(Instant::now() < deadline, "token never appeared");
        std::thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn changes_the_user_pin() {
    // Kept, not deleted, at the end: the worker thread keeps polling SoftHSM
    // until the process exits, and SoftHSM crashes if its token files vanish
    // under it.
    let dir = tempfile::tempdir().unwrap().keep();
    let Some((h, serial)) = throwaway_token(&dir) else {
        eprintln!("skipped: SOFTHSM2_MODULE unset");
        return;
    };

    assert!(matches!(
        h.change_pin(&serial, "000000", "654321"),
        Err(OvnpError::PinIncorrect)
    ));
    h.change_pin(&serial, "123456", "654321").expect("changed");
    assert!(
        matches!(
            h.change_pin(&serial, "123456", "111111"),
            Err(OvnpError::PinIncorrect)
        ),
        "the old PIN no longer works"
    );
    h.change_pin(&serial, "654321", "123456")
        .expect("changed back");

    assert!(
        matches!(
            h.change_pin(&serial, "123456", "12"),
            Err(OvnpError::PinNotAccepted)
        ),
        "SoftHSM wants at least 4 characters"
    );
    assert!(matches!(
        h.change_pin("NO-SUCH-SERIAL", "123456", "654321"),
        Err(OvnpError::TokenRemoved)
    ));
}
