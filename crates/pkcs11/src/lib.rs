//! PKCS#11 helpers for OVNP: certificate parsing and module discovery.

mod cert;
mod discovery;
mod worker;

pub use cert::parse_cert;
pub use discovery::{
    BUNDLED_MODULE_FILE, ModuleInfo, ModuleSource, bundled_module_for_exe, bundled_module_path,
    discover_from, discover_modules, known_module_paths,
};
pub use worker::{
    CASTLE_PIN_LEN, PinFlags, TokenEvent, TokenHandle, pin_state_from_flags, precheck,
    require_user_pin, spawn_worker,
};
