//! PKCS#11 helpers for OVNP: certificate parsing and module discovery.

mod cert;
mod discovery;
mod worker;

pub use cert::parse_cert;
pub use discovery::{ModuleInfo, ModuleSource, discover_modules, known_module_paths};
pub use worker::{
    PinFlags, TokenEvent, TokenHandle, pin_state_from_flags, precheck, require_user_pin,
    spawn_worker,
};
