//! PKCS#11 helpers for OVNP: certificate parsing and module discovery.

mod cert;
mod discovery;

pub use cert::parse_cert;
pub use discovery::{ModuleInfo, ModuleSource, discover_modules, known_module_paths};
