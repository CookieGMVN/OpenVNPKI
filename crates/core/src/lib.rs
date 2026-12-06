//! Shared types for OVNP. No type here may carry a PIN.

mod error;
mod types;
mod vn_ids;

pub use error::OvnpError;
pub use types::*;
pub use vn_ids::{VnIds, parse_vn_uid};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
