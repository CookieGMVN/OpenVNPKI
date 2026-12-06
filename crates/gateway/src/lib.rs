//! OVNP gateway: session policy now, localhost HTTP API later.

pub mod policy;

pub use policy::{Clock, SessionPolicy, SystemClock};
