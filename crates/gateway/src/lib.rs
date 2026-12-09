//! OVNP gateway: the loopback HTTP API websites call, and the in-memory
//! session policy behind it.

mod backend;
mod events;
pub mod https;
mod origin;
pub mod policy;
mod routes;
mod server;
pub mod tsa;

pub use backend::TokenBackend;
pub use events::{ApprovalDecision, ApprovalRequest, ConnectRequest, GatewayEvent};
pub use policy::{Clock, SessionPolicy, SystemClock};
pub use server::{
    GatewayState, ServeLimits, TlsSwitch, router, serve, serve_with_limits, serve_with_shutdown,
    serve_with_tls,
};
pub use tsa::{
    HttpTimestamper, Stamped, Timestamper, TsaCall, TsaError, UnavailableTimestamper, is_public,
};
