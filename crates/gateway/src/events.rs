//! Messages from the gateway to the app. Requests that need the user carry a
//! oneshot `reply`; dropping it (or the whole request) answers "cancelled".

use std::fmt;

use ovnp_core::{CertInfo, LogEntry, PinState, SignRequest};
use tokio::sync::oneshot;
use zeroize::Zeroizing;

// Events are rare (one per user-facing request), so the size of `Approval`
// does not matter and the variant keeps its plain, documented shape.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub enum GatewayEvent {
    /// A site wants a signature. After a wrong PIN the gateway sends a new
    /// request with the same `id` and `previous_error = Some("pin_incorrect")`.
    Approval(ApprovalRequest),
    /// An unknown origin wants to connect.
    Connect(ConnectRequest),
    /// A request-log entry was written.
    Logged(LogEntry),
    /// A signature was made under a silent grant, without a dialog.
    SilentSigned { origin: String, document: String },
}

pub struct ApprovalRequest {
    pub id: u64,
    pub request: SignRequest,
    pub cert: CertInfo,
    pub token_serial: String,
    pub pin_state: PinState,
    pub previous_error: Option<String>,
    /// A PIN is remembered for this token. The dialog then offers to sign
    /// with it (`ApproveWithRememberedPin`) instead of asking for one. The
    /// PIN itself stays in the gateway.
    pub pin_remembered: bool,
    /// Closed (`reply.is_closed()`) once the HTTP client has gone away.
    pub reply: oneshot::Sender<ApprovalDecision>,
}

impl fmt::Debug for ApprovalRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApprovalRequest")
            .field("id", &self.id)
            .field("origin", &self.request.origin)
            .field("cert_id", &self.request.cert_id)
            .field("document", &self.request.document.name)
            .field("token_serial", &self.token_serial)
            .field("pin_state", &self.pin_state)
            .field("previous_error", &self.previous_error)
            .field("pin_remembered", &self.pin_remembered)
            .finish_non_exhaustive()
    }
}

pub enum ApprovalDecision {
    Approve {
        pin: Zeroizing<String>,
        remember: bool,
        silent_10min: bool,
    },
    /// Approve, signing with the PIN the gateway remembers for the token.
    ApproveWithRememberedPin {
        silent_10min: bool,
    },
    Deny,
}

/// Never prints the PIN.
impl fmt::Debug for ApprovalDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ApprovalDecision::Approve {
                remember,
                silent_10min,
                ..
            } => f
                .debug_struct("Approve")
                .field("pin", &"<redacted>")
                .field("remember", remember)
                .field("silent_10min", silent_10min)
                .finish(),
            ApprovalDecision::ApproveWithRememberedPin { silent_10min } => f
                .debug_struct("ApproveWithRememberedPin")
                .field("silent_10min", silent_10min)
                .finish(),
            ApprovalDecision::Deny => f.write_str("Deny"),
        }
    }
}

#[derive(Debug)]
pub struct ConnectRequest {
    pub origin: String,
    pub reply: oneshot::Sender<bool>,
}
