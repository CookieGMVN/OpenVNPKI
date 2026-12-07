use thiserror::Error;

/// Errors shared across OVNP crates. No variant carries a PIN, and messages
/// must never include one.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum OvnpError {
    #[error("no such certificate")]
    NoSuchCert,
    #[error("token removed")]
    TokenRemoved,
    #[error("PIN incorrect")]
    PinIncorrect,
    #[error("PIN locked")]
    PinLocked,
    /// The token refused a new PIN (its length or characters).
    #[error("the token did not accept the new PIN")]
    PinNotAccepted,
    /// A PIN change whose outcome is unknown: the token may or may not
    /// hold the new PIN.
    #[error("unclear whether the PIN changed: {0}")]
    PinChangeUnclear(String),
    #[error("PKCS#11 error: {0}")]
    Pkcs11(String),
    /// The timestamp authority did not give a usable answer (PDF signing).
    /// No reason string: the app recognises it by this exact message.
    #[error("the timestamp could not be obtained")]
    TimestampFailed,
    #[error("unsupported: {0}")]
    Unsupported(String),
}
