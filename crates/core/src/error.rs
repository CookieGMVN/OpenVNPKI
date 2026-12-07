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
    #[error("PKCS#11 error: {0}")]
    Pkcs11(String),
    #[error("unsupported: {0}")]
    Unsupported(String),
}
