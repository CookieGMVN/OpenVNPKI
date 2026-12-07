//! XML signatures (XML-DSig) for OVNP.

pub mod c14n;
pub mod einvoice;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XmlError {
    /// The document cannot be signed under the profile; the text says why.
    #[error("document refused: {0}")]
    Refused(String),
    /// The finished signature did not verify (wrong key on the token, or a
    /// bug). Nothing is returned to the client.
    #[error("the signature did not verify")]
    SignatureInvalid,
}
