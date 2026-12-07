//! CMS SignedData for PAdES, with verification. No networking.

mod asn1;
mod signed_data;
#[cfg(feature = "test-tsa")]
pub mod test_tsa;
mod tsp;

pub use signed_data::{
    KeyAlg, SignedAttrs, Verified, ecdsa_raw_to_der, signature_value, signed_attrs, signed_data,
    verify_detached,
};

pub use tsp::{TimeStamp, TsRequest, TspError, check_ts_response, ts_request, verify_token};

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CmsError {
    /// The input is not valid DER, or not the structure expected.
    #[error("malformed CMS data: {0}")]
    Malformed(String),
    /// The CMS is well formed but uses something this crate does not handle.
    #[error("unsupported CMS feature: {0}")]
    Unsupported(String),
    /// A check failed: digest, certificate hash or signature.
    #[error("CMS verification failed: {0}")]
    Invalid(String),
}

impl From<der::Error> for CmsError {
    fn from(e: der::Error) -> Self {
        CmsError::Malformed(e.to_string())
    }
}
