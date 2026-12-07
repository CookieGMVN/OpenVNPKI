//! Timestamp (RFC 3161) requests: the seam the PDF route calls through.

use std::future::Future;
use std::pin::Pin;

/// One timestamp request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsaCall {
    /// The DER `TimeStampReq`.
    pub request_der: Vec<u8>,
    /// The site's URL, or `None` to use the setting, then the default.
    pub url: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TsaError {
    /// The address is not allowed (not public, or not http(s)).
    Blocked,
    Unreachable,
    Http(u16),
    TooLarge,
    Timeout,
}

pub trait Timestamper: Send + Sync {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>>;
}

/// Stands in until the HTTP client lands: every request fails.
pub struct UnavailableTimestamper;

impl Timestamper for UnavailableTimestamper {
    fn stamp(
        &self,
        _req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>> {
        Box::pin(async { Err(TsaError::Unreachable) })
    }
}
