//! The token operations the gateway needs, so tests can swap in a fake.

use ovnp_core::{CertId, DigestAlg, OvnpError, SignResult, TokenInfo};
use ovnp_pkcs11::TokenHandle;

/// Blocking token access. The gateway calls these from `spawn_blocking`.
pub trait TokenBackend: Send + Sync + 'static {
    fn tokens(&self) -> Vec<TokenInfo>;
    fn sign(
        &self,
        cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError>;
}

impl TokenBackend for TokenHandle {
    fn tokens(&self) -> Vec<TokenInfo> {
        TokenHandle::tokens(self)
    }

    fn sign(
        &self,
        cert: &CertId,
        alg: DigestAlg,
        digest: &[u8],
        pin: &str,
    ) -> Result<SignResult, OvnpError> {
        TokenHandle::sign(self, cert, alg, digest, pin)
    }
}
