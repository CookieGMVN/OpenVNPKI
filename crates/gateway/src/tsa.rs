//! Timestamp (RFC 3161) requests: the seam the PDF route calls through, and
//! the HTTP client behind it.
//!
//! A website can name the timestamp server, so the client must never become a
//! way to reach the user's own network. The address filter ([`is_public`])
//! runs on the resolved addresses before any connection is made, and the
//! connection is pinned to the addresses that passed.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use reqwest::Url;
use reqwest::redirect::Policy;

/// The timestamp server used when neither the site nor the setting names one.
const DEFAULT_TSA: &str = "http://tsa.ca.gov.vn";
/// Tried only when the default cannot be reached at all.
const FALLBACK_TSA: &str = "http://ca.gov.vn/tsa";
/// Total time for one attempt: resolving, connecting, request and response.
const TIMEOUT: Duration = Duration::from_secs(15);
/// The largest response accepted.
const MAX_RESPONSE: usize = 64 * 1024;

/// One timestamp request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TsaCall {
    /// The DER `TimeStampReq`.
    pub request_der: Vec<u8>,
    /// The site's URL, or `None` to use the setting, then the default.
    /// A URL that is present but unusable is refused, never replaced.
    pub url: Option<String>,
}

/// Why a timestamp could not be obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TsaError {
    /// The address is not allowed (not public, or not http(s)); nothing was
    /// sent.
    Blocked,
    /// The server could not be resolved or reached, or the exchange broke off.
    Unreachable,
    /// The server answered with this status (a redirect is reported here too).
    Http(u16),
    /// The response is larger than 64 KiB.
    TooLarge,
    /// No complete answer within 15 seconds.
    Timeout,
}

/// Gets an RFC 3161 timestamp token.
///
/// The server is `call.url` if present, else the setting, else the default.
/// The answer is the raw response body; the caller checks its contents.
pub trait Timestamper: Send + Sync {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>>;
}

/// Every request fails; for tests that must not reach any server.
pub struct UnavailableTimestamper;

impl Timestamper for UnavailableTimestamper {
    fn stamp(
        &self,
        _req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>> {
        Box::pin(async { Err(TsaError::Unreachable) })
    }
}

/// Whether `ip` is a globally routable address that a timestamp request may
/// reach. IPv4-mapped addresses and the NAT64 well-known prefix are judged by
/// the IPv4 address they carry.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0 // 0.0.0.0/8
        || a == 10
        || a == 127
        || (a == 100 && b & 0xc0 == 64) // 100.64.0.0/10
        || (a == 169 && b == 254)
        || (a == 172 && b & 0xf0 == 16)
        || (a == 192 && b == 0 && c == 0) // 192.0.0.0/24
        || (a == 192 && b == 0 && c == 2)
        || (a == 192 && b == 88 && c == 99)
        || (a == 192 && b == 168)
        || (a == 198 && b & 0xfe == 18) // 198.18.0.0/15
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || a >= 224) // multicast, 240.0.0.0/4 and the broadcast address
}

fn is_public_v6(ip: Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = ip.segments();
    // 64:ff9b::/96 (NAT64) is the embedded IPv4 address.
    if s[0] == 0x64 && s[1] == 0xff9b && s[2..6] == [0; 4] {
        let [a, b] = s[6].to_be_bytes();
        let [c, d] = s[7].to_be_bytes();
        return is_public_v4(Ipv4Addr::new(a, b, c, d));
    }
    !(s[..6] == [0; 6] // ::/96: unspecified, loopback, IPv4-compatible
        || (s[0] == 0x64 && s[1] == 0xff9b && s[2] == 1) // 64:ff9b:1::/48
        || (s[0] == 0x100 && s[1..4] == [0; 3]) // 100::/64
        || (s[0] == 0x2001 && s[1] < 0x200) // 2001::/23, includes Teredo
        || (s[0] == 0x2001 && s[1] == 0xdb8)
        || (s[0] == 0x3fff && s[1] & 0xf000 == 0) // 3fff::/20
        || s[0] == 0x2002 // 6to4
        || s[0] & 0xfe00 == 0xfc00 // fc00::/7
        || s[0] & 0xffc0 == 0xfe80 // fe80::/10
        || s[0] & 0xffc0 == 0xfec0 // fec0::/10
        || s[0] & 0xff00 == 0xff00) // ff00::/8
}

/// Picks the URL: the site's, else the setting, else the default. The flag is
/// true only for the default. A chosen but unusable URL is `Blocked`.
fn select_url(call: &TsaCall, setting: Option<&str>) -> Result<(String, bool), TsaError> {
    let chosen = call.url.as_deref().or(setting).map(str::trim);
    match chosen {
        Some(u) if ovnp_store::valid_tsa_url(u) => Ok((u.to_string(), false)),
        Some(_) => Err(TsaError::Blocked),
        None => Ok((DEFAULT_TSA.to_string(), true)),
    }
}

/// The host that will be asked, and whether it is the built-in default, for
/// the approval dialog.
#[allow(dead_code)] // the PDF route (next task) is its caller
pub(crate) fn tsa_target(call: &TsaCall, setting: Option<&str>) -> (String, bool) {
    match select_url(call, setting) {
        Ok((u, is_default)) => {
            let host = Url::parse(&u)
                .ok()
                .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()))
                .unwrap_or(u);
            (host, is_default)
        }
        Err(_) => (
            call.url
                .as_deref()
                .or(setting)
                .unwrap_or_default()
                .trim()
                .to_string(),
            false,
        ),
    }
}

/// The RFC 3161 client: HTTP(S) POST, public addresses only, no proxy, no
/// redirects.
pub struct HttpTimestamper {
    setting: Arc<RwLock<Option<String>>>,
}

impl HttpTimestamper {
    /// `setting` is the user's timestamp server URL, shared with the app.
    pub fn new(setting: Arc<RwLock<Option<String>>>) -> HttpTimestamper {
        HttpTimestamper { setting }
    }
}

impl Timestamper for HttpTimestamper {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<u8>, TsaError>> + Send>> {
        let setting = self
            .setting
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Box::pin(async move {
            let (url, is_default) = select_url(&req, setting.as_deref())?;
            match attempt(&url, &req.request_der).await {
                // The fallback is for a default that could not be reached;
                // never after a request went out, never after a refusal.
                Err(Failure { connect: true, .. }) if is_default => {
                    attempt(FALLBACK_TSA, &req.request_der)
                        .await
                        .map_err(|f| f.error)
                }
                other => other.map_err(|f| f.error),
            }
        })
    }
}

struct Failure {
    error: TsaError,
    /// Failed while resolving or connecting: nothing was sent.
    connect: bool,
}

impl Failure {
    fn new(error: TsaError) -> Failure {
        Failure {
            error,
            connect: false,
        }
    }

    fn connect() -> Failure {
        Failure {
            error: TsaError::Unreachable,
            connect: true,
        }
    }
}

async fn attempt(url: &str, body: &[u8]) -> Result<Vec<u8>, Failure> {
    match tokio::time::timeout(TIMEOUT, exchange(url, body)).await {
        Ok(r) => r,
        Err(_) => Err(Failure::new(TsaError::Timeout)),
    }
}

async fn exchange(url: &str, body: &[u8]) -> Result<Vec<u8>, Failure> {
    let url = Url::parse(url).map_err(|_| Failure::new(TsaError::Blocked))?;
    if !matches!(url.scheme(), "http" | "https") || url.username() != "" || url.password().is_some()
    {
        return Err(Failure::new(TsaError::Blocked));
    }
    let host = url
        .host_str()
        .map(|h| h.trim_matches(['[', ']']).to_string())
        .ok_or(Failure::new(TsaError::Blocked))?;
    let port = url
        .port_or_known_default()
        .ok_or(Failure::new(TsaError::Blocked))?;

    let (addrs, literal) = match host.parse::<IpAddr>() {
        Ok(ip) => (vec![SocketAddr::new(ip, port)], true),
        Err(_) => {
            let found = tokio::net::lookup_host((host.as_str(), port))
                .await
                .map_err(|_| Failure::connect())?;
            (found.collect::<Vec<_>>(), false)
        }
    };
    if addrs.is_empty() {
        return Err(Failure::connect());
    }
    if addrs.iter().any(|a| !is_public(a.ip())) {
        return Err(Failure::new(TsaError::Blocked));
    }

    // The ring provider without post-quantum groups is all a timestamp server needs.
    #[allow(deprecated)]
    let provider = rustls::crypto::ring::default_provider();
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
        .with_safe_default_protocol_versions()
        .and_then(rustls_platform_verifier::BuilderVerifierExt::with_platform_verifier)
        .map_err(|_| Failure::new(TsaError::Unreachable))?
        .with_no_client_auth();
    let mut builder = reqwest::Client::builder()
        .no_proxy()
        .redirect(Policy::none())
        .timeout(TIMEOUT)
        .use_preconfigured_tls(tls);
    if !literal {
        builder = builder.resolve_to_addrs(&host, &addrs);
    }
    let client = builder
        .build()
        .map_err(|_| Failure::new(TsaError::Unreachable))?;

    let mut resp = client
        .post(url)
        .header("Content-Type", "application/timestamp-query")
        .body(body.to_vec())
        .send()
        .await
        .map_err(|e| {
            if e.is_timeout() {
                Failure::new(TsaError::Timeout)
            } else if e.is_connect() {
                Failure::connect()
            } else {
                Failure::new(TsaError::Unreachable)
            }
        })?;
    let status = resp.status();
    if !status.is_success() {
        return Err(Failure::new(TsaError::Http(status.as_u16())));
    }
    if resp
        .content_length()
        .is_some_and(|n| n > MAX_RESPONSE as u64)
    {
        return Err(Failure::new(TsaError::TooLarge));
    }
    let mut out = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| {
        Failure::new(if e.is_timeout() {
            TsaError::Timeout
        } else {
            TsaError::Unreachable
        })
    })? {
        if out.len() + chunk.len() > MAX_RESPONSE {
            return Err(Failure::new(TsaError::TooLarge));
        }
        out.extend_from_slice(&chunk);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn call(url: Option<&str>) -> TsaCall {
        TsaCall {
            request_der: vec![0x30, 0x00],
            url: url.map(str::to_string),
        }
    }

    fn stamper(setting: Option<&str>) -> HttpTimestamper {
        HttpTimestamper::new(Arc::new(RwLock::new(setting.map(str::to_string))))
    }

    #[test]
    fn is_public_table() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fe80::1",
            "fc00::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "2001:db8::1",
            "2002::1",
            "2001::1",
            "64:ff9b::a00:1",
            "64:ff9b:1::1",
        ] {
            assert!(!is_public(ip(s)), "{s} must not be public");
        }
        for s in [
            "8.8.8.8",
            "2001:4860:4860::8888",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(ip(s)), "{s} must be public");
        }
    }

    #[tokio::test]
    async fn loopback_url_blocked() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let url = format!("http://127.0.0.1:{port}/");
        let r = stamper(None).stamp(call(Some(&url))).await;
        assert_eq!(r, Err(TsaError::Blocked));
        listener.set_nonblocking(true).unwrap();
        let e = listener.accept().unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::WouldBlock);
    }

    #[tokio::test]
    async fn localhost_name_blocked() {
        let r = stamper(None).stamp(call(Some("http://localhost/"))).await;
        assert_eq!(r, Err(TsaError::Blocked));
    }

    #[tokio::test]
    async fn bad_urls_blocked_without_fallthrough() {
        let s = stamper(Some("http://tsa.example.test/"));
        for u in ["ftp://example.com/", "file:///etc/passwd", "not a url", ""] {
            assert_eq!(s.stamp(call(Some(u))).await, Err(TsaError::Blocked), "{u}");
        }
        let bad_setting = stamper(Some("gopher://x/"));
        assert_eq!(bad_setting.stamp(call(None)).await, Err(TsaError::Blocked));
    }

    #[test]
    fn precedence() {
        let (h, d) = tsa_target(
            &call(Some("https://site.example/ts")),
            Some("http://set.example"),
        );
        assert_eq!((h.as_str(), d), ("site.example", false));
        let (h, d) = tsa_target(&call(None), Some(" http://set.example:8080/x "));
        assert_eq!((h.as_str(), d), ("set.example", false));
        let (h, d) = tsa_target(&call(None), None);
        assert_eq!((h.as_str(), d), ("tsa.ca.gov.vn", true));
        // An unusable setting is not the default.
        let (_, d) = tsa_target(&call(None), Some("gopher://x/"));
        assert!(!d);
    }
}
