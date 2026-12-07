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
/// How long a connection may take to open before the server counts as
/// unreachable (and the fallback is tried).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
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

/// A timestamp server's answer, and who gave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stamped {
    /// The raw response body.
    pub der: Vec<u8>,
    /// The host that actually answered: the fallback's, if that is the
    /// server that replied.
    pub host: String,
}

/// Gets an RFC 3161 timestamp token.
///
/// The server is `call.url` if present, else the setting, else the default.
/// The answer is the raw response body and the host that gave it; the
/// caller checks its contents.
pub trait Timestamper: Send + Sync {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Stamped, TsaError>> + Send>>;

    /// The host a request carrying `url` would ask, and whether that is the
    /// built-in default server. For the approval dialog, which must name the
    /// server without knowing the user's setting.
    fn target(&self, url: Option<&str>) -> (String, bool);
}

/// Every request fails; for tests that must not reach any server.
pub struct UnavailableTimestamper;

impl Timestamper for UnavailableTimestamper {
    fn stamp(
        &self,
        _req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Stamped, TsaError>> + Send>> {
        Box::pin(async { Err(TsaError::Unreachable) })
    }

    fn target(&self, _url: Option<&str>) -> (String, bool) {
        ("unavailable.invalid".to_string(), false)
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
fn select_url(
    call: &TsaCall,
    setting: Option<&str>,
    default_url: &str,
) -> Result<(String, bool), TsaError> {
    let chosen = call.url.as_deref().or(setting).map(str::trim);
    match chosen {
        Some(u) if ovnp_store::valid_tsa_url(u) => Ok((u.to_string(), false)),
        Some(_) => Err(TsaError::Blocked),
        None => Ok((default_url.to_string(), true)),
    }
}

/// The host part of `u`, without IPv6 brackets; `u` itself if it has none.
fn host_of(u: &str) -> String {
    Url::parse(u)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.trim_matches(['[', ']']).to_string()))
        .unwrap_or_else(|| u.to_string())
}

/// The host that will be asked, and whether it is the built-in default, for
/// the approval dialog.
pub(crate) fn tsa_target(call: &TsaCall, setting: Option<&str>) -> (String, bool) {
    match select_url(call, setting, DEFAULT_TSA) {
        Ok((u, is_default)) => (host_of(&u), is_default),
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
    limits: Limits,
}

/// What an attempt is held to. Production values only; tests build their own
/// through a `#[cfg(test)]` constructor.
#[derive(Clone)]
struct Limits {
    default_url: String,
    fallback_url: String,
    allow: fn(IpAddr) -> bool,
    /// Per attempt: resolving, connecting, request and response. With a
    /// fallback the worst case is `connect_timeout` on the default, then up
    /// to `timeout` on the fallback.
    timeout: Duration,
    connect_timeout: Duration,
}

impl HttpTimestamper {
    /// `setting` is the user's timestamp server URL, shared with the app.
    pub fn new(setting: Arc<RwLock<Option<String>>>) -> HttpTimestamper {
        HttpTimestamper {
            setting,
            limits: Limits {
                default_url: DEFAULT_TSA.to_string(),
                fallback_url: FALLBACK_TSA.to_string(),
                allow: is_public,
                timeout: TIMEOUT,
                connect_timeout: CONNECT_TIMEOUT,
            },
        }
    }

    #[cfg(test)]
    fn with_limits(setting: Arc<RwLock<Option<String>>>, limits: Limits) -> HttpTimestamper {
        HttpTimestamper { setting, limits }
    }
}

impl Timestamper for HttpTimestamper {
    fn stamp(
        &self,
        req: TsaCall,
    ) -> Pin<Box<dyn Future<Output = Result<Stamped, TsaError>> + Send>> {
        let limits = self.limits.clone();
        let setting = self
            .setting
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        Box::pin(async move {
            let (url, is_default) = select_url(&req, setting.as_deref(), &limits.default_url)?;
            let (answered, result) = match attempt(&url, &req.request_der, &limits).await {
                // The fallback is for a default that could not be reached;
                // never after a request went out, never after a refusal.
                Err(Failure { connect: true, .. }) if is_default => (
                    &limits.fallback_url,
                    attempt(&limits.fallback_url, &req.request_der, &limits).await,
                ),
                other => (&url, other),
            };
            result
                .map(|der| Stamped {
                    der,
                    host: host_of(answered),
                })
                .map_err(|f| f.error)
        })
    }

    fn target(&self, url: Option<&str>) -> (String, bool) {
        let setting = self
            .setting
            .read()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        let call = TsaCall {
            request_der: Vec::new(),
            url: url.map(str::to_string),
        };
        tsa_target(&call, setting.as_deref())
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

async fn attempt(url: &str, body: &[u8], limits: &Limits) -> Result<Vec<u8>, Failure> {
    match tokio::time::timeout(limits.timeout, exchange(url, body, limits)).await {
        Ok(r) => r,
        Err(_) => Err(Failure::new(TsaError::Timeout)),
    }
}

async fn exchange(url: &str, body: &[u8], limits: &Limits) -> Result<Vec<u8>, Failure> {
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
    if addrs.iter().any(|a| !(limits.allow)(a.ip())) {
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
        .timeout(limits.timeout)
        .connect_timeout(limits.connect_timeout)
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
            // A connect that hangs reports both; it counts as a failure to
            // connect, so check that first.
            if e.is_connect() {
                Failure::connect()
            } else if e.is_timeout() {
                Failure::new(TsaError::Timeout)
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

    #[test]
    fn http_timestamper_target_follows_its_setting() {
        let s = stamper(Some("https://set.example/x"));
        assert_eq!(s.target(None), ("set.example".to_string(), false));
        assert_eq!(
            s.target(Some("http://site.example:8080/")),
            ("site.example".to_string(), false)
        );
        let d = stamper(None);
        assert_eq!(d.target(None), ("tsa.ca.gov.vn".to_string(), true));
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

    // ---- network path, against local listeners only ----

    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// A local HTTP/1.1 server: counts connections, reads the request head,
    /// writes `reply`, then keeps the connection open for a moment.
    struct Server {
        url: String,
        hits: Arc<AtomicUsize>,
    }

    impl Server {
        fn hits(&self) -> usize {
            self.hits.load(Ordering::SeqCst)
        }
    }

    async fn serve(reply: Vec<u8>) -> Server {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&hits);
        tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                let reply = reply.clone();
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut buf = [0u8; 4096];
                    while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                        match sock.read(&mut buf).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend_from_slice(&buf[..n]),
                        }
                    }
                    let _ = sock.write_all(&reply).await;
                    let _ = sock.flush().await;
                    tokio::time::sleep(Duration::from_secs(2)).await;
                });
            }
        });
        Server { url, hits }
    }

    fn ok_reply(body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn status_reply(line: &str, extra: &str) -> Vec<u8> {
        format!("HTTP/1.1 {line}\r\n{extra}Content-Length: 0\r\nConnection: close\r\n\r\n")
            .into_bytes()
    }

    fn chunked_reply(total: usize) -> Vec<u8> {
        let mut r =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        let mut left = total;
        while left > 0 {
            let n = left.min(8192);
            r.extend_from_slice(format!("{n:x}\r\n").as_bytes());
            r.extend(std::iter::repeat_n(b'x', n));
            r.extend_from_slice(b"\r\n");
            left -= n;
        }
        r.extend_from_slice(b"0\r\n\r\n");
        r
    }

    fn test_limits(default_url: &str, fallback_url: &str) -> Limits {
        Limits {
            default_url: default_url.to_string(),
            fallback_url: fallback_url.to_string(),
            allow: |_| true,
            timeout: Duration::from_secs(10),
            connect_timeout: Duration::from_secs(5),
        }
    }

    /// For tests whose URL comes from the call, so neither built-in URL is used.
    fn unused() -> HttpTimestamper {
        local(test_limits(
            "http://unused.invalid/",
            "http://unused.invalid/",
        ))
    }

    fn local(limits: Limits) -> HttpTimestamper {
        HttpTimestamper::with_limits(Arc::new(RwLock::new(None)), limits)
    }

    /// A URL on a port nothing listens on: the connection is refused.
    fn refused_url() -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        format!("http://{}/", l.local_addr().unwrap())
    }

    #[tokio::test]
    async fn success_returns_raw_bytes() {
        let body = [0x30, 0x03, 0x02, 0x01, 0x00];
        let srv = serve(ok_reply(&body)).await;
        let r = unused().stamp(call(Some(&srv.url))).await;
        assert_eq!(r.unwrap().der, body.to_vec());
        assert_eq!(srv.hits(), 1);
    }

    #[tokio::test]
    async fn exactly_64_kib_is_accepted() {
        let srv = serve(ok_reply(&vec![7u8; MAX_RESPONSE])).await;
        let r = unused().stamp(call(Some(&srv.url))).await.unwrap();
        assert_eq!(r.der.len(), MAX_RESPONSE);
    }

    #[tokio::test]
    async fn non_2xx_is_http_error() {
        let srv = serve(status_reply("500 Internal Server Error", "")).await;
        assert_eq!(
            unused().stamp(call(Some(&srv.url))).await,
            Err(TsaError::Http(500))
        );
    }

    #[tokio::test]
    async fn redirect_is_not_followed() {
        let target = serve(ok_reply(b"secret")).await;
        let srv = serve(status_reply(
            "302 Found",
            &format!("Location: {}\r\n", target.url),
        ))
        .await;
        assert_eq!(
            unused().stamp(call(Some(&srv.url))).await,
            Err(TsaError::Http(302))
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(target.hits(), 0);
    }

    #[tokio::test]
    async fn content_length_over_limit_is_too_large_without_reading() {
        let head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_RESPONSE + 1
        );
        let srv = serve(head.into_bytes()).await;
        assert_eq!(
            unused().stamp(call(Some(&srv.url))).await,
            Err(TsaError::TooLarge)
        );
    }

    #[tokio::test]
    async fn chunked_body_over_limit_is_too_large() {
        let srv = serve(chunked_reply(MAX_RESPONSE + 1)).await;
        assert_eq!(
            unused().stamp(call(Some(&srv.url))).await,
            Err(TsaError::TooLarge)
        );
    }

    #[tokio::test]
    async fn silent_server_times_out_and_does_not_fall_back() {
        // Accepts and reads, never answers.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = listener.accept().await {
                held.push(s);
            }
        });
        let fallback = serve(ok_reply(b"x")).await;
        let mut limits = test_limits(&url, &fallback.url);
        limits.timeout = Duration::from_millis(300);
        let r = local(limits).stamp(call(None)).await;
        assert_eq!(r, Err(TsaError::Timeout));
        assert_eq!(fallback.hits(), 0);
    }

    #[tokio::test]
    async fn default_refused_falls_back() {
        let fallback = serve(ok_reply(b"from fallback")).await;
        // The default is named `localhost`, the fallback `127.0.0.1`.
        let default = refused_url().replace("127.0.0.1", "localhost");
        let t = local(test_limits(&default, &fallback.url));
        let got = t.stamp(call(None)).await.unwrap();
        assert_eq!(got.der, b"from fallback".to_vec());
        // The host that answered, not the default's.
        assert_eq!(got.host, "127.0.0.1");
        assert_ne!(got.host, "localhost");
        assert_eq!(fallback.hits(), 1);
    }

    #[tokio::test]
    async fn default_http_error_does_not_fall_back() {
        let default = serve(status_reply("500 Internal Server Error", "")).await;
        let fallback = serve(ok_reply(b"x")).await;
        let t = local(test_limits(&default.url, &fallback.url));
        assert_eq!(t.stamp(call(None)).await, Err(TsaError::Http(500)));
        assert_eq!(default.hits(), 1);
        assert_eq!(fallback.hits(), 0);
    }

    #[tokio::test]
    async fn default_blocked_does_not_fall_back() {
        let fallback = serve(ok_reply(b"x")).await;
        let default = serve(ok_reply(b"y")).await;
        let mut limits = test_limits(&default.url, &fallback.url);
        limits.allow = is_public; // loopback refused, as in production
        let r = local(limits).stamp(call(None)).await;
        assert_eq!(r, Err(TsaError::Blocked));
        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(default.hits(), 0);
        assert_eq!(fallback.hits(), 0);
    }

    #[tokio::test]
    async fn site_or_setting_url_refused_does_not_fall_back() {
        let fallback = serve(ok_reply(b"x")).await;
        let t = local(test_limits("http://unused.invalid/", &fallback.url));
        let r = t.stamp(call(Some(&refused_url()))).await;
        assert_eq!(r, Err(TsaError::Unreachable));
        let with_setting = HttpTimestamper::with_limits(
            Arc::new(RwLock::new(Some(refused_url()))),
            test_limits("http://unused.invalid/", &fallback.url),
        );
        assert_eq!(
            with_setting.stamp(call(None)).await,
            Err(TsaError::Unreachable)
        );
        assert_eq!(fallback.hits(), 0);
    }

    #[tokio::test]
    async fn https_client_builds_and_fails_cleanly_on_plain_server() {
        // The TLS config (platform verifier) must build; a plain-text server
        // answering a TLS hello is an error, not a panic or a success.
        let srv = serve(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n".to_vec()).await;
        let url = srv.url.replacen("http://", "https://", 1);
        let mut limits = test_limits("http://unused.invalid/", "http://unused.invalid/");
        limits.timeout = Duration::from_secs(3);
        let r = local(limits).stamp(call(Some(&url))).await;
        assert!(
            matches!(r, Err(TsaError::Unreachable | TsaError::Timeout)),
            "{r:?}"
        );
    }
}
