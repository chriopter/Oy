//! Waking a device (spec 4.2): a push says only "there is mail"; requests go through `Transport` for tests.

use crate::config::{ApnsConfig, FcmConfig, PushText};
use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD};
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use p256::{ecdsa::signature::Signer as _, pkcs8::DecodePrivateKey as _};
use serde_json::json;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use oyip::net::api::{PUSH_APNS, PUSH_APNS_SANDBOX, PUSH_FCM, PUSH_UNIFIEDPUSH};
use oyip::net::limits::MAX_PUSH_TOKEN_LEN;

pub type Fut<T> = Pin<Box<dyn Future<Output = T> + Send>>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Sends a request: the status and the body of the answer.
pub trait Transport: Send + Sync {
    fn send(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>>;

    /// Sends to a client-chosen URL (UnifiedPush): no redirects, no proxy, short timeouts, public addresses only;
    /// only the status is answered.
    fn send_untrusted(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>>;
}

/// Resolves a UnifiedPush host and drops every non-public address (spec 4.2, SSRF guard).
struct PublicDns;

impl reqwest::dns::Resolve for PublicDns {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let addrs: Vec<SocketAddr> =
                tokio::net::lookup_host((host.as_str(), 0u16)).await?.filter(|addr| is_public_ip(addr.ip())).collect();
            if addrs.is_empty() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "push endpoint resolves to no public address",
                )
                .into());
            }
            let iter: reqwest::dns::Addrs = Box::new(addrs.into_iter());
            Ok(iter)
        })
    }
}

/// HTTPS, one connection per service kept open with HTTP/2 pings, as APNs asks (a cold one costs ~300 ms);
/// a second client for client-chosen UnifiedPush endpoints (no redirects, short timeouts, public addresses only).
pub struct Https {
    client: reqwest::Client,
    untrusted: reqwest::Client,
}

impl Default for Https {
    fn default() -> Self {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(15))
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(None)
            .tcp_keepalive(Duration::from_secs(30))
            .http2_keep_alive_interval(Duration::from_secs(50))
            .http2_keep_alive_timeout(Duration::from_secs(10))
            .http2_keep_alive_while_idle(true)
            .build()
            .expect("HTTP client");
        let untrusted = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .connect_timeout(Duration::from_secs(5))
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .dns_resolver(Arc::new(PublicDns))
            .build()
            .expect("UnifiedPush HTTP client");
        Https { client, untrusted }
    }
}

impl Transport for Https {
    fn send(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        let mut builder = self.client.post(&request.url).body(request.body);
        for (name, value) in request.headers {
            builder = builder.header(name, value);
        }
        // Without the URL: an APNs request's holds the device's token, which must not reach the log.
        let error = |e: reqwest::Error| e.without_url().to_string();
        Box::pin(async move {
            let response = builder.send().await.map_err(error)?;
            let status = response.status().as_u16();
            let body = response.bytes().await.map_err(error)?.to_vec();
            Ok((status, body))
        })
    }

    fn send_untrusted(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        let mut builder = self.untrusted.post(&request.url).body(request.body);
        for (name, value) in request.headers {
            builder = builder.header(name, value);
        }
        // Without the URL: the UnifiedPush endpoint is a capability, like a device token. The answer's body is
        // not read: only its status counts (a 410 whose body stalls still forgets the token), and a stranger's
        // text has no place in the log.
        let error = |e: reqwest::Error| e.without_url().to_string();
        Box::pin(async move { Ok((builder.send().await.map_err(error)?.status().as_u16(), Vec::new())) })
    }
}

/// Tests of hub processes (`YO_TEST_PUSH_LOG=PATH`, never set on a hub): every push a line in that file, the SHA-256
/// of its URL in hex (never the URL: an APNs token or a UnifiedPush endpoint is in it), the file this user's only
/// (0600); answered `200` (`410` for a path `/gone-…`), nothing sent. A mesh's tests count each device's pushes over its nodes' files.
pub struct FileLog(pub std::path::PathBuf);

impl FileLog {
    fn note(&self, request: &Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        use sha2::Digest;
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        // In one write with its end: two pushes at once would share a line, and neither be counted.
        let line = crate::blobs::hex(&sha2::Sha256::digest(request.url.as_bytes())) + "\n";
        let written = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(&self.0)
            .and_then(|mut f| f.write_all(line.as_bytes()));
        // An endpoint of the tests that is gone (its app removed, or its token replaced).
        let status = if request.url.contains("/gone-") { 410 } else { 200 };
        let answer = written.map(|()| (status, Vec::new())).map_err(|e| e.to_string());
        Box::pin(async move { answer })
    }
}

impl Transport for FileLog {
    fn send(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        self.note(&request)
    }

    fn send_untrusted(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        self.note(&request)
    }
}

#[cfg(test)]
#[test]
fn the_test_push_log_holds_no_url_and_is_its_users_only() {
    use std::os::unix::fs::PermissionsExt;
    let path = std::env::temp_dir().join(format!("oy-push-log-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let request = Request { url: "https://push.example/secret-endpoint".into(), headers: Vec::new(), body: Vec::new() };
    let answer = futures_executor::block_on(FileLog(path.clone()).send(request));
    let (log, mode) = (std::fs::read_to_string(&path).unwrap(), std::fs::metadata(&path).unwrap().permissions().mode());
    std::fs::remove_file(&path).unwrap();
    assert_eq!(answer, Ok((200, Vec::new())));
    assert!(!log.contains("secret-endpoint"), "{log}");
    assert_eq!(log.trim().len(), 64, "a SHA-256 in hex: {log}");
    assert_eq!(mode & 0o777, 0o600);
}

#[cfg(test)]
#[test]
fn pushes_at_once_are_each_a_line_of_the_test_push_log() {
    let path = std::env::temp_dir().join(format!("oy-push-log-once-{}", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let log = FileLog(path.clone());
    std::thread::scope(|scope| {
        for n in 0..8 {
            let log = &log;
            scope.spawn(move || {
                for _ in 0..500 {
                    let url = format!("https://push.example/{n}");
                    let request = Request { url, headers: Vec::new(), body: Vec::new() };
                    futures_executor::block_on(log.send(request)).unwrap();
                }
            });
        }
    });
    let lines = std::fs::read_to_string(&path).unwrap();
    std::fs::remove_file(&path).unwrap();
    assert_eq!(lines.lines().filter(|line| line.len() == 64).count(), 4000);
}

/// Records every request and answers like the services would: tests, and a hub without push services.
#[derive(Default)]
pub struct Recorder {
    pub sent: Mutex<Vec<Request>>,
    /// The status pushes to devices are answered with; 200 when unset.
    pub device_status: Mutex<Option<u16>>,
    /// The body they are answered with; empty when unset.
    pub device_body: Mutex<Option<Vec<u8>>>,
}

impl Transport for Recorder {
    fn send(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        let answer = if request.url.contains("oauth2") {
            (200, br#"{"access_token":"test","expires_in":3600}"#.to_vec())
        } else {
            (
                self.device_status.lock().unwrap_or_else(PoisonError::into_inner).unwrap_or(200),
                self.device_body.lock().unwrap_or_else(PoisonError::into_inner).clone().unwrap_or_default(),
            )
        };
        self.sent.lock().unwrap_or_else(PoisonError::into_inner).push(request);
        Box::pin(async move { Ok(answer) })
    }

    fn send_untrusted(&self, request: Request) -> Fut<Result<(u16, Vec<u8>), String>> {
        self.send(request)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Sent,
    /// The service says the token is dead: forget it.
    TokenRejected(Failure),
    /// A malformed local token, discarded before contacting the service.
    TokenInvalid,
    Failed(Failure),
    /// No service configured for the platform, or no token.
    Skipped,
}

/// Why a push failed: the service, a short reason to group by (the status and the service's word for it, nothing of
/// the device), and the whole answer for the log (the token taken out).
#[derive(Debug, PartialEq, Eq)]
pub struct Failure {
    pub service: &'static str,
    pub reason: String,
    pub detail: String,
    pub category: &'static str,
    pub status: u16,
}

impl Failure {
    fn new(
        service: &'static str,
        reason: impl Into<String>,
        detail: impl Into<String>,
        category: &'static str,
        status: u16,
    ) -> Self {
        Failure { service, reason: reason.into(), detail: detail.into(), category, status }
    }
}

pub struct Pusher {
    transport: Arc<dyn Transport>,
    apns: Option<Apns>,
    fcm: Option<Fcm>,
    unifiedpush: bool,
    /// Its app's alert, sound, category and FCM/UnifiedPush data key.
    text: PushText,
}

struct Cached {
    value: String,
    until: Instant,
}

struct Apns {
    config: ApnsConfig,
    key: p256::ecdsa::SigningKey,
    /// The provider token in use and the start of its time.
    jwt: Mutex<(u64, String)>,
}

impl Apns {
    /// The provider token at `now` (seconds). Apple takes one for an hour, and refuses pushes for a while (`429
    /// TooManyProviderTokenUpdates`) when the token changes more than every 20 minutes. So it is the same for 40 minutes
    /// wherever this key signs it: at every node, for every app, after a reload or a restart, with nothing kept on disk.
    /// Its time starts at the clock's last multiple of 40 minutes (a minute late, for a clock ahead of Apple's) and its
    /// signature is deterministic (RFC 6979).
    fn token(&self, now: u64) -> String {
        const LASTS: u64 = 40 * 60;
        let iat = now.saturating_sub(60) / LASTS * LASTS;
        let mut jwt = self.jwt.lock().unwrap_or_else(PoisonError::into_inner);
        // Kept if the clock goes back a little over that time's start; far back, Apple would see a time to come.
        if jwt.1.is_empty() || iat > jwt.0 || jwt.0 > now {
            let part = |json: serde_json::Value| BASE64_URL_SAFE_NO_PAD.encode(json.to_string());
            let signed = format!(
                "{}.{}",
                part(json!({ "alg": "ES256", "kid": self.config.key_id, "typ": "JWT" })),
                part(json!({ "iat": iat, "iss": self.config.team_id }))
            );
            let signature: p256::ecdsa::Signature = self.key.sign(signed.as_bytes());
            *jwt = (iat, format!("{signed}.{}", BASE64_URL_SAFE_NO_PAD.encode(signature.to_bytes())));
        }
        jwt.1.clone()
    }
}

/// How long after a push APNs refused as too many (`429`) it goes again, each time: the last past the 20 minutes for
/// which it may refuse a token.
pub(crate) const AGAIN_AFTER: [Duration; 5] = [
    Duration::from_secs(5),
    Duration::from_secs(30),
    Duration::from_secs(2 * 60),
    Duration::from_secs(8 * 60),
    Duration::from_secs(15 * 60),
];

/// Names one push at APNs (`apns-id`, a UUID) whenever it is sent, and as its `apns-collapse-id`: should one refused have
/// come after all, the device shows it once. Random: it says nothing of the device or the Yo.
pub(crate) fn push_id() -> String {
    let id = crate::blobs::hex(&rand::random::<[u8; 16]>());
    format!("{}-{}-{}-{}-{}", &id[..8], &id[8..12], &id[12..16], &id[16..20], &id[20..])
}

struct Fcm {
    project_id: String,
    client_email: String,
    token_uri: String,
    key: EncodingKey,
    /// Async: concurrent pushes wait for one token exchange instead of each running their own.
    access: tokio::sync::Mutex<Option<Cached>>,
}

/// A push service's answer: `dead` names a dead token; logged without the token, should it name it.
fn outcome(
    service: &'static str,
    sent: Result<(u16, Vec<u8>), String>,
    token: &str,
    dead: fn(u16, &str) -> bool,
) -> Outcome {
    let (status, body) = match sent {
        Ok(answer) => answer,
        Err(error) => return Outcome::Failed(Failure::new(service, "no answer", error, "network", 0)),
    };
    if status == 200 {
        return Outcome::Sent;
    }
    let said: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
    let word = said["reason"].as_str().or(said["error"]["status"].as_str()).unwrap_or("");
    let unregistered = matches!(word, "BadDeviceToken" | "Unregistered" | "UNREGISTERED")
        || said["error"]["details"]
            .as_array()
            .is_some_and(|details| details.iter().any(|d| d["errorCode"] == "UNREGISTERED"));
    let category = reason(status, unregistered);
    let reason = format!("{status} {}", word.chars().filter(char::is_ascii_alphanumeric).take(40).collect::<String>());
    let failure = Failure::new(
        service,
        reason.trim_end(),
        format!("{service} {status} {}", told(&body, token)),
        category,
        status,
    );
    if dead(status, &String::from_utf8_lossy(&body)) {
        Outcome::TokenRejected(failure)
    } else {
        Outcome::Failed(failure)
    }
}

/// A push platform's service, as a `Failure` names it.
pub(crate) fn service_name(platform: u8) -> &'static str {
    match platform {
        PUSH_APNS | PUSH_APNS_SANDBOX => "APNs",
        PUSH_FCM => "FCM",
        PUSH_UNIFIEDPUSH => "UnifiedPush",
        _ => "other",
    }
}

/// An APNs answer that names a dead token: gone (410), malformed (`BadDeviceToken`), or one of another app's bundle
/// (`DeviceTokenNotForTopic`: it never takes this app's pushes, sent again with every Yo it would only fail again).
/// Whether a dead token's answer says the app was deleted (APNs `410` Unregistered, FCM `UNREGISTERED`,
/// UnifiedPush `404`/`410`): beside a device in use the device is dormant at once (db/dormant.rs). A malformed
/// token (APNs BadDeviceToken, FCM INVALID_ARGUMENT) or another app's (DeviceTokenNotForTopic) only goes.
pub(crate) fn app_deleted(failure: &Failure) -> bool {
    failure.category == "unregistered" && !failure.reason.contains("BadDeviceToken")
}

fn apns_dead(status: u16, body: &str) -> bool {
    status == 410 || (status == 400 && (body.contains("BadDeviceToken") || body.contains("DeviceTokenNotForTopic")))
}

fn reason(status: u16, unregistered: bool) -> &'static str {
    if unregistered {
        return "unregistered";
    }
    match status {
        410 => "unregistered",
        401 | 403 => "auth",
        429 => "throttled",
        500..=599 => "server",
        0 => "network",
        _ => "other",
    }
}

fn told(body: &[u8], token: &str) -> String {
    String::from_utf8_lossy(body).replace(token, "(token)")
}

/// Whether an IP address is publicly routable (spec 4.2, UnifiedPush SSRF guard).
pub(crate) fn is_public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => is_public_v6(v6),
    }
}

fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !(a == 0 // 0.0.0.0/8 unspecified
        || a == 10 // 10.0.0.0/8 private
        || (a == 100 && (b & 0xc0) == 64) // 100.64.0.0/10 CGNAT
        || a == 127 // 127.0.0.0/8 loopback
        || (a == 169 && b == 254) // 169.254.0.0/16 link-local
        || (a == 172 && (b & 0xf0) == 16) // 172.16.0.0/12 private
        || (a == 192 && b == 0 && (c == 0 || c == 2)) // 192.0.0.0/24 IETF, 192.0.2.0/24 documentation
        || (a == 192 && b == 168) // 192.168.0.0/16 private
        || (a == 198 && (b == 18 || b == 19)) // 198.18.0.0/15 benchmarking
        || (a == 198 && b == 51 && c == 100) // 198.51.100.0/24 documentation
        || (a == 203 && b == 0 && c == 113) // 203.0.113.0/24 documentation
        || a >= 224) // 224.0.0.0/4 multicast, 240.0.0.0/4 reserved & broadcast
}

fn is_public_v6(v6: Ipv6Addr) -> bool {
    if let Some(v4) = v6.to_ipv4_mapped() {
        return is_public_v4(v4);
    }
    let s = v6.segments();
    // NAT64 well-known prefix 64:ff9b::/96 carries an embedded IPv4 address.
    if s[0..6] == [0x0064, 0xff9b, 0, 0, 0, 0] {
        return is_public_v4(Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7])));
    }
    !(v6.is_unspecified()
        || v6.is_loopback()
        || v6.is_multicast()
        || (s[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (s[0] & 0xfe00) == 0xfc00 // fc00::/7 unique-local
        || (s[0] & 0xffc0) == 0xfec0 // fec0::/10 deprecated site-local
        || (s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32 documentation
        || (s[0] == 0x3fff && (s[1] & 0xf000) == 0) // 3fff::/20 documentation
        || s[0..4] == [0x0100, 0, 0, 0] // 100::/64 discard
        || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001) // 64:ff9b:1::/48 local NAT64
        || s[0..6] == [0; 6]) // ::/96 deprecated IPv4-compatible
}

/// Checks a UnifiedPush endpoint URL before contacting the transport: https, within length, no user info, not
/// localhost or a non-public IP literal.
fn check_unifiedpush_url(raw: &str) -> Option<reqwest::Url> {
    if raw.is_empty() || raw.len() > MAX_PUSH_TOKEN_LEN {
        return None;
    }
    let url = reqwest::Url::parse(raw).ok()?;
    if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host_str()?;
    if host.is_empty() {
        return None;
    }
    let bare = host.trim_end_matches('.');
    if bare.eq_ignore_ascii_case("localhost") || bare.to_ascii_lowercase().ends_with(".localhost") {
        return None;
    }
    let literal = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = literal.parse::<IpAddr>() {
        if !is_public_ip(ip) {
            return None;
        }
    }
    Some(url)
}

/// A UnifiedPush server's answer: 2xx taken, `404`/`410` the endpoint is gone (forget it), else failed. Only the
/// status is kept: the URL is a capability and the server a stranger.
/// A UnifiedPush token (spec 4.2): `ENDPOINT P256DH AUTH`, one space apart, the keys base64url; the endpoint as
/// `check_unifiedpush_url` takes it.
pub(crate) fn unifiedpush_token(token: &str) -> Option<(reqwest::Url, crate::webpush::Keys)> {
    let mut parts = token.split(' ');
    let (Some(url), Some(p256dh), Some(auth), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
        return None;
    };
    let auth = zeroize::Zeroizing::new(oyip::unb64(auth).ok()?);
    let keys = crate::webpush::Keys::new(&oyip::unb64(p256dh).ok()?, &auth)?;
    Some((check_unifiedpush_url(url)?, keys))
}

fn unifiedpush_outcome(sent: Result<(u16, Vec<u8>), String>) -> Outcome {
    let status = match sent {
        Ok((status, _)) => status,
        Err(error) => return Outcome::Failed(Failure::new("UnifiedPush", "no answer", error, "network", 0)),
    };
    if (200..=299).contains(&status) {
        return Outcome::Sent;
    }
    let dead = matches!(status, 404 | 410);
    let failure =
        Failure::new("UnifiedPush", status.to_string(), format!("UnifiedPush {status}"), reason(status, dead), status);
    if dead {
        Outcome::TokenRejected(failure)
    } else {
        Outcome::Failed(failure)
    }
}

impl Pusher {
    pub fn new(
        transport: Arc<dyn Transport>,
        apns: Option<&ApnsConfig>,
        fcm: Option<&FcmConfig>,
        unifiedpush: bool,
        text: PushText,
    ) -> Result<Self, String> {
        let apns = apns
            .map(|config| {
                Ok::<_, String>(Apns {
                    key: p256::ecdsa::SigningKey::from_pkcs8_pem(&config.key_pem)
                        .map_err(|e| format!("APNs key: {e}"))?,
                    config: config.clone(),
                    jwt: Mutex::default(),
                })
            })
            .transpose()?;
        let fcm = fcm
            .map(|config| {
                let account: serde_json::Value = serde_json::from_str(&config.service_account_json)
                    .map_err(|e| format!("FCM service account: {e}"))?;
                let field = |name: &str| {
                    account[name].as_str().map(str::to_owned).ok_or(format!("FCM service account: no {name}"))
                };
                Ok::<_, String>(Fcm {
                    project_id: field("project_id")?,
                    client_email: field("client_email")?,
                    token_uri: field("token_uri")?,
                    key: EncodingKey::from_rsa_pem(field("private_key")?.as_bytes())
                        .map_err(|e| format!("FCM key: {e}"))?,
                    access: tokio::sync::Mutex::new(None),
                })
            })
            .transpose()?;
        Ok(Pusher { transport, apns, fcm, unifiedpush, text })
    }

    /// One wake per call. APNs urgent: constant alert, sound and mutable-content, push type alert, priority 10;
    /// non-urgent: only `aps: {"content-available":1}`, type background, priority 5 (no alert, sound or NSE).
    /// FCM: data-only (the app's data key `"1"`, Yo's `yo`; `urgent: "true"/"false"`), Android priority HIGH or
    /// NORMAL. UnifiedPush: `{KEY:1,"urgent":true|false}` encrypted to the device (RFC 8291, `webpush.rs`), TTL
    /// 86400, Urgency high/normal.
    /// The alert, sound and category are the app's (`PushText`).
    /// Pacing (one push per device per window, backlog interval) is the caller's: `config.rs`, `push_window_*`.
    /// `id`: this push's (`push_id`), the same when it goes again.
    pub async fn wake(&self, platform: u8, token: &[u8], urgent: bool, id: &str) -> Outcome {
        let Ok(token) = std::str::from_utf8(token) else { return Outcome::TokenInvalid };
        if token.is_empty() {
            return Outcome::Skipped;
        }
        match (platform, &self.apns, &self.fcm, self.unifiedpush) {
            // An APNs device token is hex; anything else would go into the request's path (`apns`).
            (PUSH_APNS | PUSH_APNS_SANDBOX, ..) if !token.bytes().all(|b| b.is_ascii_hexdigit()) => {
                Outcome::TokenInvalid
            }
            (PUSH_APNS | PUSH_APNS_SANDBOX, Some(apns), _, _) => {
                self.apns(apns, platform == PUSH_APNS_SANDBOX, token, urgent, id).await
            }
            (PUSH_FCM, _, Some(fcm), _) => self.fcm(fcm, token, urgent).await,
            (PUSH_UNIFIEDPUSH, _, _, true) => self.unifiedpush(token, urgent).await,
            _ => Outcome::Skipped,
        }
    }

    async fn apns(&self, apns: &Apns, sandbox: bool, token: &str, urgent: bool, id: &str) -> Outcome {
        let jwt = apns.token(crate::now_ms() / 1000);
        let host = if sandbox { "api.sandbox.push.apple.com" } else { "api.push.apple.com" };
        let body = if urgent {
            let mut aps =
                json!({ "alert": { "body": self.text.alert }, "sound": self.text.sound, "mutable-content": 1 });
            if !self.text.category.is_empty() {
                aps["category"] = json!(self.text.category);
            }
            json!({ "aps": aps })
        } else {
            json!({ "aps": { "content-available": 1 } })
        };
        let request = Request {
            url: format!("https://{host}/3/device/{token}"),
            headers: vec![
                ("authorization".into(), format!("bearer {jwt}")),
                ("apns-topic".into(), apns.config.topic.clone()),
                ("apns-id".into(), id.into()),
                ("apns-collapse-id".into(), id.into()),
                ("apns-push-type".into(), if urgent { "alert" } else { "background" }.into()),
                ("apns-priority".into(), if urgent { "10" } else { "5" }.into()),
                ("content-type".into(), "application/json".into()),
            ],
            body: body.to_string().into_bytes(),
        };
        outcome("APNs", self.transport.send(request).await, token, apns_dead)
    }

    async fn fcm_access(&self, fcm: &Fcm) -> Result<String, Failure> {
        let mut access = fcm.access.lock().await;
        if let Some(c) = access.as_ref().filter(|c| c.until > Instant::now()) {
            return Ok(c.value.clone());
        }
        let now = crate::now_ms() / 1000;
        let claims = json!({
            "iss": fcm.client_email,
            "scope": "https://www.googleapis.com/auth/firebase.messaging",
            "aud": fcm.token_uri,
            "iat": now,
            "exp": now + 3600,
        });
        let assertion = jsonwebtoken::encode(&Header::new(Algorithm::RS256), &claims, &fcm.key)
            .map_err(|_| Failure::new("FCM", "OAuth", "FCM assertion", "auth", 0))?;
        let request = Request {
            url: fcm.token_uri.clone(),
            headers: vec![("content-type".into(), "application/x-www-form-urlencoded".into())],
            body: format!("grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={assertion}")
                .into_bytes(),
        };
        let (status, body) = self
            .transport
            .send(request)
            .await
            .map_err(|_| Failure::new("FCM", "OAuth", "FCM OAuth transport", "network", 0))?;
        let auth_error = || {
            Failure::new(
                "FCM",
                "OAuth",
                format!("FCM OAuth {status}"),
                match status {
                    400 | 200 => "auth",
                    _ => reason(status, false),
                },
                status,
            )
        };
        if status != 200 {
            return Err(auth_error());
        }
        let answer: serde_json::Value = serde_json::from_slice(&body).map_err(|_| auth_error())?;
        let token = answer["access_token"].as_str().ok_or_else(auth_error)?;
        let lifetime = answer["expires_in"].as_u64().unwrap_or(3600).saturating_sub(300);
        *access = Some(Cached { value: token.to_owned(), until: Instant::now() + Duration::from_secs(lifetime) });
        Ok(token.to_owned())
    }

    async fn fcm(&self, fcm: &Fcm, token: &str, urgent: bool) -> Outcome {
        let access = match self.fcm_access(fcm).await {
            Ok(access) => access,
            Err(error) => return Outcome::Failed(error),
        };
        let mut data = serde_json::Map::new();
        data.insert(self.text.data_key.clone(), json!("1"));
        data.insert("urgent".into(), json!(urgent.to_string()));
        let body = json!({ "message": { "token": token, "data": data, "android": { "priority": if urgent { "HIGH" } else { "NORMAL" } } } });
        let request = Request {
            url: format!("https://fcm.googleapis.com/v1/projects/{}/messages:send", fcm.project_id),
            headers: vec![
                ("authorization".into(), format!("Bearer {access}")),
                ("content-type".into(), "application/json".into()),
            ],
            body: body.to_string().into_bytes(),
        };
        let dead = |status: u16, body: &str| status == 404 || (status == 400 && body.contains("INVALID_ARGUMENT"));
        outcome("FCM", self.transport.send(request).await, token, dead)
    }

    async fn unifiedpush(&self, token: &str, urgent: bool) -> Outcome {
        let Some((url, keys)) = unifiedpush_token(token) else { return Outcome::TokenInvalid };
        let key = serde_json::to_string(&self.text.data_key).unwrap_or_else(|_| "\"yo\"".into());
        let wake = format!("{{{key}:1,\"urgent\":{urgent}}}");
        // The keys were checked with the token: a failure here is the hub's own, and the subscription stays.
        let Some(body) = crate::webpush::encrypt(&keys, wake.as_bytes()) else {
            return Outcome::Failed(Failure::new("UnifiedPush", "encrypt", "UnifiedPush encrypt", "other", 0));
        };
        let request = Request {
            url: url.as_str().to_owned(),
            headers: vec![
                ("TTL".into(), "86400".into()),
                ("Urgency".into(), if urgent { "high" } else { "normal" }.into()),
                ("Content-Encoding".into(), "aes128gcm".into()),
                ("Content-Type".into(), "application/octet-stream".into()),
            ],
            body,
        };
        unifiedpush_outcome(self.transport.send_untrusted(request).await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn failure_categories_are_bounded() {
        for (status, category) in [
            (410, "unregistered"),
            (401, "auth"),
            (403, "auth"),
            (429, "throttled"),
            (503, "server"),
            (0, "network"),
            (400, "other"),
        ] {
            assert_eq!(reason(status, false), category);
        }
        for body in [r#"{"reason":"BadDeviceToken"}"#, r#"{"error":{"details":[{"errorCode":"UNREGISTERED"}]}}"#] {
            let outcome = outcome("test", Ok((400, body.as_bytes().into())), "test-token", |_, _| false);
            assert!(matches!(outcome, Outcome::Failed(f) if f.category=="unregistered" && f.status==400));
        }
    }

    /// The answers that say the app was deleted (dormant at once beside a device in use), per push service.
    #[test]
    fn an_app_deleted_is_told_apart_from_a_bad_token_per_service() {
        let fcm_dead = |status: u16, body: &str| status == 404 || (status == 400 && body.contains("INVALID_ARGUMENT"));
        let deleted = |o: Outcome| matches!(o, Outcome::TokenRejected(f) if app_deleted(&f));
        let apns = |status, body: &str| outcome("APNs", Ok((status, body.as_bytes().into())), "t", apns_dead);
        assert!(deleted(apns(410, r#"{"reason":"Unregistered"}"#)));
        assert!(!deleted(apns(400, r#"{"reason":"BadDeviceToken"}"#)), "malformed: only forgotten");
        assert!(!deleted(apns(400, r#"{"reason":"DeviceTokenNotForTopic"}"#)), "another app's: only forgotten");
        let fcm = |status, body: &str| outcome("FCM", Ok((status, body.as_bytes().into())), "t", fcm_dead);
        assert!(deleted(fcm(404, r#"{"error":{"status":"NOT_FOUND","details":[{"errorCode":"UNREGISTERED"}]}}"#)));
        assert!(!deleted(fcm(400, r#"{"error":{"status":"INVALID_ARGUMENT"}}"#)), "malformed: only forgotten");
        for status in [404, 410] {
            assert!(deleted(unifiedpush_outcome(Ok((status, Vec::new())))), "UnifiedPush {status}");
        }
        assert!(!deleted(unifiedpush_outcome(Ok((500, Vec::new())))));
    }

    /// APNs: gone, malformed and another bundle's token are dead (forgotten); the others a failure that stays.
    #[test]
    fn apns_dead_tokens() {
        for (status, body, dead) in [
            (410, r#"{"reason":"Unregistered"}"#, true),
            (400, r#"{"reason":"BadDeviceToken"}"#, true),
            (400, r#"{"reason":"DeviceTokenNotForTopic"}"#, true),
            (400, r#"{"reason":"BadTopic"}"#, false),
            (403, r#"{"reason":"InvalidProviderToken"}"#, false),
            (500, r#"{"reason":"InternalServerError"}"#, false),
        ] {
            let outcome = outcome("APNs", Ok((status, body.as_bytes().into())), "test-token", apns_dead);
            assert_eq!(matches!(outcome, Outcome::TokenRejected(_)), dead, "{status} {body}");
        }
        let Outcome::TokenRejected(failure) =
            outcome("APNs", Ok((400, br#"{"reason":"DeviceTokenNotForTopic"}"#.to_vec())), "t", apns_dead)
        else {
            panic!("dead");
        };
        assert_eq!((failure.service, failure.reason.as_str()), ("APNs", "400 DeviceTokenNotForTopic"));
    }

    /// The same token for 40 minutes from every hub that has the key, though started anew; Apple's to check, never older
    /// than an hour nor of a time to come. Another key, key id or team: another.
    #[test]
    fn the_apns_token_stays_the_same_over_a_restart() {
        let config = ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEYID12345".into(),
            team_id: "TEAMID1234".into(),
            topic: "co.justyo.app".into(),
        };
        let started = |config: &ApnsConfig| {
            Pusher::new(Arc::new(Recorder::default()), Some(config), None, false, PushText::yo()).unwrap().apns.unwrap()
        };
        let at = |now: u64| started(&config).token(now);
        let start = 1_798_000_800 / 2400 * 2400 + 60;
        let first = at(start);
        assert_eq!((at(start + 1200), at(start + 2399)), (first.clone(), first.clone()), "a restart");
        assert_ne!(at(start - 1), first);
        assert_ne!(at(start + 2400), first);
        let held = started(&config);
        assert_eq!(
            (held.token(start), held.token(start + 2400)),
            (first.clone(), at(start + 2400)),
            "one that runs on"
        );
        assert_eq!(held.token(start + 2399), at(start + 2400), "the clock a second back");
        assert_eq!(held.token(start - 2400), at(start - 2400), "the clock far back");

        for (key_id, team_id) in [("KEYID67890", "TEAMID1234"), ("KEYID12345", "TEAMID5678")] {
            let other = ApnsConfig { key_id: key_id.into(), team_id: team_id.into(), ..config.clone() };
            assert_ne!(started(&other).token(start), first);
        }
        for (now, age) in [(start, 60), (start + 2399, 2459)] {
            let token = at(now);
            let claims = token.split('.').nth(1).unwrap();
            let claims: serde_json::Value =
                serde_json::from_slice(&BASE64_URL_SAFE_NO_PAD.decode(claims).unwrap()).unwrap();
            assert_eq!(claims, json!({ "iss": "TEAMID1234", "iat": now - age }));
        }
        // As another library checks it.
        let public = started(&config).key.verifying_key().to_sec1_point(false);
        let point = public.as_bytes();
        let (x, y) = (BASE64_URL_SAFE_NO_PAD.encode(&point[1..33]), BASE64_URL_SAFE_NO_PAD.encode(&point[33..]));
        let mut check = jsonwebtoken::Validation::new(Algorithm::ES256);
        (check.validate_exp, check.required_spec_claims) = (false, Default::default());
        let key = jsonwebtoken::DecodingKey::from_ec_components(&x, &y).unwrap();
        let read = jsonwebtoken::decode::<serde_json::Value>(&first, &key, &check).unwrap();
        assert_eq!(read.header.kid.as_deref(), Some("KEYID12345"));
    }

    #[tokio::test]
    async fn fcm_urgency_sets_data_and_android_priority() {
        let config = FcmConfig {
            service_account_json: json!({
                "project_id": "yo-test", "client_email": "push@example.com",
                "token_uri": "https://oauth2.googleapis.com/token",
                "private_key": include_str!("../tests/fixtures/test-fcm.pem"),
            })
            .to_string(),
        };
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, Some(&config), false, PushText::yo()).unwrap();
        for urgent in [true, false] {
            assert!(matches!(pusher.wake(PUSH_FCM, b"test-token", urgent, "id").await, Outcome::Sent));
            let sent = recorder.sent.lock().unwrap();
            let body: serde_json::Value = serde_json::from_slice(&sent.last().unwrap().body).unwrap();
            assert_eq!(body["message"]["data"]["urgent"], urgent.to_string());
            assert_eq!(body["message"]["android"]["priority"], if urgent { "HIGH" } else { "NORMAL" });
            assert!(body["message"].get("notification").is_none());
        }
    }

    #[tokio::test]
    async fn an_urgent_apns_push_carries_the_yo_category() {
        let config = ApnsConfig {
            key_pem: include_str!("../tests/fixtures/test-apns.p8").into(),
            key_id: "KEY".into(),
            team_id: "TEAM".into(),
            topic: "app.example".into(),
        };
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), Some(&config), None, false, PushText::yo()).unwrap();
        let token = "ab".repeat(32);
        for urgent in [true, false] {
            assert!(matches!(pusher.wake(PUSH_APNS, token.as_bytes(), urgent, "id").await, Outcome::Sent));
            let sent = recorder.sent.lock().unwrap();
            let body: serde_json::Value = serde_json::from_slice(&sent.last().unwrap().body).unwrap();
            // "Yo Back" on the Lock Screen even when the notification extension runs out of time.
            assert_eq!(body["aps"].get("category").and_then(|c| c.as_str()), urgent.then_some("yo"));
            // Unread (a dead or locked extension), the push says so, as Signal's.
            assert_eq!(body["aps"]["alert"]["body"].as_str(), urgent.then_some("You may have received a Yo"));
            assert_eq!(body["aps"]["mutable-content"].as_i64(), urgent.then_some(1));
        }
    }

    #[tokio::test]
    async fn a_failed_push_does_not_name_the_device_token() {
        let token = "ab".repeat(32);
        // Nothing listens on port 1: the request fails before any answer.
        let request = Request { url: format!("http://127.0.0.1:1/3/device/{token}"), headers: vec![], body: vec![] };
        let error = Https::default().send(request).await.unwrap_err();
        assert!(!error.contains(&token), "{error}");
        assert_eq!(told(format!(r#"{{"token":"{token}"}}"#).as_bytes(), &token), r#"{"token":"(token)"}"#);
    }

    /// A UnifiedPush token for `url` with the RFC 8291 example device's keys.
    fn up_token(url: &str) -> String {
        use crate::webpush::tests::{AUTH, UA_PUBLIC};
        format!("{url} {UA_PUBLIC} {AUTH}")
    }

    #[tokio::test]
    async fn unifiedpush_posts_the_wake_encrypted_to_the_device() {
        use crate::webpush::tests::{auth, UA_PRIVATE};
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, None, true, PushText::yo()).unwrap();
        let endpoint = "https://ntfy.example/up_secret123";
        for (urgent, status) in [(true, 200), (false, 201), (true, 204)] {
            *recorder.device_status.lock().unwrap() = Some(status);
            let out = pusher.wake(PUSH_UNIFIEDPUSH, up_token(endpoint).as_bytes(), urgent, "id").await;
            assert!(matches!(out, Outcome::Sent));
            let sent = recorder.sent.lock().unwrap();
            let req = sent.last().unwrap();
            assert_eq!(req.url, endpoint);
            assert_eq!(
                req.headers,
                vec![
                    ("TTL".into(), "86400".into()),
                    ("Urgency".into(), if urgent { "high" } else { "normal" }.into()),
                    ("Content-Encoding".into(), "aes128gcm".into()),
                    ("Content-Type".into(), "application/octet-stream".into()),
                ]
            );
            let wake = crate::webpush::decrypt(&oyip::unb64(UA_PRIVATE).unwrap(), &auth(), &req.body).unwrap();
            assert_eq!(wake, format!(r#"{{"yo":1,"urgent":{urgent}}}"#).into_bytes());
            assert!(!req.body.windows(4).any(|w| w == b"\"yo\""), "nothing readable on the wire");
        }
        assert_eq!(recorder.sent.lock().unwrap().len(), 3);
    }

    #[test]
    fn a_unifiedpush_token_is_endpoint_key_and_auth() {
        use crate::webpush::tests::{keys, AUTH, UA_PUBLIC};
        let (url, got) = unifiedpush_token(&up_token("https://ntfy.example/up?x=1")).unwrap();
        assert_eq!((url.as_str(), got), ("https://ntfy.example/up?x=1", keys()));
        let short = &UA_PUBLIC[..UA_PUBLIC.len() - 2];
        let mut hybrid = oyip::unb64(UA_PUBLIC).unwrap();
        hybrid[0] = 6 | (hybrid[64] & 1);
        let hybrid = oyip::b64(&hybrid);
        for bad in [
            "https://ntfy.example/up".to_owned(),
            format!("https://ntfy.example/up {UA_PUBLIC}"),
            format!("https://ntfy.example/up {short} {AUTH}"),
            format!("https://ntfy.example/up {UA_PUBLIC} {AUTH}A"),
            format!("https://ntfy.example/up {UA_PUBLIC} {AUTH} extra"),
            format!("https://ntfy.example/up  {UA_PUBLIC} {AUTH}"),
            format!("https://ntfy.example/up {UA_PUBLIC}= {AUTH}"),
            format!("https://ntfy.example/up {} {AUTH}", oyip::b64(&[4u8; 65])),
            format!("https://ntfy.example/up {hybrid} {AUTH}"),
        ] {
            assert!(unifiedpush_token(&bad).is_none(), "{bad}");
        }
    }

    #[tokio::test]
    async fn unifiedpush_refuses_a_device_key_off_the_curve() {
        use crate::webpush::tests::AUTH;
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, None, true, PushText::yo()).unwrap();
        let off = oyip::b64(&[4u8; 65]);
        let token = format!("https://ntfy.example/up {off} {AUTH}");
        assert_eq!(pusher.wake(PUSH_UNIFIEDPUSH, token.as_bytes(), true, "id").await, Outcome::TokenInvalid);
        assert!(recorder.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unifiedpush_gone_and_not_found_reject_token() {
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, None, true, PushText::yo()).unwrap();
        let endpoint = up_token("https://ntfy.example/up_gone123");
        let endpoint = endpoint.as_bytes();
        for status in [404, 410] {
            *recorder.device_status.lock().unwrap() = Some(status);
            let out = pusher.wake(PUSH_UNIFIEDPUSH, endpoint, true, "id").await;
            assert!(
                matches!(
                    &out,
                    Outcome::TokenRejected(f)
                        if f.service == "UnifiedPush" && f.category == "unregistered" && f.status == status
                ),
                "status {status}: {out:?}"
            );
        }
        for (status, category) in [(302, "other"), (401, "auth"), (429, "throttled"), (503, "server")] {
            *recorder.device_status.lock().unwrap() = Some(status);
            let out = pusher.wake(PUSH_UNIFIEDPUSH, endpoint, false, "id").await;
            assert!(
                matches!(
                    &out,
                    Outcome::Failed(f) if f.service == "UnifiedPush" && f.category == category && f.status == status
                ),
                "status {status}: {out:?}"
            );
        }
    }

    #[tokio::test]
    async fn unifiedpush_rejects_disallowed_urls_without_sending() {
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, None, true, PushText::yo()).unwrap();
        let too_long = format!("https://ntfy.example/{}", "a".repeat(MAX_PUSH_TOKEN_LEN));
        for bad in [
            "http://ntfy.example/up_secret",
            "https://user:pass@ntfy.example/up_secret",
            "https://user@ntfy.example/up_secret",
            "https://localhost/up_secret",
            "https://LOCALHOST./up_secret",
            "https://sub.localhost/up_secret",
            "https://127.0.0.1/up_secret",
            "https://10.0.0.1/up_secret",
            "https://172.16.0.1/up_secret",
            "https://192.168.1.1/up_secret",
            "https://[::1]/up_secret",
            "https://[::ffff:127.0.0.1]/up_secret",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/up_secret",
            "https://[fc00::1]/up_secret",
            "https://[fe80::1]/up_secret",
            "https://[2001:db8::1]/up_secret",
            "not a url",
            &too_long,
        ] {
            let token = up_token(bad);
            assert_eq!(
                pusher.wake(PUSH_UNIFIEDPUSH, token.as_bytes(), true, "id").await,
                Outcome::TokenInvalid,
                "{bad}"
            );
        }
        assert_eq!(pusher.wake(PUSH_UNIFIEDPUSH, &[0xff, 0xfe], true, "id").await, Outcome::TokenInvalid);
        assert!(recorder.sent.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn unifiedpush_off_skips() {
        let recorder = Arc::new(Recorder::default());
        let pusher = Pusher::new(recorder.clone(), None, None, false, PushText::yo()).unwrap();
        let token = up_token("https://ntfy.example/up_secret");
        assert_eq!(pusher.wake(PUSH_UNIFIEDPUSH, token.as_bytes(), true, "id").await, Outcome::Skipped);
        assert!(recorder.sent.lock().unwrap().is_empty());
    }

    /// The real client's resolver (no network: `localhost` resolves locally): a name with only non-public addresses
    /// is no address at all, so a client-chosen name that points inside never connects.
    #[tokio::test]
    async fn the_resolver_leaves_no_private_address() {
        use reqwest::dns::Resolve;
        let name: reqwest::dns::Name = "localhost".parse().unwrap();
        assert!(PublicDns.resolve(name).await.is_err());
    }

    #[test]
    fn public_ip_filter_rejects_non_public_ranges() {
        for blocked in [
            "0.0.0.0",
            "0.1.2.3",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.168.0.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "fec0::1",
            "ff02::1",
            "2001:db8::1",
            "3fff::1",
            "100::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:172.16.0.1",
            "::ffff:192.168.1.1",
            "::ffff:100.64.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::10.0.0.1",
            "64:ff9b:1::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(!is_public_ip(ip), "expected blocked: {blocked}");
        }
        for allowed in [
            "1.1.1.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.1",
            "100.63.255.255",
            "100.128.0.1",
            "172.15.255.255",
            "172.32.0.1",
            "192.167.255.255",
            "192.169.0.1",
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "::ffff:1.1.1.1",
        ] {
            let ip: IpAddr = allowed.parse().unwrap();
            assert!(is_public_ip(ip), "expected public: {allowed}");
        }
    }

    #[test]
    fn a_failed_unifiedpush_says_only_its_status() {
        let answer = Ok((500, br#"{"url":"https://ntfy.example/up_secret123"}"#.to_vec()));
        let Outcome::Failed(failure) = unifiedpush_outcome(answer) else { panic!("failed") };
        assert_eq!((failure.reason.as_str(), failure.detail.as_str()), ("500", "UnifiedPush 500"));
    }
}
