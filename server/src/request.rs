//! What every route shares: admission of a request, its signature (spec 4.1), its limits (spec 4.1), small parsers.

use crate::error::{self, failed, failed_bare, refuse, Refusal, Res};
use crate::{config, Hub};
use axum::extract::{ConnectInfo, FromRequest, Request, State};
use axum::http::header::{AsHeaderName, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use bytes::Bytes;
use oyip::net::request::{HEADER_DEVICE, HEADER_SIGNATURE, HEADER_TIME};
use oyip::{b64, net::api, net::limits, sha256, unb64, DeviceId, UserId};
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

pub(crate) type Hubs = State<Arc<Hub>>;
pub(crate) type Peer = ConnectInfo<SocketAddr>;

pub(crate) const MINUTE: Duration = Duration::from_secs(60);
pub(crate) const HOUR: Duration = Duration::from_secs(3600);
pub(crate) const DAY: Duration = Duration::from_secs(24 * 3600);
pub(crate) const DAY_MS: u64 = 24 * 3600 * 1000;

/// Requests with a body read and handled at once (`admit`), each up to `MAX_BODY`: beyond, `503` before reading.
pub const READING_AT_ONCE: usize = 512;

/// The time a body may take to arrive: a slower client holds a place for nothing (`408`).
const BODY_DEADLINE: Duration = Duration::from_secs(20);

// ---- middleware ----

/// An app older than `YO_MIN_APP` for its platform gets `426` on every request (spec 4.1).
/// Round trips by continent and bucket: counts only, nothing of who (spec 4.1 Round trip).
/// Every answer counted, and its class (4xx, 429, 5xx; a 5xx by why too, `error::REASONS`): counts only, nothing of
/// the request (1). A reason's first `5xx` in a minute is logged, with the method and the route as a `429` is.
/// A `429` is also logged, with what the operator needs to find the limit and nothing of who: the method, the route's
/// first two parts (`/v1/inbox/*`: never a name or id) and the refusal's scope (`device`, `bytes 12`).
/// Each answer's time (from here to the response being ready) by its kind (`answer_time`), the Cloudflare data
/// centre it came in through, and the answering node named on it (`Oy-Node`).
pub(crate) async fn counted(State(hub): Hubs, request: Request, next: Next) -> Response {
    let (method, route) = (request.method().clone(), route(request.uri().path()));
    // Inside OHTTP from the wrapped request's arrival, its unwrapping in it (`ohttp::Arrived`), and counted.
    let arrived = request.extensions().get::<crate::ohttp::Arrived>().map(|a| a.0);
    if arrived.is_some() {
        hub.count(crate::Event::Ohttp, 1);
    }
    let started = arrived.unwrap_or_else(std::time::Instant::now);
    let kind = crate::answer_time::kind(request.method(), request.uri().path(), request.uri().query());
    if let (Some(kind), Some(phone)) = (kind, request.extensions().get::<crate::answer_time::Phone>()) {
        phone.record(&hub.answer, kind);
    }
    hub.count_reported_rtt(request.headers());
    if hub.config.trust_cloudflare {
        if let Some(colo) = header(request.headers(), "cf-ray").and_then(|ray| ray.rsplit_once('-')).map(|(_, c)| c) {
            if colo.len() == 3 && colo.bytes().all(|b| b.is_ascii_uppercase()) {
                *hub.colos
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(colo.to_owned())
                    .or_default() += 1;
            }
        }
    }
    let mut response = next.run(request).await;
    // Answered ones only: a refusal (4xx, 5xx) is quick and says nothing of the work; those are counted apart.
    if let Some(kind) = kind.filter(|_| response.status().as_u16() < 400) {
        hub.answer.record(kind, started.elapsed());
    }
    if let Some(node) = hub.db.murm.as_ref().and_then(|m| axum::http::HeaderValue::from_str(m.node_id()).ok()) {
        response.headers_mut().insert(api::HEADER_NODE, node);
    }
    hub.count(crate::Event::Http, 1);
    if let Some(class) = crate::Event::http(response.status().as_u16()) {
        hub.count(class, 1);
    }
    if response.status().is_server_error() {
        let service = route.starts_with("/v1/svc");
        let reason = response.extensions().get::<error::Reason>().copied();
        let reason = reason.unwrap_or_else(|| error::Reason::named(if service { b"service" } else { b"other" }));
        if hub.count_failed(reason) {
            eprintln!("oy: {} {method} {route} {}", response.status().as_u16(), error::REASONS[reason.0]);
        }
    }
    if response.status() != StatusCode::TOO_MANY_REQUESTS {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = axum::body::to_bytes(body, 256).await.unwrap_or_default();
    let scope: String =
        String::from_utf8_lossy(&body).chars().filter(|c| c.is_ascii_alphanumeric() || *c == ' ').collect();
    eprintln!("oy: 429 {method} {route} {scope}");
    Response::from_parts(parts, axum::body::Body::from(body))
}

/// The ping's parts (`answer_time::phone_parts`) of a request through Cloudflare's tunnel (a loopback peer with
/// `CF-Connecting-IP`, the hub trusting Cloudflare), taken on its arrival, kept with it until its kind is known
/// (`counted`; inside OHTTP, unwrapped). Nothing of who; without Cloudflare's headers, nothing.
/// The region of the data centre it came in through (`CF-Ray`) goes with them: the ping per region.
pub(crate) async fn phone(State(hub): Hubs, mut request: Request, next: Next) -> Response {
    let parts = through_proxy(&hub, &request)
        .then(|| crate::answer_time::phone_parts(request.headers(), crate::now_ms()))
        .flatten()
        .map(|parts| crate::answer_time::Phone {
            region: header(request.headers(), "cf-ray").map_or(3, crate::colo::continent),
            ..parts
        });
    if let Some(parts) = parts {
        request.extensions_mut().insert(parts);
    }
    next.run(request).await
}

/// Whether a request came through Cloudflare's tunnel: the hub trusting it, a loopback peer, `CF-Connecting-IP`.
fn through_proxy(hub: &Hub, request: &Request) -> bool {
    hub.config.trust_cloudflare
        && request.headers().contains_key("cf-connecting-ip")
        && request.extensions().get::<Peer>().is_some_and(|ConnectInfo(peer)| peer.ip().is_loopback())
}

/// `Oy-Relay` on every answer to a request that came through the proxy (spec 4.1 Relay): the live node nearest the
/// data centre it came in through (`Hub::relay_for`). None on a node without `[relay]`, or without Cloudflare.
pub(crate) async fn relay(State(hub): Hubs, request: Request, next: Next) -> Response {
    let relay = through_proxy(&hub, &request).then(|| hub.relay_for(request.headers())).flatten();
    let mut response = next.run(request).await;
    // Only this one names a relay: one a route behind it set (a service's web call) is dropped.
    response.headers_mut().remove(api::HEADER_RELAY);
    if let Some(host) = relay {
        response.headers_mut().insert(api::HEADER_RELAY, host);
    }
    response
}

/// A path as a 429's log line shows it: its first two parts, the rest `*`.
fn route(path: &str) -> String {
    let mut parts = path.trim_start_matches('/').splitn(3, '/');
    let shown: Vec<&str> = parts.by_ref().take(2).collect();
    format!("/{}{}", shown.join("/"), if parts.next().is_some() { "/*" } else { "" })
}

/// An app's build older than its `[apps.NAME] min_build` for its platform: `426` on every request (spec 4.1).
pub(crate) async fn too_old(State(hub): Hubs, request: Request, next: Next) -> Response {
    let old = named_app(request.headers()).is_some_and(|(name, named, _)| {
        let apps = hub.apps();
        let app = apps.get(name.unwrap_or(config::DEFAULT_APP));
        matches!((app, config::app(named)), (Some(app), Some((platform, build)))
            if app.config.min_app.iter().any(|(p, min)| *p == platform && build < *min))
    });
    if old {
        return refused_before(&hub, request, StatusCode::UPGRADE_REQUIRED.into_response()).await;
    }
    next.run(request).await
}

/// Every route of a hub whose Murmur node stopped on its own (`Hub::halt`): it has nothing current to answer from,
/// "later", and the app goes to another hub.
pub(crate) async fn halted(State(hub): Hubs, request: Request, next: Next) -> Response {
    if hub.halted() {
        return refused_before(&hub, request, StatusCode::SERVICE_UNAVAILABLE.into_response()).await;
    }
    next.run(request).await
}

/// A middleware's refusal before the route: an upload's (`PUT` of a blob, by a ticket too) after its body, as the
/// routes' own (`Blobs::after_refusal`), else the proxy in front answers 502 in place of it.
pub(crate) async fn refused_before(hub: &Hub, request: Request, response: Response) -> Response {
    if request.method() == Method::PUT && request.uri().path().starts_with(&format!("{}/", api::BLOBS)) {
        let given = header(request.headers(), CONTENT_LENGTH).and_then(|v| v.parse().ok());
        hub.blobs.after_refusal(given, request.into_body()).await;
    }
    response
}

/// Before a body is read (spec 4.1): too large is `413` at once, beyond `Limits::reading_per_ip` or `READING_AT_ONCE` `503`,
/// too slow `408`.
pub(crate) async fn admit(State(hub): Hubs, request: Request, next: Next) -> Response {
    // A hub leaving the mesh answers from a copy that no longer follows (a device replaced meanwhile, a name taken
    // again): "later", the app goes to another hub.
    if hub.db.murm.as_ref().is_some_and(|store| store.handle.leaving()) {
        return failed_bare(StatusCode::SERVICE_UNAVAILABLE, "leaving");
    }
    let said = header(request.headers(), CONTENT_LENGTH).and_then(|v| v.parse::<usize>().ok());
    let most = body_limit(request.method(), request.uri().path());
    if said.is_some_and(|n| n > most) {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    }
    // One address's first: slow bodies from one place must not hold everyone's.
    let peer = request.extensions().get::<ConnectInfo<SocketAddr>>().map(|ConnectInfo(peer)| *peer);
    let by_ip = match peer.filter(|peer| !hub.own_service(*peer, request.headers())) {
        Some(peer) => {
            let key = match hub.ip(peer, request.headers()) {
                IpAddr::V4(v4) => v4.to_ipv6_mapped().octets(),
                IpAddr::V6(v6) => v6.octets(),
            };
            match crate::limiter::take_place(&hub.reading_by_ip, key, hub.config.limits.reading_per_ip, None) {
                Some(place) => Some(place),
                None => return failed_bare(StatusCode::SERVICE_UNAVAILABLE, "busy-address"),
            }
        }
        None => None,
    };
    let Ok(_place) = hub.reading.clone().try_acquire_owned() else {
        return failed_bare(StatusCode::SERVICE_UNAVAILABLE, "busy");
    };
    let _by_ip = by_ip;
    let (parts, body) = request.into_parts();
    let Ok(read) = tokio::time::timeout(BODY_DEADLINE, axum::body::to_bytes(body, most)).await else {
        return StatusCode::REQUEST_TIMEOUT.into_response();
    };
    let Ok(body) = read else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let request = Request::from_parts(parts, axum::body::Body::from(body));
    // Its place is held for at most this long in all.
    let handled = tokio::time::timeout(BODY_DEADLINE * 3, next.run(request)).await;
    handled.unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

/// The largest body a route takes: a delivery carries an envelope per device (spec 3.2; its own envelopes are checked
/// there), a vault write every mailbox (spec 2.6); every other `MAX_BODY`.
pub(crate) fn body_limit(method: &Method, path: &str) -> usize {
    if *method == Method::POST && path.starts_with(&format!("{}/", api::INBOX)) && path != api::INBOX_ACK {
        limits::MAX_DELIVERY_BODY
    } else if *method == Method::POST && path == api::GROUP_SEND {
        limits::MAX_GROUP_SEND_BODY
    } else if (*method == Method::PUT || *method == Method::POST) && path.starts_with(&format!("{}/", api::GROUPS)) {
        limits::MAX_GROUP_BODY
    } else if *method == Method::PUT && path == oyip::net::vault::VAULT {
        oyip::net::vault::MAX_VAULT_BODY
    } else {
        limits::MAX_BODY
    }
}

/// Only standalone SQLite handlers run entirely on a blocking worker.
pub(crate) async fn off_workers(State(hub): Hubs, request: Request, next: Next) -> Response {
    if hub.db.murm.is_some() {
        return next.run(request).await;
    }
    let runtime = tokio::runtime::Handle::current();
    let handled = hub.blocking(move |_| runtime.block_on(next.run(request))).await;
    handled.unwrap_or_else(IntoResponse::into_response)
}

// ---- signed requests (spec 4.1) ----

/// A device that signed its request, and the app its account belongs to (what it is counted, limited and answered
/// as, whatever the request names).
pub(crate) struct Signed {
    pub device_id: DeviceId,
    pub user_id: UserId,
    pub app: Arc<crate::apps::App>,
}

/// A signed request's device, and its body.
pub(crate) struct Auth(pub Signed, pub Bytes);

impl FromRequest<Arc<Hub>> for Auth {
    type Rejection = Refusal;

    async fn from_request(request: Request, hub: &Arc<Hub>) -> Res<Self> {
        let (parts, body) = request.into_parts();
        // The vault write's own size; every other signed route `MAX_BODY`, as before it.
        let vault = parts.method == Method::PUT && parts.uri.path() == oyip::net::vault::VAULT;
        let most = if vault { oyip::net::vault::MAX_VAULT_BODY } else { limits::MAX_BODY };
        let body = axum::body::to_bytes(body, most).await.map_err(|_| refuse(StatusCode::PAYLOAD_TOO_LARGE))?;
        let device = hub.signed(&parts.method, &parts.uri, &parts.headers, &body).await?;
        Ok(Auth(device, body))
    }
}

/// The time and signature of a signed request: both there, and the time within the window of `now`.
pub(crate) fn signature_of(headers: &HeaderMap, now: u64) -> Option<(u64, [u8; 64])> {
    let time: u64 = header(headers, HEADER_TIME)?.parse().ok()?;
    let signature = b64_array(header(headers, HEADER_SIGNATURE)?)?;
    (now.abs_diff(time) <= limits::MAX_SKEW_MS).then_some((time, signature))
}

/// `401`; for a time outside the window with the hub's time (spec 4.1), so the device corrects its clock by it.
fn out_of_window(headers: &HeaderMap, now: u64) -> Refusal {
    match header(headers, HEADER_TIME).and_then(|t| t.parse::<u64>().ok()) {
        Some(time) if now.abs_diff(time) > limits::MAX_SKEW_MS => {
            Refusal(StatusCode::UNAUTHORIZED, oyip::net::request::clock_body(now))
        }
        _ => refuse(StatusCode::UNAUTHORIZED),
    }
}

impl Hub {
    pub(crate) fn count_reported_rtt(&self, headers: &HeaderMap) {
        if self.config.trust_cloudflare {
            if let (Some([digit @ b'0'..=b'4']), Some(ray)) =
                (headers.get(api::HEADER_RTT).map(|v| v.as_bytes()), header(headers, "cf-ray"))
            {
                self.count_rtt(crate::colo::continent(ray), *digit - b'0');
            }
        }
    }

    /// The device a request is signed by. A device not known here is asked after at the leader, and that is waited for
    /// without a thread or a place, however many ask so at once.
    pub(crate) async fn signed(&self, method: &Method, uri: &Uri, headers: &HeaderMap, body: &[u8]) -> Res<Signed> {
        self.known(self.signed_here(method, uri, headers, &sha256(body))?).await
    }

    /// `signed_here` on a blocking place, and then the leader, as `signed`.
    pub(crate) async fn signed_by_hash(
        self: &Arc<Self>,
        method: Method,
        uri: Uri,
        headers: HeaderMap,
        body_hash: [u8; 32],
    ) -> Res<Signed> {
        self.known(self.blocking(move |hub| hub.signed_here(&method, &uri, &headers, &body_hash)).await??).await
    }

    /// What was read for a device this hub's copy has, or the answer to one it does not (`signed_here`).
    pub(crate) async fn known<T>(&self, read: Result<T, DeviceId>) -> Res<T> {
        match read {
            Ok(read) => Ok(read),
            Err(device) => Err(self.unknown_here(&device).await),
        }
    }

    /// The answer to a device this hub's copy does not have. A follower may not have heard of it yet (registered a moment
    /// ago through another hub, the follower behind after an election): the leader decides, "later" if it knows the
    /// device. Asked on the leader too: one cut off from the others may have been replaced meanwhile, and its question
    /// then fails ("later") instead of saying the device is unknown.
    async fn unknown_here(&self, device: &DeviceId) -> Refusal {
        let Some(store) = &self.db.murm else { return refuse(StatusCode::UNAUTHORIZED) };
        match store.known_device_at_leader(device).await {
            Ok(true) => failed(StatusCode::SERVICE_UNAVAILABLE, "behind"),
            Ok(false) => refuse(StatusCode::UNAUTHORIZED),
            Err(error) => error.into(),
        }
    }

    /// The device a request is signed by, as this hub's copy says; `Err` within: one it does not have, for `known`.
    pub(crate) fn signed_here(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body_hash: &[u8; 32],
    ) -> Res<Result<Signed, DeviceId>> {
        let unauthorized = || refuse(StatusCode::UNAUTHORIZED);
        let device_id: DeviceId = header(headers, HEADER_DEVICE).and_then(b64_array).ok_or_else(unauthorized)?;
        let now = crate::now_ms();
        // The hub password (spec 2.6): inside OHTTP only, where nobody between sees it, for an app with the vault.
        let password = match header(headers, oyip::net::vault::HEADER_PASSWORD) {
            Some(text) if !headers.contains_key(HEADER_SIGNATURE) => {
                let inside = headers.contains_key(crate::ohttp::INSIDE_HEADER);
                Some(
                    b64_array::<{ oyip::net::vault::PASSWORD_LEN }>(text)
                        .filter(|_| inside)
                        .ok_or_else(unauthorized)?,
                )
            }
            _ => None,
        };
        let (time, signature) = match password {
            Some(_) => (now, [0; 64]),
            None => signature_of(headers, now).ok_or_else(|| out_of_window(headers, now))?,
        };
        let Some(device) = self.db.device(&device_id)? else {
            // A replaced device learns that it was replaced.
            if self.db.is_gone(&device_id)? {
                // Removed as dormant (db/dormant.rs): it says so, for the app to say "link again".
                return Err(match self.db.gone_reason(&device_id)? {
                    Some(reason) => crate::error::Refusal(StatusCode::GONE, reason.into_bytes()),
                    None => refuse(StatusCode::GONE),
                });
            }
            if self.db.murm.as_ref().is_some_and(|store| store.replication_lagging()) {
                return Err(failed(StatusCode::SERVICE_UNAVAILABLE, "behind"));
            }
            return Ok(Err(device_id));
        };
        let path = uri.path_and_query().map(|p| p.as_str()).unwrap_or("/");
        match password {
            Some(password) => {
                // Its hash as stored, compared in constant time; none stored, or another, is `401`.
                use subtle::ConstantTimeEq;
                let stored = self.db.password(&device_id)?.ok_or_else(unauthorized)?;
                if !bool::from(sha256(&password).ct_eq(&stored)) {
                    return Err(unauthorized());
                }
            }
            None => {
                oyip::net::request::verify_hash(&device.auth_key, method.as_str(), path, time, body_hash, &signature)
                    .map_err(|_| unauthorized())?;
                // A replay is refused before it is counted: whoever repeats a device's request must not spend its
                // budget.
                if !self.first_time(&device_id, &signature, time, now) {
                    return Err(unauthorized());
                }
            }
        }
        // Its account's app; a request naming another is refused (an app's client never speaks for another).
        if named_app(headers).and_then(|(name, _, _)| name).is_some_and(|name| name != device.account_app) {
            return Err(bad());
        }
        let app = self.app(&device.account_app)?;
        // A password signs in only where the app has the vault on.
        if password.is_some() && !app.config.vault {
            return Err(unauthorized());
        }
        // Too old by its account's app's minimum: `too_old` saw only the app the header names (`yo` for none).
        if let Some((platform, build)) = named_app(headers).and_then(|(_, named, _)| config::app(named)) {
            if app.config.min_app.iter().any(|(p, min)| *p == platform && build < *min) {
                return Err(refuse(StatusCode::UPGRADE_REQUIRED));
            }
        }
        // Counted only once the signature holds: a stranger who knows a device id must not spend its requests.
        let per = app.config.limits.signed_per_device_minute;
        let signed = Signed { device_id, user_id: device.user_id, app };
        self.limit_signed(&signed, "signed", &device_id, per, MINUTE).map_err(|_| error::limited("device", None))?;
        // Last seen is kept to the hour (spec 1) and written once a day; the build it names, when it changes; and,
        // as often, when it last came inside OHTTP (the admin's share on OHTTP, #8).
        let app = named_app(headers).map(|(_, named, version)| (named, version));
        let new_app = app.is_some_and(|(a, v)| device.app.as_deref() != Some(a) || device.version.as_deref() != v);
        let inside = headers.contains_key(crate::ohttp::INSIDE_HEADER);
        let ohttp_due = inside && device.ohttp_at.is_none_or(|at| now.saturating_sub(at) >= DAY_MS);
        if new_app || ohttp_due || now.saturating_sub(device.last_seen_at) >= DAY_MS {
            self.db.touch(&device_id, now, app, inside)?;
        }
        Ok(Ok(signed))
    }

    /// Each signature once (the replay cache, per signer: a device, a backup's id), while its time is in the window.
    pub(crate) fn first_time(&self, signer: &[u8; 16], signature: &[u8; 64], time: u64, now: u64) -> bool {
        let expires = time + limits::MAX_SKEW_MS + 1;
        self.replay.first_time(*signer, *signature, now, expires)
    }

    // ---- limits (spec 4.1) ----

    fn limit(&self, key: String, per: u32, window: Duration) -> bool {
        self.limiter.allow(key, per, window)
    }

    /// `limit` for what takes `cost` tokens at once.
    fn limit_n(&self, key: String, cost: u32, per: u32, window: Duration) -> bool {
        per == u32::MAX || self.limiter.allow_n(key, cost.into(), per.into(), window)
    }

    /// A signed request's limit by `kind` and an id of `signed`'s; none for the operator's bot accounts.
    pub(crate) fn limit_signed(&self, signed: &Signed, kind: &str, id: &[u8], per: u32, window: Duration) -> Res<()> {
        if self.bot(&signed.user_id).is_some() || per == u32::MAX {
            return Ok(());
        }
        let key = format!("{kind}:{}", b64(id));
        match self.limit(key, per, window) {
            true => Ok(()),
            false => Err(refuse(StatusCode::TOO_MANY_REQUESTS)),
        }
    }

    /// A limit per address and app (`app` none: the server's own, before a request's app is known), except for the
    /// server's own services (YoGPT: one address, many users). One app's traffic never spends another's.
    fn limit_ip(
        &self,
        app: Option<&str>,
        kind: &str,
        peer: SocketAddr,
        headers: &HeaderMap,
        per: u32,
        window: Duration,
    ) -> bool {
        self.limit_ip_n(app, kind, peer, headers, (1, per), window)
    }

    /// `limit_ip` for what counts `cost` times, all or nothing; never more than the bucket holds, or it would pass never.
    fn limit_ip_n(
        &self,
        app: Option<&str>,
        kind: &str,
        peer: SocketAddr,
        headers: &HeaderMap,
        (cost, per): (u32, u32),
        window: Duration,
    ) -> bool {
        let key = format!("{}:{kind}:ip:{}", app.unwrap_or(""), self.ip(peer, headers));
        self.own_service(peer, headers) || self.limit_n(key, cost.min(per).max(1), per, window)
    }

    /// An unsigned request, of every route, by address and the app it names: `429` `ip`. The app, for what follows.
    pub(crate) fn limit_anonymous(&self, peer: SocketAddr, headers: &HeaderMap) -> Res<Arc<crate::apps::App>> {
        self.limit_anonymous_n(peer, headers, 1)
    }

    /// `limit_anonymous` for one that does what `cost` would (a message to so many accounts).
    pub(crate) fn limit_anonymous_n(
        &self,
        peer: SocketAddr,
        headers: &HeaderMap,
        cost: u32,
    ) -> Res<Arc<crate::apps::App>> {
        let app = self.request_app(headers)?;
        let per = app.config.limits.anonymous_per_ip_minute;
        match self.limit_ip_n(Some(app.name()), "anonymous", peer, headers, (cost, per), MINUTE) {
            true => Ok(app),
            false => Err(error::limited("ip", None)),
        }
    }

    /// A wrapped request by address, before it is unwrapped (spec 4.1): `429` `ip`. Its app is inside: the server's.
    pub(crate) fn limit_ohttp(&self, peer: SocketAddr, headers: &HeaderMap) -> Res<()> {
        match self.limit_ip(None, "ohttp", peer, headers, self.config.limits.ohttp_per_ip_minute, MINUTE) {
            true => Ok(()),
            false => Err(error::limited("ip", None)),
        }
    }

    pub(crate) fn limit_account_creation(
        &self,
        app: &crate::apps::App,
        peer: SocketAddr,
        headers: &HeaderMap,
    ) -> Res<()> {
        let per = app.config.limits.accounts_per_ip_per_day;
        if !self.limit_ip(Some(app.name()), "account", peer, headers, per, DAY) {
            self.refused_registration(app, "ip-limit");
            return Err(refuse(StatusCode::TOO_MANY_REQUESTS));
        }
        // Mesh-wide too (`account_ip_day`): an address's new accounts at every node today, by its bucket.
        if self.own_service(peer, headers) {
            return Ok(());
        }
        let (ip, now) = (self.ip(peer, headers), crate::now_ms());
        if self.db.accounts_from(app.name(), &ip, now)? >= u64::from(per) {
            self.refused_registration(app, "ip-limit");
            return Err(refuse(StatusCode::TOO_MANY_REQUESTS));
        }
        self.db.count_account_from(app.name(), &ip, now);
        Ok(())
    }

    /// A registration a limit refused (`reason`): noted at this node for the operator (`Db::note_refused`, 7 days) and
    /// said in the log, both without the client's address.
    pub(crate) fn refused_registration(&self, app: &crate::apps::App, reason: &str) {
        if let Err(error) = self.db.note_refused(app.name(), reason, crate::now_ms()) {
            eprintln!("oy: refused registration not noted: {error}");
        }
        eprintln!("oy: registration refused ({reason}) for app {}", app.name());
    }

    /// An expensive request by address and the app it names (a registration, a failed backup fetch): `429`.
    pub(crate) fn limit_expensive(&self, peer: SocketAddr, headers: &HeaderMap) -> Res<Arc<crate::apps::App>> {
        let app = self.request_app(headers)?;
        match self.limit_ip(Some(app.name()), "expensive", peer, headers, app.config.limits.expensive_per_ip_hour, HOUR)
        {
            true => Ok(app),
            false => Err(refuse(StatusCode::TOO_MANY_REQUESTS)),
        }
    }

    /// Behind Cloudflare every request carries `CF-Connecting-IP`: one from 127.0.0.1 without it is the server itself.
    pub(crate) fn own_service(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        self.config.trust_cloudflare && peer.ip().is_loopback() && !headers.contains_key("cf-connecting-ip")
    }

    /// A test robot's request (`robot_ranges`, by the client's address): its help is answered `204` and dropped.
    pub(crate) fn robot(&self, peer: SocketAddr, headers: &HeaderMap) -> bool {
        crate::config::in_ranges(&self.config.robot_ranges, self.client_ip(peer, headers))
    }

    /// The client's address; `CF-Connecting-IP` only if trusted: else anyone forges it.
    fn client_ip(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        let ip = match header(headers, "cf-connecting-ip").and_then(|v| v.parse().ok()) {
            Some(ip) if self.config.trust_cloudflare => ip,
            _ => peer.ip(),
        };
        ip.to_canonical()
    }

    /// The client's address as limits count it, IPv6 by /64.
    pub(crate) fn ip(&self, peer: SocketAddr, headers: &HeaderMap) -> IpAddr {
        match self.client_ip(peer, headers) {
            IpAddr::V6(v6) => {
                let s = v6.segments();
                IpAddr::V6(std::net::Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
            }
            v4 => v4,
        }
    }

    /// `507` while the database's disk is below `db_min_free_bytes`, asked once a second (an error counts as room).
    pub(crate) fn db_room(&self) -> Res<()> {
        let floor = self.config.limits.db_min_free_bytes;
        if floor == 0 || self.config.db_path == ":memory:" {
            return Ok(());
        }
        let now = crate::now_ms();
        if now.saturating_sub(self.disk_asked.load(Ordering::Relaxed)) >= 1000 {
            self.disk_asked.store(now, Ordering::Relaxed);
            let path = std::path::Path::new(&self.config.db_path);
            let dir = path.parent().filter(|dir| !dir.as_os_str().is_empty()).unwrap_or(std::path::Path::new("."));
            let full = rustix::fs::statvfs(dir).is_ok_and(|stat| stat.f_bavail.saturating_mul(stat.f_frsize) < floor);
            self.disk_full.store(full, Ordering::Relaxed);
        }
        match self.disk_full.load(Ordering::Relaxed) {
            true => Err(failed(StatusCode::INSUFFICIENT_STORAGE, "disk-full")),
            false => Ok(()),
        }
    }
}

// ---- parsing and answering ----

pub(crate) fn bad() -> Refusal {
    refuse(StatusCode::BAD_REQUEST)
}

pub(crate) fn header(headers: &HeaderMap, name: impl AsHeaderName) -> Option<&str> {
    headers.get(name).and_then(|v| v.to_str().ok())
}

/// Base64url of exactly `N` bytes.
pub(crate) fn b64_array<const N: usize>(text: &str) -> Option<[u8; N]> {
    unb64(text).ok()?.try_into().ok()
}

/// An id in a path: base64url of exactly `N` bytes, or the route does not exist.
pub(crate) fn path_id<const N: usize>(text: &str) -> Res<[u8; N]> {
    b64_array(text).ok_or_else(|| refuse(StatusCode::NOT_FOUND))
}

pub(crate) fn query<T: std::str::FromStr>(uri: &Uri, name: &str) -> Option<T> {
    uri.query()?.split('&').find_map(|kv| kv.strip_prefix(name)?.strip_prefix('='))?.parse().ok()
}

/// What a request's `Yo-App` names (spec 4.1), if it is one: the app's name (none: `yo`, from before apps), its
/// `PLATFORM/BUILD`, and its version, if it names one.
pub(crate) fn named_app(headers: &HeaderMap) -> Option<(Option<&str>, &str, Option<&str>)> {
    header(headers, api::HEADER_APP).and_then(config::app_header)
}

/// A body of `len` bytes that streams.
pub(crate) fn octets(len: u64, body: axum::body::Body) -> Response {
    let answer = Response::builder().header(CONTENT_TYPE, "application/octet-stream").header(CONTENT_LENGTH, len);
    answer.body(body).unwrap_or_default()
}

/// An answer whose body holds `guard` until it has been sent or cut off: what it bounds is not free before.
pub(crate) fn held<G: Send + 'static>(body: Vec<u8>, guard: G) -> Response {
    use futures_util::StreamExt;
    let len = body.len() as u64;
    let chunk = futures_util::stream::iter([Ok::<_, std::convert::Infallible>(Bytes::from(body))]);
    let guarded = chunk.map(move |chunk| {
        let _held = &guard;
        chunk
    });
    octets(len, axum::body::Body::from_stream(guarded))
}

#[cfg(test)]
mod log_tests {
    #[test]
    fn a_429s_route_hides_names_and_ids() {
        assert_eq!(super::route("/v1/inbox/abc123"), "/v1/inbox/*");
        assert_eq!(super::route("/v1/username/max"), "/v1/username/*");
        assert_eq!(super::route("/v1/send"), "/v1/send");
        assert_eq!(super::route("/"), "/");
    }
}
