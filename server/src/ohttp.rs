//! Oblivious HTTP (spec 4.1, RFC 9458 with Binary HTTP, RFC 9292): a request wrapped to the hub's OHTTP key is
//! unwrapped, served by the same routes as if sent directly, and its answer wrapped back. Both padded to a bucket
//! (`limits::OHTTP_BUCKETS`), so the TLS proxy sees only IP, time and size. Media goes outside, by tickets any hub of
//! the mesh takes (`Gateway::issue`).

use crate::Hub;
use axum::body::{to_bytes, Body};
use axum::extract::ConnectInfo;
use axum::http::header::{CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use bytes::Bytes;
use ohttp::hpke::{Aead, Kdf, Kem};
use ohttp::{KeyConfig, Server, SymmetricSuite};
use oyip::net::{api, limits};
use std::collections::HashMap;
use std::io::Cursor;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, PoisonError};
use tower::ServiceExt;

/// The X25519 suite (spec 4.1): DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, AES-128-GCM. Accepted until the cutoff;
/// ML-KEM-1024 keys (`oyip::net::ohttp`) beside it, the key id selecting.
const SUITE: SymmetricSuite = SymmetricSuite::new(Kdf::HkdfSha256, Aead::Aes128Gcm);
/// Where `enc` lies in a request wrapped to an X25519 key: after key id (1), KEM, KDF and AEAD ids (2 each).
const ENC: std::ops::Range<usize> = 7..39;
/// The most `enc`s remembered, and tickets redeemed here (`Gateway::redeemed`), at once: beyond, `503` / refused.
const MOST_SEEN: usize = 1 << 20;
const MOST_TICKETS: usize = 100_000;
/// A ticket's key: HKDF-SHA256 of an OHTTP key's material with this info. Every hub of a mesh holds the same OHTTP keys
/// (the apps pin them), so every hub opens every hub's tickets, without shared state.
const TICKET_INFO: &[u8] = b"oy/ticket/v1";
/// The first byte of a ticket: its format.
const TICKET_VERSION: u8 = 1;
/// The longest ticket taken (base64url): a sealed inner request of a client's few headers is far below.
const MOST_TICKET_LEN: usize = 4096;
/// The sizes a ticket's sealed request is padded to (with its 2-byte length): tickets of one class are alike, so their
/// length tells the TLS proxy nothing of the request. A request of the protocol's headers fits the first, and its
/// ticket the smallest OHTTP answer.
const TICKET_PADS: [usize; 3] = [480, 992, 2016];
/// Inner headers never taken from the client: the hub sets them, or they belong to the outer request.
const DROPPED: [&str; 9] = [
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "cf-connecting-ip",
    "cf-ray",
    "date",
    "te",
    "yo-peer-token",
];

/// A key's config (`application/ohttp-keys` item) from its key id and 32 bytes of key material.
pub fn key_config(id: u8, ikm: &[u8; 32]) -> Result<Vec<u8>, String> {
    let config = KeyConfig::derive(id, Kem::X25519Sha256, vec![SUITE], ikm).map_err(|e| format!("ohttp: {e}"))?;
    config.encode().map_err(|e| format!("ohttp: {e}"))
}

/// An ML-KEM-1024 key's config from its key id and 32 bytes of key material (`oy service-keys`, spec 4.1).
pub fn pq_key_config(id: u8, ikm: &[u8; 32]) -> Vec<u8> {
    oyip::net::ohttp::PrivateKey::derive(id, ikm).config()
}

/// A blob transfer one ticket allows: the inner request it stands for, until `until` (ms).
struct Ticket {
    method: Method,
    uri: String,
    headers: HeaderMap,
    length: Option<u64>,
    until: u64,
}

/// A ticket as it is sealed into the token (`Gateway::issue`): the same, in plain types.
#[derive(serde::Serialize, serde::Deserialize)]
struct SealedTicket {
    method: String,
    uri: String,
    headers: Vec<(String, Vec<u8>)>,
    length: Option<u64>,
    until: u64,
}

/// A key the hub opens requests with: X25519 (the `ohttp` crate's) or ML-KEM-1024 (`oyip::net::ohttp`).
enum Key {
    X25519(Box<Server>),
    MlKem(Box<oyip::net::ohttp::PrivateKey>),
}

/// What wraps the answer to one request, by the key it came under.
enum Wrap {
    X25519(ohttp::ServerResponse),
    MlKem(oyip::net::ohttp::ResponseKey),
}

impl Wrap {
    fn encapsulate(self, answer: &[u8]) -> Option<Vec<u8>> {
        match self {
            Wrap::X25519(wrap) => wrap.encapsulate(answer).ok(),
            Wrap::MlKem(wrap) => wrap.encapsulate(answer).ok(),
        }
    }

    /// What wrapping adds to its answer.
    fn overhead(&self) -> usize {
        match self {
            Wrap::X25519(_) => limits::OHTTP_RESPONSE_OVERHEAD,
            Wrap::MlKem(_) => limits::OHTTP_PQ_RESPONSE_OVERHEAD,
        }
    }
}

pub struct Gateway {
    servers: Vec<(u8, Key)>,
    /// The key configs served at `/.well-known/yo-ohttp`: ML-KEM-1024 first, then X25519, each current first.
    configs: Vec<u8>,
    /// The SHA-256 of each `enc` accepted, until its `Date` window is over (spec 4.1: replay).
    seen: Mutex<HashMap<[u8; 32], u64>>,
    /// The tickets' keys (`TICKET_INFO`), by the OHTTP key id they come from: the first issues, every one opens.
    ticket_keys: Vec<(u8, [u8; 32])>,
    /// Tickets redeemed here, by their nonce, until they expire: each works once on this hub.
    redeemed: Mutex<HashMap<[u8; 12], u64>>,
}

impl Gateway {
    /// From the X25519 keys and the ML-KEM-1024 keys (key id and 32 bytes of key material each); key ids must
    /// differ across both. None without any key.
    pub fn new(x25519: &[(u8, [u8; 32])], mlkem: &[(u8, [u8; 32])]) -> Result<Option<Gateway>, String> {
        if x25519.is_empty() && mlkem.is_empty() {
            return Ok(None);
        }
        let mut servers = Vec::new();
        let mut list = Vec::new();
        let ticket_keys = mlkem
            .iter()
            .chain(x25519)
            .map(|(id, ikm)| {
                let mut key = [0u8; 32];
                oyip::seal::storage::hkdf(ikm, TICKET_INFO, &mut key);
                (*id, key)
            })
            .collect();
        for (id, ikm) in mlkem {
            let key = oyip::net::ohttp::PrivateKey::derive(*id, ikm);
            list.push(key.config());
            servers.push((*id, Key::MlKem(Box::new(key))));
        }
        for (id, ikm) in x25519 {
            let config =
                KeyConfig::derive(*id, Kem::X25519Sha256, vec![SUITE], ikm).map_err(|e| format!("ohttp: {e}"))?;
            list.push(config.encode().map_err(|e| format!("ohttp: {e}"))?);
            servers.push((*id, Key::X25519(Box::new(Server::new(config).map_err(|e| format!("ohttp: {e}"))?))));
        }
        let mut ids: Vec<u8> = servers.iter().map(|(id, _)| *id).collect();
        ids.sort_unstable();
        ids.dedup();
        if ids.len() != servers.len() {
            return Err("ohttp: two keys with one key id".into());
        }
        let configs = oyip::net::ohttp::encode_list(&list);
        Ok(Some(Gateway { servers, configs, seen: Mutex::default(), ticket_keys, redeemed: Mutex::default() }))
    }

    /// A wrapped request opened by the key its key id names: the Binary HTTP message, what wraps the answer and the
    /// SHA-256 of its `enc` (replay). `Err(422)` for a key id this hub does not hold, `Err(400)` for one that fails.
    fn decapsulate(&self, body: &[u8]) -> Result<(Vec<u8>, Wrap, [u8; 32]), StatusCode> {
        let Some((_, key)) = self.servers.iter().find(|(id, _)| Some(id) == body.first()) else {
            return Err(StatusCode::UNPROCESSABLE_ENTITY);
        };
        match key {
            Key::X25519(server) => {
                let enc = body.get(ENC).ok_or(StatusCode::BAD_REQUEST)?;
                let (plain, wrap) = server.decapsulate(body).map_err(|_| StatusCode::BAD_REQUEST)?;
                Ok((plain, Wrap::X25519(wrap), oyip::sha256(enc)))
            }
            Key::MlKem(key) => {
                let enc = oyip::net::ohttp::PrivateKey::enc(body).ok_or(StatusCode::BAD_REQUEST)?;
                let (plain, wrap) = key.decapsulate(body).map_err(|_| StatusCode::BAD_REQUEST)?;
                Ok((plain, Wrap::MlKem(wrap), oyip::sha256(enc)))
            }
        }
    }

    pub fn configs(&self) -> &[u8] {
        &self.configs
    }

    /// Remembers `enc` until `until`: false if it was seen within its window (a replay) or too many are.
    fn first_time(&self, enc: [u8; 32], now: u64, until: u64) -> Result<bool, StatusCode> {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        if seen.len() >= MOST_SEEN {
            seen.retain(|_, until| *until > now);
            if seen.len() >= MOST_SEEN {
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
        }
        if seen.get(&enc).is_some_and(|was| *was > now) {
            return Ok(false);
        }
        seen.insert(enc, until);
        Ok(true)
    }

    /// A ticket (spec 4.1): the inner request sealed under the current ticket key, so that any hub of the mesh takes
    /// its transfer, whichever the TLS proxy sends it to. `version ‖ key id ‖ nonce ‖ ChaCha20-Poly1305`, base64url.
    fn issue(&self, ticket: Ticket) -> Result<String, StatusCode> {
        let (id, key) = self.ticket_keys.first().ok_or(StatusCode::NOT_FOUND)?;
        // The protocol's own headers only (`yo-…`: the device's signature, the body's hash, the app): what the routes
        // read; a client's others (a user agent) are not the transfer's.
        let headers = ticket.headers.iter().filter(|(n, _)| n.as_str().starts_with("yo-"));
        let sealed = SealedTicket {
            method: ticket.method.as_str().to_owned(),
            uri: ticket.uri,
            headers: headers.map(|(n, v)| (n.as_str().to_owned(), v.as_bytes().to_vec())).collect(),
            length: ticket.length,
            until: ticket.until,
        };
        let plain = postcard::to_allocvec(&sealed).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let pad = TICKET_PADS.into_iter().find(|pad| plain.len() + 2 <= *pad).ok_or(StatusCode::BAD_REQUEST)?;
        let mut padded = (plain.len() as u16).to_be_bytes().to_vec();
        padded.extend_from_slice(&plain);
        padded.resize(pad, 0);
        let mut nonce = [0u8; 12];
        getrandom::fill(&mut nonce).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let head = [TICKET_VERSION, *id];
        let token = [&head[..], &oyip::seal::aead::seal(key, &ticket_aad(head), &padded, nonce)].concat();
        Ok(oyip::b64(&token))
    }

    /// Opens a ticket, if it is one of the mesh's, open and for this direction, and not redeemed here before.
    fn redeem(&self, ticket: &str, method: &Method, now: u64) -> Option<Ticket> {
        if ticket.len() > MOST_TICKET_LEN {
            return None;
        }
        let token = oyip::unb64(ticket).ok()?;
        let [version, id, sealed @ ..] = token.as_slice() else { return None };
        let (_, key) = self.ticket_keys.iter().find(|(k, _)| k == id).filter(|_| *version == TICKET_VERSION)?;
        let nonce: [u8; 12] = sealed.get(..12)?.try_into().ok()?;
        let padded = oyip::seal::aead::open(key, &ticket_aad([*version, *id]), sealed)?;
        let (length, rest) = padded.split_first_chunk::<2>()?;
        let sealed: SealedTicket = postcard::from_bytes(rest.get(..u16::from_be_bytes(*length) as usize)?).ok()?;
        if sealed.until <= now || sealed.method != method.as_str() {
            return None;
        }
        let mut headers = HeaderMap::new();
        for (name, value) in sealed.headers {
            headers.append(HeaderName::from_bytes(name.as_bytes()).ok()?, HeaderValue::from_bytes(&value).ok()?);
        }
        // Once on this hub (another hub's own checks: the signed request's, the blob's claim). Full (until the minute's
        // sweep, `forget_expired`): refused, never a scan per request.
        let mut redeemed = self.redeemed.lock().unwrap_or_else(PoisonError::into_inner);
        if redeemed.contains_key(&nonce) || redeemed.len() >= MOST_TICKETS {
            return None;
        }
        redeemed.insert(nonce, sealed.until);
        Some(Ticket { method: method.clone(), uri: sealed.uri, headers, length: sealed.length, until: sealed.until })
    }

    /// Drops what is over: run every minute.
    pub fn forget_expired(&self, now: u64) {
        self.seen.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, until| *until > now);
        self.redeemed.lock().unwrap_or_else(PoisonError::into_inner).retain(|_, until| *until > now);
    }
}

/// A ticket's associated data: `TICKET_INFO` and its head (version, key id), so neither can be changed.
fn ticket_aad(head: [u8; 2]) -> Vec<u8> {
    [TICKET_INFO, &head].concat()
}

/// The inner routes OHTTP serves (spec 4.1): OyIP's and the apps' help (support, reports of users, crash and error
/// reports), not admin, discovery, tickets or OHTTP itself. A route that stays outside OHTTP goes into the spec's
/// closed list first (4.1, "Outside OHTTP").
pub fn served_inside(path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let help = [api::HELP_MESSAGES, api::HELP_READ, api::HELP_REPORT, api::HELP_CRASH, api::HELP_ERROR];
    path.starts_with("/v1/")
        && !path.starts_with("/v1/admin")
        && !path.starts_with("/v1/peer/")
        && (!path.starts_with("/v1/help/") || help.contains(&path))
        && path != api::OHTTP
        && !path.starts_with(&format!("{}/", api::TICKETS))
}

/// Marks a request served from inside OHTTP or by a ticket: never `426` by `refuse_direct`.
#[derive(Clone, Copy)]
struct Inside;

/// When the wrapped request arrived, before unwrapping: a request served inside is timed from it (`request::counted`).
#[derive(Clone, Copy)]
pub(crate) struct Arrived(pub(crate) std::time::Instant);

/// What is served direct (spec 4.1, "Outside OHTTP"): all but OyIP's `/v1/` routes, admin, support, and
/// services' web calls (`/v1/svc/NAME/hook/…`, spec 4.5): another server makes those, never an app, and has no OHTTP.
fn stays_direct(path: &str) -> bool {
    let hook = path
        .strip_prefix("/v1/svc/")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(name, rest)| !name.is_empty() && (rest == "hook" || rest.starts_with("hook/")));
    !path.starts_with("/v1/") || path.starts_with("/v1/admin") || path.starts_with("/v1/help/") || hook
}

/// A direct OyIP request is answered `426`, as an app below the minimum: an app without OHTTP learns it must update
/// (spec 4.1, "Outside OHTTP").
pub(crate) async fn refuse_direct(
    axum::extract::State(hub): crate::request::Hubs,
    request: Request<Body>,
    next: axum::middleware::Next,
) -> Response {
    if !stays_direct(request.uri().path()) && request.extensions().get::<Inside>().is_none() {
        return crate::request::refused_before(&hub, request, outer(StatusCode::UPGRADE_REQUIRED)).await;
    }
    // Direct help arrives here; what comes inside was counted at `/v1/ohttp`, a web call to a service is at its route.
    if request.uri().path().starts_with("/v1/help/") && request.extensions().get::<Inside>().is_none() {
        if let Some(ConnectInfo(peer)) = request.extensions().get::<ConnectInfo<SocketAddr>>() {
            if let Err(refusal) = hub.limit_request(*peer, request.headers()) {
                return refusal.into_response();
            }
        }
    }
    next.run(request).await
}

#[cfg(test)]
impl Hub {
    /// The routes as a request inside OHTTP reaches them: for tests of the routes themselves.
    pub(crate) fn inside(self: &Arc<Self>) -> Router {
        self.router().layer(axum::Extension(Inside))
    }
}

/// The header that tells a route its request came inside OHTTP or by a ticket (`Hub::authenticate` records it per
/// device, for the admin's share on OHTTP): set from `Inside` only, never taken from the wire.
pub(crate) const INSIDE_HEADER: &str = "x-yo-inside";

/// Sets `INSIDE_HEADER` on a request served inside, and removes one a direct request sent.
pub(crate) async fn mark_inside(mut request: Request<Body>, next: axum::middleware::Next) -> Response {
    let inside = request.extensions().get::<Inside>().is_some();
    let headers = request.headers_mut();
    headers.remove(INSIDE_HEADER);
    if inside {
        headers.insert(INSIDE_HEADER, HeaderValue::from_static("1"));
    }
    next.run(request).await
}

fn outer(status: StatusCode) -> Response {
    let mut response = status.into_response();
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// `POST /v1/ohttp`: limited per address and by size before it is unwrapped; once unwrapped, every answer goes back
/// wrapped in a `200`.
pub(crate) async fn post(
    hub: Arc<Hub>,
    inner: Router,
    peer: SocketAddr,
    headers: HeaderMap,
    body: Bytes,
    phone: Option<crate::answer_time::Phone>,
) -> Response {
    let arrived = Arrived(std::time::Instant::now());
    if let Err(refusal) = hub.limit_request(peer, &headers) {
        return refusal.into_response();
    }
    let Some(gateway) = hub.ohttp.as_ref() else { return outer(StatusCode::NOT_FOUND) };
    if headers.get(CONTENT_TYPE).is_none_or(|t| t.as_bytes() != api::OHTTP_REQUEST_TYPE.as_bytes()) {
        return outer(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    if body.len() > limits::MAX_OHTTP_REQUEST || body.len() <= ENC.end {
        return outer(StatusCode::BAD_REQUEST);
    }
    // An unknown key id: `422`, which a client may try with its other pinned key (nothing was processed).
    let (plain, wrap, enc) = match gateway.decapsulate(&body) {
        Ok(opened) => opened,
        Err(status) => return outer(status),
    };
    let now = hub.clock_ms();
    let answer = match unwrapped(&hub, gateway, inner, peer, &headers, enc, &plain, now, (phone, arrived)).await {
        Ok(None) => return outer(StatusCode::NOT_FOUND),
        Ok(Some(answer)) => answer,
        Err(status) => (status, Vec::new(), Vec::new()),
    };
    let Some(encoded) = encode_answer(answer, wrap.overhead()) else {
        return outer(StatusCode::INTERNAL_SERVER_ERROR);
    };
    match wrap.encapsulate(&encoded) {
        Some(wrapped) => {
            let mut response = (StatusCode::OK, wrapped).into_response();
            let h = response.headers_mut();
            h.insert(CONTENT_TYPE, HeaderValue::from_static(api::OHTTP_RESPONSE_TYPE));
            h.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        None => outer(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

/// An inner answer: status, headers, body.
type Answer = (StatusCode, Vec<(String, Vec<u8>)>, Vec<u8>);

/// The answer as Binary HTTP, zero padded so that wrapped (`overhead`) it fills a bucket; too large for any: `None`.
fn encode_answer((status, headers, body): Answer, overhead: usize) -> Option<Vec<u8>> {
    let encode = |status: u16, headers: &[(String, Vec<u8>)], body: &[u8]| {
        let mut message = bhttp::Message::response(bhttp::StatusCode::try_from(status).ok()?);
        for (name, value) in headers {
            message.put_header(name.as_bytes(), value.clone());
        }
        message.write_content(body);
        let mut out = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut out).ok()?;
        Some(out)
    };
    let mut out = encode(status.as_u16(), &headers, &body)?;
    let padded = match limits::ohttp_padded(out.len(), overhead) {
        Some(padded) => padded,
        None => {
            out = encode(StatusCode::INSUFFICIENT_STORAGE.as_u16(), &[], &[])?;
            limits::ohttp_padded(out.len(), overhead)?
        }
    };
    out.resize(padded, 0);
    Some(out)
}

/// Parses, checks and serves an unwrapped request.
#[allow(clippy::too_many_arguments)]
async fn unwrapped(
    hub: &Hub,
    gateway: &Gateway,
    inner: Router,
    peer: SocketAddr,
    outer_headers: &HeaderMap,
    enc: [u8; 32],
    plain: &[u8],
    now: u64,
    (phone, arrived): (Option<crate::answer_time::Phone>, Arrived),
) -> Result<Option<Answer>, StatusCode> {
    let mut cursor = Cursor::new(plain);
    let message = bhttp::Message::read_bhttp(&mut cursor).map_err(|_| StatusCode::BAD_REQUEST)?;
    // Only zeros after the message (RFC 9292 padding).
    if plain[cursor.position() as usize..].iter().any(|b| *b != 0) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let control = message.control();
    let method = control.method().and_then(|m| Method::from_bytes(m).ok()).ok_or(StatusCode::BAD_REQUEST)?;
    let path = control.path().and_then(|p| std::str::from_utf8(p).ok()).ok_or(StatusCode::BAD_REQUEST)?;
    if path.starts_with("/v1/peer/") {
        return Err(StatusCode::NOT_FOUND);
    }
    // Replay (spec 4.1): its `Date` within 5 minutes, its `enc` once in that window. Outside it one of the clocks is
    // off (the phone's, or this hub's): "later" with the hub's time (as a signed request's `401` tells it), not `400`,
    // which a client takes as refused for good and drops a Yo by (Oy#2). Nothing was processed.
    let date = message.header().get(b"date").and_then(|d| std::str::from_utf8(d).ok());
    let date = date.and_then(|d| httpdate::parse_http_date(d).ok()).ok_or(StatusCode::BAD_REQUEST)?;
    let date_ms = date.duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    if date_ms.abs_diff(now) > limits::OHTTP_SKEW_MS {
        let no_store = vec![("cache-control".into(), b"no-store".to_vec())];
        return Ok(Some((StatusCode::SERVICE_UNAVAILABLE, no_store, oyip::net::request::clock_body(now))));
    }
    if !gateway.first_time(enc, now, date_ms + limits::OHTTP_SKEW_MS + 1)? {
        return Err(StatusCode::BAD_REQUEST);
    }
    if !served_inside(path) {
        return Err(StatusCode::NOT_FOUND);
    }
    let mut headers = HeaderMap::new();
    for field in message.header().iter() {
        let name = HeaderName::from_bytes(field.name()).map_err(|_| StatusCode::BAD_REQUEST)?;
        if DROPPED.contains(&name.as_str()) {
            continue;
        }
        headers.append(name, HeaderValue::from_bytes(field.value()).map_err(|_| StatusCode::BAD_REQUEST)?);
    }
    // The client's address as the outer request had it, so per-address limits count as before.
    if let Some(ip) = outer_headers.get("cf-connecting-ip") {
        headers.insert("cf-connecting-ip", ip.clone());
    }
    // The proxy's data centre for Yo-Rtt (spec 4.1).
    if let Some(ray) = outer_headers.get("cf-ray") {
        headers.insert("cf-ray", ray.clone());
    }
    // The app's `Yo-App` (spec 4.1): the apps' transports name it on the outer request; inside, unless the wrapped
    // request names its own, it is the same, so `426` and a device's app and version are as direct (#4's gate).
    if !headers.contains_key(api::HEADER_APP) {
        if let Some(app) = outer_headers.get(api::HEADER_APP) {
            headers.insert(api::HEADER_APP, app.clone());
        }
    }
    // A ticket for a blob transfer outside OHTTP (spec 4.1): one blob, one direction, once, 5 minutes.
    if headers.remove(api::HEADER_TICKET).is_some() {
        let blob = path.starts_with(&format!("{}/", api::BLOBS));
        let length = match method {
            Method::PUT => {
                let length = headers.remove(api::HEADER_BLOB_LENGTH);
                let length = length.and_then(|l| l.to_str().ok()?.parse::<u64>().ok());
                Some(length.filter(|l| *l <= limits::MAX_BLOB_LEN as u64).ok_or(StatusCode::BAD_REQUEST)?)
            }
            Method::GET => None,
            _ => return Err(StatusCode::BAD_REQUEST),
        };
        if !blob {
            return Err(StatusCode::BAD_REQUEST);
        }
        // A blob gone is said here, inside, where the answer is the hub's: the direct transfer's status is not (a
        // client takes only its success, spec 4.1).
        if method == Method::GET {
            let id = path.rsplit('/').next().and_then(|id| crate::request::path_id(id).ok());
            let app = hub.request_app(&headers).map_err(|refusal| refusal.0)?;
            let fetchable = match id {
                Some(id) => crate::blobs::fetchable(hub, &app, &id)
                    .await
                    .map_err(|error| crate::error::Refusal::from(error).0)?,
                None => false,
            };
            if !fetchable {
                return Ok(Some((StatusCode::NOT_FOUND, vec![("cache-control".into(), b"no-store".to_vec())], vec![])));
            }
        }
        hub.count_reported_rtt(&headers);
        headers.remove(api::HEADER_RTT);
        headers.remove("cf-ray");
        // The transfer's own address counts there (`transfer`): not sealed into the ticket.
        headers.remove("cf-connecting-ip");
        let ticket = Ticket { method, uri: path.to_owned(), headers, length, until: now + limits::TICKET_MS };
        let id = gateway.issue(ticket)?;
        return Ok(Some((StatusCode::OK, vec![("cache-control".into(), b"no-store".to_vec())], id.into_bytes())));
    }
    let content = message.content().to_vec();
    headers.insert(CONTENT_LENGTH, HeaderValue::from(content.len()));
    let mut request =
        Request::builder().method(method).uri(path).body(Body::from(content)).map_err(|_| StatusCode::BAD_REQUEST)?;
    *request.headers_mut() = headers;
    request.extensions_mut().insert(ConnectInfo(peer));
    request.extensions_mut().insert(Inside);
    request.extensions_mut().insert(arrived);
    // The outer request's ping parts (`request::phone`), recorded by the inner one's kind.
    if let Some(phone) = phone {
        request.extensions_mut().insert(phone);
    }
    let response = inner.oneshot(request).await.map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let status = response.status();
    let headers = response
        .headers()
        .iter()
        .filter(|(name, _)| !matches!(name.as_str(), "content-length" | "transfer-encoding" | "connection"))
        .map(|(name, value)| (name.as_str().to_owned(), value.as_bytes().to_vec()))
        .collect();
    let body = to_bytes(response.into_body(), limits::MAX_OHTTP_RESPONSE)
        .await
        .map_err(|_| StatusCode::INSUFFICIENT_STORAGE)?;
    Ok(Some((status, headers, body.to_vec())))
}

/// `PUT` or `GET /v1/blobs/t/{ticket}`: the transfer a ticket allows, direct and streamed; never cached.
/// A ticket's transfer refused before the request inside: its body read first (`Blobs::after_refusal`), else the proxy
/// in front answers 502 in place of the answer. Any hub of the mesh opens a ticket (`Gateway::redeem`).
async fn refused(hub: &Hub, given: Option<u64>, request: Request<Body>, status: StatusCode) -> Response {
    hub.blobs.after_refusal(given, request.into_body()).await;
    outer(status)
}

pub(crate) async fn transfer(hub: Arc<Hub>, inner: Router, ticket: String, request: Request<Body>) -> Response {
    let given = request.headers().get(CONTENT_LENGTH).and_then(|l| l.to_str().ok()?.parse::<u64>().ok());
    let Some(gateway) = hub.ohttp.as_ref() else { return refused(&hub, given, request, StatusCode::NOT_FOUND).await };
    let Some(open) = gateway.redeem(&ticket, request.method(), hub.clock_ms()) else {
        return refused(&hub, given, request, StatusCode::NOT_FOUND).await;
    };
    if open.length.is_some_and(|length| given != Some(length)) {
        return refused(&hub, given, request, StatusCode::BAD_REQUEST).await;
    }
    // A request of its own: only the connection's address carried over, not the outer route's path parameters.
    let (parts, body) = request.into_parts();
    let Ok(mut request) = Request::builder().method(parts.method).uri(&open.uri).body(body) else {
        return outer(StatusCode::BAD_REQUEST);
    };
    if let Some(peer) = parts.extensions.get::<ConnectInfo<SocketAddr>>() {
        request.extensions_mut().insert(*peer);
    }
    request.extensions_mut().insert(Inside);
    let length = parts.headers.get(CONTENT_LENGTH).cloned();
    let ip = parts.headers.get("cf-connecting-ip").cloned();
    let mut headers = open.headers;
    headers.remove("cf-connecting-ip");
    if let Some(ip) = ip {
        headers.insert("cf-connecting-ip", ip);
    }
    if let Some(length) = length {
        headers.insert(CONTENT_LENGTH, length);
    }
    *request.headers_mut() = headers;
    let mut response = match inner.oneshot(request).await {
        Ok(response) => response,
        Err(never) => match never {},
    };
    response.headers_mut().insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::answer_time::decode;
    use crate::config::{Config, TEST_OHTTP_KEY, TEST_OHTTP_KEY_ID, TEST_OHTTP_PQ_KEY, TEST_OHTTP_PQ_KEY_ID};
    use crate::TestWait;

    fn hub(config: Config) -> Arc<Hub> {
        Hub::new(config, Arc::new(crate::push::Recorder::default())).unwrap()
    }

    /// A wrapped request as a client makes it: Binary HTTP with `date`, padded, sealed to the test key.
    fn wrap(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        date: std::time::SystemTime,
    ) -> (Vec<u8>, ohttp::ClientResponse) {
        let mut message = bhttp::Message::request(method.into(), b"https".to_vec(), Vec::new(), path.into());
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        message.put_header("date", httpdate::fmt_http_date(date));
        let mut plain = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut plain).unwrap();
        plain.resize(limits::ohttp_padded(plain.len(), limits::OHTTP_REQUEST_OVERHEAD).unwrap(), 0);
        let config = key_config(TEST_OHTTP_KEY_ID, &TEST_OHTTP_KEY).unwrap();
        let (wrapped, opener) =
            ohttp::ClientRequest::from_encoded_config(&config).unwrap().encapsulate(&plain).unwrap();
        assert!(limits::OHTTP_BUCKETS.contains(&wrapped.len()));
        (wrapped, opener)
    }

    async fn post(hub: &Arc<Hub>, body: Vec<u8>, ip: [u8; 4]) -> Response {
        post_with_header(hub, body, ip, None).await
    }

    async fn post_with_header(hub: &Arc<Hub>, body: Vec<u8>, ip: [u8; 4], header: Option<(&str, &str)>) -> Response {
        let mut request = Request::post(api::OHTTP).header(CONTENT_TYPE, api::OHTTP_REQUEST_TYPE);
        if let Some((name, value)) = header {
            request = request.header(name, value);
        }
        let mut request = request.body(Body::from(body)).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 1))));
        hub.router().oneshot(request).await.unwrap()
    }

    /// The inner status and body of a wrapped answer, which must fill a bucket.
    async fn open(response: Response, opener: ohttp::ClientResponse) -> (u16, Vec<u8>) {
        assert_eq!(response.status(), StatusCode::OK);
        let wrapped = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(limits::OHTTP_BUCKETS.contains(&wrapped.len()), "{}", wrapped.len());
        let plain = opener.decapsulate(&wrapped).unwrap();
        let message = bhttp::Message::read_bhttp(&mut Cursor::new(&plain[..])).unwrap();
        (message.control().status().unwrap().code(), message.content().to_vec())
    }

    /// The ping (`answer_time::Phone`): from the outer request's Cloudflare headers, recorded by the inner request's
    /// kind; for a send, fetch or lookup only, through the tunnel only, and nothing without the headers.
    #[tokio::test]
    async fn a_ping_from_the_outer_requests_headers_by_the_inner_requests_kind() {
        let pings = |hub: &Arc<Hub>| -> Vec<(&'static str, String)> {
            hub.answer.take().into_iter().filter(|(kind, _)| kind.starts_with("ping")).collect()
        };
        let send = |hub: Arc<Hub>, path: &'static str, cloudflare: bool, ip: [u8; 4]| async move {
            let now = crate::now_ms() - 30;
            let (sec, msec) = ((now / 1000).to_string(), (now % 1000).to_string());
            let (wrapped, _) = wrap("GET", path, &[], std::time::SystemTime::now());
            let mut request = Request::post(api::OHTTP).header(CONTENT_TYPE, api::OHTTP_REQUEST_TYPE);
            if cloudflare {
                request = request
                    .header("cf-connecting-ip", "192.0.2.7")
                    .header("cf-ray", "8f1e2d3c4b5a6978-NRT")
                    .header("oy-client-tcp-rtt", "40")
                    .header("oy-client-quic-rtt", "0")
                    .header("oy-edge-ts-sec", sec.as_str())
                    .header("oy-edge-ts-msec", msec.as_str());
            }
            let mut request = request.body(Body::from(wrapped)).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 1))));
            hub.router().oneshot(request).await.unwrap();
            hub
        };
        let trusted = Config { trust_cloudflare: true, ..Config::for_tests() };
        let hub = send(hub(trusted.clone()), "/v1/username/Somebody", true, [127, 0, 0, 1]).await;
        let got = pings(&hub);
        // And by the region of the data centre it came in through (`CF-Ray`'s, Asia).
        assert_eq!(
            got.iter().map(|(k, _)| *k).collect::<Vec<_>>(),
            ["ping", "ping-client", "ping-edge", "ping-as", "ping-edge-as"]
        );
        assert_eq!((&got[3].1, &got[4].1), (&got[0].1, &got[2].1), "the same times, by region");
        let ms = |text: &str| decode(text)[0].0 as u64;
        let (whole, client, edge) = (ms(&got[0].1), ms(&got[1].1), ms(&got[2].1));
        assert_eq!(client, 40);
        assert!((60..200).contains(&edge) && whole == client + edge, "{got:?}");
        // Not a send, fetch or lookup; not through the tunnel; not trusted; no headers: nothing.
        assert!(pings(&send(hub.clone(), "/v1/devices", true, [127, 0, 0, 1]).await).is_empty());
        assert!(pings(&send(hub.clone(), "/v1/username/Somebody", true, [192, 0, 2, 1]).await).is_empty());
        assert!(pings(&send(hub.clone(), "/v1/username/Somebody", false, [127, 0, 0, 1]).await).is_empty());
        let untrusted = send(self::hub(Config::for_tests()), "/v1/username/Somebody", true, [127, 0, 0, 1]).await;
        assert!(pings(&untrusted).is_empty());
    }

    /// A request inside OHTTP is counted (`ohttp`) and timed from its arrival; a refused one is not timed.
    #[tokio::test]
    async fn wrapped_requests_counted_and_only_answered_ones_timed() {
        let hub = hub(Config::for_tests());
        let (wrapped, _) = wrap("GET", "/v1/username/Somebody", &[], std::time::SystemTime::now());
        post(&hub, wrapped, [192, 0, 2, 1]).await;
        let (wrapped, _) = wrap("POST", "/v1/lookup", &[], std::time::SystemTime::now());
        post(&hub, wrapped, [192, 0, 2, 1]).await; // unsigned: refused, not timed
        let lookups: u64 = hub
            .answer
            .take()
            .into_iter()
            .filter(|(kind, _)| *kind == "lookup")
            .flat_map(|(_, h)| decode(&h))
            .map(|(_, n)| n)
            .sum();
        assert_eq!(lookups, 1);
        let ohttp = crate::Event::Ohttp as usize;
        assert_eq!(hub.events[ohttp].load(std::sync::atomic::Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn a_wrapped_request_is_served_by_the_same_route_and_answered_padded() {
        let hub = hub(Config::for_tests());
        let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[], std::time::SystemTime::now());
        let (status, _) = open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await;
        let mut same = Request::get("/v1/username/Somebody").body(Body::empty()).unwrap();
        same.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        assert_eq!(status, hub.inside().oneshot(same).await.unwrap().status().as_u16());
        // The keys, for tools.
        let keys = hub.router().oneshot(Request::get(api::OHTTP_KEYS_PATH).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(keys.headers()[CONTENT_TYPE], api::OHTTP_KEYS_TYPE);
        let keys = to_bytes(keys.into_body(), usize::MAX).await.unwrap();
        // ML-KEM-1024 first, then X25519: the client core prefers the first it pins.
        let configs = oyip::net::ohttp::decode_list(&keys).unwrap();
        assert_eq!(configs.len(), 2);
        assert_eq!(oyip::net::ohttp::Config::decode(&configs[0]).unwrap().id(), TEST_OHTTP_PQ_KEY_ID);
        assert_eq!(configs[1], key_config(TEST_OHTTP_KEY_ID, &TEST_OHTTP_KEY).unwrap());
    }

    /// `wrap` to the test hub's ML-KEM-1024 key, as a new client sends it.
    fn wrap_pq(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        date: std::time::SystemTime,
    ) -> (Vec<u8>, oyip::net::ohttp::ClientResponse) {
        let mut message = bhttp::Message::request(method.into(), b"https".to_vec(), Vec::new(), path.into());
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        message.put_header("date", httpdate::fmt_http_date(date));
        let mut plain = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut plain).unwrap();
        plain.resize(limits::ohttp_pq_request_padded(plain.len()).unwrap(), 0);
        let config = pq_key_config(TEST_OHTTP_PQ_KEY_ID, &TEST_OHTTP_PQ_KEY);
        let (wrapped, opener) = oyip::net::ohttp::Config::decode(&config).unwrap().encapsulate(&plain).unwrap();
        assert!(limits::OHTTP_PQ_REQUEST_BUCKETS.contains(&wrapped.len()), "{}", wrapped.len());
        (wrapped, opener)
    }

    async fn open_pq(response: Response, opener: &oyip::net::ohttp::ClientResponse) -> (u16, Vec<u8>) {
        assert_eq!(response.status(), StatusCode::OK);
        let wrapped = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        assert!(limits::OHTTP_BUCKETS.contains(&wrapped.len()), "{}", wrapped.len());
        let plain = opener.decapsulate(&wrapped).unwrap();
        let message = bhttp::Message::read_bhttp(&mut Cursor::new(&plain[..])).unwrap();
        (message.control().status().unwrap().code(), message.content().to_vec())
    }

    /// One hub, both kinds of key on the one endpoint (issue #20): an old app's X25519 request and a new app's
    /// ML-KEM-1024 one are served alike; the smallest ML-KEM request is 3 KiB, its answer still 1 KiB.
    #[tokio::test]
    async fn x25519_and_mlkem_requests_are_served_alike_by_key_id() {
        let hub = hub(Config::for_tests());
        let now = std::time::SystemTime::now();
        let (old, old_opener) = wrap("GET", "/v1/username/Somebody", &[], now);
        let (new, new_opener) = wrap_pq("GET", "/v1/username/Somebody", &[], now);
        assert_eq!((old.len(), new.len()), (1024, 3 * 1024));
        let old = open(post(&hub, old, [192, 0, 2, 1]).await, old_opener).await;
        let answer = post(&hub, new.clone(), [192, 0, 2, 1]).await;
        let length = answer.headers().get(CONTENT_LENGTH).map(|l| l.to_str().unwrap().to_owned());
        assert_eq!(length.as_deref(), Some("1024"), "the smallest answer bucket");
        assert_eq!(open_pq(answer, &new_opener).await, old);
        // The same ML-KEM request again: a replay, refused inside.
        assert_eq!(open_pq(post(&hub, new.clone(), [192, 0, 2, 1]).await, &new_opener).await.0, 400);
        // A key id this hub does not hold (an old hub, for a new app's key): 422, nothing processed.
        let mut unknown = new;
        unknown[0] = 9;
        assert_eq!(post(&hub, unknown, [192, 0, 2, 1]).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
        // A request to the ML-KEM key id cut short, or naming another suite: 400 outside.
        let (short, _) = wrap_pq("GET", "/v1/username/Somebody", &[], now);
        assert_eq!(post(&hub, short[..1000].to_vec(), [192, 0, 2, 1]).await.status(), StatusCode::BAD_REQUEST);
        let (mut other, _) = wrap_pq("GET", "/v1/username/Somebody", &[], now);
        other[6] = 1;
        assert_eq!(post(&hub, other, [192, 0, 2, 1]).await.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_hub_with_only_an_mlkem_key_refuses_x25519_by_key_id() {
        let hub = hub(Config { ohttp_keys: Vec::new(), ..Config::for_tests() });
        let now = std::time::SystemTime::now();
        let (old, _) = wrap("GET", "/v1/username/Somebody", &[], now);
        assert_eq!(post(&hub, old, [192, 0, 2, 1]).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
        let (new, opener) = wrap_pq("GET", "/v1/username/Somebody", &[], now);
        assert_ne!(open_pq(post(&hub, new, [192, 0, 2, 1]).await, &opener).await.0, 400);
        // Two keys with one key id do not start.
        let both = Config { ohttp_pq_keys: vec![(1, [1; 32])], ..Config::for_tests() };
        assert!(Gateway::new(&both.ohttp_keys, &both.ohttp_pq_keys).is_err());
    }

    /// A device's requests inside OHTTP are recorded (`ohttp_at`, the admin's share, #8); a direct request that sends
    /// the marker itself is not taken for one.
    #[tokio::test]
    async fn a_devices_request_inside_is_recorded_and_the_marker_is_never_taken_from_the_wire() {
        let hub = hub(Config::for_tests());
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let device = crate::db::NewDevice {
            device_id: [1; 16],
            device_key: [1; 32],
            auth_key: pair.public_key.public_key_bytes().try_into().unwrap(),
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db.register("yo", b"ANN", "ANN", &[1; 16], &[1; 32], &device, &prekeys, 10, None, 0).wait().unwrap();
        let signed = || {
            let time = crate::now_ms();
            let message = oyip::net::request::to_be_signed("GET", api::DEVICES, time, b"");
            let signature = pair.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
            [
                (oyip::net::request::HEADER_DEVICE, oyip::b64(&[1; 16])),
                (oyip::net::request::HEADER_TIME, time.to_string()),
                (oyip::net::request::HEADER_SIGNATURE, oyip::b64(&signature)),
            ]
        };
        let ohttp_at = || hub.db.device(&[1; 16]).unwrap().unwrap().ohttp_at;
        let mut direct = Request::get(api::DEVICES).header(INSIDE_HEADER, "1");
        for (name, value) in signed() {
            direct = direct.header(name, value);
        }
        let mut direct = direct.body(Body::empty()).unwrap();
        direct.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        assert_eq!(hub.router().oneshot(direct).await.unwrap().status(), StatusCode::UPGRADE_REQUIRED);
        assert_eq!(ohttp_at(), None, "direct, whatever it says");
        let headers = signed();
        let headers: Vec<_> = headers.iter().map(|(n, v)| (*n, v.as_str())).collect();
        let (wrapped, opener) = wrap("GET", api::DEVICES, &headers, std::time::SystemTime::now());
        let (status, _) = open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await;
        assert_eq!(status, 200);
        assert!(ohttp_at().is_some(), "inside: recorded at once, though seen just now");
    }

    /// The device list tells an account's own device whether a backup is there (`HEADER_BACKUP`), also inside OHTTP.
    #[tokio::test]
    async fn the_device_list_says_whether_the_account_has_a_backup() {
        let hub = hub(Config::for_tests());
        let pair = libsignal_protocol::KeyPair::generate(&mut rand::rng());
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        for (id, name) in [(1, "ANN"), (2, "BEN")] {
            let device = crate::db::NewDevice {
                device_id: [id; 16],
                device_key: [id; 32],
                auth_key: pair.public_key.public_key_bytes().try_into().unwrap(),
                registration_id: 1,
                push_platform: 0,
                push_token: Vec::new(),
                app: None,
                version: None,
            };
            hub.db
                .register("yo", name.as_bytes(), name, &[id; 16], &[id; 32], &device, &prekeys, 10, None, 0)
                .wait()
                .unwrap();
        }
        let said = async || {
            let time = crate::now_ms();
            let message = oyip::net::request::to_be_signed("GET", api::DEVICES, time, b"");
            let signature = pair.private_key.calculate_signature(&message, &mut rand::rng()).unwrap();
            let (device, time) = (oyip::b64(&[1; 16]), time.to_string());
            let signature = oyip::b64(&signature);
            let headers = [
                (oyip::net::request::HEADER_DEVICE, device.as_str()),
                (oyip::net::request::HEADER_TIME, time.as_str()),
                (oyip::net::request::HEADER_SIGNATURE, signature.as_str()),
            ];
            let (wrapped, opener) = wrap("GET", api::DEVICES, &headers, std::time::SystemTime::now());
            let answer = post(&hub, wrapped, [192, 0, 2, 1]).await;
            assert_eq!(answer.status(), StatusCode::OK);
            let plain = opener.decapsulate(&to_bytes(answer.into_body(), usize::MAX).await.unwrap()).unwrap();
            let message = bhttp::Message::read_bhttp(&mut Cursor::new(&plain[..])).unwrap();
            let value = message.header().get(api::HEADER_BACKUP.to_ascii_lowercase().as_bytes()).unwrap();
            String::from_utf8(value.to_vec()).unwrap()
        };
        let auth = crate::db::BackupAuth::default();
        assert_eq!(said().await, "0");
        hub.db.put_backup(&[2; 16], None, b"ben", &auth, 0).wait().unwrap();
        assert_eq!(said().await, "0", "another account's");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        hub.db.put_backup(&[1; 16], None, b"ann", &auth, 0).wait().unwrap();
        assert_eq!(said().await, "1");
        // Nobody else learns it: without a signature there is no answer to read it from.
        let (wrapped, opener) = wrap("GET", api::DEVICES, &[], std::time::SystemTime::now());
        let answer = post(&hub, wrapped, [192, 0, 2, 1]).await;
        let plain = opener.decapsulate(&to_bytes(answer.into_body(), usize::MAX).await.unwrap()).unwrap();
        let message = bhttp::Message::read_bhttp(&mut Cursor::new(&plain[..])).unwrap();
        assert_eq!(message.control().status().unwrap().code(), 401);
        assert!(message.header().get(b"yo-backup").is_none());
    }

    #[tokio::test]
    async fn replays_old_dates_and_routes_not_served_inside_are_refused_inside() {
        let hub = hub(Config::for_tests());
        let now = std::time::SystemTime::now();
        let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[], now);
        assert_ne!(open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await.0, 400);
        // A date outside the window, either way: "later" with the hub's time (a clock off, Oy#2), not for good.
        let six_minutes = std::time::Duration::from_secs(6 * 60);
        for (off, date) in [("behind", now - six_minutes), ("ahead", now + six_minutes)] {
            let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[], date);
            let (status, body) = open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await;
            let told = oyip::net::request::clock_of(&body).unwrap();
            assert_eq!(status, 503, "{off}");
            assert!(told.abs_diff(crate::now_ms()) < 5_000, "{off}: the hub's time, {told}");
        }
        for (method, path) in [
            ("GET", "/v1/admin/users"),
            ("GET", "/v1/peer/sync"),
            ("POST", "/v1/help/other"),
            ("GET", "/v1/help/messages/extra"),
            ("GET", "/.well-known/yo-hub-key"),
            ("POST", api::OHTTP),
            ("GET", "/v1/blobs/t/x"),
        ] {
            let (wrapped, opener) = wrap(method, path, &[], now);
            assert_eq!(open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await.0, 404, "{method} {path}");
        }
    }

    /// The services' catalog for the apps (spec 4.5): the API host's list and logos, inside OHTTP only, to anyone, counted
    /// at its address as every unsigned request. A logo that would take more than the 64 KiB answer is none.
    #[tokio::test]
    async fn the_services_catalog_is_answered_inside_ohttp_only() {
        let checkout = tempfile::tempdir().unwrap();
        let png = |len: usize| [&b"\x89PNG\r\n\x1a\n"[..], &vec![7; len - 8]].concat();
        for (name, logo) in [("ping", png(60 * 1024)), ("big", png(60 * 1024 + 1))] {
            let folder = checkout.path().join("yo").join(name);
            std::fs::create_dir_all(&folder).unwrap();
            let definition = format!("names = [\"{}\"]\nabout = \"a\"\ntriggers = [\"yo\"]\n", name.to_uppercase());
            std::fs::write(folder.join(format!("{name}.toml")), definition).unwrap();
            std::fs::write(folder.join("logo.png"), logo).unwrap();
        }
        let mut config = Config::for_tests();
        config.yo_mut().limits.requests_per_ip_minute = 6;
        let hub = hub(config);
        let ask = async |path: &str| {
            let (wrapped, opener) = wrap_pq("GET", path, &[], std::time::SystemTime::now());
            open_pq(post(&hub, wrapped, [192, 0, 2, 1]).await, &opener).await
        };
        assert_eq!(ask("/v1/services").await, (200, b"[]".to_vec()), "a hub without services");
        assert!(hub.services.set(crate::services::Services::listing(&hub, checkout.path())).is_ok());
        let (status, list) = ask("/v1/services").await;
        assert_eq!((status, list), (200, hub.services.get().unwrap().web_list().json.clone().into_bytes()));
        assert_eq!(ask("/v1/services/ping.png?v=1f7f3249").await, (200, png(60 * 1024)));
        assert_eq!(ask("/v1/services/big.png").await.0, 404, "too large for an app");
        assert_eq!(ask("/v1/services/none.png").await.0, 404);
        assert_eq!(ask("/v1/services/ping").await.0, 404);
        let (seventh, _) = wrap_pq("GET", "/v1/services", &[], std::time::SystemTime::now());
        assert_eq!(post(&hub, seventh, [192, 0, 2, 1]).await.status(), 429, "the seventh from one address");
        for path in ["/v1/services", "/v1/services/ping.png"] {
            let mut direct = Request::get(path).body(Body::empty()).unwrap();
            direct.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 2], 1))));
            assert_eq!(hub.router().oneshot(direct).await.unwrap().status(), StatusCode::UPGRADE_REQUIRED, "{path}");
        }
    }

    #[tokio::test]
    async fn costly_routes_keep_the_hourly_caps_on_a_shared_address() {
        let mut config = Config::for_tests();
        config.yo_mut().limits = crate::config::Limits::default();
        let hub = hub(config);
        let peer = |n| SocketAddr::new(format!("2001:db8:{n}::1").parse().unwrap(), 1);
        let headers = HeaderMap::new();
        let app = hub.request_app(&headers).unwrap();
        let device = crate::request::Signed { device_id: [4; 16], user_id: [5; 16], app };
        for kind in ["attest", "vault-report"] {
            for _ in 0..20 {
                assert!(hub.limit_signed(&device, kind, &device.device_id, 20, crate::request::HOUR).is_ok());
            }
            assert!(hub.limit_signed(&device, kind, &device.device_id, 20, crate::request::HOUR).is_err());
        }
        // Twenty people sign up at once; a group message still fits on the same Wi-Fi.
        for _ in 0..20 {
            assert!(hub.limit_request(peer(1), &headers).is_ok());
            assert!(hub.limit_expensive(peer(1), &headers).is_ok());
        }
        assert!(hub.limit_request(peer(1), &headers).is_ok());
        assert!(hub.limit_anonymous_n(peer(1), &headers, 99).is_ok());
        let same_wifi = "[2001:db8:1::abcd]:2".parse().unwrap();
        for _ in 0..23 {
            assert!(hub.limit_request(same_wifi, &headers).is_ok());
            assert!(hub.limit_anonymous_n(same_wifi, &headers, 99).is_ok());
        }
        assert!(hub.limit_request(peer(1), &headers).is_ok());
        assert!(hub.limit_anonymous_n(peer(1), &headers, 99).is_err());
        assert!(hub.limit_request(peer(1), &headers).is_ok(), "a single send still fits");
        assert!(hub.limit_expensive(peer(2), &headers).is_ok());
        let mut config = Config::for_tests();
        config.yo_mut().limits.expensive_per_ip_hour = 2;
        let capped = Hub::new(config, Arc::new(crate::push::Recorder::default())).unwrap();
        assert!(capped.limit_expensive(peer(1), &headers).is_ok());
        assert!(capped.limit_expensive(same_wifi, &headers).is_ok());
        assert!(capped.limit_expensive(peer(1), &headers).is_err());
        assert!(capped.limit_expensive(peer(2), &headers).is_ok());
    }

    /// What costs more counts as more, of the one bucket of its address: after a failed fetch of a backup, a failed one
    /// by a door or a registration that is none, the next is refused before it is unwrapped. Another address is not held.
    #[tokio::test]
    async fn failed_recoveries_and_registrations_count_as_costly() {
        for (method, path) in [
            ("GET", "/v1/backup/AAAAAAAAAAAAAAAAAAAAAA"),
            ("GET", "/v1/door/AAAAAAAAAAAAAAAAAAAAAA"),
            ("POST", api::REGISTER),
        ] {
            let mut config = Config::for_tests();
            config.yo_mut().vault = true;
            config.yo_mut().limits.requests_per_ip_minute = crate::request::COSTLY;
            let hub = hub(config);
            let ask = |ip: u8| {
                let (wrapped, opener) = wrap_pq(method, path, &[], std::time::SystemTime::now());
                let hub = &hub;
                async move { (post(hub, wrapped, [192, 0, 2, ip]).await, opener) }
            };
            let (first, opener) = ask(1).await;
            assert!([400, 404].contains(&open_pq(first, &opener).await.0), "{path}: answered as ever");
            assert_eq!(ask(1).await.0.status(), 429, "{path}: the whole minute's was spent");
            assert_eq!(ask(2).await.0.status(), 200, "{path}: another address");
        }
    }

    /// A request with a body as the apps wrap it, to the hub's ML-KEM-1024 key.
    fn wrap_pq_body(
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> (Vec<u8>, oyip::net::ohttp::ClientResponse) {
        let mut message = bhttp::Message::request(method.into(), b"https".to_vec(), Vec::new(), path.into());
        for (name, value) in headers {
            message.put_header(*name, *value);
        }
        message.put_header("date", httpdate::fmt_http_date(std::time::SystemTime::now()));
        message.write_content(body);
        let mut plain = Vec::new();
        message.write_bhttp(bhttp::Mode::KnownLength, &mut plain).unwrap();
        plain.resize(limits::ohttp_pq_request_padded(plain.len()).unwrap(), 0);
        let config = pq_key_config(TEST_OHTTP_PQ_KEY_ID, &TEST_OHTTP_PQ_KEY);
        oyip::net::ohttp::Config::decode(&config).unwrap().encapsulate(&plain).unwrap()
    }

    /// A `POST` to the hub as through its proxy (from 127.0.0.1, with these headers).
    async fn send(hub: &Arc<Hub>, path: &str, body: Vec<u8>, headers: &[(&str, &str)]) -> Response {
        let mut request = Request::post(path);
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let mut request = request.body(Body::from(body)).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 1))));
        hub.router().oneshot(request).await.unwrap()
    }

    async fn send_wrapped(hub: &Arc<Hub>, body: Vec<u8>, outer_headers: &[(&str, &str)]) -> Response {
        let headers = [&[(CONTENT_TYPE.as_str(), api::OHTTP_REQUEST_TYPE)], outer_headers].concat();
        send(hub, api::OHTTP, body, &headers).await
    }

    /// User-facing support routes (`/v1/help/messages`, `/v1/help/read`, `/v1/help/report`) inside ML-KEM-1024 OHTTP:
    /// `Yo-Install`, `Yo-App`, `Content-Type` and body pass through; outer `CF-Connecting-IP` and `CF-Ray` win over
    /// inner ones (robot ranges and colo counts behave as direct); reports persist in the hub database.
    #[tokio::test]
    async fn support_routes_inside_ohttp_forward_headers_body_and_persist_reports() {
        for path in [
            api::HELP_MESSAGES,
            api::HELP_READ,
            api::HELP_REPORT,
            api::HELP_CRASH,
            api::HELP_ERROR,
            "/v1/help/messages?x=1",
        ] {
            assert!(served_inside(path), "{path}");
        }
        for path in [
            "/v1/help/messages/",
            "/v1/help/crash/",
            "/v1/help/other",
            "/v1/admin/messages",
            "/v1/peer/sync",
            api::OHTTP,
            "/v1/blobs/t/abc",
            "/.well-known/yo-ohttp",
        ] {
            assert!(!served_inside(path), "{path}");
        }

        let mut config = Config::for_tests();
        config.trust_cloudflare = true;
        config.robot_ranges = crate::config::parse_ranges("198.51.100.0/24").unwrap();
        let hub = hub(config);

        // Register a target user so /v1/help/report persists a report row.
        let reported_user = [7u8; 16];
        let device = crate::db::NewDevice {
            device_id: [2; 16],
            device_key: [2; 32],
            auth_key: [2; 32],
            registration_id: 1,
            push_platform: 0,
            push_token: Vec::new(),
            app: None,
            version: None,
        };
        let prekeys = api::Prekeys { signed: None, last_resort: None, one_time: Vec::new(), kyber: Vec::new() };
        hub.db
            .register("yo", b"TARGETUSER", "TARGETUSER", &reported_user, &[2; 32], &device, &prekeys, 10, None, 0)
            .wait()
            .unwrap();

        let install_hex = "0123456789abcdef0123456789abcdef";
        let install_bytes = crate::blobs::unhex(install_hex).unwrap();
        let feedback = oyip::encode(&api::Feedback {
            text: b"need help".as_slice().into(),
            app_version: b"1.0.3 (1)".as_slice().into(),
        });

        // Outer CF-Connecting-IP in robot_ranges drops the message (204, nothing stored).
        let (wrapped, opener) = wrap_pq_body(
            "POST",
            api::HELP_MESSAGES,
            &[
                (api::HEADER_INSTALL, install_hex),
                (api::HEADER_APP, "yo/ios/10 1.0.3"),
                ("content-type", "application/octet-stream"),
            ],
            &feedback,
        );
        let resp = send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "198.51.100.9"), ("cf-ray", "aaa-FRA")]).await;
        assert_eq!(open_pq(resp, &opener).await.0, 204);
        assert!(hub.db.support_thread("yo", &install_bytes).unwrap().messages.is_empty());

        // Inner spoofed CF-Connecting-IP (in robot_ranges) and inner CF-Ray are ignored; outer headers win.
        let (wrapped, opener) = wrap_pq_body(
            "POST",
            api::HELP_MESSAGES,
            &[
                (api::HEADER_INSTALL, install_hex),
                (api::HEADER_APP, "yo/ios/10 1.0.3"),
                ("content-type", "application/octet-stream"),
                ("cf-connecting-ip", "198.51.100.9"),
                ("cf-ray", "spoof-LAX"),
            ],
            &feedback,
        );
        let resp = send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "203.0.113.5"), ("cf-ray", "bbb-NRT")]).await;
        assert_eq!(open_pq(resp, &opener).await.0, 204);
        let thread = hub.db.support_thread("yo", &install_bytes).unwrap();
        assert_eq!(thread.messages.len(), 1);
        assert_eq!(thread.messages[0].text.as_slice(), b"need help");
        assert!(hub.colos.lock().unwrap().get("NRT").copied().unwrap_or(0) >= 1);
        assert!(!hub.colos.lock().unwrap().contains_key("LAX"));

        // GET /v1/help/messages returns the stored thread inside OHTTP.
        let (wrapped, opener) = wrap_pq_body("GET", api::HELP_MESSAGES, &[(api::HEADER_INSTALL, install_hex)], &[]);
        let resp =
            send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "203.0.113.5"), (api::HEADER_APP, "yo/ios/10 1.0.3")])
                .await;
        let (status, body) = open_pq(resp, &opener).await;
        assert_eq!(status, 200);
        let decoded: api::SupportThread = oyip::decode(&body).unwrap();
        assert_eq!(decoded.messages.len(), 1);
        assert_eq!(decoded.messages[0].text.as_slice(), b"need help");

        // Operator reply + POST /v1/help/read marks it read.
        assert!(hub.db.support_reply("yo", &install_bytes, "fixed", crate::now_ms()).await.unwrap());
        let reply_id = hub.db.support_thread("yo", &install_bytes).unwrap().messages[1].id;
        let (wrapped, opener) = wrap_pq_body(
            "POST",
            api::HELP_READ,
            &[(api::HEADER_INSTALL, install_hex), (api::HEADER_APP, "yo/ios/10 1.0.3")],
            &oyip::encode(&api::SupportRead { through: reply_id }),
        );
        let resp = send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "203.0.113.5")]).await;
        assert_eq!(open_pq(resp, &opener).await.0, 204);
        assert_eq!(hub.db.support_thread("yo", &install_bytes).unwrap().unread, 0);

        // POST /v1/help/report persists the report row in SQLite; unknown user returns 404.
        let report_body = oyip::encode(&api::Report { user_id: reported_user, reason: api::REPORT_SPAM });
        let (wrapped, opener) = wrap_pq_body(
            "POST",
            api::HELP_REPORT,
            &[(api::HEADER_INSTALL, install_hex), (api::HEADER_APP, "yo/ios/10 1.0.3")],
            &report_body,
        );
        let resp = send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "203.0.113.5")]).await;
        assert_eq!(open_pq(resp, &opener).await.0, 204);
        let count: i64 = hub
            .db
            .conn()
            .query_row(
                "SELECT count(*) FROM support_report WHERE reporter = ?1 AND reported_id = ?2 AND reason = ?3",
                rusqlite::params![&install_bytes, &reported_user, api::REPORT_SPAM],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(count, 1);

        let missing_body = oyip::encode(&api::Report { user_id: [9u8; 16], reason: api::REPORT_OTHER });
        let (wrapped, opener) = wrap_pq_body(
            "POST",
            api::HELP_REPORT,
            &[(api::HEADER_INSTALL, install_hex), (api::HEADER_APP, "yo/ios/10 1.0.3")],
            &missing_body,
        );
        let resp = send_wrapped(&hub, wrapped, &[("cf-connecting-ip", "203.0.113.5")]).await;
        assert_eq!(open_pq(resp, &opener).await.0, 404);
    }

    /// The apps' crash and error reports inside OHTTP, as Yo has sent them since 1.0.3: every answer is the one a direct
    /// report gets (taken, refused, too large, a robot's dropped), the limit counts the address the proxy names, never
    /// one named inside, and what is kept is the report and its install id, no address.
    #[tokio::test]
    async fn crash_and_error_reports_inside_ohttp_are_served_as_direct_ones() {
        /// What it is, the sender's address, its headers and body, the answer.
        type Case<'a> = (&'a str, &'a str, &'a [(&'a str, &'a str)], Vec<u8>, u16);
        const ROBOT: &str = "198.51.100.9";
        const PHONE: &str = "203.0.113.5";
        const INSTALL: &str = "0123456789abcdef0123456789abcdef";
        let setup = |per_minute: u32| {
            let mut config = Config::for_tests();
            config.trust_cloudflare = true;
            config.robot_ranges = crate::config::parse_ranges("198.51.100.0/24").unwrap();
            config.yo_mut().limits.requests_per_ip_minute = per_minute;
            hub(config)
        };
        let report = |kind: &str, uuid: u8, details: usize| {
            let (n, own) = match kind {
                api::HELP_CRASH => (1, r#""exception":"E","frames":"f","termination":"t""#),
                _ => (2, r#""domain":"D","code":"C","place":"p""#),
            };
            let details = "x".repeat(details);
            format!(
                r#"{{"uuid":"00000000-0000-4000-8000-000000000{n}{uuid:02x}","app":"ios/202612061715","os":"26.1","model":"iPhone17,1",{own},"details":"{details}"}}"#
            )
            .into_bytes()
        };
        let inside = async |hub: &Arc<Hub>, ip: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| {
            let (wrapped, opener) = wrap_pq_body("POST", path, headers, body);
            open_pq(send_wrapped(hub, wrapped, &[("cf-connecting-ip", ip)]).await, &opener).await.0
        };
        let direct = async |hub: &Arc<Hub>, ip: &str, path: &str, headers: &[(&str, &str)], body: &[u8]| {
            let headers = [&[("cf-connecting-ip", ip)], headers].concat();
            send(hub, path, body.to_vec(), &headers).await.status().as_u16()
        };
        let install = [(api::HEADER_INSTALL, INSTALL), (api::HEADER_APP, "yo/ios/202612061715 1.0.3")];

        let (wrapped_hub, direct_hub) = (setup(u32::MAX), setup(u32::MAX));
        for path in [api::HELP_CRASH, api::HELP_ERROR] {
            let full = 60 * 1024 - report(path, 2, 0).len();
            let cases: [Case; 9] = [
                ("taken", PHONE, &install, report(path, 1, 0), 204),
                ("sent again, counted once", PHONE, &install, report(path, 1, 0), 204),
                ("as large as may be", PHONE, &install, report(path, 2, full), 204),
                ("a byte too large", PHONE, &install, report(path, 3, full + 1), 413),
                ("larger than any request", PHONE, &install, report(path, 4, limits::MAX_BODY), 413),
                ("not a report", PHONE, &install, b"{}".to_vec(), 400),
                ("no JSON", PHONE, &install, b"x".to_vec(), 400),
                ("no install id", PHONE, &install[1..], report(path, 5, 0), 400),
                ("a robot's, dropped", ROBOT, &install, report(path, 6, 0), 204),
            ];
            for (case, ip, headers, body, status) in cases {
                assert_eq!(inside(&wrapped_hub, ip, path, headers, &body).await, status, "{path} inside: {case}");
                assert_eq!(direct(&direct_hub, ip, path, headers, &body).await, status, "{path} direct: {case}");
            }
        }
        // Kept alike: a group per kind, two reports of one install; no address anywhere.
        let groups = |hub: &Arc<Hub>| -> Vec<(String, i64, String, i64)> {
            let conn = hub.db.conn();
            let sql = "SELECT d.kind, d.count, d.payload, count(i.install) FROM diag d JOIN diag_install i
                       ON i.diagnostic_id = d.id AND i.install = ?1 GROUP BY d.id ORDER BY d.kind";
            let id = crate::blobs::unhex(INSTALL).unwrap();
            let mut read = conn.prepare(sql).unwrap();
            let rows = read.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))).unwrap();
            rows.map(Result::unwrap).collect()
        };
        let kept = groups(&wrapped_hub);
        assert_eq!(kept, groups(&direct_hub));
        assert_eq!(
            kept.iter().map(|g| (g.0.as_str(), g.1, g.3)).collect::<Vec<_>>(),
            [("crash", 2, 1), ("error", 2, 1)]
        );
        assert!(kept.iter().all(|g| !g.2.contains(PHONE)));

        // The limit per address, one inside and direct: the proxy's word on it, whatever is named inside.
        let limited = setup(2);
        let named = [install[0], install[1], ("cf-connecting-ip", "192.0.2.1")];
        assert_eq!(inside(&limited, PHONE, api::HELP_ERROR, &named, &report(api::HELP_ERROR, 1, 0)).await, 204);
        assert_eq!(direct(&limited, PHONE, api::HELP_ERROR, &install, &report(api::HELP_ERROR, 2, 0)).await, 204);
        assert_eq!(direct(&limited, PHONE, api::HELP_ERROR, &install, &report(api::HELP_ERROR, 3, 0)).await, 429);
        let (third, _) = wrap_pq_body("POST", api::HELP_ERROR, &install, &report(api::HELP_ERROR, 3, 0));
        let refused = send_wrapped(&limited, third, &[("cf-connecting-ip", PHONE)]).await;
        assert_eq!(refused.status(), 429, "before it is unwrapped");
        assert_eq!(&to_bytes(refused.into_body(), 64).await.unwrap()[..], b"ip", "as the apps read it");
        assert_eq!(
            inside(&limited, "203.0.113.6", api::HELP_ERROR, &install, &report(api::HELP_ERROR, 4, 0)).await,
            204
        );
    }

    #[tokio::test]
    async fn a_replay_is_answered_400_inside() {
        let hub = hub(Config::for_tests());
        let gateway = hub.ohttp.as_ref().unwrap();
        assert!(gateway.first_time([1; 32], 10, 100).unwrap());
        assert!(!gateway.first_time([1; 32], 50, 140).unwrap());
        assert!(gateway.first_time([1; 32], 100, 400).unwrap(), "its window over");
    }

    #[tokio::test]
    async fn outer_failures_before_unwrapping() {
        let mut config = Config::for_tests();
        config.yo_mut().limits.requests_per_ip_minute = 2;
        let hub = hub(config);
        let (mut wrapped, _) = wrap("GET", "/v1/username/Somebody", &[], std::time::SystemTime::now());
        wrapped[0] = 9;
        assert_eq!(post(&hub, wrapped, [192, 0, 2, 2]).await.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(post(&hub, vec![1; 100], [192, 0, 2, 2]).await.status(), StatusCode::BAD_REQUEST);
        assert_eq!(post(&hub, vec![1; 100], [192, 0, 2, 2]).await.status(), StatusCode::TOO_MANY_REQUESTS);
        let mut typed = Request::post(api::OHTTP).body(Body::from(vec![1; 100])).unwrap();
        typed.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 3], 1))));
        assert_eq!(hub.router().oneshot(typed).await.unwrap().status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let too_large = vec![1; limits::MAX_OHTTP_REQUEST + 1];
        assert_ne!(post(&hub, too_large, [192, 0, 2, 4]).await.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_ticket_works_once_in_its_direction() {
        let hub = hub(Config::for_tests());
        let upload = [(api::HEADER_TICKET, "1"), (api::HEADER_BLOB_LENGTH, "1")];
        let (wrapped, opener) = wrap("PUT", "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA", &upload, std::time::SystemTime::now());
        let (status, ticket) = open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await;
        assert_eq!(status, 200);
        let path = api::ticket_path(std::str::from_utf8(&ticket).unwrap());
        let transfer = |method: Method| {
            let mut request = Request::builder().method(method).uri(&path).body(Body::empty()).unwrap();
            request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
            hub.router().oneshot(request)
        };
        assert_eq!(transfer(Method::GET).await.unwrap().status(), StatusCode::NOT_FOUND, "the other direction");
        let (wrapped, opener) = wrap("PUT", "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA", &upload, std::time::SystemTime::now());
        let (_, ticket) = open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await;
        let path = api::ticket_path(std::str::from_utf8(&ticket).unwrap());
        let mut request = Request::put(&path).header(CONTENT_LENGTH, "1").body(Body::from(vec![0])).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        let first = hub.router().oneshot(request).await.unwrap();
        assert_eq!(first.headers()[CACHE_CONTROL], "no-store");
        let mut again = Request::put(&path).header(CONTENT_LENGTH, "1").body(Body::from(vec![0])).unwrap();
        again.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        assert_eq!(hub.router().oneshot(again).await.unwrap().status(), StatusCode::NOT_FOUND, "once on a hub");
    }

    /// A ticket is the inner request sealed under a key every hub of the mesh derives from its OHTTP keys: another
    /// hub with the same keys opens it (whichever node the proxy sends the transfer to), one with other keys does not;
    /// nor a changed one, an expired one, or one of the other direction.
    #[test]
    fn any_hub_with_the_mesh_keys_opens_a_ticket_and_nothing_else_does() {
        let keys = [(1, [7u8; 32])];
        let (a, b) = (Gateway::new(&keys, &[]).unwrap().unwrap(), Gateway::new(&keys, &[]).unwrap().unwrap());
        let other = Gateway::new(&[(1, [8u8; 32])], &[]).unwrap().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("yo-device", HeaderValue::from_static("AAAA"));
        let ticket = |until| Ticket {
            method: Method::PUT,
            uri: "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA?fetches=1".into(),
            headers: headers.clone(),
            length: Some(5),
            until,
        };
        let issued = a.issue(ticket(1_000)).unwrap();
        // A real upload's headers: one length for all (their own length tells nothing), inside the smallest answer.
        let mut real = ticket(1_000);
        for (name, value) in [
            ("yo-time", "1796600000000"),
            ("yo-body-hash", &"h".repeat(43)),
            ("yo-app", "yo/android/202612071200 1.1.0"),
        ] {
            real.headers.insert(HeaderName::from_static(name), HeaderValue::from_str(value).unwrap());
        }
        real.headers.insert("yo-signature", HeaderValue::from_str(&"s".repeat(86)).unwrap());
        real.headers.insert("user-agent", HeaderValue::from_static("okhttp/5.0 and much more of the client's own"));
        let real = a.issue(real).unwrap();
        assert_eq!(issued.len(), real.len(), "padded alike");
        let answer = encode_answer(
            (StatusCode::OK, vec![("cache-control".into(), b"no-store".to_vec())], real.clone().into_bytes()),
            limits::OHTTP_RESPONSE_OVERHEAD,
        )
        .unwrap();
        assert_eq!(answer.len() + limits::OHTTP_RESPONSE_OVERHEAD, limits::OHTTP_BUCKETS[0], "the smallest answer");
        let opened = b.redeem(&real, &Method::PUT, 10).unwrap();
        assert!(
            opened.headers.get("user-agent").is_none() && opened.headers.contains_key("yo-signature"),
            "the protocol's only"
        );
        assert!(other.redeem(&issued, &Method::PUT, 10).is_none(), "another mesh's keys");
        assert!(b.redeem(&issued, &Method::GET, 10).is_none(), "the other direction");
        let open = b.redeem(&issued, &Method::PUT, 10).expect("another hub of the mesh");
        assert_eq!(
            (open.uri.as_str(), open.length, open.headers["yo-device"].as_bytes()),
            (ticket(0).uri.as_str(), Some(5), &b"AAAA"[..])
        );
        assert!(b.redeem(&issued, &Method::PUT, 10).is_none(), "once on a hub");
        assert!(a.redeem(&issued, &Method::PUT, 1_000).is_none(), "expired");
        let mut changed = oyip::unb64(&issued).unwrap();
        *changed.last_mut().unwrap() ^= 1;
        assert!(a.redeem(&oyip::b64(&changed), &Method::PUT, 10).is_none(), "changed");
        assert!(a.redeem("AAAAAAAAAAAAAAAAAAAAAA", &Method::PUT, 10).is_none(), "an old hub's ticket");
        a.forget_expired(2_000);
        assert!(b.redeemed.lock().unwrap().len() == 2 && a.redeemed.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn direct_routes_answer_426_and_wrapped_ones_are_served() {
        let hub = hub(Config::for_tests());
        let mut direct = Request::get("/v1/username/Somebody").body(Body::empty()).unwrap();
        direct.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        assert_eq!(hub.router().oneshot(direct).await.unwrap().status(), StatusCode::UPGRADE_REQUIRED);
        let keys = hub.router().oneshot(Request::get(api::OHTTP_KEYS_PATH).body(Body::empty()).unwrap()).await.unwrap();
        assert_eq!(keys.status(), StatusCode::OK);
        let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[], std::time::SystemTime::now());
        assert_ne!(open(post(&hub, wrapped, [192, 0, 2, 1]).await, opener).await.0, 426);
        // A service's web call comes from another server (IFTTT), which has no OHTTP: it stays direct (spec 4.1,
        // "Outside OHTTP"). Only the hook: the service's other paths, or a hook without a name, are OyIP's.
        for (path, stays) in [
            ("/v1/svc/ifttt/hook/ifttt/v1/status", true),
            ("/v1/svc/ifttt/hook", true),
            ("/v1/svc/ifttt/hookx", false),
            ("/v1/svc/ifttt/other", false),
            ("/v1/svc//hook/x", false),
        ] {
            assert_eq!(stays_direct(path), stays, "{path}");
        }
        let mut hook = Request::get("/v1/svc/ifttt/hook/ifttt/v1/status").body(Body::empty()).unwrap();
        hook.extensions_mut().insert(ConnectInfo(SocketAddr::from(([192, 0, 2, 1], 1))));
        assert_ne!(hub.router().oneshot(hook).await.unwrap().status(), StatusCode::UPGRADE_REQUIRED);
    }

    #[tokio::test]
    async fn the_outer_yo_app_counts_inside_unless_the_inner_names_one() {
        let mut config = Config::for_tests();
        config.yo_mut().min_app = vec![("ios".into(), 10)];
        let hub = hub(config);
        let now = std::time::SystemTime::now();
        let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[], now);
        let answer = post_with_header(&hub, wrapped, [192, 0, 2, 1], Some((api::HEADER_APP, "ios/5 1.0.0"))).await;
        assert_eq!(open(answer, opener).await.0, 426, "too old by the outer Yo-App");
        let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &[(api::HEADER_APP, "ios/11")], now);
        let answer = post_with_header(&hub, wrapped, [192, 0, 2, 1], Some((api::HEADER_APP, "ios/5"))).await;
        assert_ne!(open(answer, opener).await.0, 426, "the inner one wins");
    }

    #[tokio::test]
    async fn round_trips_use_only_the_outer_ray() {
        let hub = hub(Config { trust_cloudflare: true, ..Config::for_tests() });
        let now = std::time::SystemTime::now();
        let ip = [192, 0, 2, 1];
        for ray in [None, Some(("cf-ray", "abc-NRT"))] {
            let headers = [(api::HEADER_RTT, "2"), ("cf-ray", "abc-FRA")];
            let (wrapped, opener) = wrap("GET", "/v1/username/Somebody", &headers, now);
            open(post_with_header(&hub, wrapped, ip, ray).await, opener).await;
        }
        let headers = [(api::HEADER_RTT, "1"), (api::HEADER_TICKET, "1"), (api::HEADER_BLOB_LENGTH, "1")];
        let (wrapped, opener) = wrap("PUT", "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA", &headers, now);
        let (status, ticket) =
            open(post_with_header(&hub, wrapped, ip, Some(("cf-ray", "abc-FRA"))).await, opener).await;
        assert_eq!(status, 200);

        let counts = || {
            hub.flush_events(120_000).unwrap();
            hub.db
                .conn()
                .prepare("SELECT kind, n FROM stat_minute WHERE kind LIKE 'rtt-%' ORDER BY kind")
                .unwrap()
                .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))
                .unwrap()
                .collect::<Result<Vec<_>, _>>()
                .unwrap()
        };
        let expected = [("rtt-as-2".to_owned(), 1), ("rtt-eu-1".to_owned(), 1)];
        assert_eq!(counts(), expected);
        let path = api::ticket_path(std::str::from_utf8(&ticket).unwrap());
        let mut request = Request::put(path).header(CONTENT_LENGTH, "1").body(Body::from(vec![0])).unwrap();
        request.extensions_mut().insert(ConnectInfo(SocketAddr::from((ip, 1))));
        hub.router().oneshot(request).await.unwrap();
        assert_eq!(counts(), expected);
    }

    /// A blob that is not there (never was, or gone) is said inside, to the ticket's ask, where the answer is the
    /// hub's: no ticket, so the direct transfer's status never has to tell it (spec 4.1).
    #[tokio::test]
    async fn a_fetch_ticket_for_a_blob_not_there_is_refused_inside() {
        let hub = hub(Config::for_tests());
        let (wrapped, opener) =
            wrap("GET", "/v1/blobs/AAAAAAAAAAAAAAAAAAAAAA", &[(api::HEADER_TICKET, "1")], std::time::SystemTime::now());
        let answer = post(&hub, wrapped, [192, 0, 2, 1]).await;
        assert_eq!(answer.status(), StatusCode::OK, "wrapped");
        let (status, body) = open(answer, opener).await;
        assert_eq!((status, body.is_empty()), (404, true), "no ticket");
    }

    #[test]
    fn padding_fills_buckets() {
        for len in [0, 100, 968, 969, 5000, 70_000] {
            let padded = limits::ohttp_padded(len, limits::OHTTP_REQUEST_OVERHEAD).unwrap();
            assert!(padded >= len && limits::OHTTP_BUCKETS.contains(&(padded + limits::OHTTP_REQUEST_OVERHEAD)));
        }
        assert_eq!(limits::ohttp_padded(limits::MAX_OHTTP_RESPONSE, 32), None);
    }
}
