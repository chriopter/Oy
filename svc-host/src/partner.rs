//! The other side of a service's connections, as Oy hands its web calls on (spec 4.5): OAuth 2 for whoever
//! connects, calls of it for the script to answer, and calls to it. Its keys are here alone, the script sees none.
//!
//!   GET  connect  a request to connect (RFC 6749, 4.1.1): on to the connect page
//!   POST allowed  what became of it, for that page: where it goes back to
//!   POST token    the code it brought there becomes a key (4.1.3)
//!   *    …        with a key, for its user; or with the partner's own, for nobody

use crate::book::Request;
use crate::executor::{now, Executor};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const CALL_TIME: Duration = Duration::from_secs(10);
/// The connect page; the request is told in the fragment, which no server sees.
const PAGE: &str = "https://justyo.co/p/services/";
const MAX_STATE: usize = 512;

/// Few of the 16 calls at once (`mesh::hooks`): pages that ask take no place from the calls.
const WAITS: usize = 8;
static WAITING: AtomicUsize = AtomicUsize::new(0);

/// Its settings: from the environment (`main.rs`).
pub struct Partner {
    /// The header with its own key, and the key: checked on its calls, carried by ours.
    pub header: String,
    pub return_url: String,
    pub key: String,
    pub client_id: String,
    pub client_secret: String,
    /// The account its tests run with, and a key for it.
    pub test: Option<(String, String)>,
    pub client: reqwest::blocking::Client,
}

/// A call of the other side.
#[derive(Debug, Clone, PartialEq)]
pub struct Call {
    pub id: String,
    pub method: String,
    pub path: String,
    pub body: Value,
    /// With the partner's own key.
    pub keyed: bool,
    /// When who called has given up (Unix, ms).
    pub until_ms: i64,
}

pub fn hash(text: &str) -> [u8; 32] {
    Sha256::digest(text).into()
}

/// Compared by their hashes: how long it takes tells nothing of the secret.
fn same(a: &str, b: &str) -> bool {
    hash(a) == hash(b)
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

impl Partner {
    pub fn client() -> reqwest::Result<reqwest::blocking::Client> {
        let client =
            reqwest::blocking::Client::builder().timeout(CALL_TIME).redirect(reqwest::redirect::Policy::none());
        client.build()
    }

    pub fn call(&self, url: &str, body: &Value) -> bool {
        let sent = self.client.post(url).header(&self.header, &self.key).json(body).send();
        sent.is_ok_and(|answer| answer.status().is_success())
    }

    /// What the test account is known by.
    pub fn test_out(&self, user: &str) -> Option<String> {
        self.test.as_ref().filter(|(test, _)| !user.is_empty() && test == user).map(|_| "test".into())
    }

    pub fn test_key(&self) -> Option<&str> {
        self.test.as_ref().map(|(_, key)| key.as_str())
    }
}

/// What the other side asked: a web call as `hooked` reads it.
pub struct Asked {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: String,
    /// What a form says, or a GET's query.
    pub form: HashMap<String, String>,
    /// When the answer is waited for no more (Unix, ms).
    pub until_ms: i64,
    /// The web call's claim, done by a script's job with its changes.
    pub claim: Option<std::sync::Arc<crate::mesh::Claim>>,
}

/// What it gets back.
pub struct Answer {
    pub status: u16,
    /// Nothing to say: null, or an empty object.
    pub body: Value,
    /// Where it leads on to.
    pub location: Option<String>,
}

impl Answer {
    pub fn new(status: u16, body: Value) -> Answer {
        Answer { status, body, location: None }
    }
}

/// What the other side asked, answered (a web call through Oy, `mesh::hooks`).
pub fn answer(executor: &Executor, asked: Asked) -> Option<Answer> {
    let partner = executor.partner.as_ref()?;
    Some(match asked.path.as_str() {
        "token" if asked.method == "POST" => token(executor, partner, &asked),
        "token" => refused(405, "POST only"),
        "connect" if asked.method == "GET" => connect(executor, partner, &asked),
        "connect" => refused(405, "GET only"),
        "allowed" if asked.method == "POST" => allowed(executor, partner, &asked),
        "allowed" => refused(405, "POST only"),
        _ => called(executor, partner, asked),
    })
}

/// A web call of a service without a bridge (`external` alone), for nobody: the script answers it with its `reply`.
/// The body is the JSON the caller sent, or its text.
pub fn plain(executor: &Executor, call: &Value, claim: &std::sync::Arc<crate::mesh::Claim>) -> Value {
    let text = |key: &str| call[key].as_str().unwrap_or_default().to_owned();
    let raw = text("body");
    let body = serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw));
    let Some(id) = random() else { return json!({ "status": 500, "body": "" }) };
    let until_ms = crate::executor::now_ms() + 15_000;
    let call = Call { id, method: text("method"), path: text("path"), body, keyed: false, until_ms };
    let (status, body) = match executor.called(call, None, Some(claim)) {
        Ok(reply) => reply,
        Err(status) => (status, json!({ "errors": [{ "message": "Failed" }] })),
    };
    let nothing = body.is_null() || body.as_object().is_some_and(|o| o.is_empty());
    json!({
        "status": status,
        "content_type": "application/json; charset=utf-8",
        "body": if nothing { String::new() } else { body.to_string() },
        "headers": { "referrer-policy": "no-referrer" },
    })
}

/// A web call as Oy hands it on (Oy spec 4.5), answered as the entrance answers it: the connect page's `allowed`
/// waits up to 18 s for the user, its preflight is answered here, the rest goes to `answer`.
pub fn hooked(executor: &Executor, call: &Value, claim: &std::sync::Arc<crate::mesh::Claim>) -> Value {
    let text = |key: &str| call[key].as_str().unwrap_or_default().to_owned();
    let (method, path) = (text("method"), text("path"));
    let headers: std::collections::HashMap<String, String> = call["headers"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
        .collect();
    let body = text("body");
    let kind = headers.get("content-type").cloned().unwrap_or_default();
    let pairs = |text: &str| -> std::collections::HashMap<String, String> {
        text.split('&')
            .filter_map(|pair| {
                let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                (!k.is_empty()).then(|| (decode(k), decode(v)))
            })
            .collect()
    };
    let form = if kind.starts_with("application/x-www-form-urlencoded") {
        pairs(&body)
    } else if method == "GET" {
        pairs(call["query"].as_str().unwrap_or_default())
    } else {
        Default::default()
    };
    let cors = |mut headers: serde_json::Map<String, Value>| {
        if path == "allowed" {
            headers.insert("access-control-allow-origin".into(), json!("https://justyo.co"));
        }
        headers.insert("referrer-policy".into(), json!("no-referrer"));
        Value::Object(headers)
    };
    if path == "allowed" && method == "OPTIONS" {
        let mut more = serde_json::Map::new();
        more.insert("access-control-allow-methods".into(), json!("POST"));
        more.insert("access-control-allow-headers".into(), json!("content-type"));
        more.insert("access-control-max-age".into(), json!("3600"));
        return json!({ "status": 204, "headers": cors(more) });
    }
    let end = std::time::Instant::now() + Duration::from_secs(18);
    let asked = || Asked {
        method: method.clone(),
        path: path.clone(),
        headers: headers.clone(),
        body: body.clone(),
        form: form.clone(),
        until_ms: crate::executor::now_ms() + 15_000,
        claim: Some(claim.clone()),
    };
    let answer = loop {
        let Some(answer) = answer(executor, asked()) else {
            return json!({ "status": 404, "body": "" });
        };
        let again = answer.status == 503 || answer.body["request"] == "waiting";
        if path != "allowed" || !again || std::time::Instant::now() + Duration::from_secs(1) > end {
            break answer;
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let nothing = answer.body.is_null() || answer.body.as_object().is_some_and(|o| o.is_empty());
    json!({
        "status": answer.status,
        "content_type": "application/json; charset=utf-8",
        "body": if nothing { String::new() } else { answer.body.to_string() },
        "location": answer.location,
        "headers": cors(serde_json::Map::new()),
    })
}

/// A form's or query's part, percent-decoded (`+` a space).
fn decode(text: &str) -> String {
    let bytes = text.replace('+', " ").into_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(b) = u8::from_str_radix(&String::from_utf8_lossy(&bytes[i + 1..i + 3]), 16) {
                out.push(b);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn refused(status: u16, why: &str) -> Answer {
    Answer::new(status, json!({ "errors": [{ "message": why }] }))
}

/// The other side sent someone here: a request, and on to the connect page. Nothing of the link is gone to.
fn connect(executor: &Executor, partner: &Partner, asked: &Asked) -> Answer {
    let field = |name: &str| asked.form.get(name).map(String::as_str).unwrap_or_default();
    let state = field("state");
    if field("client_id") != partner.client_id || field("redirect_uri") != partner.return_url {
        return refused(400, "Unknown client_id or redirect_uri");
    }
    if field("response_type") != "code" || state.is_empty() || state.len() > MAX_STATE {
        return refused(400, "No response_type=code, or no state");
    }
    let (Some(link), Some(poll)) = (random(), random()) else { return refused(500, "Failed") };
    if !executor.book.request(&link, &hash(&poll), state, now()).unwrap_or(false) {
        return refused(503, "Try again later");
    }
    let page = format!("{PAGE}{}#code={link}&poll={poll}", executor.header.names[0].to_lowercase());
    Answer { status: 303, body: Value::Null, location: Some(page) }
}

/// Without a key: the connect page asks with what only it was told.
fn allowed(executor: &Executor, partner: &Partner, asked: &Asked) -> Answer {
    let body: Value = serde_json::from_str(&asked.body).unwrap_or_default();
    let Some(poll) = body["poll"].as_str().filter(|poll| poll.len() == 43) else {
        return refused(400, "No poll");
    };
    if WAITING.fetch_add(1, Ordering::SeqCst) >= WAITS {
        WAITING.fetch_sub(1, Ordering::SeqCst);
        return refused(503, "Try again later");
    }
    let request = executor.book.asked(poll, now());
    WAITING.fetch_sub(1, Ordering::SeqCst);
    let said = match request {
        Ok(Request::Waits) => json!({ "request": "waiting" }),
        Ok(Request::Over) => json!({ "request": "over" }),
        Ok(Request::Allowed(code, state)) => back(partner, "allowed", [("code", code), ("state", state)]),
        Ok(Request::Declined(state)) => {
            back(partner, "declined", [("error", "access_denied".into()), ("state", state)])
        }
        Err(_) => return refused(503, "Try again later"),
    };
    Answer::new(200, said)
}

fn called(executor: &Executor, partner: &Partner, asked: Asked) -> Answer {
    let text = |name: &str| asked.headers.get(name).map(String::as_str);
    let keyed = text(&partner.header).is_some_and(|key| same(key, &partner.key));
    let user = match text("authorization") {
        Some(bearer) => {
            let key = bearer.strip_prefix("Bearer ").unwrap_or_default();
            let test = partner.test.as_ref().filter(|(_, test)| same(test, key)).map(|(user, _)| user.clone());
            match test.or_else(|| executor.book.connected_by(&hash(key)).ok().flatten().map(|(user, _)| user)) {
                Some(user) => Some(user),
                None => return refused(401, "Not connected"),
            }
        }
        None if keyed => None,
        None => return refused(401, "No key"),
    };
    let body = match serde_json::from_str(&asked.body) {
        Ok(Value::Object(body)) => Value::Object(body),
        _ if asked.body.is_empty() => json!({}),
        _ => return refused(400, "Not a JSON object"),
    };
    let Some(id) = random() else { return refused(500, "Failed") };
    let call = Call { id, method: asked.method, path: asked.path, body, keyed, until_ms: asked.until_ms };
    match executor.called(call, user, asked.claim.as_deref()) {
        Ok((status, body)) => Answer::new(status, body),
        // Not to be tried again.
        Err(400) => Answer::new(400, json!({ "errors": [{ "status": "SKIP", "message": "Failed" }] })),
        Err(status) => refused(status, "Failed"),
    }
}

/// Where the page goes back to.
fn back(partner: &Partner, request: &str, with: [(&str, String); 2]) -> Value {
    let url = reqwest::Url::parse_with_params(&partner.return_url, with).map(String::from).unwrap_or_default();
    json!({ "request": request, "url": url })
}

/// The code of a request becomes a key, for the partner alone.
fn token(executor: &Executor, partner: &Partner, asked: &Asked) -> Answer {
    let wrong = |status: u16, why: &str| Answer::new(status, json!({ "error": why }));
    let field = |name: &str| asked.form.get(name).map(String::as_str).unwrap_or_default();
    let basic = asked.headers.get("authorization").and_then(|value| basic(value));
    let (id, secret) = basic.unwrap_or_else(|| (field("client_id").into(), field("client_secret").into()));
    if !same(&id, &partner.client_id) | !same(&secret, &partner.client_secret) {
        return wrong(401, "invalid_client");
    }
    if field("grant_type") != "authorization_code" {
        return wrong(400, "unsupported_grant_type");
    }
    if field("redirect_uri") != partner.return_url {
        return wrong(400, "invalid_grant");
    }
    let Some(key) = random() else { return wrong(500, "server_error") };
    match executor.book.exchange(field("code"), &hash(&key), now()) {
        Ok(Some((user, link))) => {
            executor.tell(&user, "connected", &link);
            Answer::new(200, json!({ "access_token": key, "token_type": "Bearer" }))
        }
        Ok(None) => wrong(400, "invalid_grant"),
        Err(_) => wrong(500, "server_error"),
    }
}

/// The client's id and secret as a header (RFC 6749, 2.3.1); ours need no escapes.
fn basic(value: &str) -> Option<(String, String)> {
    let (scheme, text) = value.split_once(' ')?;
    let text = scheme.eq_ignore_ascii_case("basic").then(|| STANDARD.decode(text.trim()).ok()).flatten()?;
    let (id, secret) = std::str::from_utf8(&text).ok()?.split_once(':')?;
    Some((id.into(), secret.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    /// A call out (IFTTT's realtime notification) carries the partner's own key in its header and the script's body.
    #[test]
    fn a_call_out_carries_the_key_and_the_body() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/v1/notifications", listener.local_addr().unwrap());
        let asked = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            stream.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 4096];
            // Until the head and as much body as it says.
            loop {
                let n = stream.read(&mut buf).unwrap();
                got.extend_from_slice(&buf[..n]);
                let text = String::from_utf8_lossy(&got).to_lowercase();
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let length = head.lines().find_map(|l| l.strip_prefix("content-length: ")?.parse().ok());
                    if n == 0 || body.len() >= length.unwrap_or(0) {
                        break;
                    }
                }
            }
            stream.write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n").unwrap();
            String::from_utf8(got).unwrap()
        });
        let partner = Partner {
            header: "ifttt-service-key".into(),
            return_url: "https://ifttt.com/channels/yo/authorize".into(),
            key: "the-partners-own-key".into(),
            client_id: "ifttt".into(),
            client_secret: "the-clients-own-secret".into(),
            test: None,
            client: Partner::client().unwrap(),
        };
        let body = json!({ "data": [{ "user_id": "OUT" }] });
        assert!(partner.call(&url, &body));
        let asked = asked.join().unwrap();
        let (head, sent) = asked.split_once("\r\n\r\n").unwrap();
        let head = head.to_lowercase();
        assert!(head.starts_with("post /v1/notifications http/1.1"), "{head}");
        assert!(head.contains("\r\nifttt-service-key: the-partners-own-key"), "{head}");
        assert!(head.contains("\r\ncontent-type: application/json"), "{head}");
        assert_eq!(serde_json::from_str::<Value>(sent).unwrap(), body);
    }

    #[test]
    fn a_client_says_who_it_is_in_a_header() {
        let of = |text: &str| basic(&format!("basic {}", STANDARD.encode(text)));
        assert_eq!(of("ifttt:a:b"), Some(("ifttt".into(), "a:b".into())));
        assert!(of("ifttt").is_none() && basic("Bearer aTpz").is_none() && basic("Basic !").is_none());
    }
}
