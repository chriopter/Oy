//! `oy-client serve`: the reference client as a service on the mesh (spec 4.5), the smallest one, for Oy's own
//! tests and as a template. Oy starts it (`OY_SVC_SOCKET`, `OY_SVC_STATE`, `OY_SVC_HUB`); its account lives in
//! `$OY_SVC_STATE/client`. The first instance's account is made by hand (`OY_STATE=…/client oy-client register NAME`);
//! every other instance links itself through its node (`/link`) and approves the others (`/link-approve`).
//!
//! What it does, each with a claim, so exactly one instance of the mesh does it:
//! - a text: answers `echo: TEXT`;
//! - `count`: counts in its state (compare and set) and answers the count;
//! - `remind S TEXT`: a timer, S seconds ahead, that sends `reminder: TEXT`;
//! - `hookme`: web calls to `/v1/svc/NAME/hook/…` are told to this user (`hook: BODY`);
//! - `slow S`: holds its claim S seconds (renewing it), then answers `slow: NODE` (a takeover, in tests).
//!
//! Answers name the node that gave them (`(hub-N)`), for tests.
use crate::{configure, database, events, fail, open, state_key, transport, trust_roots, Client, Config};
use oy_client::demo::Demo;
use oy_client::statedb::DbStore;
use oy_client::{Event, Push};
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// One request to the service socket (HTTP/1.1, one per connection): the status and the JSON answer (Null: none).
pub fn call(socket: &Path, method: &str, path: &str, body: Option<&Value>) -> Result<(u16, Value), String> {
    let mut stream = UnixStream::connect(socket).map_err(|e| format!("{}: {e}", socket.display()))?;
    stream.set_read_timeout(Some(Duration::from_secs(90))).map_err(|e| e.to_string())?;
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nhost: oy\r\nconnection: close\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).map_err(|e| e.to_string())?;
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&answer);
    let (head, rest) = text.split_once("\r\n\r\n").ok_or("an answer without a head")?;
    let status: u16 = head.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or("an answer without a status")?;
    let chunked = head.lines().any(|l| l.to_ascii_lowercase().starts_with("transfer-encoding: chunked"));
    let rest = if chunked { unchunk(rest) } else { rest.to_owned() };
    let value =
        if rest.trim().is_empty() { Value::Null } else { serde_json::from_str(&rest).map_err(|e| e.to_string())? };
    Ok((status, value))
}

fn unchunk(mut text: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = text.split_once("\r\n") {
        let Ok(size) = usize::from_str_radix(size.trim(), 16) else { break };
        if size == 0 || rest.len() < size {
            break;
        }
        out.push_str(&rest[..size]);
        text = rest[size..].trim_start_matches("\r\n");
    }
    out
}

/// A message's claim id: the same at every instance of the account (they share its secret), opaque to the hub.
pub fn claim_id(secret: &[u8; 32], user: &str, sent_at_ms: u64) -> String {
    let mut input = b"oy service claim v1\0".to_vec();
    input.extend_from_slice(secret);
    input.extend_from_slice(user.as_bytes());
    input.extend_from_slice(&sent_at_ms.to_be_bytes());
    let digest = oyip::sha256(&input);
    digest[..16].iter().map(|b| format!("{b:02x}")).collect()
}

struct Bot {
    socket: PathBuf,
    /// This node (`OY_SVC_NODE`), named in the answers.
    node: String,
    client: Mutex<Client>,
    secret: [u8; 32],
}

impl Bot {
    fn client(&self) -> std::sync::MutexGuard<'_, Client> {
        self.client.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn call(&self, method: &str, path: &str, body: Option<&Value>) -> (u16, Value) {
        loop {
            match call(&self.socket, method, path, body) {
                // Oy is restarting or has no leader: ask again.
                Ok((503, _)) | Err(_) => std::thread::sleep(Duration::from_millis(500)),
                Ok(answer) => return answer,
            }
        }
    }

    /// Claims `id` until it is decided: the round this instance holds, or None (another did it, or too old).
    fn claim(&self, id: &str, trigger: Value) -> Option<i64> {
        let mut body = trigger;
        body["id"] = json!(id);
        loop {
            let (status, answer) = self.call("POST", "/claim", Some(&body));
            match status {
                200 if answer["done"] == true => return None,
                200 => return answer["round"].as_i64(),
                202 => std::thread::sleep(Duration::from_millis(answer["retry_ms"].as_u64().unwrap_or(500).min(5000))),
                _ => return None,
            }
        }
    }

    /// Marks the round done with its changes: true when it is, false when another round took over.
    fn done(&self, id: &str, round: i64, state: Value, timers: Value) -> Result<bool, (String, Value, i64)> {
        let body = json!({"id": id, "round": round, "state": state, "timers": timers});
        loop {
            let (status, answer) = self.call("POST", "/claim/done", Some(&body));
            match status {
                204 => return Ok(true),
                409 => return Ok(false),
                412 => {
                    let key = answer["key"].as_str().unwrap_or_default().to_owned();
                    return Err((key, answer["value"].clone(), answer["version"].as_i64().unwrap_or(0)));
                }
                _ => {
                    eprintln!("oy-client serve: done: {status} {answer}");
                    std::thread::sleep(Duration::from_secs(1));
                }
            }
        }
    }

    fn state(&self, key: &str) -> (Option<String>, i64) {
        let (status, answer) = self.call("GET", &format!("/state/{key}"), None);
        let version = answer["version"].as_i64().unwrap_or(0);
        match status {
            200 => (answer["value"].as_str().map(str::to_owned), version),
            _ => (None, version),
        }
    }

    fn send(&self, to: &str, text: String) {
        let mut client = self.client();
        if let Err(error) = client.send(to, Demo::Text(text)) {
            eprintln!("oy-client serve: sending: {error}");
        }
    }

    /// One message: claimed, done with its changes, then answered.
    fn message(&self, user: &str, sent_at_ms: u64, text: &str) {
        let id = claim_id(&self.secret, user, sent_at_ms);
        // Its inbox id, when this process received it: its origin node answers first (spec 4.5).
        let inbox = self.client().inbox_of(user, sent_at_ms);
        let Some(round) = self.claim(&id, json!({ "inbox": inbox })) else { return };
        eprintln!("oy-client serve: claimed {id} round {round} on {}", self.node);
        let words: Vec<&str> = text.split_whitespace().collect();
        let reply = match words.as_slice() {
            ["slow", seconds] if seconds.parse::<u64>().is_ok() => {
                // Where tests see who holds it.
                if let Ok(state) = std::env::var("OY_SVC_STATE") {
                    let _ = std::fs::write(PathBuf::from(state).join("holding"), &id);
                }
                let until = std::time::Instant::now() + Duration::from_secs(seconds.parse().unwrap_or(0));
                let mut lost = false;
                while std::time::Instant::now() < until && !lost {
                    std::thread::sleep(Duration::from_secs(2));
                    let (status, _) = self.call("POST", "/claim/renew", Some(&json!({"id": id, "round": round})));
                    lost = status == 409;
                }
                match lost {
                    true => None,
                    false => match self.done(&id, round, json!([]), json!([])) {
                        Ok(true) => Some("slow: done".to_owned()),
                        _ => None,
                    },
                }
            }
            ["count"] => loop {
                let (value, version) = self.state("count");
                let n = value.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) + 1;
                match self.done(
                    &id,
                    round,
                    json!([{"key": "count", "value": n.to_string(), "version": version}]),
                    json!([]),
                ) {
                    Ok(true) => break Some(format!("count: {n}")),
                    Ok(false) => break None,
                    Err(_) => continue,
                }
            },
            ["remind", seconds, rest @ ..] if seconds.parse::<u64>().is_ok() => {
                let due = now_ms() + seconds.parse::<u64>().unwrap_or(0) * 1000;
                let mut timer = [0u8; 8];
                getrandom::fill(&mut timer).unwrap_or_default();
                let timer: String = timer.iter().map(|b| format!("{b:02x}")).collect();
                let data = json!({"to": user, "text": rest.join(" ")}).to_string();
                match self.done(&id, round, json!([]), json!([{"id": timer, "due": due, "data": data}])) {
                    Ok(true) => Some(format!("ok, in {seconds} s")),
                    _ => None,
                }
            }
            ["hookme"] => loop {
                let (_, version) = self.state("hook-user");
                match self.done(&id, round, json!([{"key": "hook-user", "value": user, "version": version}]), json!([]))
                {
                    Ok(true) => break Some("hook ready".to_owned()),
                    Ok(false) => break None,
                    Err(_) => continue,
                }
            },
            _ => match self.done(&id, round, json!([]), json!([])) {
                Ok(true) => Some(format!("echo: {text}")),
                _ => None,
            },
        };
        if let Some(reply) = reply {
            self.send(user, format!("{reply} ({})", self.node));
        }
    }

    fn messages(&self) {
        // What a crash left handed out comes first (the client keeps it until acknowledged): jobs resume.
        let mut pending = self.client().saved_for_app().unwrap_or_default();
        loop {
            for event in &pending {
                if let Event::Message { user, sent_at_ms, content: Demo::Text(text) } = event {
                    self.message(user, *sent_at_ms, text);
                }
            }
            {
                let mut client = self.client();
                client.acknowledge_only(|_| true);
                if let Err(error) = client.after_sync() {
                    eprintln!("oy-client serve: after sync: {error}");
                }
            }
            let wait = self.client().sync_begin(10);
            pending = match wait {
                Ok(wait) => {
                    let answer = wait.send();
                    self.client().sync_end(&wait, answer).unwrap_or_else(|error| {
                        eprintln!("oy-client serve: sync: {error}");
                        std::thread::sleep(Duration::from_secs(1));
                        Vec::new()
                    })
                }
                Err(error) => {
                    eprintln!("oy-client serve: sync: {error}");
                    std::thread::sleep(Duration::from_secs(1));
                    Vec::new()
                }
            };
            if !pending.is_empty() {
                eprintln!("oy-client serve: {}", events(pending.clone()));
            }
        }
    }

    fn timers(&self) {
        loop {
            let (status, answer) = self.call("GET", "/timers/due?wait=20", None);
            if status != 200 {
                continue;
            }
            for timer in answer["timers"].as_array().cloned().unwrap_or_default() {
                let (Some(id), Some(generation), Some(claim)) =
                    (timer["id"].as_str(), timer["generation"].as_i64(), timer["claim"].as_str())
                else {
                    continue;
                };
                let trigger = json!({"timer": {"id": id, "generation": generation}});
                let Some(round) = self.claim(claim, trigger) else { continue };
                let end = json!([{"id": id, "due": null, "generation": generation}]);
                if let Ok(true) = self.done(claim, round, json!([]), end) {
                    let data: Value = serde_json::from_str(timer["data"].as_str().unwrap_or("{}")).unwrap_or_default();
                    if let (Some(to), Some(text)) = (data["to"].as_str(), data["text"].as_str()) {
                        self.send(to, format!("reminder: {text} ({})", self.node));
                    }
                }
            }
        }
    }

    fn hooks(&self) {
        loop {
            let (status, call) = self.call("GET", "/hook?wait=20", None);
            if status != 200 {
                continue;
            }
            let (Some(id), Some(round)) = (call["id"].as_str(), call["round"].as_i64()) else { continue };
            let body = call["body"].as_str().unwrap_or_default().to_owned();
            let to = loop {
                let (to, _) = self.state("hook-user");
                let (count, version) = self.state("hooks");
                let n = count.and_then(|v| v.parse::<u64>().ok()).unwrap_or(0) + 1;
                match self.done(
                    id,
                    round,
                    json!([{"key": "hooks", "value": n.to_string(), "version": version}]),
                    json!([]),
                ) {
                    Ok(true) => break Some((to, n)),
                    Ok(false) => break None,
                    Err(_) => continue,
                }
            };
            let Some((to, n)) = to else { continue };
            let answer = json!({"round": round, "status": 200, "content_type": "application/json",
                                "body": json!({"ok": true, "hooks": n}).to_string()});
            self.call("POST", &format!("/hook/{id}"), Some(&answer));
            if let Some(to) = to {
                self.send(&to, format!("hook: {body} ({})", self.node));
            }
        }
    }

    fn approve_links(&self) {
        loop {
            let (status, answer) = self.call("POST", "/link-approve?wait=20", None);
            let Some(code) = answer["code"].as_str().filter(|_| status == 200) else { continue };
            let approved = oy_client::link::offer(code).and_then(|offer| self.client().link_approve(&offer));
            match approved {
                Ok(()) => eprintln!("oy-client serve: approved a new instance"),
                Err(error) => eprintln!("oy-client serve: a link: {error}"),
            }
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_millis() as u64
}

/// This instance's account: the one in its state, or a new device of the service's account, linked through its node.
fn account(config: &Config, socket: &Path) -> Client {
    let key = state_key(config);
    let db = database(config, key);
    if db.registered::<Demo>().unwrap_or(false) {
        return open(config);
    }
    let transport = transport(config);
    loop {
        let request = oy_client::link::start(transport.as_ref()).unwrap_or_else(|e| fail(format!("a link: {e}")));
        if let Err(error) = call(socket, "POST", "/link", Some(&json!({"code": request.text}))) {
            fail(format!("offering the link: {error}"));
        }
        eprintln!("oy-client serve: no account here: waiting to be linked");
        loop {
            match oy_client::link::wait(transport.as_ref(), &request, 20) {
                Ok(Some(linked)) => {
                    let store = Arc::new(DbStore::new(db.clone(), None, None));
                    let mut client = Client::register_linked(
                        transport.clone(),
                        store,
                        key,
                        &linked,
                        None,
                        Push::none(),
                        config.vault_scope.clone(),
                    )
                    .unwrap_or_else(|e| fail(format!("registering the linked device: {e}")));
                    configure(&mut client, config);
                    let device = client.device_number();
                    let _ = call(socket, "POST", "/instance", Some(&json!({"device": device})));
                    eprintln!("oy-client serve: linked as device {device}");
                    return client;
                }
                Ok(None) => continue,
                // Over (taken, expired): a new one.
                Err(_) => break,
            }
        }
    }
}

/// `serve`: runs until killed.
pub fn serve(mut config: Config) -> ! {
    let socket = PathBuf::from(
        std::env::var("OY_SVC_SOCKET").unwrap_or_else(|_| fail("serve: no OY_SVC_SOCKET (Oy starts it)")),
    );
    let state = PathBuf::from(std::env::var("OY_SVC_STATE").unwrap_or_else(|_| fail("serve: no OY_SVC_STATE")));
    if !config.state_set {
        config.state = state.join("client");
    }
    if config.hub.is_none() {
        config.hub = std::env::var("OY_SVC_HUB").ok();
    }
    // Asked until answered: this process runs for long, and without a trust root its answers would wait for good.
    config.trust_roots = loop {
        match trust_roots(&config) {
            Ok(roots) => break roots,
            Err(error) => eprintln!("oy-client serve: {error}"),
        }
        std::thread::sleep(Duration::from_secs(1));
    };
    let client = account(&config, &socket);
    let device = client.device_number();
    let _ = call(&socket, "POST", "/instance", Some(&json!({"device": device})));
    let secret = client.account_secret();
    let node = std::env::var("OY_SVC_NODE").unwrap_or_default();
    let bot = Arc::new(Bot { socket, node, client: Mutex::new(client), secret });
    for work in [Bot::timers, Bot::hooks, Bot::approve_links] {
        let bot = bot.clone();
        std::thread::spawn(move || work(&bot));
    }
    eprintln!("oy-client serve: device {device} serving");
    bot.messages();
    std::process::exit(0)
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_claim_id_is_the_same_for_the_same_message_and_32_hex() {
        let a = super::claim_id(&[1; 32], "00ff", 7);
        assert_eq!(a, super::claim_id(&[1; 32], "00ff", 7));
        assert_ne!(a, super::claim_id(&[1; 32], "00ff", 8));
        assert_ne!(a, super::claim_id(&[2; 32], "00ff", 7));
        assert_eq!(a.len(), 32);
    }

    #[test]
    fn a_chunked_answer_is_joined() {
        assert_eq!(super::unchunk("5\r\nhello\r\n3\r\n ok\r\n0\r\n\r\n"), "hello ok");
    }
}
