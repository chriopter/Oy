//! `oy-client`: the reference client, the smallest app on Oy (app id `demo`, content `oy_client::demo::Demo`).
//! One account per state directory; every command prints one JSON line.
//!
//! ```text
//! oy-client [--state DIR] [--hub URL] [--trust-root B64]... [--zk-params B64]
//!           [--ohttp-key B64]... [--vault-scope NETWORK/APP] [ACCOUNT] COMMAND
//!   register [NAME]   a new account named NAME (default: ACCOUNT) in the app demo
//!   whoami            this account's user id, name and device
//!   send TO TEXT      a text to a user id or a name
//!   ping TO           a message with nothing
//!   sync [WAIT_S]     what came (events), waiting up to WAIT_S seconds for the first
//!   maintain          what an app runs when it starts or comes to the foreground: receive, answer, refill prekeys
//!   contacts          the contacts
//!   serve             run as a service on the mesh (spec 4.5): Oy starts it so (bot.rs)
//! ```
//! Every flag also comes from the environment: OY_STATE, OY_HUB, OY_TRUST_ROOTS, OY_ZK_PARAMS,
//! OY_OHTTP_KEYS (comma-separated). With no OHTTP key or trust root given, the hub's own are asked of it
//! (`/.well-known/yo-ohttp`, `/.well-known/yo-trust-root`): enough for trying a server; an app pins them.
//!
//! ACCOUNT (letters, digits, `-`, `_`) keeps its state in `$XDG_DATA_HOME/oy-client/ACCOUNT` (default
//! `~/.local/share`) unless `--state` or OY_STATE says otherwise; without it, one account in `~/.local/share/oy-demo`.
//! The hub: `--hub` or OY_HUB; else `--node N`, node N of the local mesh (`oy-deploy local`); else the hub the account
//! registered on (`register` keeps it in the file `hub` of the state directory); else the local mesh's first node (the
//! URL in the file `hub` of `$OY_LOCAL`, default `$XDG_DATA_HOME/oy-local`). So: `oy-client alice register`,
//! `oy-client carol register --node 2`, `oy-client carol send alice Oy`, `oy-client alice sync`.

mod bot;

use oy_client::demo::{Demo, APP};
use oy_client::ohttp::Ohttp;
use oy_client::statedb::{DbStore, Loaded, StateDb};
use oy_client::{Event, Push, Response, Transport};
use oyip::net::api::{OHTTP_KEYS_PATH, TRUST_ROOT_PATH};
use serde_json::{json, Value};
use std::io::Read;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

type Client = oy_client::Client<Demo>;

/// The largest answer taken from the hub.
const MAX_RESPONSE: u64 = 64 << 20;

struct Config {
    state: PathBuf,
    /// `--state` or OY_STATE was given: an ACCOUNT does not move it.
    state_set: bool,
    /// `--node N`: node N of the local mesh.
    node: Option<u32>,
    hub: Option<String>,
    trust_roots: Vec<[u8; 32]>,
    zk_params: Option<Vec<u8>>,
    ohttp_keys: Vec<Vec<u8>>,
    /// `--vault-scope NETWORK/APP` (OY_VAULT_SCOPE): the network and app an account identity is bound to.
    vault_scope: Option<oy_client::vault::VaultScope>,
}

fn vault_scope(what: &str, text: &str) -> oy_client::vault::VaultScope {
    let scope = text.split_once('/').and_then(|(network, app)| oy_client::vault::VaultScope::new(network, app).ok());
    scope.unwrap_or_else(|| fail(format!("{what}: NETWORK/APP, e.g. hub.example/yo")))
}

fn fail(message: impl Into<String>) -> ! {
    println!("{}", json!({ "ok": false, "error": message.into() }));
    std::process::exit(1)
}

fn b64(what: &str, text: &str) -> Vec<u8> {
    oyip::unb64(text.trim()).unwrap_or_else(|_| fail(format!("{what}: base64url")))
}

fn key32(what: &str, text: &str) -> [u8; 32] {
    b64(what, text).try_into().unwrap_or_else(|_| fail(format!("{what}: 32 bytes")))
}

fn env_list(name: &str) -> Vec<String> {
    std::env::var(name).unwrap_or_default().split(',').filter(|s| !s.trim().is_empty()).map(str::to_owned).collect()
}

fn parse(args: &[String]) -> (Config, Vec<String>) {
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let mut config = Config {
        state: std::env::var("OY_STATE")
            .map(PathBuf::from)
            .unwrap_or_else(|_| format!("{home}/.local/share/oy-demo").into()),
        state_set: std::env::var_os("OY_STATE").is_some(),
        node: None,
        hub: std::env::var("OY_HUB").ok(),
        trust_roots: env_list("OY_TRUST_ROOTS").iter().map(|k| key32("OY_TRUST_ROOTS", k)).collect(),
        zk_params: std::env::var("OY_ZK_PARAMS").ok().map(|p| b64("OY_ZK_PARAMS", &p)),
        ohttp_keys: env_list("OY_OHTTP_KEYS").iter().map(|k| b64("OY_OHTTP_KEYS", k)).collect(),
        vault_scope: std::env::var("OY_VAULT_SCOPE").ok().map(|s| vault_scope("OY_VAULT_SCOPE", &s)),
    };
    let mut rest = Vec::new();
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        let mut value = || args.next().cloned().unwrap_or_else(|| fail(format!("{arg}: a value")));
        match arg.as_str() {
            "--state" => {
                config.state = value().into();
                config.state_set = true;
            }
            "--hub" => config.hub = Some(value()),
            "--node" => config.node = Some(value().parse().unwrap_or_else(|_| fail("--node: a number, e.g. 2"))),
            "--trust-root" => config.trust_roots.push(key32("--trust-root", &value())),
            "--zk-params" => config.zk_params = Some(b64("--zk-params", &value())),
            "--ohttp-key" => config.ohttp_keys.push(b64("--ohttp-key", &value())),
            "--vault-scope" => config.vault_scope = Some(vault_scope("--vault-scope", &value())),
            _ => rest.push(arg.clone()),
        }
    }
    (config, rest)
}

/// HTTP to the hub; every request names the app (`Yo-App: demo/cli/1`), as an app on a hub of several apps must.
struct Http {
    base: String,
    client: reqwest::blocking::Client,
}

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let url = format!("{}{}", self.base, path);
        let mut request = self.client.request(method.parse().map_err(|_| "method")?, url).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request = request.header(oyip::net::api::HEADER_APP, format!("{APP}/cli/1"));
        let response = request.send().map_err(|e| e.without_url().to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(MAX_RESPONSE + 1).read_to_end(&mut body).map_err(|_| "the answer broke off")?;
        if body.len() as u64 > MAX_RESPONSE {
            return Err("answer too large".into());
        }
        Ok(Response { status, body })
    }
}

/// OHTTP to the keys the hub itself names, asked for with the first request.
struct Unpinned {
    signed: Arc<Http>,
    anonymous: Arc<Http>,
    ohttp: OnceLock<Ohttp>,
}

impl Unpinned {
    fn ohttp(&self) -> Result<&Ohttp, String> {
        if let Some(ohttp) = self.ohttp.get() {
            return Ok(ohttp);
        }
        let keys = self.anonymous.request("GET", OHTTP_KEYS_PATH, &[], &[])?;
        if keys.status != 200 {
            return Err(format!("the hub has no OHTTP keys ({})", keys.status));
        }
        let configs = oyip::net::ohttp::decode_list(&keys.body).map_err(|e| e.to_string())?;
        Ok(self.ohttp.get_or_init(|| Ohttp::new(self.signed.clone(), self.anonymous.clone(), configs)))
    }
}

impl Transport for Unpinned {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.ohttp()?.request(method, path, headers, body)
    }

    fn request_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        self.ohttp()?.request_headers(method, path, headers, body)
    }
}

/// A connection of its own to the hub.
fn line(config: &Config) -> Arc<Http> {
    let base = config.hub.clone().unwrap_or_else(|| fail("no hub: --hub URL or OY_HUB"));
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()
        .unwrap_or_else(|e| fail(format!("http: {e}")));
    Arc::new(Http { base, client })
}

/// The trust roots given, else the hub's own (none if it has none). Without one nothing goes sealed (spec 4.1), and
/// what goes to someone whose key is here waits for good.
fn trust_roots(config: &Config) -> Result<Vec<[u8; 32]>, String> {
    if !config.trust_roots.is_empty() {
        return Ok(config.trust_roots.clone());
    }
    let root = line(config).request("GET", TRUST_ROOT_PATH, &[], &[])?;
    match root.status {
        200 => Ok(vec![root.body.try_into().map_err(|_| "the hub's trust root is not 32 bytes")?]),
        404 => Ok(Vec::new()),
        status => Err(format!("the hub's trust root: {status}")),
    }
}

fn transport(config: &Config) -> Arc<dyn Transport> {
    let line = || line(config);
    if config.ohttp_keys.is_empty() {
        return Arc::new(Unpinned { signed: line(), anonymous: line(), ohttp: OnceLock::new() });
    }
    Arc::new(Ohttp::new(line(), line(), config.ohttp_keys.clone()))
}

/// The state's key: 32 random bytes in `DIR/key` (0600). A reference client; an app keeps it in the keychain.
fn state_key(config: &Config) -> [u8; 32] {
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&config.state)
        .unwrap_or_else(|e| fail(e.to_string()));
    let path = config.state.join("key");
    if let Ok(bytes) = std::fs::read(&path) {
        return bytes.try_into().unwrap_or_else(|_| fail("state key damaged"));
    }
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).unwrap_or_else(|e| fail(e.to_string()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .unwrap_or_else(|e| fail(e.to_string()));
    std::io::Write::write_all(&mut file, &key).unwrap_or_else(|e| fail(e.to_string()));
    key
}

fn database(config: &Config, key: [u8; 32]) -> Arc<StateDb> {
    let path = config.state.join("state.db");
    Arc::new(StateDb::open_fresh(path, key, Arc::new(|_| {})).unwrap_or_else(|e| fail(format!("state: {e}"))))
}

fn configure(client: &mut Client, config: &Config) {
    // Not to be had now: what waits for it goes with a later command.
    match trust_roots(config) {
        Ok(roots) => client.set_trust_roots(roots),
        Err(error) => eprintln!("oy-client: {error}"),
    }
    if let Some(scope) = &config.vault_scope {
        client.set_vault_scope(scope.clone());
    }
    if let Some(params) = &config.zk_params {
        client.set_zk_params(params).unwrap_or_else(|e| fail(format!("--zk-params: {e}")));
    }
}

fn open(config: &Config) -> Client {
    let key = state_key(config);
    let db = database(config, key);
    let store = DbStore::new(db.clone(), None, None);
    match store.load(&key).unwrap_or_else(|e| fail(format!("state: {e}"))) {
        Loaded::Newer { word, state, records } => {
            let (mut client, _) = Client::from_snapshot(transport(config), *state, records, false)
                .unwrap_or_else(|e| fail(e.to_string()));
            client
                .persist_to(Arc::new(DbStore::new(db, Some(word), None)), key)
                .unwrap_or_else(|e| fail(e.to_string()));
            configure(&mut client, config);
            client
        }
        Loaded::Same | Loaded::Gone => fail("no account here: register NAME"),
    }
}

fn event(event: &Event<Demo>) -> Value {
    let content = |content: &Demo| match content {
        Demo::Ping => json!({ "kind": "ping" }),
        Demo::Text(text) => json!({ "kind": "text", "text": text }),
        Demo::Media(media) => json!({ "kind": "media", "size": media.size }),
        other => json!({ "kind": format!("{other:?}") }),
    };
    match event {
        Event::Message { user, sent_at_ms, content: c } => {
            json!({ "event": "message", "from": user, "sent_at_ms": sent_at_ms, "content": content(c) })
        }
        Event::GroupMessage { group, user, sent_at_ms, content: c } => {
            json!({ "event": "group_message", "group": group, "from": user, "sent_at_ms": sent_at_ms, "content": content(c) })
        }
        Event::Sent { user, sent_at_ms, content: c } => {
            json!({ "event": "sent", "to": user, "sent_at_ms": sent_at_ms, "content": content(c) })
        }
        other => json!({ "event": format!("{other:?}") }),
    }
}

fn events(events: Vec<Event<Demo>>) -> Value {
    Value::Array(events.iter().map(event).collect())
}

/// The commands; a first word that is none of them names an account (`oy-client alice register`).
const COMMANDS: [&str; 8] = ["register", "whoami", "send", "ping", "sync", "maintain", "contacts", "serve"];

/// `[ACCOUNT] COMMAND ...`: the account, if the first word names one, and the command's words.
fn split_account<'a>(words: &'a [&'a str]) -> (Option<&'a str>, &'a [&'a str]) {
    match words {
        [first, rest @ ..] if !rest.is_empty() && !COMMANDS.contains(first) => (Some(*first), rest),
        _ => (None, words),
    }
}

/// An account's name is a directory's: letters, digits, `-` and `_`, at most 64.
fn account_valid(account: &str) -> bool {
    !account.is_empty()
        && account.len() <= 64
        && account.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// `$XDG_DATA_HOME` when it is an absolute path, else `$HOME/.local/share`.
fn data_home(xdg: Option<&str>, home: &str) -> PathBuf {
    match xdg {
        Some(dir) if dir.starts_with('/') => dir.into(),
        _ => PathBuf::from(home).join(".local/share"),
    }
}

/// The URL in the file `hub` of a directory: of the local mesh (its first node, `oy-deploy local up` writes it) or of
/// an account's state (the hub it registered on).
fn hub_in(dir: &std::path::Path) -> Option<String> {
    let url = std::fs::read_to_string(dir.join("hub")).ok()?;
    let url = url.trim();
    (!url.is_empty()).then(|| url.to_owned())
}

/// Node N of the local mesh: its URL from `state.json` (`oy-deploy local`: `{"nodes": [{"id": "hub-N", "http": PORT}]}`).
fn local_node(local_dir: &std::path::Path, n: u32) -> Option<String> {
    let state: Value = serde_json::from_slice(&std::fs::read(local_dir.join("state.json")).ok()?).ok()?;
    let id = format!("hub-{n}");
    let node = state["nodes"].as_array()?.iter().find(|node| node["id"] == id.as_str())?;
    Some(format!("http://127.0.0.1:{}", node["http"].as_u64()?))
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (mut config, command) = parse(&args);
    let words: Vec<&str> = command.iter().map(String::as_str).collect();
    let (account, words) = split_account(&words);
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".into());
    let data = data_home(std::env::var("XDG_DATA_HOME").ok().as_deref(), &home);
    if let Some(account) = account {
        if !account_valid(account) {
            fail("ACCOUNT: letters, digits, - and _");
        }
        if !config.state_set {
            config.state = data.join("oy-client").join(account);
        }
    }
    let local = std::env::var("OY_LOCAL").map(PathBuf::from).unwrap_or_else(|_| data.join("oy-local"));
    if config.hub.is_none() {
        if let Some(n) = config.node {
            config.hub = Some(local_node(&local, n).unwrap_or_else(|| fail(format!("no node {n} in the local mesh"))));
        }
    }
    config.hub = config.hub.take().or_else(|| hub_in(&config.state)).or_else(|| hub_in(&local));
    let out = match words {
        ["register"] if account.is_some() => register(&config, account.unwrap_or_default()),
        ["register", name] => register(&config, name),
        ["whoami"] => {
            let client = open(&config);
            json!({ "ok": true, "user": client.user_id(), "username": client.username(), "device": client.device_number() })
        }
        ["send", to, text @ ..] if !text.is_empty() => {
            let mut client = open(&config);
            let sent = client.send(to, Demo::Text(text.join(" "))).unwrap_or_else(|e| fail(e.to_string()));
            json!({ "ok": true, "events": events(sent) })
        }
        ["ping", to] => {
            let mut client = open(&config);
            let sent = client.send_ping(to).unwrap_or_else(|e| fail(e.to_string()));
            json!({ "ok": true, "events": events(sent) })
        }
        ["sync"] | ["sync", _] => {
            let wait = words.get(1).map(|w| w.parse().unwrap_or_else(|_| fail("WAIT_S: seconds"))).unwrap_or(0);
            let mut client = open(&config);
            let got = client.sync(wait).unwrap_or_else(|e| fail(e.to_string()));
            client.acknowledge_only(|_| true);
            json!({ "ok": true, "events": events(got) })
        }
        ["maintain"] => {
            let mut client = open(&config);
            let got = client.maintenance().unwrap_or_else(|e| fail(e.to_string()));
            json!({ "ok": true, "events": events(got) })
        }
        ["serve"] => bot::serve(config),
        ["contacts"] => {
            let client = open(&config);
            let list: Vec<Value> = client
                .contacts()
                .into_iter()
                .map(|c| json!({ "user": c.user, "handles": c.handles, "accepted": c.accepted }))
                .collect();
            json!({ "ok": true, "contacts": list })
        }
        _ => {
            fail("usage: oy-client [flags] [ACCOUNT] register [NAME] | whoami | send TO TEXT | ping TO | sync [WAIT_S] | maintain | contacts | serve")
        }
    };
    println!("{out}");
}

/// `register NAME`: a new account in the state directory.
fn register(config: &Config, name: &str) -> Value {
    let key = state_key(config);
    let db = database(config, key);
    if db.registered::<Demo>().unwrap_or(false) {
        fail("registered already");
    }
    let store = Arc::new(DbStore::new(db, None, None));
    let mut client =
        Client::register_username_saved(transport(config), store, key, name, None, None, None, Push::none(), None)
            .unwrap_or_else(|e| fail(e.to_string()));
    configure(&mut client, config);
    if let Some(hub) = &config.hub {
        // Later commands of this account go to the hub it registered on, unless told otherwise.
        std::fs::write(config.state.join("hub"), format!("{hub}\n")).unwrap_or_else(|e| fail(e.to_string()));
    }
    json!({ "ok": true, "user": client.user_id(), "username": client.username(), "device": client.device_number() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_first_word_that_is_no_command_names_the_account() {
        assert_eq!(split_account(&["alice", "register"]), (Some("alice"), &["register"][..]));
        assert_eq!(split_account(&["alice", "send", "bob", "Oy!"]), (Some("alice"), &["send", "bob", "Oy!"][..]));
        assert_eq!(split_account(&["register", "alice"]), (None, &["register", "alice"][..]));
        assert_eq!(split_account(&["sync", "5"]), (None, &["sync", "5"][..]));
        assert_eq!(split_account(&["whoami"]), (None, &["whoami"][..]));
        assert_eq!(split_account(&["alice"]), (None, &["alice"][..]), "a word alone is a (wrong) command");
    }

    #[test]
    fn an_account_name_is_safe_as_a_directory() {
        assert!(account_valid("alice") && account_valid("bob_2") && account_valid("x-y"));
        for bad in ["", "..", "a/b", "a b", "ä", &"a".repeat(65)] {
            assert!(!account_valid(bad), "{bad:?}");
        }
    }

    #[test]
    fn the_data_home_is_xdg_when_absolute() {
        assert_eq!(data_home(Some("/data"), "/home/u"), PathBuf::from("/data"));
        assert_eq!(data_home(Some("rel"), "/home/u"), PathBuf::from("/home/u/.local/share"));
        assert_eq!(data_home(None, "/home/u"), PathBuf::from("/home/u/.local/share"));
    }

    #[test]
    fn a_hub_is_the_url_in_a_directory_s_hub_file() {
        let dir = std::env::temp_dir().join(format!("oy-client-hub-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(hub_in(&dir), None, "none there");
        std::fs::write(dir.join("hub"), "http://127.0.0.1:8080\n").unwrap();
        assert_eq!(hub_in(&dir).as_deref(), Some("http://127.0.0.1:8080"));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn node_n_is_found_in_the_local_mesh_s_state() {
        let dir = std::env::temp_dir().join(format!("oy-client-node-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert_eq!(local_node(&dir, 2), None, "no local mesh");
        let state =
            r#"{"nodes": [{"id": "hub-1", "http": 8080, "mesh": 7400}, {"id": "hub-2", "http": 8083, "mesh": 7401}]}"#;
        std::fs::write(dir.join("state.json"), state).unwrap();
        assert_eq!(local_node(&dir, 2).as_deref(), Some("http://127.0.0.1:8083"));
        assert_eq!(local_node(&dir, 1).as_deref(), Some("http://127.0.0.1:8080"));
        assert_eq!(local_node(&dir, 3), None);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
