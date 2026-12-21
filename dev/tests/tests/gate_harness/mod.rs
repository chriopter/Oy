//! The release gates' harness (Oy 0.7.0, #37): a hub on a free port of localhost serving the app `duo` (devices
//! added), clients over plain HTTP, and the device under test in a process of its own, so its peak memory (VmHWM),
//! its time and every request it sends are its alone. Shared by `gates.rs` (and `gates_prekeys.rs`, which needs
//! `--stateless`).
//!
//! A child is this test binary again, run with the filter `gate_child` and `OY_GATE_ROLE` set: it prints one line
//! `GATE {json}` with what it measured.
#![allow(dead_code)]

use oy_client::demo::Demo;
use oy_client::ohttp::Ohttp;
use oy_client::statedb::{DbStore, StateDb};
use oy_client::{Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Client = oy_client::Client<Demo>;

pub const APP: &str = "duo";
/// The state key of every device a child keeps on disk (a test's: an app keeps it in the keychain).
const STATE_KEY: [u8; 32] = [7; 32];

/// The test's hub: its address and the app's zk public params.
pub struct TestHub {
    pub url: String,
    pub zk: Vec<u8>,
}

/// A hub serving `duo` (a device may be added to an account) on a free port of localhost, in a thread of this
/// process; it lives as long as the process.
pub fn hub() -> TestHub {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut config = Config::for_tests();
            let mut duo = AppConfig::for_tests(APP);
            duo.add_devices = true;
            let zk = duo.zk_params.clone();
            config.apps = vec![duo];
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk)).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).expect("the app's zk params");
    TestHub { url, zk: zkgroup::serialize(&secret.get_public_params()) }
}

/// Every request a client sends, by method and path (ids cut off), counted.
#[derive(Default)]
pub struct Requests(Mutex<BTreeMap<String, u64>>);

impl Requests {
    pub fn total(&self) -> u64 {
        self.0.lock().unwrap().values().sum()
    }

    /// The most frequent, for the report: what a client spends its requests on.
    pub fn top(&self) -> Value {
        let mut all: Vec<(String, u64)> = self.0.lock().unwrap().iter().map(|(k, v)| (k.clone(), *v)).collect();
        all.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
        all.truncate(8);
        json!(all)
    }
}

/// To the hub inside OHTTP, as an app of `duo` sends its requests; each counted.
pub struct Http {
    inside: Ohttp,
    pub requests: Arc<Requests>,
}

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        // `/v1/inbox/USER` and the like: the kind of request, not whom it is about.
        let kind: Vec<&str> = path.split('?').next().unwrap_or("").split('/').take(3).collect();
        *self.requests.0.lock().unwrap().entry(format!("{method} {}", kind.join("/"))).or_default() += 1;
        self.inside.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.inside.authenticated()
    }
}

/// The line under OHTTP (`Yo-App: duo/cli/1`).
struct Line {
    base: String,
    client: reqwest::blocking::Client,
}

impl Transport for Line {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request =
            self.client.request(method.parse().unwrap(), format!("{}{}", self.base, path)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request = request.header(oyip::net::api::HEADER_APP, format!("{APP}/cli/1"));
        let response = request.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

pub fn http(url: &str) -> Arc<Http> {
    let line = Arc::new(Line {
        base: url.to_owned(),
        client: reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build().unwrap(),
    });
    let config = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    Arc::new(Http { inside: Ohttp::new(line.clone(), line, vec![config]), requests: Arc::default() })
}

/// A client set up as an app sets one up at each start: the hub's key pinned, the app's zk params.
pub fn ready(mut client: Client, zk: &[u8]) -> Client {
    client.set_hub_keys(vec![oy_hub::config::hub_public_key(&oy_hub::config::TEST_HUB_KEY)]);
    client.set_zk_params(zk).unwrap();
    client
}

/// A new account (`secret` none) or a new device of one (its account secret), in memory.
pub fn register(transport: Arc<dyn Transport>, name: &str, secret: Option<[u8; 32]>, zk: &[u8]) -> Client {
    ready(Client::register_username(transport, name, secret, None, Push::none()).unwrap(), zk)
}

/// Syncs until an event `found` came (ten rounds of up to a second).
pub fn until(c: &mut Client, found: impl Fn(&Event<Demo>) -> bool) -> Vec<Event<Demo>> {
    let mut all = Vec::new();
    for _ in 0..20 {
        let events = c.sync(1).unwrap();
        c.acknowledge_only(|_| true);
        let hit = events.iter().any(&found);
        all.extend(events);
        if hit {
            return all;
        }
    }
    panic!("never came: {all:?}");
}

pub fn text_is(wanted: &str) -> impl Fn(&Event<Demo>) -> bool + '_ {
    move |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == wanted)
}

/// A contact asks the hub about a user's devices once a minute (spec 3.2): its clock that many minutes on, so a
/// device added just now is asked about again.
pub fn minutes_later(c: &mut Client, minutes: u64) {
    let wall = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    c.set_clock(Arc::new(move || wall() + minutes * 61_000));
}

/// A user id no account has: a friend in the storage only (the account's list of thousands, made fast).
pub fn ghost(i: u64) -> String {
    format!("{:032x}", (i as u128 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835))
}

/// This process's peak resident memory (VmHWM) and its resident memory now (VmRSS), KiB.
pub fn memory_kib() -> (u64, u64) {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let field = |name: &str| {
        status
            .lines()
            .find(|l| l.starts_with(name))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse().ok())
            .unwrap_or(0)
    };
    let (peak, now) = (field("VmHWM:"), field("VmRSS:"));
    // No measurement is no pass: a 0 would meet any limit.
    assert!(peak > 0 && now > 0, "no VmHWM/VmRSS in /proc/self/status");
    (peak, now)
}

pub fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| panic!("{name} not set"))
}

pub fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

/// A scratch directory of this run, removed when dropped.
pub struct Scratch(pub PathBuf);

impl Scratch {
    pub fn new(tag: &str) -> Scratch {
        let base = std::env::var_os("OY_GATE_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        let dir = base.join(format!("oy-gate-{tag}-{}-{}", std::process::id(), oy_client::wall_ms()));
        std::fs::create_dir_all(&dir).unwrap();
        Scratch(dir)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// What a child measured, or why it has nothing.
pub type Measured = Result<Value, String>;

/// Runs a child in role `role` with `vars`, at most `timeout`; its `GATE` line.
pub fn child(role: &str, vars: &[(&str, String)], timeout: Duration) -> Measured {
    spawn(role, vars).finish(timeout)
}

/// A child process; killed and reaped if dropped before `finish` (a test that failed on the way).
pub struct Child(Option<std::process::Child>, Instant);

impl Drop for Child {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

pub fn spawn(role: &str, vars: &[(&str, String)]) -> Child {
    let exe = std::env::current_exe().unwrap();
    let mut command = std::process::Command::new(exe);
    command
        .args(["gate_child", "--exact", "--ignored", "--nocapture", "--test-threads", "1"])
        .env("OY_GATE_ROLE", role)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in vars {
        command.env(k, v);
    }
    Child(Some(command.spawn().expect("the test binary again")), Instant::now())
}

impl Child {
    pub fn finish(mut self, timeout: Duration) -> Measured {
        let child = self.0.as_mut().expect("running");
        loop {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            if self.1.elapsed() > timeout {
                return Err(format!("no answer within {} s (killed)", timeout.as_secs()));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let output = self.0.take().expect("running").wait_with_output().unwrap();
        let out = String::from_utf8_lossy(&output.stdout);
        // libtest writes "test gate_child ... " before what the test prints: the line may start after it.
        match out.lines().find_map(|l| l.find("GATE {").map(|at| &l[at + 5..])) {
            Some(line) => serde_json::from_str(line).map_err(|e| format!("{e}: {line}")),
            None => {
                let err = String::from_utf8_lossy(&output.stderr);
                let tail = |s: &str| s.chars().rev().take(1500).collect::<String>().chars().rev().collect::<String>();
                Err(format!("failed: {}\n{}", tail(&out), tail(&err)))
            }
        }
    }
}

/// The child's side: runs the role `OY_GATE_ROLE` names (`extra` first, then the built-in ones) and prints its line.
/// A run without `OY_GATE_ROLE` (someone running every ignored test) does nothing.
pub fn child_main(extra: impl Fn(&str) -> Option<Value>) {
    let Ok(role) = std::env::var("OY_GATE_ROLE") else { return };
    let out = extra(&role).unwrap_or_else(|| match role.as_str() {
        "link" => role_link(),
        "answer" => role_answer(),
        other => panic!("no role {other}"),
    });
    println!("\nGATE {out}");
}

fn database(dir: &Path) -> Arc<StateDb> {
    std::fs::create_dir_all(dir).unwrap();
    Arc::new(StateDb::open_fresh(dir.join("state.db"), STATE_KEY, Arc::new(|_| {})).expect("the state database"))
}

/// A device of the account `OY_GATE_NAME` (account secret `OY_GATE_SECRET`, hex) made in `dir`, saved there as the
/// CLI saves one.
pub fn link_device(dir: &Path, transport: Arc<dyn Transport>, zk: &[u8]) -> oy_client::Result<Client> {
    let secret: [u8; 32] = hex32(&env("OY_GATE_SECRET"));
    let db = database(dir);
    let store = Arc::new(DbStore::new(db.clone(), None, None).read_on_demand());
    let client = Client::register_username_saved(
        transport.clone(),
        store,
        STATE_KEY,
        &env("OY_GATE_NAME"),
        Some(secret),
        None,
        None,
        Push::none(),
        None,
    )?;
    // Read on demand from the registration on (`DbStore::read_on_demand`), as the CLI.
    drop((db, transport));
    Ok(ready(client, zk))
}

/// The device saved in `dir`, opened as the CLI opens it at a start.
pub fn open_device(dir: &Path, transport: Arc<dyn Transport>, zk: &[u8]) -> oy_client::Result<Client> {
    // As the CLI opens it: read on demand (sessions, contacts, friends each when used).
    Ok(ready(Client::open_backed(transport, database(dir), STATE_KEY)?, zk))
}

pub fn hex32(text: &str) -> [u8; 32] {
    (0..32).map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap()
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn ms(since: Instant) -> u64 {
    since.elapsed().as_millis() as u64
}

/// `link`: a new device of the account, linked as a phone or tablet is (registered with the account secret), then
/// what an app does at its first start: sync, maintenance, sync. Ready = that done. Then one more round (what a
/// device does in the background in its first minute), counted apart.
fn role_link() -> Value {
    let started = Instant::now();
    let dir = PathBuf::from(env("OY_GATE_DIR"));
    let zk = oyip::unb64(&env("OY_GATE_ZK")).unwrap();
    let line = http(&env("OY_GATE_HUB"));
    let requests = line.requests.clone();
    let run = || -> oy_client::Result<Value> {
        let mut c = link_device(&dir, line.clone(), &zk)?;
        c.sync(0)?;
        c.maintenance()?;
        c.sync(0)?;
        c.acknowledge_only(|_| true);
        let ready_ms = ms(started);
        let ready_requests = requests.total();
        c.maintenance()?;
        c.sync(0)?;
        c.acknowledge_only(|_| true);
        // Counted a page at a time, never listed (the list of 100,000 would be the measurement).
        let (friends, blocked) = c.friend_counts();
        Ok(json!({
            "ready_ms": ready_ms,
            "requests_ready": ready_requests,
            "requests": requests.total(),
            "top": requests.top(),
            "friends": friends,
            "blocked": blocked,
            // Known to the new device: fetched, or in the storage to fetch when used (a link fetches none).
            "groups": c.groups().len() + c.stored_groups().len(),
            "contacts": c.contact_count(),
        }))
    };
    let mut out = run().unwrap_or_else(|e| json!({ "error": e.to_string(), "ms": ms(started) }));
    let (peak, now) = memory_kib();
    out["rss_peak_kib"] = json!(peak);
    out["rss_kib"] = json!(now);
    out
}

/// `answer`: the device in `OY_GATE_DIR` starts (as after a reboot) with a Yo `OY_GATE_ASK` waiting, and answers it
/// `re: ASK`. First answer = from the process's start to the answer sent.
fn role_answer() -> Value {
    let started = Instant::now();
    let dir = PathBuf::from(env("OY_GATE_DIR"));
    let zk = oyip::unb64(&env("OY_GATE_ZK")).unwrap();
    let ask = env("OY_GATE_ASK");
    let line = http(&env("OY_GATE_HUB"));
    let requests = line.requests.clone();
    let run = || -> oy_client::Result<Value> {
        let mut c = open_device(&dir, line.clone(), &zk)?;
        let opened_ms = ms(started);
        let deadline = Instant::now() + Duration::from_secs(env_or("OY_GATE_ANSWER_WAIT_S", 120));
        while Instant::now() < deadline {
            let events = c.sync(1)?;
            c.acknowledge_only(|_| true);
            let from = events.iter().find_map(|e| match e {
                Event::Message { user, content: Demo::Text(t), .. } if *t == ask => Some(user.clone()),
                _ => None,
            });
            if let Some(from) = from {
                c.send(&from, Demo::Text(format!("re: {ask}")))?;
                return Ok(json!({ "opened_ms": opened_ms, "answer_ms": ms(started), "requests": requests.total(),
                                  "top": requests.top() }));
            }
        }
        Ok(json!({ "error": "the Yo never came", "opened_ms": opened_ms, "requests": requests.total() }))
    };
    let mut out = run().unwrap_or_else(|e| json!({ "error": e.to_string(), "ms": ms(started) }));
    let (peak, now) = memory_kib();
    out["rss_peak_kib"] = json!(peak);
    out["rss_kib"] = json!(now);
    out
}
