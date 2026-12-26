//! Real nodes for the tests of `group_size.rs`: the binary `OY_BIN` (this build's `oy`, or another release's), one or
//! three nodes of a mesh of their own on localhost, the test hubs' keys, the app `demo` with devices added; and the
//! line of a client to them, which counts what it sends.
#![allow(dead_code)]

use oy_client::demo::Demo;
use oy_client::ohttp::Ohttp;
use oy_client::{Push, Response, Transport};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicI64, AtomicU16, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub type Client = oy_client::Client<Demo>;

pub const APP: &str = "demo";

fn run(bin: &Path, dir: &Path, args: &[&str]) -> String {
    let out = Command::new(bin).current_dir(dir).env_clear().args(args).output().expect("the hub's binary");
    assert!(out.status.success(), "oy {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// A free port below the ephemeral range, each once per process.
fn port() -> u16 {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        let port = 12_000 + ((std::process::id() % 60) as u16 * 100 + n) % 6000;
        if std::net::TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

pub struct Node {
    dir: PathBuf,
    pub url: String,
    /// The binary it runs from its next start on.
    pub bin: PathBuf,
    /// The CPU it is pinned to (a server has one); none: any.
    cpu: Option<usize>,
    child: Option<Child>,
}

impl Drop for Node {
    fn drop(&mut self) {
        if let Some(child) = &mut self.child {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Node {
    fn start(&mut self, env: &[(&str, String)]) {
        let file = self.dir.join("oy.toml");
        let text = fs::read_to_string(&file).unwrap();
        let mut lines: Vec<&str> = text.lines().filter(|l| !l.starts_with("collect_deletes_s")).collect();
        let collect = COLLECT_DELETES_S.load(Ordering::Relaxed);
        let line = format!("collect_deletes_s = {collect}");
        if collect >= 0 && self.bin == binary() {
            lines.insert(0, &line);
        }
        fs::write(&file, lines.join("\n") + "\n").unwrap();
        let mut command = match self.cpu {
            Some(cpu) => {
                let mut command = Command::new("taskset");
                command.arg("-c").arg(cpu.to_string()).arg(&self.bin);
                command
            }
            None => Command::new(&self.bin),
        };
        command
            .current_dir(&self.dir)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("TOKIO_WORKER_THREADS", if self.cpu.is_some() { "1" } else { "2" })
            .env("YO_BLOB_MIN_FREE_MB", "0")
            .env("YO_OHTTP_PQ_KEY_FILE", "pq.key")
            // Rates per address count by `CF-Connecting-IP`; a request without one is the server's own, uncounted.
            .env("YO_TRUST_CLOUDFLARE", "1")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .args(["--config", "oy.toml"])
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.dir.join("oy.log")).unwrap());
        self.child = Some(command.spawn().expect("the hub starts"));
    }

    /// SIGTERM, as systemd stops it, and waits.
    pub fn stop(&mut self) {
        let mut child = self.child.take().expect("running");
        assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
        child.wait().unwrap();
    }

    /// As a crash: SIGKILL.
    pub fn kill(&mut self) {
        let mut child = self.child.take().expect("running");
        child.kill().unwrap();
        child.wait().unwrap();
    }

    /// Starts it on its data; `ready` waits until it serves.
    pub fn begin(&mut self) {
        self.start(&[]);
    }

    /// `begin` with more environment variables.
    pub fn begin_with(&mut self, env: &[(&str, String)]) {
        self.start(env);
    }

    /// The first row of `query` on its `stray.db`, two numbers.
    pub fn stray(&self, query: &str) -> (u64, u64) {
        let read = rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY;
        let db = rusqlite::Connection::open_with_flags(self.dir.join("data/stray.db"), read).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        db.query_row(query, [], |r| Ok((r.get(0)?, r.get(1)?))).unwrap()
    }

    pub fn status(&self) -> Value {
        serde_json::from_str(&self.command(&["status", "--json"])).unwrap()
    }

    pub fn command(&self, args: &[&str]) -> String {
        run(&self.bin, &self.dir, &[args, &["--config", "oy.toml"]].concat())
    }

    /// `[apps.demo]` with `section` (its `min_build` and the like) and `limits`.
    pub fn configure(&self, section: &str, limits: &str) {
        let listen = &self.url["http://".len()..];
        let text = format!("listen = \"{listen}\"\n[mail]\nenabled = true\n[apps.{APP}]\nlink = true\n{section}\n[apps.{APP}.limits]\n{limits}\n");
        fs::write(self.dir.join("oy.toml"), text).unwrap();
    }

    /// `/.well-known/yo-hub`, once it answers.
    pub fn features(&self) -> Option<Value> {
        let answer = Line::new(&self.url, 0).request("GET", oyip::net::api::FEATURES_PATH, &[], &[]).ok()?;
        (answer.status == 200).then(|| serde_json::from_slice(&answer.body).ok()).flatten()
    }

    pub fn ready(&self) {
        let end = Instant::now() + Duration::from_secs(60);
        while self.features().is_none() {
            let log = || fs::read_to_string(self.dir.join("oy.log")).unwrap_or_default();
            assert!(Instant::now() < end, "{} never served: {}", self.url, log());
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// CPU time used so far, ms, and bytes written to the disk.
    fn used(&self) -> (u64, u64) {
        let Some(child) = &self.child else { return (0, 0) };
        let stat = fs::read_to_string(format!("/proc/{}/stat", child.id())).unwrap_or_default();
        let fields: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split_whitespace().collect();
        let ticks = |i: usize| fields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        let io = fs::read_to_string(format!("/proc/{}/io", child.id())).unwrap_or_default();
        let written = io.lines().find_map(|l| l.strip_prefix("write_bytes: ")).and_then(|v| v.parse().ok());
        ((ticks(11) + ticks(12)) * 10, written.unwrap_or(0))
    }

    /// Its resident memory's peak, KiB.
    fn peak_kib(&self) -> u64 {
        let Some(child) = &self.child else { return 0 };
        let status = fs::read_to_string(format!("/proc/{}/status", child.id())).unwrap_or_default();
        let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap_or("");
        line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0)
    }
}

pub struct Mesh {
    pub nodes: Vec<Node>,
    pub zk: Vec<u8>,
    root: PathBuf,
}

impl Drop for Mesh {
    fn drop(&mut self) {
        self.nodes.clear();
        if std::env::var_os("OY_KEEP").is_none() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

/// The first node's CPU, the others' after it: `OY_HUB_CPU`.
fn first_cpu() -> usize {
    std::env::var("OY_HUB_CPU").map_or(0, |n| n.parse().unwrap())
}

/// `collect_deletes_s` of the nodes that run `OY_BIN` from their next start on (an older release refuses the key);
/// below zero: not named.
pub static COLLECT_DELETES_S: AtomicI64 = AtomicI64::new(-1);

/// The hub's binary: `OY_BIN`.
pub fn binary() -> PathBuf {
    std::env::var_os("OY_BIN").map(PathBuf::from).expect("OY_BIN: the `oy` to run")
}

impl Mesh {
    /// `n` nodes of `bin` in one mesh, their app with `section` and `limits`; `pinned`: each on a CPU of its own.
    pub fn start(bin: &Path, n: usize, section: &str, limits: &str, pinned: bool) -> Mesh {
        let base = std::env::var_os("OY_GATE_TMP").map(PathBuf::from).unwrap_or_else(std::env::temp_dir);
        // Tests side by side start meshes in the same millisecond.
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let n_th = NEXT.fetch_add(1, Ordering::Relaxed);
        let root = base.join(format!("oy-mesh-{}-{}-{n_th}", std::process::id(), oy_client::wall_ms()));
        fs::create_dir_all(&root).unwrap();
        let operator = root.join("operator.key");
        let pin = run(bin, &root, &["operator-key", "new", operator.to_str().unwrap()]).trim().to_owned();
        let mesh = "groups";
        let mut nodes: Vec<Node> = Vec::new();
        for i in 0..n {
            let dir = root.join(format!("node-{i}"));
            fs::create_dir_all(&dir).unwrap();
            let keys = dir.join(APP);
            run(bin, &dir, &["test-keys", keys.to_str().unwrap()]);
            fs::write(dir.join("pq.key"), oy_hub::config::TEST_OHTTP_PQ_KEY).unwrap();
            let mut murmur: toml::Table =
                toml::from_str(include_str!("../../../../server/tests/fixtures/node.toml")).unwrap();
            let node = murmur["node"].as_table_mut().unwrap();
            node.insert("id".into(), format!("hub-{i}").into());
            node.insert("zone".into(), format!("zone-{i}").into());
            node.insert("listen".into(), format!("127.0.0.1:{}", port()).into());
            node.insert("data_dir".into(), "data".into());
            let cluster = murmur["cluster"].as_table_mut().unwrap();
            cluster.insert("mesh".into(), mesh.into());
            cluster.insert("operator_keys".into(), toml::Value::Array(vec![pin.clone().into()]));
            fs::write(dir.join("murmur.toml"), toml::to_string(&murmur).unwrap()).unwrap();
            let url = format!("http://127.0.0.1:{}", port());
            let mut node = Node { dir, url, bin: bin.into(), cpu: pinned.then_some(first_cpu() + i), child: None };
            node.configure(section, limits);
            if i == 0 {
                node.start(&[("YO_MURMUR_NEW_MESH", "1".to_owned())]);
            } else {
                let key = node.command(&["node-key", "new"]).trim().to_owned();
                let member: Value = serde_json::from_str(&nodes[0].command(&["status", "--json"])).unwrap();
                let via = format!("{}={}", member["addr"].as_str().unwrap(), member["key_id"].as_str().unwrap());
                let name = format!("hub-{i}");
                let args =
                    ["authorize", "--operator-key", operator.to_str().unwrap(), "--node-pub", &key, "--name", &name];
                let token = run(bin, &root, &[&args[..], &["--mesh", mesh, "--via", &via]].concat()).trim().to_owned();
                node.start(&[("YO_MURMUR_JOIN", token)]);
            }
            node.ready();
            nodes.push(node);
        }
        let zk = zkgroup::ServerSecretParams::generate(oyip::net::api::TEST_ZK_SEED).get_public_params();
        Mesh { nodes, zk: zkgroup::serialize(&zk), root }
    }

    pub fn urls(&self) -> Vec<String> {
        self.nodes.iter().map(|n| n.url.clone()).collect()
    }

    /// Stops node `i` and starts it again on its data, with the binary it has now.
    pub fn restart(&mut self, i: usize) {
        self.nodes[i].stop();
        self.nodes[i].start(&[]);
        self.nodes[i].ready();
    }

    /// Every node again after `kill`: they need each other to serve.
    pub fn start_all(&mut self) {
        self.nodes.iter_mut().for_each(Node::begin);
        self.nodes.iter().for_each(Node::ready);
    }

    /// All nodes together: CPU ms, bytes written.
    pub fn used(&self) -> (u64, u64) {
        self.nodes.iter().map(Node::used).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
    }

    pub fn peak_kib(&self) -> u64 {
        self.nodes.iter().map(Node::peak_kib).max().unwrap_or(0)
    }
}

/// What went over a line: requests by kind, bytes each way, the largest each way (as wrapped, OHTTP's bucket).
#[derive(Default)]
pub struct Traffic {
    pub kinds: Mutex<BTreeMap<String, u64>>,
    pub out: AtomicU64,
    pub into: AtomicU64,
    pub largest_out: AtomicU64,
    pub largest_in: AtomicU64,
    /// Requests refused by a limit, as the client saw them.
    pub limited: AtomicU64,
}

impl Traffic {
    /// What it was since the last `take`.
    pub fn take(&self) -> Value {
        let kinds = std::mem::take(&mut *self.kinds.lock().unwrap());
        json!({
            "requests": kinds.values().sum::<u64>(),
            "kinds": kinds,
            "out": self.out.swap(0, Ordering::Relaxed),
            "in": self.into.swap(0, Ordering::Relaxed),
            "largest_out": self.largest_out.swap(0, Ordering::Relaxed),
            "largest_in": self.largest_in.swap(0, Ordering::Relaxed),
            "limited": self.limited.swap(0, Ordering::Relaxed),
        })
    }
}

/// The line under OHTTP: each request `rtt_ms` longer (the network between a phone and the hub).
pub struct Line {
    base: String,
    rtt: Duration,
    client: reqwest::blocking::Client,
    /// The address the hub counts it by (`CF-Connecting-IP`): each line is a client at a place of its own.
    address: Option<String>,
    pub traffic: Arc<Traffic>,
}

impl Line {
    pub fn new(url: &str, rtt_ms: u64) -> Line {
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(90)).build().unwrap();
        let address = std::env::var_os("OY_DEFAULT_LIMITS").map(|_| {
            static NEXT: AtomicU16 = AtomicU16::new(1);
            let [a, b] = NEXT.fetch_add(1, Ordering::Relaxed).to_be_bytes();
            format!("10.{}.{a}.{b}", std::process::id() % 256)
        });
        Line { base: url.into(), rtt: Duration::from_millis(rtt_ms), client, address, traffic: Arc::default() }
    }
}

impl Transport for Line {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        std::thread::sleep(self.rtt);
        let mut request =
            self.client.request(method.parse().unwrap(), format!("{}{path}", self.base)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        if let Some(address) = &self.address {
            request = request.header("CF-Connecting-IP", address);
        }
        let response =
            request.header(oyip::net::api::HEADER_APP, format!("{APP}/cli/1")).send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut answer = Vec::new();
        response.take(64 << 20).read_to_end(&mut answer).map_err(|e| e.to_string())?;
        self.traffic.out.fetch_add(body.len() as u64, Ordering::Relaxed);
        self.traffic.into.fetch_add(answer.len() as u64, Ordering::Relaxed);
        self.traffic.largest_out.fetch_max(body.len() as u64, Ordering::Relaxed);
        self.traffic.largest_in.fetch_max(answer.len() as u64, Ordering::Relaxed);
        Ok(Response { status, body: answer })
    }
}

/// Inside OHTTP to one node, each request counted by its kind.
pub struct Inside {
    ohttp: Ohttp,
    pub traffic: Arc<Traffic>,
}

impl Inside {
    pub fn new(url: &str, rtt_ms: u64) -> Arc<Inside> {
        let line = Arc::new(Line::new(url, rtt_ms));
        let traffic = line.traffic.clone();
        let config =
            oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
        Arc::new(Inside { ohttp: Ohttp::new(line.clone(), line, vec![config]), traffic })
    }

    /// `new`, for the app and build named (`Yo-App`).
    pub fn with_app(url: &str, rtt_ms: u64, app: &str) -> Arc<Inside> {
        let Ok(Inside { ohttp, traffic }) = Arc::try_unwrap(Inside::new(url, rtt_ms)) else { unreachable!() };
        Arc::new(Inside { ohttp: ohttp.with_app(app), traffic })
    }
}

impl Transport for Inside {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        // An acknowledgement apart from a delivery (`/v1/inbox/{user}`).
        let parts = if path.starts_with("/v1/inbox/ack") { 4 } else { 3 };
        let kind: Vec<&str> = path.split('?').next().unwrap_or("").split('/').take(parts).collect();
        *self.traffic.kinds.lock().unwrap().entry(format!("{method} {}", kind.join("/"))).or_default() += 1;
        let answer = self.ohttp.request(method, path, headers, body)?;
        if answer.status == 429 {
            self.traffic.limited.fetch_add(1, Ordering::Relaxed);
            let why = String::from_utf8_lossy(&answer.body).chars().filter(char::is_ascii_graphic).collect::<String>();
            *self.traffic.kinds.lock().unwrap().entry(format!("429 {} {why}", kind.join("/"))).or_default() += 1;
        }
        Ok(answer)
    }

    fn authenticated(&self) -> bool {
        true
    }
}

/// A new account (`secret` none) or a new device of one, in memory.
pub fn register(transport: Arc<dyn Transport>, name: &str, secret: Option<[u8; 32]>, zk: &[u8]) -> Client {
    let mut client = Client::register_username(transport, name, secret, None, Push::none()).unwrap();
    client.set_zk_params(zk).unwrap();
    client
}

/// This process's CPU time, ms.
pub fn cpu_ms() -> u64 {
    let stat = fs::read_to_string("/proc/self/stat").unwrap_or_default();
    let fields: Vec<&str> = stat.rsplit(')').next().unwrap_or("").split_whitespace().collect();
    let ticks = |i: usize| fields.get(i).and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
    (ticks(11) + ticks(12)) * 10
}

/// This process's resident memory's peak, KiB.
pub fn peak_kib() -> u64 {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    let line = status.lines().find(|l| l.starts_with("VmHWM:")).unwrap_or("");
    line.split_whitespace().nth(1).and_then(|v| v.parse().ok()).unwrap_or(0)
}
