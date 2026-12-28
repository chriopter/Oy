//! Three hubs with the live mesh's round trips between them: hub-1 Europe, hub-14 Asia, hub-15 America (eu–as
//! 245 ms, eu–am 100 ms, as–am 150 ms). Each hub runs in a network namespace of its own (10.9.0.1, .4, .5) on a
//! bridge, each link delayed by `tc netem`, all in a user namespace that `dev/tests/latency-mesh.sh` makes (no root
//! needed) before it runs these: without it they are skipped. The test client sits on the bridge, next to every hub (no
//! delay): what a hub adds to a request is what is measured.
//!
//! - a Yo sent through a learner or a follower is taken at that hub's own pace, not one round trip to the leader;
//! - delivered at every hub, measured from the send to the recipient's long poll;
//! - synced writes (sign-up, prekeys, push token) and the device list, as they cost;
//! - a learner cut off from the leader: nothing lost, nothing twice;
//! - three voters: a node killed or cut off, writes go on, nothing lost or twice;
//! - the switch of a running mesh from one voter to three.

// Nodes are numbered by NODES' order throughout (urls, hubs, ports): a loop over the index reads best.
#![allow(clippy::needless_range_loop)]

#[path = "support/inside.rs"]
mod inside;

use inside::Inside;
use libsignal_protocol::KeyPair;
use oyip::net::{api, cert, devices, handle::Handle, request};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The live nodes: name, zone, the address on the bridge (`10.9.0.N`).
const NODES: [(&str, &str, u8); 3] = [("hub-1", "eu", 1), ("hub-14", "as", 4), ("hub-15", "am", 5)];

fn addr(i: usize) -> String {
    format!("10.9.0.{}", NODES[i].2)
}

/// Whether the namespace with the bridge is there (`latency-mesh.sh` says so); else the test is skipped.
fn netem() -> bool {
    let on = std::env::var_os("OY_NETEM").is_some();
    if !on {
        eprintln!("skipped: needs the injected latency, run dev/tests/latency-mesh.sh");
    }
    on
}

/// One direction's delay between two nodes, ms (half the round trip).
fn one_way(a: usize, b: usize) -> u64 {
    match (a.min(b), a.max(b)) {
        (0, 1) => 122,
        (0, 2) => 50,
        (1, 2) => 75,
        _ => 0,
    }
}

/// The hub binary: this build's, or `OY_BIN` (another release's, to compare with).
fn oy() -> String {
    std::env::var("OY_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_oy").to_owned())
}

fn sh(args: &[&str]) {
    let status = Command::new(args[0]).args(&args[1..]).status().unwrap();
    assert!(status.success(), "{args:?}");
}

/// Node `i`'s port on the bridge (its veth's other end): what reaches node `i` leaves the bridge there.
fn port(i: usize) -> String {
    format!("h{}", NODES[i].2)
}

/// Links node `i` (its process `pid`, in a network namespace of its own) to the bridge: a veth, and on the bridge's
/// end the delays of what comes from each other node (a prio band each, netem in it).
fn link(i: usize, pid: u32) {
    let port = port(i);
    let _ = Command::new("ip").args(["link", "del", &port]).status();
    sh(&["ip", "link", "add", &port, "type", "veth", "peer", "name", "eth0", "netns", &pid.to_string()]);
    sh(&["ip", "link", "set", &port, "master", "br0", "up"]);
    sh(&[
        "tc", "qdisc", "add", "dev", &port, "root", "handle", "1:", "prio", "bands", "4", "priomap", "0", "0", "0",
        "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0", "0",
    ]);
    let mut band = 1;
    for other in (0..NODES.len()).filter(|&o| o != i) {
        band += 1;
        let (class, handle) = (format!("1:{band}"), format!("{band}0:"));
        let delay = format!("{}ms", one_way(i, other));
        sh(&[
            "tc", "qdisc", "add", "dev", &port, "parent", &class, "handle", &handle, "netem", "delay", &delay, "limit",
            "100000",
        ]);
        sh(&[
            "tc",
            "filter",
            "add",
            "dev",
            &port,
            "parent",
            "1:",
            "protocol",
            "ip",
            "prio",
            "2",
            "u32",
            "match",
            "ip",
            "src",
            &format!("{}/32", addr(other)),
            "flowid",
            &class,
        ]);
    }
}

/// Cuts the links between nodes `a` and `b` (both ways), or mends every cut (`None`).
fn cut(pair: Option<(usize, usize)>) {
    match pair {
        Some((a, b)) => {
            for (from, to) in [(a, b), (b, a)] {
                sh(&[
                    "tc",
                    "filter",
                    "add",
                    "dev",
                    &port(to),
                    "parent",
                    "1:",
                    "protocol",
                    "ip",
                    "prio",
                    "1",
                    "u32",
                    "match",
                    "ip",
                    "src",
                    &format!("{}/32", addr(from)),
                    "action",
                    "drop",
                ]);
            }
        }
        None => {
            for i in 0..NODES.len() {
                let _ =
                    Command::new("tc").args(["filter", "del", "dev", &port(i), "parent", "1:", "prio", "1"]).status();
            }
        }
    }
}

struct Mesh {
    root: PathBuf,
    hubs: Vec<Option<Child>>,
    urls: Vec<String>,
    mesh: String,
    /// Whether its hubs measure attestation and let it decide the name minimum (`[attestation]`, `YO_NAME_ATTEST`).
    attest: bool,
    /// The hub binary its nodes start from (`oy()`, or another release's for an upgrade).
    bin: String,
    /// The murmur.toml its nodes' files are made from (a node of today, or another release's whole file).
    tables: String,
    /// Whether its hubs add devices, with the vault on (`YO_ADD_DEVICES`, `YO_VAULT`): links of v1 and v2.
    link: bool,
    /// Dormant devices' hour, ms (`start_dormant`).
    dormant_hour: Option<u64>,
    /// More of each hub's environment.
    env: &'static [(&'static str, &'static str)],
}

impl Drop for Mesh {
    fn drop(&mut self) {
        cut(None);
        for hub in self.hubs.iter_mut().flatten() {
            let _ = hub.kill();
            let _ = hub.wait();
        }
        if std::env::var_os("OY_KEEP").is_none() {
            let _ = fs::remove_dir_all(&self.root);
        }
    }
}

/// `voters` set in a murmur.toml as an operator who sets them sets them: in place of `redundancy` (which no fewer voters
/// may contradict), each stray table keeping the parity it had before (2 copies in 2 zones) where it has none.
fn with_voters(config: &mut toml::Table, voters: u64) {
    let cluster = config["cluster"].as_table_mut().unwrap();
    cluster.remove("redundancy");
    cluster.insert("voters".into(), toml::Value::Integer(voters as i64));
    let parity: toml::Table =
        [("nodes", 2), ("zones", 2)].into_iter().map(|(k, v)| (k.to_owned(), toml::Value::Integer(v))).collect();
    if config.contains_key("tables") {
        // A release's file of before: every table in it, the stray ones with their parity.
        for (_, table) in config["tables"].as_table_mut().unwrap().iter_mut() {
            if let Some(table) =
                table.as_table_mut().filter(|t| t.get("type").and_then(|t| t.as_str()) == Some("stray"))
            {
                table.entry("parity").or_insert(parity.clone().into());
            }
        }
        return;
    }
    // Today's: the node and mesh only; Oy's stray tables (its murmur.toml) get the parity as the operator's.
    let oy: toml::Table = toml::from_str(include_str!("../../murmur.toml")).unwrap();
    let mut tables = toml::Table::new();
    for (name, table) in oy["tables"].as_table().unwrap() {
        if table.get("type").and_then(|t| t.as_str()) == Some("stray") {
            let entry: toml::Table = [("parity".to_owned(), toml::Value::from(parity.clone()))].into_iter().collect();
            tables.insert(name.clone(), entry.into());
        }
    }
    config.insert("tables".into(), tables.into());
}

impl Mesh {
    /// hub-1 founds the mesh with `voters`, hub-14 and hub-15 join through it.
    async fn start(voters: u64) -> Self {
        Self::start_with(voters, false).await
    }

    /// `start`, the hubs measuring attestation (`attest`).
    async fn start_with(voters: u64, attest: bool) -> Self {
        Self::start_from(voters, attest, oy()).await
    }

    /// `start_from`, the nodes' tables from `tables` (another release's murmur.toml).
    async fn start_old(voters: u64, bin: String, tables: String) -> Self {
        Self::start_inner(voters, false, bin, Some(tables), false, None, &[]).await
    }

    /// `start_with`, the hubs started from `bin`.
    async fn start_from(voters: u64, attest: bool, bin: String) -> Self {
        Self::start_inner(voters, attest, bin, None, false, None, &[]).await
    }

    /// `start_from`, the hubs adding devices with the vault on (`link`).
    async fn start_linking(voters: u64, bin: String) -> Self {
        Self::start_inner(voters, false, bin, None, true, None, &[]).await
    }

    /// `start_linking` this build, dormant devices' hour `hour` ms long (`YO_TEST_DORMANT_HOUR_MS`).
    async fn start_dormant(voters: u64, hour: u64) -> Self {
        Self::start_inner(voters, false, oy(), None, true, Some(hour), &[]).await
    }

    /// `start_dormant`, each hub with `env` as well.
    async fn start_dormant_with(voters: u64, hour: u64, env: &'static [(&'static str, &'static str)]) -> Self {
        Self::start_inner(voters, false, oy(), None, true, Some(hour), env).await
    }

    async fn start_inner(
        voters: u64,
        attest: bool,
        bin: String,
        tables: Option<String>,
        link: bool,
        dormant_hour: Option<u64>,
        env: &'static [(&'static str, &'static str)],
    ) -> Self {
        // Unique per mesh: in latency-mesh.sh's PID namespace every run has the same small process id.
        let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
        let root = std::env::temp_dir().join(format!("oy-latency-{}-{nanos}-{voters}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        assert!(Command::new(&bin).env_clear().arg("test-keys").arg(root.join("keys")).status().unwrap().success());
        let mesh_name = format!("latency-{}", std::process::id());
        let tables = tables.unwrap_or_else(|| include_str!("fixtures/node.toml").to_owned());
        let mut mesh =
            Self { root, hubs: vec![], urls: vec![], mesh: mesh_name, attest, bin, tables, link, dormant_hour, env };
        let pin = mesh.run(None, &["operator-key", "new", mesh.root.join("operator.key").to_str().unwrap()]);
        for i in 0..NODES.len() {
            mesh.configure(i, pin.trim(), voters);
            let join = (i > 0).then(|| mesh.authorize(i));
            mesh.hubs.push(None);
            mesh.urls.push(format!("http://{}:8080", addr(i)));
            mesh.launch(i, join.as_deref());
            mesh.wait_serving(i).await;
        }
        mesh
    }

    fn configure(&self, i: usize, pin: &str, voters: u64) {
        let mut config: toml::Table = toml::from_str(&self.tables).unwrap();
        let (name, zone, _) = NODES[i];
        let node = config["node"].as_table_mut().unwrap();
        node.insert("id".into(), name.into());
        node.insert("zone".into(), zone.into());
        node.insert("listen".into(), format!("{}:7400", addr(i)).into());
        node.insert("data_dir".into(), format!("../{name}").into());
        let cluster = config["cluster"].as_table_mut().unwrap();
        cluster.insert("mesh".into(), self.mesh.clone().into());
        cluster.insert("operator_keys".into(), toml::Value::Array(vec![pin.into()]));
        with_voters(&mut config, voters);
        let dir = self.root.join(format!("config-{name}"));
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("murmur.toml"), toml::to_string(&config).unwrap()).unwrap();
        let attestation = if self.attest { "[attestation]\nenabled = true\n" } else { "" };
        let config = format!(
            "listen = \"{}:8080\"\n[mail]\nenabled = true\n{attestation}[limits]\naccounts_per_ip_per_day = 1000000\n",
            addr(i)
        );
        fs::write(dir.join("hub.toml"), config).unwrap();
    }

    /// Node `i`'s murmur.toml in today's form, its node and mesh kept: no tables (they are Oy's, built into oy), the
    /// redundancy in place of `voters` (what `oy-deploy murmur` writes).
    fn set_node_only(&self, i: usize) {
        let path = self.root.join(format!("config-{}/murmur.toml", NODES[i].0));
        let mut config: toml::Table = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        config.remove("tables");
        let cluster = config["cluster"].as_table_mut().unwrap();
        cluster.remove("voters");
        cluster.insert("redundancy".into(), toml::Value::Integer(3));
        fs::write(path, toml::to_string(&config).unwrap()).unwrap();
    }

    /// Changes `voters` in node `i`'s murmur.toml (takes a restart).
    fn set_voters(&self, i: usize, voters: u64) {
        let path = self.root.join(format!("config-{}/murmur.toml", NODES[i].0));
        let mut config: toml::Table = toml::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        with_voters(&mut config, voters);
        fs::write(path, toml::to_string(&config).unwrap()).unwrap();
    }

    /// `oy ARGS` (with node `i`'s config): its stdout.
    fn run(&self, i: Option<usize>, args: &[&str]) -> String {
        let mut cmd = Command::new(&self.bin);
        cmd.env_clear().env("TOKIO_WORKER_THREADS", "1").args(args);
        if let Some(i) = i {
            cmd.arg("--config").arg(self.root.join(format!("config-{}", NODES[i].0)));
        }
        let output = cmd.output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    fn authorize(&self, i: usize) -> String {
        let key = self.run(Some(i), &["node-key", "new"]);
        let member = self.status(0);
        let via = format!("{}={}", member["addr"].as_str().unwrap(), member["key_id"].as_str().unwrap());
        let operator = self.root.join("operator.key");
        let args = [
            "authorize",
            "--operator-key",
            operator.to_str().unwrap(),
            "--node-pub",
            key.trim(),
            "--name",
            NODES[i].0,
            "--mesh",
            &self.mesh,
            "--via",
            &via,
        ];
        self.run(None, &args).trim().to_owned()
    }

    fn status(&self, i: usize) -> serde_json::Value {
        serde_json::from_str(&self.run(Some(i), &["status", "--json"])).unwrap()
    }

    fn role(&self, i: usize) -> String {
        self.status(i)["role"].as_str().unwrap_or_default().to_owned()
    }

    /// Starts node `i` (founding the mesh, joining with `join`, or again on its data dir), in a network namespace of
    /// its own, linked to the bridge once it is there.
    fn launch(&mut self, i: usize, join: Option<&str>) {
        let (name, _, _) = NODES[i];
        let dir = self.root.join(format!("config-{name}"));
        let keys = self.root.join("keys");
        let setup = format!(
            "while ! ip link show eth0 >/dev/null 2>&1; do sleep 0.02; done; ip addr add {}/24 dev eth0; \
             ip link set eth0 up; ip link set lo up; exec \"$0\"",
            addr(i)
        );
        let mut cmd = Command::new("unshare");
        cmd.args(["--net", "sh", "-c", &setup, &self.bin]);
        cmd.env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .current_dir(&self.root)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("YO_CONFIG", dir.join("hub.toml"))
            .env("YO_DB", ":memory:")
            .env("YO_LIMITS", "unlimited")
            .env("YO_BLOB_DIR", self.root.join(format!("blobs-{name}")))
            .env("YO_BLOB_MIN_FREE_MB", "0")
            .env("YO_SERVER_CERT_FILE", keys.join("server.cert"))
            .env("YO_ZK_PARAMS_FILE", keys.join("zk.params"))
            .env("YO_OHTTP_KEY_FILE", keys.join("ohttp.key"))
            .stderr(
                fs::OpenOptions::new().create(true).append(true).open(self.root.join(format!("{name}.log"))).unwrap(),
            );
        cmd.envs(self.env.iter().copied());
        if self.attest {
            cmd.env("YO_NAME_ATTEST", "on");
        }
        if self.link {
            cmd.env("YO_ADD_DEVICES", "1").env("YO_VAULT", "1");
        }
        if let Some(hour) = self.dormant_hour {
            cmd.env("YO_TEST_DORMANT_HOUR_MS", hour.to_string());
        }
        if i == 0 && !self.root.join(name).join("synchronized.db").exists() {
            cmd.env("YO_MURMUR_NEW_MESH", "1");
        }
        if let Some(join) = join {
            cmd.env("YO_MURMUR_JOIN", join);
        }
        let child = cmd.spawn().unwrap();
        // `unshare` makes the namespace and then runs sh in the same process: wait for it to be another one's.
        let ours = fs::read_link("/proc/self/ns/net").unwrap();
        while fs::read_link(format!("/proc/{}/ns/net", child.id())).is_ok_and(|ns| ns == ours) {
            std::thread::sleep(Duration::from_millis(5));
        }
        link(i, child.id());
        self.hubs[i] = Some(child);
    }

    async fn wait_serving(&mut self, i: usize) {
        let url = self.urls[i].clone();
        let started = Instant::now();
        // Each try bounded: a connection that hangs must not outlast the wait.
        let client = reqwest::Client::builder().timeout(Duration::from_secs(2)).build().unwrap();
        loop {
            let hub = self.hubs[i].as_mut().unwrap();
            if hub.try_wait().unwrap().is_some() {
                panic!("{} exited\n{}", NODES[i].0, self.log_tail(i));
            }
            let last = match client.get(&url).send().await {
                Ok(r) if r.status().is_success() => return,
                Ok(r) => format!("answered {}", r.status()),
                Err(e) => format!("{e:?}"),
            };
            if started.elapsed() > Duration::from_secs(60) {
                panic!(
                    "{} does not serve after {:?}; last try: {last}\n{}",
                    NODES[i].0,
                    started.elapsed(),
                    self.log_tail(i)
                );
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// The end of node `i`'s log, for a failure to say what the node did (the mesh's directory goes with it).
    fn log_tail(&self, i: usize) -> String {
        let log = fs::read_to_string(self.root.join(format!("{}.log", NODES[i].0))).unwrap_or_default();
        let lines: Vec<&str> = log.lines().collect();
        format!("{}'s log, last lines:\n{}", NODES[i].0, lines[lines.len().saturating_sub(40)..].join("\n"))
    }

    fn kill(&mut self, i: usize) {
        if let Some(mut hub) = self.hubs[i].take() {
            let _ = hub.kill();
            let _ = hub.wait();
        }
    }

    /// Stops node `i` as systemd does (SIGTERM, then waits).
    fn stop(&mut self, i: usize) {
        if let Some(mut hub) = self.hubs[i].take() {
            let _ = Command::new("kill").arg(hub.id().to_string()).status();
            let _ = hub.wait();
        }
    }

    async fn restart(&mut self, i: usize) {
        self.stop(i);
        self.launch(i, None);
        self.wait_serving(i).await;
    }

    /// Waits until the roles are `roles` (by node), up to `secs`.
    async fn wait_roles(&self, what: &str, secs: u64, ok: impl Fn(&[String]) -> bool) -> Vec<String> {
        let started = Instant::now();
        loop {
            let roles: Vec<String> =
                (0..NODES.len()).map(|i| if self.hubs[i].is_some() { self.role(i) } else { "down".into() }).collect();
            if ok(&roles) {
                return roles;
            }
            assert!(started.elapsed() < Duration::from_secs(secs), "{what}: roles {roles:?}");
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }

    fn leader(&self) -> Option<usize> {
        (0..NODES.len()).find(|&i| self.hubs[i].is_some() && self.role(i) == "leader")
    }
}

fn public(pair: &KeyPair) -> [u8; 32] {
    pair.public_key.public_key_bytes().try_into().unwrap()
}

fn signed_prekey(id: u32) -> api::SignedPrekey {
    api::SignedPrekey { id, key: vec![(id & 0xff) as u8; 32].into(), signature: vec![0x5a; 64].into() }
}

/// A registered device: what the tests sign with and send to.
struct Phone {
    user: oyip::UserId,
    device: oyip::DeviceId,
    hash: [u8; 32],
    auth: KeyPair,
    last_time: AtomicU64,
}

static NEXT_DEVICE: AtomicU64 = AtomicU64::new(1);

/// `request`, answered: its status and the time it took.
async fn timed(request: reqwest::RequestBuilder) -> (u16, Duration, bytes::Bytes) {
    let started = Instant::now();
    // A hub restarting refuses the connection: an answer like "later" (599), sent again by the caller.
    let Ok(response) = request.inside().await else { return (599, started.elapsed(), bytes::Bytes::new()) };
    let status = response.status().as_u16();
    let body = response.bytes().await.unwrap_or_default();
    (status, started.elapsed(), body)
}

impl Phone {
    /// Signs up at `url` (a synced write): the phone and the time it took.
    async fn register(url: &str, name: &str) -> (Self, Duration) {
        let account = KeyPair::generate(&mut rand::rng());
        let (phone, _, took) = Self::register_device(url, name, &account).await;
        (phone, took)
    }

    /// One more device of `account` (the first signs it up), its hash as if it were the only one: the phone, its key and
    /// the time it took.
    async fn register_device(url: &str, name: &str, account: &KeyPair) -> (Self, [u8; 32], Duration) {
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let mut device_id = [0u8; 16];
        device_id[..8].copy_from_slice(&NEXT_DEVICE.fetch_add(1, Ordering::Relaxed).to_be_bytes());
        device_id[8..12].copy_from_slice(&std::process::id().to_be_bytes());
        let handle = Handle::username(name);
        let sign = |msg: &[u8]| -> [u8; 64] {
            (*account.private_key.calculate_signature(msg, &mut rand::rng()).unwrap()).try_into().unwrap()
        };
        let certificate =
            cert::DeviceCertificate { account_key: public(account), signature: sign(&cert::to_be_signed(&device_key)) };
        let body = oyip::encode(&api::Register {
            username: handle.value.clone(),
            attest: None,
            device: api::NewDevice {
                device_id,
                device_key,
                auth_key: public(&auth),
                certificate: certificate.to_bytes().into(),
                push: api::Push::none(),
                registration_id: 1,
                proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(&auth))),
                prekeys: api::Prekeys {
                    signed: Some(signed_prekey(1)),
                    last_resort: Some(signed_prekey(2)),
                    one_time: vec![],
                    kyber: vec![],
                },
            },
        });
        let (status, took, bytes) = loop {
            let answer = timed(reqwest::Client::new().post(format!("{url}{}", api::REGISTER)).body(body.clone())).await;
            if !matches!(answer.0, 503 | 599) {
                break answer;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        };
        assert_eq!(status, 200, "sign-up at {url}: {}", String::from_utf8_lossy(&bytes));
        let user = oyip::decode::<api::Registered>(&bytes).unwrap().user_id;
        let hash = devices::hash(&public(account), &[device_key]);
        (Self { user, device: device_id, hash, auth, last_time: AtomicU64::new(0) }, device_key, took)
    }

    fn headers(&self, method: &str, path: &str, body: &[u8]) -> [(&'static str, String); 3] {
        let now = oy_hub::now_ms();
        let time = now.max(self.last_time.fetch_add(1, Ordering::Relaxed) + 1);
        self.last_time.fetch_max(time, Ordering::Relaxed);
        let hash: [u8; 32] = Sha256::digest(body).into();
        let data = request::to_be_signed_hash(method, path, time, &hash);
        let signature = self.auth.private_key.calculate_signature(&data, &mut rand::rng()).unwrap();
        [
            (request::HEADER_TIME, time.to_string()),
            (request::HEADER_SIGNATURE, oyip::b64(&signature)),
            (request::HEADER_DEVICE, oyip::b64(&self.device)),
        ]
    }

    fn signed(&self, url: &str, method: reqwest::Method, path: &str, body: Vec<u8>) -> reqwest::RequestBuilder {
        let mut request = reqwest::Client::new().request(method.clone(), format!("{url}{path}"));
        for (name, value) in self.headers(method.as_str(), path, &body) {
            request = request.header(name, value);
        }
        request.body(body)
    }

    /// The device's envelopes at `url`, waiting up to `wait` s: (id, marker).
    async fn inbox(&self, url: &str, wait: u64) -> Result<Vec<(u64, u64)>, u16> {
        let (status, _, body) = timed(
            self.signed(url, reqwest::Method::GET, &api::inbox_path(wait), vec![])
                .timeout(Duration::from_secs(wait + 20)),
        )
        .await;
        if status != 200 {
            return Err(status);
        }
        let inbox: api::Inbox = oyip::decode(&body).unwrap();
        Ok(inbox.items.iter().map(|item| (item.id, marker_of(item.envelope.as_slice()))).collect())
    }

    /// A short fetch as the client makes it: `split=1`, and `split=2` at once when that is `206` (a hub before
    /// release-4 answers the first with all, `200`). The time to the first answer, to the last, and both parts.
    async fn fetch_split(&self, url: &str) -> Result<(Duration, Duration, Vec<(u64, u64)>, Vec<(u64, u64)>), u16> {
        let started = Instant::now();
        let get = async |split: u8| {
            let path = format!("{}&split={split}", api::inbox_path(0));
            let (status, _, body) = timed(self.signed(url, reqwest::Method::GET, &path, vec![])).await;
            match status {
                200 | 206 => {
                    let inbox: api::Inbox = oyip::decode(&body).unwrap();
                    let items = inbox.items.iter().map(|i| (i.id, marker_of(i.envelope.as_slice()))).collect();
                    Ok((status, items))
                }
                status => Err(status),
            }
        };
        let (status, first) = get(1).await?;
        let at_first = started.elapsed();
        if status == 200 {
            return Ok((at_first, at_first, first, vec![]));
        }
        let (_, rest) = get(2).await?;
        Ok((at_first, started.elapsed(), first, rest))
    }

    async fn ack(&self, url: &str, ids: Vec<u64>) -> u16 {
        let body = oyip::encode(&api::Ack { ids });
        timed(self.signed(url, reqwest::Method::POST, api::INBOX_ACK, body)).await.0
    }
}

/// A sealed envelope that carries `marker`.
fn envelope(marker: u64) -> Vec<u8> {
    let mut body = vec![oyip::seal::envelope::SEALED; 1024];
    body[1..9].copy_from_slice(&marker.to_be_bytes());
    body
}

fn marker_of(envelope: &[u8]) -> u64 {
    u64::from_be_bytes(envelope[1..9].try_into().unwrap())
}

/// A Yo to `to` through `url` (sealed, a contact's): its status and the time it took.
async fn send(url: &str, to: &Phone, marker: u64) -> (u16, Duration) {
    let request = reqwest::Client::new()
        .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&to.user)))
        .header(api::HEADER_DEVICES, oyip::b64(&to.hash))
        .header(api::HEADER_COPIES, "1")
        .timeout(Duration::from_secs(20))
        .body(inside::copies(1, envelope(marker)));
    let started = Instant::now();
    let status = request.inside().await.map_or(599, |r| r.status().as_u16());
    (status, started.elapsed())
}

/// The same, signed by `from` (a request, or a sync: Murmur's first copy at `from`'s home before).
async fn send_signed(url: &str, from: &Phone, to: &Phone, marker: u64) -> (u16, Duration) {
    let path = format!("{}/{}", api::INBOX, oyip::b64(&to.user));
    let request = from
        .signed(url, reqwest::Method::POST, &path, inside::copies(1, envelope(marker)))
        .header(api::HEADER_DEVICES, oyip::b64(&to.hash))
        .header(api::HEADER_COPIES, "1")
        .timeout(Duration::from_secs(20));
    let started = Instant::now();
    let status = request.inside().await.map_or(599, |r| r.status().as_u16());
    (status, started.elapsed())
}

fn median(mut times: Vec<Duration>) -> Duration {
    times.sort();
    times[times.len() / 2]
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

/// What a quiet read costs at each hub: an empty inbox (`GET /v1/inbox`), median of 9.
async fn reads(phone: &Phone, urls: &[String]) -> Vec<Duration> {
    let mut out = vec![];
    for url in urls {
        let mut times = vec![];
        for _ in 0..9 {
            let (status, took, _) = timed(phone.signed(url, reqwest::Method::GET, &api::inbox_path(0), vec![])).await;
            assert_eq!(status, 200);
            times.push(took);
        }
        out.push(median(times));
    }
    out
}

/// A Yo through each hub to `to`, 9 times each, after a pause (as a quiet hub sees it): the median at each hub.
async fn sends(urls: &[String], from: &Phone, to: &Phone, signed: bool) -> Vec<Duration> {
    let mut out = vec![];
    for url in urls {
        let mut times = vec![];
        for n in 0..9u64 {
            // Spread out: the first Yo after a quiet spell counts as much as one in a burst.
            tokio::time::sleep(Duration::from_millis(if n % 3 == 0 { 3500 } else { 150 })).await;
            let marker = MARKER.fetch_add(1, Ordering::Relaxed);
            let (status, took) =
                if signed { send_signed(url, from, to, marker).await } else { send(url, to, marker).await };
            assert_eq!(status, 202, "send through {url}");
            times.push(took);
        }
        out.push(median(times));
    }
    // Leave the recipient's inbox empty for the next measurement.
    drain(to, &urls[0]).await;
    out
}

static MARKER: AtomicU64 = AtomicU64::new(1 << 40);

async fn drain(phone: &Phone, url: &str) {
    loop {
        let items = phone.inbox(url, 0).await.unwrap();
        if items.is_empty() {
            return;
        }
        assert_eq!(phone.ack(url, items.iter().map(|(id, _)| *id).collect()).await, 204);
    }
}

/// From a send through `send_url` until the recipient's long poll at `poll_url` has it, median of 5.
async fn delivery(send_url: &str, poll_url: &str, to: &Arc<Phone>) -> Duration {
    let mut times = vec![];
    for _ in 0..5 {
        drain(to, poll_url).await;
        let poll = tokio::spawn({
            let (to, url) = (to.clone(), poll_url.to_owned());
            async move { to.inbox(&url, 10).await }
        });
        tokio::time::sleep(Duration::from_millis(300)).await;
        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
        let started = Instant::now();
        assert_eq!(send(send_url, to, marker).await.0, 202);
        let items = poll.await.unwrap().unwrap();
        let mut took = started.elapsed();
        if !items.iter().any(|(_, m)| *m == marker) {
            // The poll answered before this one arrived (an older one): ask again.
            loop {
                let items = to.inbox(poll_url, 10).await.unwrap();
                if items.iter().any(|(_, m)| *m == marker) {
                    took = started.elapsed();
                    break;
                }
            }
        }
        times.push(took);
        drain(to, poll_url).await;
    }
    median(times)
}

fn names() -> String {
    NODES.iter().map(|(n, z, _)| format!("{n} {z:>3}")).collect::<Vec<_>>().join(" | ")
}

fn row(times: &[Duration]) -> String {
    times.iter().map(|t| format!("{:>9} ms", ms(*t))).collect::<Vec<_>>().join(" | ")
}

/// The table of one mesh: reads, sends (sealed and signed, recipient homed at hub-1 and next to the sender), deliveries.
async fn measure(mesh: &Mesh, label: &str) -> BTreeMap<&'static str, Vec<Duration>> {
    let urls = &mesh.urls;
    // Homed at hub-1 (a legacy account) and in Asia.
    let (eu, _) = Phone::register(&urls[0], &format!("eu{}", std::process::id() % 10000)).await;
    let (tok, _) = Phone::register(&urls[1], &format!("tok{}", std::process::id() % 10000)).await;
    let (eu, tok) = (Arc::new(eu), Arc::new(tok));
    tokio::time::sleep(Duration::from_secs(2)).await;
    let mut table = BTreeMap::new();
    table.insert("read (empty inbox)", reads(&tok, urls).await);
    table.insert("Yo to an EU-homed user", sends(urls, &tok, &eu, false).await);
    table.insert("Yo to an Asia-homed user", sends(urls, &eu, &tok, false).await);
    table.insert("signed Yo, EU-homed sender", sends(urls, &eu, &tok, true).await);
    let mut deliveries = vec![];
    for i in 0..NODES.len() {
        deliveries.push(delivery(&urls[i], &urls[i], &tok).await);
    }
    table.insert("Yo sent and polled at the same hub", deliveries);
    let mut deliveries = vec![];
    for i in 0..NODES.len() {
        deliveries.push(delivery(&urls[i], &urls[i], &eu).await);
    }
    table.insert("the same, EU-homed recipient", deliveries);
    eprintln!("\n== {label}\n{:<40} | {}", "", names());
    for (what, times) in &table {
        eprintln!("{what:<40} | {}", row(times));
    }
    table
}

/// The synced writes and the device list, at each hub.
async fn writes(mesh: &Mesh, label: &str) {
    let urls = &mesh.urls;
    let mut signups = vec![];
    let mut prekeys = vec![];
    let mut push = vec![];
    let mut devices = vec![];
    for (i, url) in urls.iter().enumerate() {
        let (phone, took) = Phone::register(url, &format!("w{i}x{}", std::process::id() % 10000)).await;
        signups.push(took);
        let body = oyip::encode(&api::Prekeys {
            signed: Some(signed_prekey(3)),
            last_resort: None,
            one_time: vec![api::Prekey { id: 50, key: vec![1; 32].into() }],
            kyber: vec![],
        });
        let (status, took, _) = timed(phone.signed(url, reqwest::Method::PUT, api::PREKEYS, body)).await;
        assert_eq!(status, 204);
        prekeys.push(took);
        let body = oyip::encode(&api::Push { platform: api::PUSH_NONE, token: vec![].into() });
        let (status, took, _) = timed(phone.signed(url, reqwest::Method::PUT, api::PUSH, body)).await;
        assert_eq!(status, 204);
        push.push(took);
        let (status, took, _) = timed(phone.signed(url, reqwest::Method::GET, api::DEVICES, vec![])).await;
        assert_eq!(status, 200);
        devices.push(took);
    }
    eprintln!("\n== {label}\n{:<40} | {}", "", names());
    eprintln!("{:<40} | {}", "sign-up (synced)", row(&signups));
    eprintln!("{:<40} | {}", "prekeys upload (synced)", row(&prekeys));
    eprintln!("{:<40} | {}", "push token (synced)", row(&push));
    eprintln!("{:<40} | {}", "device list (read barrier)", row(&devices));
}

/// Yos through `through` while `during` runs, each sent until a hub takes it (as the app does: "later" is sent
/// again); every one taken must arrive exactly once. Recipients poll and ACK at their own hubs.
struct Load {
    sent: Arc<std::sync::Mutex<BTreeMap<u64, u32>>>,
    /// When each Yo was taken (202).
    taken_at: Arc<std::sync::Mutex<Vec<Instant>>>,
    received: Arc<std::sync::Mutex<BTreeMap<u64, std::collections::BTreeSet<u64>>>>,
    refused: Arc<AtomicU64>,
    stop: Arc<std::sync::atomic::AtomicBool>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Load {
    /// Senders through each of `through` (node indexes, by the URL of the moment in `urls`) to `to`, `to` polling.
    fn start(urls: Vec<String>, through: Vec<usize>, to: Vec<(Arc<Phone>, usize)>) -> Self {
        let load = Load {
            sent: Arc::default(),
            taken_at: Arc::default(),
            received: Arc::default(),
            refused: Arc::default(),
            stop: Arc::default(),
            tasks: vec![],
        };
        let mut tasks = vec![];
        for (recipient, home) in &to {
            let (phone, url) = (recipient.clone(), urls[*home].clone());
            let (received, stop) = (load.received.clone(), load.stop.clone());
            tasks.push(tokio::spawn(async move {
                let mut quiet = 0;
                let mut round = 0u64;
                while quiet < 3 {
                    round += 1;
                    // A long poll, and every other time a short fetch as the client makes it (both parts).
                    let fetched = match round % 2 {
                        0 => phone.inbox(&url, 2).await,
                        _ => phone.fetch_split(&url).await.map(|(_, _, mut first, rest)| {
                            first.extend(rest);
                            first
                        }),
                    };
                    match fetched {
                        Ok(items) if !items.is_empty() => {
                            quiet = 0;
                            // By envelope id: one fetched again (its ACK not through yet) is not a second copy.
                            {
                                let mut got = received.lock().unwrap();
                                for (id, marker) in &items {
                                    got.entry(*marker).or_default().insert(*id);
                                }
                            }
                            let ids: Vec<u64> = items.iter().map(|(id, _)| *id).collect();
                            while phone.ack(&url, ids.clone()).await != 204 {
                                tokio::time::sleep(Duration::from_millis(500)).await;
                            }
                        }
                        Ok(_) if stop.load(Ordering::Relaxed) => quiet += 1,
                        Ok(_) => {}
                        Err(_) => tokio::time::sleep(Duration::from_millis(300)).await,
                    }
                }
            }));
        }
        for &i in &through {
            for (recipient, _) in &to {
                let (url, to) = (urls[i].clone(), recipient.clone());
                let (sent, refused, stop) = (load.sent.clone(), load.refused.clone(), load.stop.clone());
                let taken_at = load.taken_at.clone();
                tasks.push(tokio::spawn(async move {
                    while !stop.load(Ordering::Relaxed) {
                        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
                        loop {
                            let (status, _) = send(&url, &to, marker).await;
                            if status == 202 {
                                *sent.lock().unwrap().entry(marker).or_default() += 1;
                                taken_at.lock().unwrap().push(Instant::now());
                                break;
                            }
                            refused.fetch_add(1, Ordering::Relaxed);
                            tokio::time::sleep(Duration::from_millis(300)).await;
                        }
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }));
            }
        }
        Load { tasks, ..load }
    }

    /// The longest time no Yo was taken between two taken ones, from 1 s before `at` to 30 s after it.
    fn gap(&self, at: Instant) -> Duration {
        let mut taken = self.taken_at.lock().unwrap().clone();
        taken.sort();
        let window: Vec<Instant> = taken
            .into_iter()
            .filter(|t| *t + Duration::from_secs(1) >= at && *t <= at + Duration::from_secs(30))
            .collect();
        window.windows(2).map(|w| w[1] - w[0]).max().expect("no Yos taken around the switch")
    }

    /// Stops sending, waits until the recipients are quiet: (taken, lost, twice, refused attempts).
    async fn finish(self) -> (usize, usize, usize, u64) {
        self.stop.store(true, Ordering::Relaxed);
        for task in self.tasks {
            tokio::time::timeout(Duration::from_secs(120), task).await.expect("load did not end").unwrap();
        }
        let (sent, received) = (self.sent.lock().unwrap(), self.received.lock().unwrap());
        let lost = sent.keys().filter(|m| !received.contains_key(m)).count();
        let twice = received.values().filter(|ids| ids.len() > 1).count() + sent.values().filter(|n| **n > 1).count();
        (sent.len(), lost, twice, self.refused.load(Ordering::Relaxed))
    }
}

/// Today's mesh (voters = 1: hub-1 leads, Asia and America learn): the send path's cost at each hub, and a learner
/// cut off from the leader under load.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn one_voter_two_learners() {
    if !netem() {
        return;
    }
    let mesh = Mesh::start(1).await;
    mesh.wait_roles("hub-1 leads", 30, |r| r[0] == "leader" && r[1] == "learner" && r[2] == "learner").await;
    let table = measure(&mesh, "voters = 1 (hub-1 leader, hub-14 and hub-15 learners)").await;
    writes(&mesh, "voters = 1: synced writes").await;
    let (read, sent) = (&table["read (empty inbox)"], &table["Yo to an Asia-homed user"]);
    // A Yo through Asia costs about what a read there costs: no round trip to Europe (245 ms).
    assert!(sent[1] < read[1] + Duration::from_millis(100), "a Yo through hub-14 took {sent:?}, reads {read:?}");
    for what in ["Yo to an EU-homed user", "signed Yo, EU-homed sender"] {
        let sent = &table[what];
        assert!(sent[1] < read[1] + Duration::from_millis(100), "{what} through hub-14: {sent:?}, reads {read:?}");
    }

    // Asia cut off from Europe for 20 s under load through Asia, recipients at hub-1 and hub-14.
    let (a, _) = Phone::register(&mesh.urls[0], &format!("pa{}", std::process::id() % 10000)).await;
    let (b, _) = Phone::register(&mesh.urls[1], &format!("pb{}", std::process::id() % 10000)).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let load = Load::start(mesh.urls.clone(), vec![1], vec![(Arc::new(a), 0), (Arc::new(b), 1)]);
    tokio::time::sleep(Duration::from_secs(5)).await;
    cut(Some((0, 1)));
    tokio::time::sleep(Duration::from_secs(20)).await;
    cut(None);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (taken, lost, twice, refused) = load.finish().await;
    eprintln!("\nhub-4 cut off from hub-1 20 s: {taken} Yos taken, {lost} lost, {twice} twice, {refused} refused");
    assert!(taken > 50);
    assert_eq!((lost, twice), (0, 0));
}

/// The mesh the owner switches to (voters = 3: Europe, Asia and America vote): the costs at each hub; a node
/// killed or cut off in turn under load: writes go on, nothing lost or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn three_voters() {
    if !netem() {
        return;
    }
    let mut mesh = Mesh::start(3).await;
    let roles = mesh.wait_roles("three voters", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
    eprintln!("roles {roles:?}");
    let table = measure(&mesh, "voters = 3").await;
    writes(&mesh, "voters = 3: synced writes").await;
    let (read, sent) = (&table["read (empty inbox)"], &table["Yo to an Asia-homed user"]);
    for i in 0..NODES.len() {
        assert!(sent[i] < read[i] + Duration::from_millis(100), "Yo through {}: {sent:?}, reads {read:?}", NODES[i].0);
    }

    // Each node in turn: killed (then back), and cut off from both others (then mended), under load through all.
    let mut phones = vec![];
    for i in 0..NODES.len() {
        let (phone, _) = Phone::register(&mesh.urls[i], &format!("v{i}x{}", std::process::id() % 10000)).await;
        phones.push((Arc::new(phone), i));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    for victim in 0..NODES.len() {
        for kill in [true, false] {
            let others: Vec<usize> = (0..NODES.len()).filter(|&i| i != victim).collect();
            // Recipients and senders on the hubs that stay.
            let to: Vec<_> = phones.iter().filter(|(_, home)| *home != victim).cloned().collect();
            let to: Vec<_> = to.into_iter().map(|(p, _)| (p, others[0])).collect();
            let load = Load::start(mesh.urls.clone(), others.clone(), to);
            tokio::time::sleep(Duration::from_secs(3)).await;
            let leader_before = mesh.leader();
            let started = Instant::now();
            if kill {
                mesh.kill(victim);
            } else {
                for &o in &others {
                    cut(Some((victim, o)));
                }
            }
            // A synced write (a sign-up) through a hub that stays, while the victim is gone.
            let (_, signup) =
                Phone::register(&mesh.urls[others[1]], &format!("s{victim}{kill}x{}", std::process::id() % 1000)).await;
            let roles =
                mesh.wait_roles("a leader among the others", 30, |r| others.iter().any(|&o| r[o] == "leader")).await;
            let elected = started.elapsed();
            tokio::time::sleep(Duration::from_secs(10)).await;
            if kill {
                mesh.launch(victim, None);
                mesh.wait_serving(victim).await;
            } else {
                cut(None);
            }
            tokio::time::sleep(Duration::from_secs(5)).await;
            let (taken, lost, twice, refused) = load.finish().await;
            eprintln!(
                "{} {} (leader before: {:?}): roles {roles:?} after {} ms, sign-up meanwhile {} ms; {taken} Yos taken, \
                 {lost} lost, {twice} twice, {refused} refused",
                NODES[victim].0,
                if kill { "killed" } else { "cut off" },
                leader_before.map(|l| NODES[l].0),
                ms(elected),
                ms(signup),
            );
            assert_eq!((lost, twice), (0, 0));
            mesh.wait_roles("three voters again", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
        }
    }
}

/// The switch of a running mesh from voters = 1 to voters = 3, under load: `voters = 3` in every node's murmur.toml,
/// the learners restarted first, the leader last; the learners become voters, nothing lost or twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn switch_from_one_voter_to_three() {
    if !netem() {
        return;
    }
    let mut mesh = Mesh::start(1).await;
    mesh.wait_roles("hub-1 leads", 30, |r| r[0] == "leader" && r[1] == "learner" && r[2] == "learner").await;
    let mut phones = vec![];
    for i in 0..NODES.len() {
        let (phone, _) = Phone::register(&mesh.urls[i], &format!("sw{i}x{}", std::process::id() % 10000)).await;
        phones.push((Arc::new(phone), i));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let load = Load::start(mesh.urls.clone(), vec![0, 1, 2], phones.clone());
    tokio::time::sleep(Duration::from_secs(3)).await;
    for i in 0..NODES.len() {
        mesh.set_voters(i, 3);
    }
    let started = Instant::now();
    for i in [1, 2] {
        mesh.restart(i).await;
        eprintln!("{} restarted (voters = 3): roles {:?}", NODES[i].0, mesh.wait_roles("", 30, |_| true).await);
    }
    mesh.restart(0).await;
    let roles = mesh.wait_roles("three voters", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
    eprintln!("hub-1 restarted (voters = 3): roles {roles:?} {} ms after the first restart", ms(started.elapsed()));
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (taken, lost, twice, refused) = load.finish().await;
    eprintln!("switch under load: {taken} Yos taken, {lost} lost, {twice} twice, {refused} refused");
    assert_eq!((lost, twice), (0, 0));
    measure(&mesh, "after the switch (voters = 3)").await;
}

/// Where a device fetches (release-4): the node it reaches answers at once with what it holds; a device's envelopes
/// get a copy there. Asia users, one signed up in Asia and one from before Asia (home hub-1), fetching in Asia a
/// Yo sent through each hub; an empty inbox at each hub; Asia cut off from hub-1 meanwhile, nothing lost or twice.
/// `OY_BIN` = release-3's binary measures before.
async fn fetching(voters: u64) {
    let mesh = Mesh::start(voters).await;
    let urls = &mesh.urls;
    mesh.wait_roles("roles", 60, |r| {
        r.iter().filter(|r| *r == "leader").count() == 1 && !r.iter().any(|r| r.is_empty())
    })
    .await;
    let pid = std::process::id() % 10000;
    let (tok, _) = Phone::register(&urls[1], &format!("ft{pid}")).await;
    let (legacy, _) = Phone::register(&urls[0], &format!("fl{pid}")).await;
    let users = [("Asia user (signed up in Asia)", Arc::new(tok)), ("Asia user (home hub-1)", Arc::new(legacy))];
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (_, phone) in &users {
        // Its first fetch at Asia: from now on its envelopes get a copy there.
        drain(phone, &urls[1]).await;
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    eprintln!(
        "\n== fetching at hub-14 (Asia), voters = {voters}; a Yo sent through each hub, then a short fetch (split)"
    );
    eprintln!("{:<52} | {}", "first answer / Yo fetched / in the first answer", names());
    for (who, phone) in &users {
        for pause in [0u64, 1000] {
            let mut cells = vec![];
            for i in 0..NODES.len() {
                let (mut first, mut total, mut local) = (vec![], vec![], 0);
                for _ in 0..5 {
                    let marker = MARKER.fetch_add(1, Ordering::Relaxed);
                    assert_eq!(send(&urls[i], phone, marker).await.0, 202);
                    tokio::time::sleep(Duration::from_millis(pause)).await;
                    // Fetched again (as after the next push) until it is there: the time until it was fetched.
                    let started = Instant::now();
                    let mut at_first = None;
                    loop {
                        let (first_answer, _, part, rest) = phone.fetch_split(&urls[1]).await.unwrap();
                        let found = part.iter().any(|(_, m)| *m == marker);
                        let found_rest = rest.iter().any(|(_, m)| *m == marker);
                        if at_first.is_none() {
                            at_first = Some(first_answer);
                            local += found as u32;
                        }
                        let ids: Vec<u64> = part.iter().chain(&rest).map(|(id, _)| *id).collect();
                        if !ids.is_empty() {
                            assert_eq!(phone.ack(&urls[1], ids).await, 204);
                        }
                        if found || found_rest {
                            break;
                        }
                        assert!(started.elapsed() < Duration::from_secs(10), "{who}: the Yo through {}", NODES[i].0);
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    first.push(at_first.unwrap());
                    total.push(started.elapsed());
                }
                cells.push(format!("{:>4} /{:>4} ms {local}/5", ms(median(first)), ms(median(total))));
            }
            eprintln!("{:<52} | {}", format!("{who}, fetched {pause} ms after"), cells.join(" | "));
        }
        let mut cells = vec![];
        for i in 0..NODES.len() {
            cells.push(format!("{:>9} ms", ms(delivery(&urls[i], &urls[1], phone).await)));
        }
        eprintln!("{:<52} | {}", format!("{who}: send to its long poll"), cells.join(" | "));
    }
    // An empty inbox at each hub, by a device that fetches there.
    let mut split = vec![];
    let mut whole = vec![];
    for i in 0..NODES.len() {
        let (phone, _) = Phone::register(&urls[i], &format!("fe{i}x{pid}")).await;
        drain(&phone, &urls[i]).await;
        let (mut first, mut total, mut plain) = (vec![], vec![], vec![]);
        for _ in 0..9 {
            let (at_first, at_total, _, _) = phone.fetch_split(&urls[i]).await.unwrap();
            first.push(at_first);
            total.push(at_total);
            let (status, took, _) =
                timed(phone.signed(&urls[i], reqwest::Method::GET, &api::inbox_path(0), vec![])).await;
            assert_eq!(status, 200);
            plain.push(took);
        }
        split.push(format!("{:>4} /{:>4} ms", ms(median(first)), ms(median(total))));
        whole.push(format!("{:>9} ms", ms(median(plain))));
    }
    eprintln!("{:<52} | {}", "empty inbox, split: first answer / both", split.join(" | "));
    eprintln!("{:<52} | {}", "empty inbox, one answer (no split)", whole.join(" | "));

    // Asia cut off from hub-1 for 20 s; Yos through every hub to the Asia users, who fetch at Asia throughout.
    let to: Vec<_> = users.iter().map(|(_, p)| (p.clone(), 1)).collect();
    let load = Load::start(urls.clone(), vec![0, 1, 2], to);
    tokio::time::sleep(Duration::from_secs(5)).await;
    cut(Some((0, 1)));
    tokio::time::sleep(Duration::from_secs(20)).await;
    cut(None);
    tokio::time::sleep(Duration::from_secs(10)).await;
    let (taken, lost, twice, refused) = load.finish().await;
    eprintln!("hub-14 cut off from hub-1 20 s, fetching at hub-14: {taken} Yos taken, {lost} lost, {twice} twice, {refused} refused");
    assert!(taken > 50);
    assert_eq!((lost, twice), (0, 0));
}

/// What a Yo's rarer requests cost at each hub: the sender certificate (about daily) and a lookup with prekeys (the
/// first Yo to a new contact; a new one each time, so a claim each time). Medians of 7. `OY_BIN` = another release.
async fn session_costs(voters: u64) {
    let mesh = Mesh::start(voters).await;
    let urls = &mesh.urls;
    mesh.wait_roles("roles", 60, |r| {
        r.iter().filter(|r| *r == "leader").count() == 1 && !r.iter().any(|r| r.is_empty())
    })
    .await;
    let pid = std::process::id() % 10000;
    let mut certificate = vec![];
    let mut lookup = vec![];
    for (i, url) in urls.iter().enumerate() {
        let (phone, _) = Phone::register(url, &format!("sc{i}x{pid}")).await;
        let mut targets = vec![];
        for n in 0..7 {
            targets.push(Phone::register(&urls[0], &format!("st{i}{n}x{pid}")).await.0);
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let (mut certs, mut lookups) = (vec![], vec![]);
        for target in &targets {
            tokio::time::sleep(Duration::from_millis(700)).await;
            let (status, took, _) = timed(phone.signed(url, reqwest::Method::GET, api::CERTIFICATE, vec![])).await;
            assert_eq!(status, 200);
            certs.push(took);
            let body = oyip::encode(&api::Lookup {
                handle: Handle::user(&target.user),
                flags: api::LOOKUP_PREKEYS,
                except: Vec::new(),
            });
            let (status, took, _) = timed(phone.signed(url, reqwest::Method::POST, api::LOOKUP, body)).await;
            assert_eq!(status, 200);
            lookups.push(took);
        }
        certificate.push(median(certs));
        lookup.push(median(lookups));
    }
    eprintln!("\n== voters = {voters}: a session's requests\n{:<40} | {}", "", names());
    eprintln!("{:<40} | {}", "sender certificate", row(&certificate));
    eprintln!("{:<40} | {}", "lookup with prekeys (a claim)", row(&lookup));
}

/// A quantile of some times (the q-th of them, sorted).
fn quantile(times: &[Duration], q: f64) -> Duration {
    let mut sorted = times.to_vec();
    sorted.sort();
    sorted[((q * sorted.len() as f64).ceil() as usize).clamp(1, sorted.len()) - 1]
}

/// At each hub, by a user who signed up at hub-1: a lookup without prekeys (a found account); the app's short fetch
/// (`split=1`, then `split=2`) of an empty inbox once it has fetched there a while; and its first such fetch right
/// after moving there, with a Yo waiting at the hub it fetched at before (held there alone: taken there, for there):
/// how long until that Yo is in its hand. p50 and p90 of 20 (the first: of 5 moves).
async fn lookup_and_fetch(voters: u64) {
    let mesh = Mesh::start(voters).await;
    let urls = &mesh.urls;
    let roles = mesh
        .wait_roles("roles", 60, |r| {
            r.iter().filter(|r| *r == "leader").count() == 1 && !r.iter().any(|r| r.is_empty())
        })
        .await;
    let pid = std::process::id() % 10000;
    let (phone, _) = Phone::register(&urls[0], &format!("lf{pid}")).await;
    let (target, _) = Phone::register(&urls[0], &format!("lt{pid}")).await;
    // As a mesh that has run a while: each hub's queries to the others set up (`Store::warm_queries`, every minute).
    tokio::time::sleep(Duration::from_secs(65)).await;
    let body = oyip::encode(&api::Lookup { handle: Handle::user(&target.user), flags: 0, except: Vec::new() });
    let (mut lookups, mut fetches, mut moved) = (vec![], vec![], vec![]);
    let n = urls.len();
    for (i, url) in urls.iter().enumerate() {
        let mut took = vec![];
        for _ in 0..20 {
            let (status, t, _) = timed(phone.signed(url, reqwest::Method::POST, api::LOOKUP, body.clone())).await;
            assert_eq!(status, 200);
            took.push(t);
        }
        lookups.push(took);
        // Moves: from the hub before this one to this one, a Yo waiting there each time.
        let before = &urls[(i + n - 1) % n];
        let mut took = vec![];
        for _ in 0..5 {
            phone.fetch_split(before).await.unwrap();
            tokio::time::sleep(Duration::from_secs(31)).await;
            let marker = MARKER.fetch_add(1, Ordering::Relaxed);
            assert_eq!(send(before, &phone, marker).await.0, 202);
            tokio::time::sleep(Duration::from_millis(300)).await;
            let started = Instant::now();
            let (_, _, first, rest) = phone.fetch_split(url).await.unwrap();
            let all: Vec<(u64, u64)> = first.into_iter().chain(rest).collect();
            assert!(all.iter().any(|(_, m)| *m == marker), "the Yo from before the move is in the first fetch");
            took.push(started.elapsed());
            phone.ack(url, all.iter().map(|(id, _)| *id).collect()).await;
        }
        moved.push(took);
        tokio::time::sleep(Duration::from_secs(31)).await;
        let mut took = vec![];
        for _ in 0..20 {
            let (_, total, first, rest) = phone.fetch_split(url).await.unwrap();
            assert!(first.is_empty() && rest.is_empty());
            took.push(total);
        }
        fetches.push(took);
    }
    let cells = |all: &[Vec<Duration>]| {
        all.iter()
            .map(|t| format!("{:>4} / {:>4} ms", ms(quantile(t, 0.5)), ms(quantile(t, 0.9))))
            .collect::<Vec<_>>()
            .join(" | ")
    };
    eprintln!("\n== voters = {voters}, roles {roles:?}: p50 / p90\n{:<44} | {}", "", names());
    eprintln!("{:<44} | {}", "lookup without prekeys (found), 20", cells(&lookups));
    eprintln!("{:<44} | {}", "fetch (split 1+2), empty, fetching there, 20", cells(&fetches));
    eprintln!("{:<44} | {}", "first fetch after moving here, Yo away, 5", cells(&moved));
}

/// From a Yo's send to its delivery right after its phone moved, at each hub: one Yo waits at the hub moved to, the
/// measured one is held at the two others only. The phone long-polls as the apps do (`wait`, 20 s here): each answer
/// acknowledged, then the next poll at once; and as a client that acknowledges nothing, a poll every 100 ms. A phone
/// of its own for each move. `OY_BIN` = another release's oy measures before.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_yo_right_after_a_move() {
    if !netem() {
        return;
    }
    const WAIT: u64 = 20;
    let mesh = Mesh::start(3).await;
    let urls = &mesh.urls;
    let pid = std::process::id() % 10000;
    // As a mesh that has run a while: each hub's queries to the others set up (`Store::warm_queries`).
    tokio::time::sleep(Duration::from_secs(65)).await;
    eprintln!("\n== a Yo right after a move, held at the two others only: send to delivery, sorted, ms");
    for acks in [true, false] {
        for (i, url) in urls.iter().enumerate() {
            let (home, far) = (&urls[(i + 1) % 3], &urls[(i + 2) % 3]);
            let mut took = vec![];
            for n in 0..5 {
                let (phone, _) = Phone::register(home, &format!("mv{i}{n}{}x{pid}", u8::from(acks))).await;
                tokio::time::sleep(Duration::from_millis(1000)).await;
                let (near, away) = (MARKER.fetch_add(1, Ordering::Relaxed), MARKER.fetch_add(1, Ordering::Relaxed));
                assert_eq!(send(url, &phone, near).await.0, 202);
                let started = Instant::now();
                assert_eq!(send(far, &phone, away).await.0, 202);
                let mut seen: BTreeMap<u64, u32> = BTreeMap::new();
                while !seen.contains_key(&away) {
                    assert!(started.elapsed() < Duration::from_secs(60), "never delivered");
                    let items = phone.inbox(url, WAIT).await.unwrap();
                    for (_, marker) in &items {
                        *seen.entry(*marker).or_default() += 1;
                    }
                    if acks && !items.is_empty() {
                        assert_eq!(phone.ack(url, items.iter().map(|(id, _)| *id).collect()).await, 204);
                    } else {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                }
                took.push(started.elapsed());
                if acks {
                    assert!(phone.inbox(url, 0).await.unwrap().is_empty(), "acknowledged: not again");
                    assert!(seen.values().all(|n| *n == 1), "once each: {seen:?}");
                }
            }
            took.sort();
            let label = if acks { "acknowledging" } else { "acknowledging nothing" };
            eprintln!("{:<24} | {:<8} | {:?}", label, NODES[i].0, took.iter().map(|t| ms(*t)).collect::<Vec<_>>());
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn lookup_and_fetch_three_voters() {
    if netem() {
        lookup_and_fetch(3).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn session_costs_three_voters() {
    if netem() {
        session_costs(3).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn fetch_where_the_device_is_one_voter() {
    if netem() {
        fetching(1).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn fetch_where_the_device_is_three_voters() {
    if netem() {
        fetching(3).await;
    }
}

/// An unsigned App Attest challenge issued at `url` (`GET /attest/challenge`, a synced write): as
/// `Yo-Attest-Challenge` names it, and the time it took.
async fn open_challenge(url: &str) -> (String, Duration) {
    let (status, took, body) = timed(reqwest::Client::new().get(format!("{url}{}", api::ATTEST_CHALLENGE))).await;
    assert_eq!(status, 200, "a challenge at {url}");
    let issued: api::AttestChallenge = oyip::decode(&body).unwrap();
    (oyip::b64(issued.challenge.as_slice()), took)
}

/// `GET /username/{name}` at `url` naming `challenge`: its status, `Yo-Name-Min` and the time it took.
async fn name_check(url: &str, name: &str, challenge: &str) -> (u16, String, Duration) {
    let started = Instant::now();
    let resp = reqwest::Client::new()
        .get(format!("{url}{}", api::username_path(name)))
        .header(api::HEADER_ATTEST_CHALLENGE, challenge)
        .inside()
        .await
        .unwrap();
    let min = resp.headers()[api::HEADER_NAME_MIN].to_str().unwrap().to_owned();
    (resp.status().as_u16(), min, started.elapsed())
}

/// A sign-up named `name` at `url` with an attestation over `challenge` (one that does not hold): its status and time.
async fn register_attesting(url: &str, name: &str, challenge: &str) -> (u16, Duration) {
    let (account, auth) = (KeyPair::generate(&mut rand::rng()), KeyPair::generate(&mut rand::rng()));
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let device_id: [u8; 16] = rand::random();
    let handle = Handle::username(name);
    let sign = |msg: &[u8]| -> [u8; 64] {
        (*account.private_key.calculate_signature(msg, &mut rand::rng()).unwrap()).try_into().unwrap()
    };
    let certificate =
        cert::DeviceCertificate { account_key: public(&account), signature: sign(&cert::to_be_signed(&device_key)) };
    let body = oyip::encode(&api::Register {
        username: handle.value.clone(),
        attest: Some(api::Attest { platform: api::ATTEST_IOS, payload: vec![0].into() }),
        device: api::NewDevice {
            device_id,
            device_key,
            auth_key: public(&auth),
            certificate: certificate.to_bytes().into(),
            push: api::Push::none(),
            registration_id: 1,
            proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(&auth))),
            prekeys: api::Prekeys {
                signed: Some(signed_prekey(1)),
                last_resort: Some(signed_prekey(2)),
                one_time: vec![],
                kyber: vec![],
            },
        },
    });
    let request = reqwest::Client::new()
        .post(format!("{url}{}", api::REGISTER))
        .header(api::HEADER_ATTEST_CHALLENGE, challenge)
        .body(body);
    let (status, took, _) = timed(request).await;
    (status, took)
}

/// Today's mesh (voters = 1), as Cloudflare spreads one app's requests over its nodes: a challenge issued at one
/// node, the name check at another answers the attested minimum (4) at once, the sign-up there consumes it, and no
/// node finds it open after. Each way round, with the time each step takes.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn an_attestation_challenge_is_the_meshs() {
    if !netem() {
        return;
    }
    let mesh = Mesh::start_with(1, true).await;
    mesh.wait_roles("hub-1 leads", 30, |r| r[0] == "leader" && r[1] == "learner" && r[2] == "learner").await;
    eprintln!("\nvoters = 1: an App Attest challenge issued at one node, checked and consumed at another (ms)");
    eprintln!("{:<16} {:>9} {:>11} {:>8}", "issued → used", "challenge", "name check", "sign-up");
    for (n, (issuer, user)) in [(1, 2), (2, 1), (0, 1), (1, 0), (2, 0), (0, 2)].into_iter().enumerate() {
        let (challenge, issued) = open_challenge(&mesh.urls[issuer]).await;
        let (status, min, checked) = name_check(&mesh.urls[user], "abcd", &challenge).await;
        assert_eq!((status, min.as_str()), (204, "4"), "issued at {}, checked at {}", NODES[issuer].0, NODES[user].0);
        let (status, signed_up) = register_attesting(&mesh.urls[user], &format!("attestedname{n}"), &challenge).await;
        assert_eq!(status, 200);
        // A copy that has not applied the sign-up yet still shows it open (a hint: the sign-up decides, after a read
        // barrier, at the leader): closed once it has.
        let third = 3 - issuer - user;
        let started = Instant::now();
        while name_check(&mesh.urls[third], "abcd", &challenge).await.1 != "8" {
            assert!(started.elapsed() < Duration::from_secs(5), "still open at {} after 5 s", NODES[third].0);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let (status, _) = register_attesting(&mesh.urls[third], "abcd", &challenge).await;
        assert_eq!(status, 400, "used once: a short name at {} is refused", NODES[third].0);
        let way = format!("{} → {}", NODES[issuer].0, NODES[user].0);
        eprintln!("{way:<16} {:>9} {:>11} {:>8}", ms(issued), ms(checked), ms(signed_up));
    }
}

/// What one link took (spec 2.5): opened, its key fetched (v2), the bundle put in, and from that answer to the waiting
/// device's.
struct Linked {
    open: Duration,
    key: Option<Duration>,
    put: Duration,
    delivered: Duration,
}

/// A link opened at `urls[open]` (v2: with an ML-KEM key, fetched again at `urls[answer]`), answered at `urls[answer]`
/// by `phone` while the new device waits at `urls[wait]` (up to `wait_s`): what it took, or where it failed.
async fn link_once(
    urls: &[String],
    phone: &Phone,
    (open, answer, wait): (usize, usize, usize),
    v2: bool,
    wait_s: u64,
) -> Result<Linked, String> {
    let key = oyip::seal::vault::MailboxKey::from_seed(&[(open * 9 + answer * 3 + wait) as u8; 64]).public();
    let post = reqwest::Client::new().post(format!("{}{}", urls[open], api::LINK));
    let (status, opened, body) = timed(if v2 { post.body(key.clone()) } else { post }).await;
    if status != 200 {
        return Err(format!("open {status}"));
    }
    let answered = String::from_utf8(body.to_vec()).unwrap();
    let id = match (v2, answered.strip_suffix(".pq")) {
        (true, Some(id)) => id.to_owned(),
        (true, None) => return Err("open: no v2 link".into()),
        (false, _) => answered,
    };
    let mut fetched = None;
    if v2 {
        let (status, took, body) =
            timed(reqwest::Client::new().get(format!("{}{}", urls[answer], api::link_key_path(&id)))).await;
        if status != 200 || body.as_ref() != key.as_slice() {
            return Err(format!("key {status}"));
        }
        fetched = Some(took);
    }
    let path = api::link_path(&id);
    let bundle = vec![0x42; if v2 { 2000 } else { 300 }];
    let waiting = timed(reqwest::Client::new().get(format!("{}{path}?wait={wait_s}", urls[wait])));
    let answering = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        let (status, took, _) = timed(phone.signed(&urls[answer], reqwest::Method::PUT, &path, bundle.clone())).await;
        (status, took, Instant::now())
    };
    let ((taken, _, got), (put, put_took, put_at)) = tokio::join!(waiting, answering);
    let delivered = put_at.elapsed();
    match (put, taken) {
        (204, 200) if got == bundle => Ok(Linked { open: opened, key: fetched, put: put_took, delivered }),
        (put, taken) => Err(format!("put {put}, wait {taken}")),
    }
}

/// The mesh as Cloudflare spreads one user's two devices over its nodes: a link opened at one node, answered at a
/// second, the new device waiting at a third, v1 and v2, with three voters (the live mesh) and with one. The way the
/// live link takes first (opened at Europe, answered at Asia, waited at America); every link goes through, each
/// step's time printed.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_link_is_the_meshs() {
    if !netem() {
        return;
    }
    for voters in [3, 1] {
        let mesh = Mesh::start_linking(voters, oy()).await;
        let ok = |r: &[String]| match voters {
            3 => r[0] == "leader" && r[1..].iter().all(|r| r == "follower"),
            _ => r[0] == "leader" && r[1..].iter().all(|r| r == "learner"),
        };
        mesh.wait_roles("the mesh", 60, ok).await;
        let (phone, _) =
            Phone::register(&mesh.urls[0], &format!("linker{voters}x{}", std::process::id() % 10000)).await;
        tokio::time::sleep(Duration::from_secs(1)).await;
        eprintln!("\nvoters = {voters}: a link opened, answered and waited for at these nodes (ms)");
        eprintln!(
            "{:<24} {:>3} {:>6} {:>5} {:>5} {:>10}",
            "open → answer → wait", "", "open", "key", "put", "delivered"
        );
        for way in [(0, 1, 2), (2, 1, 0), (1, 2, 0), (0, 2, 1), (0, 0, 0), (1, 1, 1), (2, 2, 2)] {
            for v2 in [false, true] {
                let linked = link_once(&mesh.urls, &phone, way, v2, 20).await;
                let label = format!("{} → {} → {}", NODES[way.0].0, NODES[way.1].0, NODES[way.2].0);
                let linked = linked.unwrap_or_else(|why| panic!("{label} (v2 {v2}): {why}"));
                let key = linked.key.map_or("-".to_owned(), |k| ms(k).to_string());
                eprintln!(
                    "{label:<24} {:>3} {:>6} {key:>5} {:>5} {:>10}",
                    if v2 { "v2" } else { "v1" },
                    ms(linked.open),
                    ms(linked.put),
                    ms(linked.delivered)
                );
            }
        }
        drop(mesh);
    }
}

/// A rolling update from `OY_BIN_OLD` (a release's oy; its murmur.toml as today's, Oy's tables built in) to this
/// build, three voters, node by node in the live order. At each step every way a link can take (opened at one node,
/// answered at one, waited for at one: 27), v1 and v2. What the old release does decides what is expected, found
/// before the update by one link across all three old nodes:
/// - its links are the mesh's (v0.6 on): every way goes through at every step, none fails;
/// - its links are each node's memory (as v0.3.0): a link goes through exactly when all three are new nodes, or all
///   three are one old node.
///
/// What fails meanwhile is printed; once every node is new, every way goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn links_during_a_rolling_update() {
    if !netem() {
        return;
    }
    let Ok(old) = std::env::var("OY_BIN_OLD") else {
        eprintln!("links_during_a_rolling_update: OY_BIN_OLD (a release's oy) not set; skipped");
        return;
    };
    let mut mesh = Mesh::start_linking(3, old).await;
    let healthy = |r: &[String]| r.iter().filter(|r| *r == "follower").count() == 2;
    mesh.wait_roles("three voters", 60, healthy).await;
    let (phone, _) = Phone::register(&mesh.urls[0], &format!("rolling{}", std::process::id() % 10000)).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mesh_wide = link_once(&mesh.urls, &phone, (0, 1, 2), false, 3).await.is_ok();
    eprintln!(
        "links_during_a_rolling_update: the old release's links are {}",
        if mesh_wide { "the mesh's: every way goes through throughout" } else { "each node's memory" }
    );
    for step in 0..=NODES.len() {
        if step > 0 {
            let i = step - 1;
            mesh.stop(i);
            mesh.bin = oy();
            mesh.launch(i, None);
            mesh.wait_serving(i).await;
            mesh.wait_roles("three voters again", 60, healthy).await;
            let lag_zero = Instant::now();
            while (0..NODES.len()).any(|n| mesh.status(n)["lag"].as_u64() != Some(0)) {
                assert!(lag_zero.elapsed() < Duration::from_secs(30), "lag after {}", NODES[i].0);
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
        }
        let new = |n: usize| n < step;
        let (mut through, mut failed, mut wrong) = (0, vec![], vec![]);
        for open in 0..NODES.len() {
            for answer in 0..NODES.len() {
                for wait in 0..NODES.len() {
                    for v2 in [false, true] {
                        let way = (open, answer, wait);
                        let expected = mesh_wide
                            || [open, answer, wait].iter().all(|&n| new(n))
                            || (open == answer && answer == wait && !new(open));
                        let linked = link_once(&mesh.urls, &phone, way, v2, 3).await;
                        let label = format!(
                            "{}{} → {}{} → {}{} {}",
                            NODES[open].0,
                            if new(open) { "*" } else { "" },
                            NODES[answer].0,
                            if new(answer) { "*" } else { "" },
                            NODES[wait].0,
                            if new(wait) { "*" } else { "" },
                            if v2 { "v2" } else { "v1" }
                        );
                        match linked {
                            Ok(_) => through += 1,
                            Err(why) => failed.push(format!("{label}: {why}")),
                        }
                        if linked_ok(&failed, &label) != expected {
                            wrong.push(label);
                        }
                    }
                }
            }
        }
        eprintln!(
            "\n{step} of {} nodes on this build (* new): {through} of 54 links through, {} failed",
            NODES.len(),
            failed.len()
        );
        for line in &failed {
            eprintln!("  {line}");
        }
        assert!(wrong.is_empty(), "not as expected: {wrong:#?}");
    }
}

/// Whether the link `label` went through (it is not among the `failed`).
fn linked_ok(failed: &[String], label: &str) -> bool {
    !failed.iter().any(|line| line.starts_with(&format!("{label}:")))
}

/// Murmur 0.1 → 0.2 in place (golive/R22-REBUILD.md): a mesh of three voters on `OY_BIN_OLD` (an Oy on Murmur 0.1)
/// under load through all three hubs; every hub stopped (SIGTERM, as `systemctl stop`), then every hub started on this
/// build with its data dir as it is. The longest time no hub took a Yo, nothing lost or twice, the same voters.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn upgrade_in_place() {
    if !netem() {
        return;
    }
    let Ok(old) = std::env::var("OY_BIN_OLD") else {
        eprintln!("upgrade_in_place: OY_BIN_OLD (an Oy on Murmur 0.1) not set; skipped");
        return;
    };
    let mut mesh = Mesh::start_from(3, false, old).await;
    mesh.wait_roles("three voters", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
    let mut phones = vec![];
    for i in 0..NODES.len() {
        let (phone, _) = Phone::register(&mesh.urls[i], &format!("up{i}x{}", std::process::id() % 10000)).await;
        phones.push((Arc::new(phone), i));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let load = Load::start(mesh.urls.clone(), vec![0, 1, 2], phones.clone());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let ids: Vec<String> = (0..NODES.len()).map(|i| mesh.status(i)["member_id"].to_string()).collect();
    let switched = Instant::now();
    // As the operator's `ssh … systemctl stop oy` on the three at once: every hub gets SIGTERM, then they are awaited.
    let hubs: Vec<_> = mesh.hubs.iter_mut().map(|h| h.take().unwrap()).collect();
    for hub in &hubs {
        let _ = Command::new("kill").arg(hub.id().to_string()).status();
    }
    for mut hub in hubs {
        let _ = hub.wait();
    }
    let stopped = switched.elapsed();
    mesh.bin = oy();
    for i in 0..NODES.len() {
        mesh.launch(i, None);
    }
    for i in 0..NODES.len() {
        mesh.wait_serving(i).await;
    }
    let serving = switched.elapsed();
    let roles = mesh.wait_roles("three voters again", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    let gap = load.gap(switched);
    let (taken, lost, twice, refused) = load.finish().await;
    eprintln!(
        "upgrade in place: stopped in {} ms, all serving {} ms after the stop began, roles {roles:?}; no Yo taken for \
         {} ms; {taken} Yos taken, {lost} lost, {twice} twice, {refused} refused",
        ms(stopped),
        ms(serving),
        ms(gap),
    );
    assert_eq!((lost, twice), (0, 0));
    let after: Vec<String> = (0..NODES.len()).map(|i| mesh.status(i)["member_id"].to_string()).collect();
    assert_eq!(ids, after, "the members changed");
    assert!(gap < Duration::from_secs(8), "no Yo taken for {gap:?}");
}

/// A release on a new Murmur of the same wire version, node by node (golive/RELEASE7.md): a mesh of three voters on
/// `OY_BIN_OLD` with that release's murmur.toml (`OY_MURMUR_OLD`), under load through all three hubs. In the live
/// order (hub-1, the leader, first), each node is stopped, gets its murmur.toml in today's form (its node and mesh,
/// `redundancy`; the tables are this build's own), starts on this build, and the mesh is three voters at lag 0 again
/// before the next, a sign-up through every hub meanwhile
/// (old and new nodes together). Nothing lost or twice, no apply error in any node's log.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn rolling_upgrade() {
    if !netem() {
        return;
    }
    let (Ok(old), Ok(old_tables)) = (std::env::var("OY_BIN_OLD"), std::env::var("OY_MURMUR_OLD")) else {
        eprintln!("rolling_upgrade: OY_BIN_OLD and OY_MURMUR_OLD (a release's oy and murmur.toml) not set; skipped");
        return;
    };
    let mut mesh = Mesh::start_old(3, old, fs::read_to_string(old_tables).unwrap()).await;
    let healthy = |r: &[String]| r.iter().filter(|r| *r == "follower").count() == 2;
    mesh.wait_roles("three voters", 60, healthy).await;
    let mut phones = vec![];
    for i in 0..NODES.len() {
        let (phone, _) = Phone::register(&mesh.urls[i], &format!("ru{i}x{}", std::process::id() % 10000)).await;
        phones.push((Arc::new(phone), i));
    }
    tokio::time::sleep(Duration::from_secs(2)).await;
    let load = Load::start(mesh.urls.clone(), vec![0, 1, 2], phones.clone());
    tokio::time::sleep(Duration::from_secs(5)).await;
    let started = Instant::now();
    for i in 0..NODES.len() {
        let at = Instant::now();
        mesh.stop(i);
        mesh.set_node_only(i);
        mesh.bin = oy();
        mesh.launch(i, None);
        mesh.wait_serving(i).await;
        let serving = at.elapsed();
        let roles = mesh.wait_roles("three voters again", 60, healthy).await;
        let lag_zero = Instant::now();
        while (0..NODES.len()).any(|n| mesh.status(n)["lag"].as_u64() != Some(0)) {
            assert!(lag_zero.elapsed() < Duration::from_secs(30), "lag after {}", NODES[i].0);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        // A synced write through every hub, old and new alike, while the versions are mixed.
        let mut signups = vec![];
        for (n, url) in mesh.urls.iter().enumerate() {
            let (_, took) = Phone::register(url, &format!("rs{i}{n}x{}", std::process::id() % 10000)).await;
            signups.push(ms(took));
        }
        eprintln!(
            "{} on this build: serving after {} ms, roles {roles:?}, lag 0 everywhere; sign-ups through each hub {signups:?} ms",
            NODES[i].0,
            ms(serving)
        );
        tokio::time::sleep(Duration::from_secs(5)).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    let gap = load.gap(started);
    let (taken, lost, twice, refused) = load.finish().await;
    let errors: Vec<String> = (0..NODES.len())
        .flat_map(|i| {
            let log = fs::read_to_string(mesh.root.join(format!("{}.log", NODES[i].0))).unwrap_or_default();
            log.lines()
                .filter(|l| {
                    l.contains("panic") || l.contains("apply") && l.contains("ERROR") || l.contains("oy: database")
                })
                .map(|l| format!("{}: {l}", NODES[i].0))
                .collect::<Vec<_>>()
        })
        .collect();
    eprintln!(
        "rolling upgrade: {taken} Yos taken, {lost} lost, {twice} twice, {refused} refused; longest without a Yo taken \
         {} ms; error lines {}",
        ms(gap),
        errors.len()
    );
    for line in errors.iter().take(10) {
        eprintln!("  {line}");
    }
    assert_eq!((lost, twice), (0, 0));
    // Murmur's checks of what members say (`[cluster] verify = "warn"`): the nodes of the release before show no
    // operator authorization, so they are counted (never refused). The operator's step before `enforce`: one grant per
    // node (its key id, name and role), applied on that node itself, and a restart; then nothing counts any more.
    let warned: Vec<u64> = (0..NODES.len()).map(|i| mesh.status(i)["verify_warnings"].as_u64().unwrap_or(0)).collect();
    eprintln!("mesh verify warnings per node after the update (no grants yet): {warned:?}");
    let operator = mesh.root.join("operator.key");
    for i in 0..NODES.len() {
        let status = mesh.status(i);
        let members = status["members"].as_array().unwrap();
        let me = members.iter().find(|m| m["id"].as_str() == Some(NODES[i].0)).unwrap();
        let role = me["role"].as_str().unwrap().to_owned();
        let file = mesh.root.join(format!("grant-{}", NODES[i].0));
        let args = [
            "grant",
            NODES[i].0,
            &role,
            "--operator-key",
            operator.to_str().unwrap(),
            "--node-pub",
            status["key_id"].as_str().unwrap(),
            "--mesh",
            &mesh.mesh,
            "--out",
            file.to_str().unwrap(),
        ];
        mesh.run(None, &args);
        mesh.run(Some(i), &["grant", "--apply", file.to_str().unwrap()]);
    }
    for i in 0..NODES.len() {
        mesh.restart(i).await;
        mesh.wait_roles("three voters after the grants", 60, healthy).await;
    }
    tokio::time::sleep(Duration::from_secs(5)).await;
    let before: Vec<u64> = (0..NODES.len()).map(|i| mesh.status(i)["verify_warnings"].as_u64().unwrap_or(0)).collect();
    for (n, url) in mesh.urls.iter().enumerate() {
        Phone::register(url, &format!("rg{n}x{}", std::process::id() % 10000)).await;
    }
    tokio::time::sleep(Duration::from_secs(10)).await;
    let after: Vec<u64> = (0..NODES.len()).map(|i| mesh.status(i)["verify_warnings"].as_u64().unwrap_or(0)).collect();
    eprintln!("mesh verify warnings per node with every grant: {before:?} -> {after:?} (the last restarted: 0)");
    assert_eq!(before, after, "counted with every node's grant shown");
    assert_eq!(after[NODES.len() - 1], 0);
}

/// murmur#1: a node whose link to the leader alone is cut (the others fine) stops serving on its own within Murmur's
/// bound, so the tunnel's health check takes it out of rotation, and serves again after the heal. Three voters (the
/// cut-off follower still reaches the third node), then one voter with the learners.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_node_cut_off_from_the_leader_stops_serving() {
    if !netem() {
        return;
    }
    let serving = |mesh: &Mesh, i: usize| mesh.status(i)["serving"].as_bool() == Some(true);
    for voters in [3, 1] {
        let mesh = Mesh::start(voters).await;
        let ok = |r: &[String]| {
            r[0] == "leader" && r[1..].iter().all(|r| r == if voters == 3 { "follower" } else { "learner" })
        };
        mesh.wait_roles("the mesh", 60, ok).await;
        let leader = mesh.leader().unwrap();
        let victim = (0..NODES.len()).find(|&i| i != leader).unwrap();
        let started = Instant::now();
        while !(0..NODES.len()).all(|i| serving(&mesh, i)) {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "not all serving: {:?}",
                (0..3).map(|i| mesh.status(i)["stale_reason"].clone()).collect::<Vec<_>>()
            );
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let seats = mesh.status(leader)["seats"].clone();
        cut(Some((leader, victim)));
        let cut_at = Instant::now();
        while serving(&mesh, victim) {
            assert!(cut_at.elapsed() < Duration::from_secs(15), "{} still serving", NODES[victim].0);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        let out = cut_at.elapsed();
        let why = mesh.status(victim)["stale_reason"].clone();
        for i in (0..NODES.len()).filter(|&i| i != victim) {
            assert!(serving(&mesh, i), "{} stopped serving too: {}", NODES[i].0, mesh.status(i)["stale_reason"]);
        }
        cut(None);
        let healed = Instant::now();
        while !serving(&mesh, victim) {
            assert!(healed.elapsed() < Duration::from_secs(20), "{} does not serve again", NODES[victim].0);
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        eprintln!(
            "voters = {voters}: {} cut off from the leader {}: not serving after {} ms ({why}), serving again {} ms \
             after the heal; seats {seats}",
            NODES[victim].0,
            NODES[leader].0,
            ms(out),
            ms(healed.elapsed()),
        );
        drop(mesh);
    }
}

/// A planned restart of the leader (SIGTERM, as `systemctl restart` and oy-deploy's update): the hub hands leadership
/// to another voter first, so the mesh writes on without an election. Three voters with the live round trips; through
/// the two other hubs Yos (stray: taken where they arrive) and synced writes (each phone's push token, every 50 ms,
/// which wait for the leader); the leader restarted. This build: no synced write failed and none waited a second; no
/// Yo refused, lost or twice.
/// With `OY_BIN_OLD` and `OY_MURMUR_OLD` (release-8's oy and murmur.toml) the same restart of before is measured
/// first, on a mesh of that release (an election: measured, not asserted).
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_leader_restart_under_load_fails_and_loses_nothing() {
    if !netem() {
        return;
    }
    let old = match (std::env::var("OY_BIN_OLD"), std::env::var("OY_MURMUR_OLD")) {
        (Ok(bin), Ok(tables)) => Some((bin, fs::read_to_string(tables).unwrap())),
        _ => None,
    };
    for (label, release) in [("release before (OY_BIN_OLD)", old), ("this build", None)] {
        if label != "this build" && release.is_none() {
            continue;
        }
        let mut mesh = match release {
            Some((bin, tables)) => Mesh::start_old(3, bin, tables).await,
            None => Mesh::start(3).await,
        };
        let healthy = |r: &[String]| r.iter().filter(|r| *r == "follower").count() == 2;
        mesh.wait_roles("three voters", 60, healthy).await;
        let leader = mesh.leader().expect("a leader");
        let through: Vec<usize> = (0..NODES.len()).filter(|&i| i != leader).collect();
        let mut phones = vec![];
        for &i in &through {
            let (phone, _) = Phone::register(&mesh.urls[i], &format!("lr{i}x{}", std::process::id() % 10000)).await;
            phones.push((Arc::new(phone), i));
        }
        tokio::time::sleep(Duration::from_secs(2)).await;
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let synced: Vec<_> = phones
            .iter()
            .map(|(phone, i)| {
                let (phone, url, stop) = (phone.clone(), mesh.urls[*i].clone(), stop.clone());
                tokio::spawn(async move {
                    let mut out = vec![];
                    while !stop.load(Ordering::Relaxed) {
                        let body = oyip::encode(&api::Push::none());
                        let sent = phone.signed(&url, reqwest::Method::PUT, api::PUSH, body).inside().await;
                        out.push((sent.map_or(0, |r| r.status().as_u16()), Instant::now()));
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                    out
                })
            })
            .collect();
        let load = Load::start(mesh.urls.clone(), through.clone(), phones);
        tokio::time::sleep(Duration::from_secs(5)).await;
        let started = Instant::now();
        mesh.restart(leader).await;
        let back = started.elapsed();
        let roles = mesh.wait_roles("three voters again", 60, healthy).await;
        tokio::time::sleep(Duration::from_secs(10)).await;
        let gap = load.gap(started);
        let (taken, lost, twice, refused) = load.finish().await;
        stop.store(true, Ordering::Relaxed);
        let mut writes = vec![];
        for task in synced {
            writes.extend(task.await.unwrap());
        }
        let failed = writes.iter().filter(|(status, _)| *status != 204).count();
        // Each failed one: what it got (0: no answer) and when, for a failure to say.
        for (status, at) in writes.iter().filter(|(status, _)| *status != 204) {
            eprintln!(
                "synced write failed: {status}, {} ms after the restart began",
                ms(at.saturating_duration_since(started))
            );
        }
        let mut ok: Vec<Instant> =
            writes.iter().filter(|(s, at)| *s == 204 && *at >= started).map(|(_, at)| *at).collect();
        ok.sort();
        let stall =
            std::iter::once(started).chain(ok).collect::<Vec<_>>().windows(2).map(|w| w[1] - w[0]).max().unwrap();
        let log = fs::read_to_string(mesh.root.join(format!("{}.log", NODES[leader].0))).unwrap_or_default();
        let handed = log.lines().find(|l| l.contains("leadership handed")).unwrap_or("no handoff").to_owned();
        eprintln!(
            "leader restart, {label}: {} back in {} ms, roles {roles:?}; synced writes {} ({failed} failed), longest \
             without one {} ms; {taken} Yos, {lost} lost, {twice} twice, {refused} refused, longest without one {} ms; \
             {handed}",
            NODES[leader].0,
            ms(back),
            writes.len(),
            ms(stall),
            ms(gap)
        );
        if label == "this build" {
            assert_eq!(failed, 0, "synced writes failed");
            assert!(stall < Duration::from_secs(1), "no synced write for {stall:?}");
            assert_eq!((lost, twice, refused), (0, 0, 0));
            assert!(gap < Duration::from_secs(1), "no Yo taken for {gap:?}");
            assert!(handed.contains("leadership handed"), "{handed}");
        }
    }
}

/// What each node writes to its disk per Yo (\`/proc/PID/io\` write_bytes): \`OY_YOS\` Yos (default 3000) through hub-1 to
/// three recipients homed there, then fetched and acknowledged there, then a quiet spell for the checkpoints. Printed
/// per phase and node, with the data files' sizes; \`OY_MAX_BYTES_PER_YO\` (if set) bounds the whole mesh's.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn bytes_per_yo() {
    if !netem() {
        return;
    }
    let yos: u64 = std::env::var("OY_YOS").ok().and_then(|v| v.parse().ok()).unwrap_or(3000);
    let mesh = Mesh::start(3).await;
    mesh.wait_roles("three voters", 60, |r| r.iter().filter(|r| *r == "follower").count() == 2).await;
    let url = mesh.urls[0].clone();
    let mut to = vec![];
    for k in 0..3 {
        let (phone, _) = Phone::register(&url, &format!("b{k}x{}", std::process::id() % 10000)).await;
        to.push(Arc::new(phone));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    let pids: Vec<u32> = mesh.hubs.iter().map(|h| h.as_ref().unwrap().id()).collect();
    // What reaches the disk (write_bytes, 0 on tmpfs) and what the process hands to write() (wchar), by node.
    let io = |pid: u32, key: &str| -> u64 {
        let io = fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
        io.lines().find_map(|l| l.strip_prefix(key)).unwrap().trim().parse().unwrap()
    };
    let snapshot = || {
        pids.iter().map(|&p| io(p, "write_bytes: ")).chain(pids.iter().map(|&p| io(p, "wchar: "))).collect::<Vec<u64>>()
    };
    let files = |label: &str| {
        for (name, _, _) in NODES {
            let dir = mesh.root.join(name);
            let mut sizes: Vec<String> = fs::read_dir(&dir)
                .map(|d| {
                    d.flatten()
                        .filter(|e| e.metadata().is_ok_and(|m| m.is_file() && m.len() > 0))
                        .map(|e| {
                            format!("{} {} KB", e.file_name().to_string_lossy(), e.metadata().unwrap().len() / 1024)
                        })
                        .collect()
                })
                .unwrap_or_default();
            sizes.sort();
            eprintln!("  {label} {name}: {}", sizes.join(", "));
        }
    };
    let report = |phase: &str, before: &[u64], after: &[u64]| -> u64 {
        let per: Vec<u64> = before.iter().zip(after).map(|(b, a)| (a - b) / yos).collect();
        let n = NODES.len();
        let line = |per: &[u64]| {
            NODES.iter().zip(per).map(|((n, _, _), b)| format!("{n} {b:>6}")).collect::<Vec<_>>().join(" | ")
        };
        let (disk, wchar) = (per[..n].iter().sum::<u64>(), per[n..].iter().sum::<u64>());
        eprintln!(
            "{phase:<12} disk B/Yo: {} | mesh {disk:>6}   write() B/Yo: {} | mesh {wchar:>6}",
            line(&per[..n]),
            line(&per[n..])
        );
        disk.max(wchar)
    };
    files("before");
    let start = snapshot();
    // Sends: 32 at a time, round robin over the recipients.
    let client = reqwest::Client::new();
    let next = Arc::new(AtomicU64::new(0));
    let mut tasks = vec![];
    for _ in 0..32 {
        let (client, url, to, next) = (client.clone(), url.clone(), to.clone(), next.clone());
        tasks.push(tokio::spawn(async move {
            loop {
                let n = next.fetch_add(1, Ordering::Relaxed);
                if n >= yos {
                    return;
                }
                let phone = &to[(n % 3) as usize];
                let marker = MARKER.fetch_add(1, Ordering::Relaxed);
                let status = client
                    .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&phone.user)))
                    .header(api::HEADER_DEVICES, oyip::b64(&phone.hash))
                    .header(api::HEADER_COPIES, "1")
                    .body(inside::copies(1, envelope(marker)))
                    .inside()
                    .await
                    .unwrap()
                    .status();
                assert_eq!(status, 202);
            }
        }));
    }
    let started = Instant::now();
    for task in tasks {
        task.await.unwrap();
    }
    let send_s = started.elapsed().as_secs_f64();
    tokio::time::sleep(Duration::from_secs(5)).await;
    let sent = snapshot();
    files("sent");
    // Fetched and acknowledged at the recipients' hub, 100 at a time.
    let started = Instant::now();
    let mut got = 0;
    for phone in &to {
        loop {
            let items = phone.inbox(&url, 0).await.unwrap();
            if items.is_empty() {
                break;
            }
            got += items.len() as u64;
            assert_eq!(phone.ack(&url, items.iter().map(|(id, _)| *id).collect()).await, 204);
        }
    }
    let fetch_s = started.elapsed().as_secs_f64();
    assert_eq!(got, yos, "every Yo fetched once");
    tokio::time::sleep(Duration::from_secs(5)).await;
    let acked = snapshot();
    // Quiet: what the checkpoints write afterwards.
    tokio::time::sleep(Duration::from_secs(30)).await;
    let settled = snapshot();
    files("settled");
    eprintln!("\n== bytes_per_yo: {yos} Yos, sent in {send_s:.1} s, fetched and acked in {fetch_s:.1} s");
    report("send", &start, &sent);
    report("fetch + ack", &sent, &acked);
    report("quiet 30 s", &acked, &settled);
    let total = report("all", &start, &settled);
    if let Some(most) = std::env::var("OY_MAX_BYTES_PER_YO").ok().and_then(|v| v.parse::<u64>().ok()) {
        assert!(total <= most, "{total} bytes per Yo in the mesh, more than {most}");
    }
}

/// The devices of one account, signed up at hub-1, each with the hash of them all.
async fn devices_of_one_account(mesh: &Mesh, name: &str, count: usize) -> Vec<Arc<Phone>> {
    let account = KeyPair::generate(&mut rand::rng());
    let (mut phones, mut keys) = (vec![], vec![]);
    for _ in 0..count {
        let (phone, key, _) = Phone::register_device(&mesh.urls[0], name, &account).await;
        phones.push(phone);
        keys.push(key);
    }
    let hash = devices::hash(&public(&account), &keys);
    phones.into_iter().map(|phone| Arc::new(Phone { hash, ..phone })).collect()
}

/// A Yo with a copy for each of the account's first `copies` devices through `url`: its status and the time it took.
async fn send_copies(url: &str, to: &Phone, copies: u8, marker: u64) -> (u16, Duration) {
    let request = reqwest::Client::new()
        .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&to.user)))
        .header(api::HEADER_DEVICES, oyip::b64(&to.hash))
        .header(api::HEADER_COPIES, "1")
        .timeout(Duration::from_secs(20))
        .body(inside::copies(copies, envelope(marker)));
    let started = Instant::now();
    let status = request.inside().await.map_or(599, |r| r.status().as_u16());
    (status, started.elapsed())
}

/// A Yo to an account with devices left behind (dormant, db/dormant.rs), from a sender that still names them, as PING
/// does (it is never told they are gone: what it names is the account's real list): the device in use, waiting in a
/// long poll at the same hub, hears it as soon as one with no such device, and the sender its answer. Whether the others
/// are dormant takes the mesh's word (a read barrier: here, at the leader, the nearest follower's 100 ms), beside it. That
/// word still counts: one that woke at another hub a moment before gets its copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_dormant_device_holds_up_no_yo_to_the_one_in_use() {
    if !netem() {
        return;
    }
    const HOUR: u64 = 50;
    let mesh = Mesh::start_dormant(3, HOUR).await;
    mesh.wait_roles("hub-1 leads", 60, |r| r[0] == "leader" && r[1..].iter().all(|r| r == "follower")).await;
    let here = &mesh.urls[0];
    let pid = std::process::id() % 10000;
    let mut accounts = vec![];
    for (label, count, all_in_use) in [
        ("1 device", 1, true),
        ("5, all in use", 5, true),
        ("2, 1 dormant", 2, false),
        ("5, 4 dormant", 5, false),
        ("16, 15 dormant", 16, false),
    ] {
        let phones = devices_of_one_account(&mesh, &format!("dm{count}{}x{pid}", u8::from(all_in_use)), count).await;
        accounts.push((label, all_in_use, phones));
    }
    // An idle week and more: only those in use fetch, the others in use in Asia.
    let until = Instant::now() + Duration::from_millis(HOUR * 24 * 11);
    while Instant::now() < until {
        for (_, all, phones) in &accounts {
            drain(&phones[0], here).await;
            for phone in phones.iter().skip(1).filter(|_| *all) {
                drain(phone, &mesh.urls[1]).await;
            }
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    eprintln!("\n{:<16} {:<44} | the sender's answer", "account", "until the device in use has it (ms, sorted)");
    let mut heard = vec![];
    for (label, all, phones) in &accounts {
        let (used, count) = (&phones[0], phones.len() as u8);
        let (mut got, mut said) = (vec![], vec![]);
        for _ in 0..12 {
            for phone in phones.iter().skip(1).filter(|_| *all) {
                drain(phone, &mesh.urls[1]).await;
            }
            drain(used, here).await;
            let poll = tokio::spawn({
                let (used, url) = (used.clone(), here.clone());
                async move { (used.inbox(&url, 10).await, Instant::now()) }
            });
            tokio::time::sleep(Duration::from_millis(330)).await;
            let marker = MARKER.fetch_add(1, Ordering::Relaxed);
            let started = Instant::now();
            let (status, took) = send_copies(here, used, count, marker).await;
            assert_eq!(status, 202, "{label}");
            let (items, at) = poll.await.unwrap();
            assert!(items.unwrap().iter().any(|(_, m)| *m == marker), "{label}: another Yo woke the poll");
            got.push(at - started);
            said.push(took);
        }
        let sorted = |times: &[Duration]| {
            let mut all: Vec<u128> = times.iter().map(|t| ms(*t)).collect();
            all.sort();
            all.iter().map(u128::to_string).collect::<Vec<_>>().join(" ")
        };
        eprintln!("{label:<16} {:<44} | {}", sorted(&got), sorted(&said));
        assert!(median(said) < Duration::from_millis(50), "{label}: the sender waits for the mesh");
        heard.push((label, median(got)));
    }
    // One wakes in Asia: a Yo taken in Europe right after its fetch is answered `202` only with its copy stored.
    let (_, _, phones) = &accounts[2];
    drain(&phones[1], &mesh.urls[1]).await;
    let marker = MARKER.fetch_add(1, Ordering::Relaxed);
    assert_eq!(send_copies(here, &phones[0], 2, marker).await.0, 202);
    let until = Instant::now() + Duration::from_secs(10);
    while !phones[1].inbox(&mesh.urls[1], 1).await.unwrap().iter().any(|(_, m)| *m == marker) {
        assert!(Instant::now() < until, "a Yo right after the device woke never reached it");
    }
    let alone = heard[0].1;
    for (label, median) in &heard {
        assert!(*median < alone + Duration::from_millis(50), "{label}: {} ms, alone {} ms", ms(*median), ms(alone));
    }
}

/// Yos to an account with dormant devices, from a sender that still names them, while one of these is removed, the other
/// wakes at another hub and the leader is killed: whatever the sender hears (`409`, `503`: it sends again, through
/// another hub), the device in use has each Yo once, never one that was refused after it had it. What a hub killed
/// takes along unanswered may come twice, as ever, and is counted apart. The one that woke has every Yo sent after.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn no_yo_comes_twice_while_dormant_devices_change() {
    if !netem() {
        return;
    }
    // A week of 45 s: longer than the fetches of one in use go unnoted while a new leader is chosen.
    const HOUR: u64 = 250;
    let mut mesh = Mesh::start_dormant(3, HOUR).await;
    mesh.wait_roles("hub-1 leads", 60, |r| r[0] == "leader" && r[1..].iter().all(|r| r == "follower")).await;
    let urls = mesh.urls.clone();
    let account = KeyPair::generate(&mut rand::rng());
    let (mut phones, mut keys) = (vec![], vec![]);
    for _ in 0..3 {
        let name = format!("chg{}", std::process::id() % 10000);
        let (phone, key, _) = Phone::register_device(&urls[0], &name, &account).await;
        phones.push(phone);
        keys.push(key);
    }
    let hashes = [devices::hash(&public(&account), &keys), devices::hash(&public(&account), &keys[..2])];
    let phones: Vec<Arc<Phone>> = phones.into_iter().map(Arc::new).collect();
    let until = Instant::now() + Duration::from_millis(HOUR * 24 * 11);
    while Instant::now() < until {
        drain(&phones[0], &urls[2]).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // A device in use at one hub: when its first fetch was answered, and every envelope it is handed, by its id.
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let reader = |phone: usize, hub: usize| {
        let (phone, url, stop) = (phones[phone].clone(), urls[hub].clone(), stop.clone());
        tokio::spawn(async move {
            let (mut first, mut got) = (None, BTreeMap::<u64, u64>::new());
            let mut quiet = 0;
            while quiet < 5 {
                let Ok(items) = phone.inbox(&url, u64::from(first.is_some())).await else {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                };
                first.get_or_insert_with(Instant::now);
                quiet = if stop.load(Ordering::Relaxed) && items.is_empty() { quiet + 1 } else { 0 };
                got.extend(items.iter().copied());
                if !items.is_empty() {
                    let _ = phone.ack(&url, items.iter().map(|(id, _)| *id).collect()).await;
                }
            }
            (first.unwrap(), got)
        })
    };
    let used = reader(0, 2);
    let started = Instant::now();
    let mut sends = vec![];
    let (mut removed, mut woke, mut killed) = (None, None, false);
    for n in 0u64..500 {
        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
        let (to, hubs) = (phones[0].user, urls.clone());
        let begun = Instant::now();
        sends.push((
            marker,
            begun,
            tokio::spawn(async move {
                // (refused, unanswered) before it was taken.
                let (mut list, mut refused, mut unanswered) = (0, 0, 0);
                for attempt in 0..100 {
                    let request = reqwest::Client::new()
                        .post(format!(
                            "{}{}/{}",
                            hubs[[2, 1, 0][(n as usize + attempt) % 3]],
                            api::INBOX,
                            oyip::b64(&to)
                        ))
                        .header(api::HEADER_DEVICES, oyip::b64(&hashes[list]))
                        .header(api::HEADER_COPIES, "1")
                        .timeout(Duration::from_secs(20))
                        .body(inside::copies(3 - list as u8, envelope(marker)));
                    match request.inside().await.map_or(599, |r| r.status().as_u16()) {
                        202 => return (refused, unanswered),
                        409 => (list, refused) = (1 - list, refused + 1),
                        599 => unanswered += 1,
                        _ => refused += 1,
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                panic!("a Yo was never taken");
            }),
        ));
        tokio::time::sleep(Duration::from_millis(15)).await;
        if n == 100 {
            removed = Some(tokio::spawn({
                let (used, url) = (phones[0].clone(), urls[2].clone());
                async move { timed(used.signed(&url, reqwest::Method::DELETE, "/v1/devices/3", vec![])).await.0 }
            }));
        }
        if n == 250 {
            woke = Some(reader(1, 1));
        }
        if n == 380 {
            mesh.kill(0);
            killed = true;
        }
    }
    assert!(killed);
    assert_eq!(removed.unwrap().await.unwrap(), 204);
    let mut taken = vec![];
    for (marker, begun, send) in sends {
        let (refused, unanswered) = send.await.unwrap();
        taken.push((marker, begun, refused, unanswered));
    }
    eprintln!("500 sent in {} ms", ms(started.elapsed()));
    mesh.restart(0).await;
    stop.store(true, Ordering::Relaxed);
    let (_, got) = used.await.unwrap();
    let (woke, second) = woke.unwrap().await.unwrap();
    let times = |marker: u64| got.values().filter(|m| **m == marker).count();
    let lost = taken.iter().filter(|(m, ..)| times(*m) == 0).count();
    let twice: Vec<_> = taken.iter().filter(|(m, ..)| times(*m) > 1).map(|(_, _, r, u)| (r, u)).collect();
    let again = taken.iter().filter(|(_, _, refused, _)| *refused > 0).count();
    let unheard = taken.iter().filter(|(m, begun, ..)| *begun > woke && !second.values().any(|s| s == m)).count();
    let doubled = taken
        .iter()
        .filter(|(m, _, _, unanswered)| *unanswered == 0 && second.values().filter(|s| *s == m).count() > 1)
        .count();
    let after = taken.iter().filter(|(_, begun, ..)| *begun > woke).count();
    eprintln!("{again} sent again after a refusal; lost {lost}; twice (refused, unanswered) {twice:?}");
    eprintln!("the device that woke: {unheard} of {after} sent after it missing");
    assert!(again > 0, "nothing changed under a Yo");
    assert_eq!((lost, unheard, doubled), (0, 0, 0));
    assert_eq!(twice.iter().filter(|(_, unanswered)| **unanswered == 0).count(), 0, "refused after it was delivered");
}

/// A request (spec 3.3) to an account with a dormant device, one of whose devices is removed while the hub has it: sent
/// again until taken, it took one of the ten places a sender has at a recipient, not two.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_request_sent_again_while_devices_change_counts_once() {
    if !netem() {
        return;
    }
    const HOUR: u64 = 250;
    // The hubs' own limits.
    let mesh = Mesh::start_dormant_with(3, HOUR, &[("YO_LIMITS", "")]).await;
    mesh.wait_roles("hub-1 leads", 60, |r| r[0] == "leader" && r[1..].iter().all(|r| r == "follower")).await;
    let here = &mesh.urls[0];
    let pid = std::process::id() % 10000;
    // How long after its device's removal began the Yo is sent: the removal takes a round trip of 100 ms.
    const AFTER: [u64; 10] = [0, 0, 20, 40, 70, 100, 130, 170, 210, 250];
    let mut pairs = vec![];
    for n in 0..AFTER.len() {
        let account = KeyPair::generate(&mut rand::rng());
        let (mut phones, mut keys) = (vec![], vec![]);
        for _ in 0..3 {
            let (phone, key, _) = Phone::register_device(here, &format!("rq{n}x{pid}"), &account).await;
            phones.push(phone);
            keys.push(key);
        }
        // With a contact key set, a Yo that does not show it is a request.
        let check = api::access_check(&[4; 16]);
        let aci = libsignal_protocol::Aci::from_uuid_bytes(phones[0].user);
        let commitment = zkgroup::serialize(&zkgroup::profiles::ProfileKey::create([4; 32]).get_commitment(aci));
        let key = oyip::encode(&api::AccessKey { check, requests_open: 1, commitment: commitment.into() });
        let set = phones[0].signed(here, reqwest::Method::PUT, api::ACCESS_KEY, key);
        assert_eq!(timed(set).await.0, 204);
        let hashes = [devices::hash(&public(&account), &keys), devices::hash(&public(&account), &keys[..2])];
        pairs.push((Phone::register(here, &format!("rs{n}x{pid}")).await.0, phones, hashes));
    }
    let until = Instant::now() + Duration::from_millis(HOUR * 24 * 8);
    while Instant::now() < until {
        for (_, phones, _) in &pairs {
            drain(&phones[0], here).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let ask = async |from: &Phone, to: &Phone, hashes: &[[u8; 32]; 2], list: usize, marker: u64| {
        let path = format!("{}/{}", api::INBOX, oyip::b64(&to.user));
        let request = from
            .signed(here, reqwest::Method::POST, &path, inside::copies(3 - list as u8, envelope(marker)))
            .header(api::HEADER_DEVICES, oyip::b64(&hashes[list]))
            .header(api::HEADER_COPIES, "1")
            .timeout(Duration::from_secs(20));
        timed(request).await.0
    };
    let mut wrong = vec![];
    let mut refused = 0;
    for ((from, phones, hashes), after) in pairs.iter().zip(AFTER) {
        let removal = tokio::spawn(timed(phones[0].signed(here, reqwest::Method::DELETE, "/v1/devices/3", vec![])));
        tokio::time::sleep(Duration::from_millis(after)).await;
        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
        let (mut list, mut answers) = (0, vec![]);
        loop {
            let status = ask(from, &phones[0], hashes, list, marker).await;
            answers.push(status);
            match status {
                202 => break,
                409 => list = 1 - list,
                500 | 503 => {}
                other => panic!("{other} after {answers:?}\n{}", mesh.log_tail(0)),
            }
            assert!(answers.len() < 50, "{answers:?}");
        }
        assert_eq!(removal.await.unwrap().0, 204);
        refused += answers.len() - 1;
        let mut more = 0;
        loop {
            match ask(from, &phones[0], hashes, 1, MARKER.fetch_add(1, Ordering::Relaxed)).await {
                202 => more += 1,
                429 => break,
                409 => tokio::time::sleep(Duration::from_millis(50)).await,
                other => panic!("{other}"),
            }
        }
        let copies = phones[0].inbox(here, 0).await.unwrap().iter().filter(|(_, m)| *m == marker).count();
        eprintln!("sent {after} ms after: {answers:?}, then {more} more; the device in use has it {copies} times");
        if (more, copies) != (9, 1) {
            wrong.push(after);
        }
    }
    assert!(refused > 0, "no list changed under a request");
    assert_eq!(wrong, Vec::<u64>::new());
}

/// The copy for a dormant device cannot be stored: the device in use, which may have fetched its own by then, has the Yo
/// once and the sender is not told "later". One that wakes at another hub meanwhile is no
/// dormant one: never `202` without its copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn a_dormant_device_s_copy_that_fails_refuses_nothing_but_for_one_that_woke() {
    if !netem() {
        return;
    }
    const HOUR: u64 = 250;
    let mesh = Mesh::start_dormant_with(3, HOUR, &[("YO_TEST_ASLEEP_FAILS", "1")]).await;
    mesh.wait_roles("hub-1 leads", 60, |r| r[0] == "leader" && r[1..].iter().all(|r| r == "follower")).await;
    let pid = std::process::id() % 10000;
    let mut accounts = vec![];
    for n in 0..12 {
        accounts.push(devices_of_one_account(&mesh, &format!("cf{n}x{pid}"), 2).await);
    }
    let until = Instant::now() + Duration::from_millis(HOUR * 24 * 8);
    while Instant::now() < until {
        for phones in &accounts {
            drain(&phones[0], &mesh.urls[2]).await;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let (mut refused, mut twice, mut woken_refused, mut lost) = (0, 0, 0, 0);
    for (n, phones) in accounts.iter().enumerate() {
        let here = &mesh.urls[2];
        // Dormant: one answer.
        let poll = tokio::spawn({
            let (used, url) = (phones[0].clone(), here.clone());
            async move { used.inbox(&url, 10).await.unwrap() }
        });
        tokio::time::sleep(Duration::from_millis(330)).await;
        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
        while send_copies(here, &phones[0], 2, marker).await.0 != 202 {
            refused += 1;
            assert!(refused < 200, "never taken");
        }
        let mut got: BTreeMap<u64, u64> = poll.await.unwrap().into_iter().collect();
        got.extend(phones[0].inbox(here, 0).await.unwrap());
        twice += usize::from(got.values().filter(|m| **m == marker).count() != 1);
        // It wakes at hub-14 while its copy, which will fail, is on its way.
        let marker = MARKER.fetch_add(1, Ordering::Relaxed);
        let first = tokio::spawn({
            let (to, url) = (phones[0].clone(), here.clone());
            async move { send_copies(&url, &to, 2, marker).await.0 }
        });
        tokio::time::sleep(Duration::from_millis(5 * n as u64)).await;
        phones[1].inbox(&mesh.urls[1], 0).await.unwrap();
        let mut tries = 0;
        if first.await.unwrap() != 202 {
            tries += 1;
            while send_copies(here, &phones[0], 2, marker).await.0 != 202 {
                tries += 1;
                assert!(tries < 50, "never taken");
            }
        }
        woken_refused += tries;
        let until = Instant::now() + Duration::from_secs(3);
        while !phones[1].inbox(&mesh.urls[1], 1).await.unwrap().iter().any(|(_, m)| *m == marker) {
            if Instant::now() > until {
                lost += 1;
                break;
            }
        }
    }
    eprintln!("dormant: {refused} refused, {twice} not once; woken: {woken_refused} refused, {lost} lost after 202");
    assert_eq!((refused, twice, lost), (0, 0, 0));
    assert!(woken_refused > 0, "none woke in time: nothing shown");
}
