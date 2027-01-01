//! Three Yo hub processes on Murmur (real TCP on localhost; each joiner makes its node key, the test's operator key
//! signs its join authorization):
//! register, prekeys (take without duplicates), send at A / fetch at C / ack everywhere,
//! blob upload at A / download & delete at C, concurrent username race, and device limits.

#[path = "support/group_send.rs"]
mod group_send;
#[path = "support/inside.rs"]
mod inside;
#[path = "support/ports.rs"]
mod ports;
#[path = "support/yo_store.rs"]
mod yo_store;

use inside::Inside;
use libsignal_protocol::KeyPair;
use oy_hub::now_ms;
use oyip::net::{api, cert, devices, handle::Handle, request};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::process::{Child, Command};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;

static SEQ: AtomicU64 = AtomicU64::new(0);
const REGIONS: [&str; 3] = ["eu", "us", "ap"];

struct MurmCluster {
    root: PathBuf,
    hubs: Vec<Child>,
    urls: Vec<String>,
    add_devices: bool,
    /// The mesh's name (one per cluster: another cluster's authorization is for another mesh).
    mesh: String,
    /// Whether its hubs measure attestation and let it decide the name minimum (`[attestation]`, `YO_NAME_ATTEST`).
    attest: bool,
    /// A short hub minute (`YO_MINUTE_MS`: the counters' flushes, into the mesh too) and an admin token: the mesh's
    /// statistics, seen in seconds.
    counting: bool,
    /// A hub that writes nothing into the mesh's statistics (`YO_MESH_STATS=0`: as one of an older release).
    quiet: Option<usize>,
    /// The vault on (`YO_VAULT=1`): link v2 (spec 2.5).
    vault: bool,
    /// One hub (hub-2) keeping the envelopes it takes to itself (`YO_TEST_STALE_INBOX`): a Yo away from where the
    /// device fetches.
    fetch_fast: bool,
    /// hub-2 as a node of a release before that fetches from the home only (`YO_TEST_OLD_FETCH`).
    old_fetch: bool,
    /// `[limits] accounts_per_ip_per_day` in every hub's config (the others unlimited).
    accounts_per_ip: Option<u32>,
    /// `[limits] max_pending_per_device` in every hub's config.
    pending: Option<u32>,
    /// Each hub behind "Cloudflare" with a relay host of its own (spec 4.1 Relay): `YO_TRUST_CLOUDFLARE=1`, `[relay]
    /// host` its own address (asked over plain HTTP, `YO_TEST_RELAY_SCHEME`), `colo` the data centre of `RELAY_COLOS`.
    /// Taken by the hubs started after it is set.
    relay: bool,
    /// Pushes on (UnifiedPush) and noted, never sent: each hub's in `push-<i>.log` of the root (`YO_TEST_PUSH_LOG`).
    /// Taken by the hubs started after it is set.
    push_log: bool,
    /// How often a device's fetch node changes at most, ms (`YO_TEST_INBOX_MOVES_MS`): most tests move a phone about
    /// within seconds, each move noted; none: once an hour, as a hub has it.
    inbox_moves: Option<&'static str>,
    /// How long it stays at another node until it is noted there within that time, ms (`YO_TEST_INBOX_STAYS_MS`).
    inbox_stays: Option<&'static str>,
    /// Dormant devices' hour in ms (`YO_TEST_DORMANT_HOUR_MS`: a week in seconds), and a hub of a release before them
    /// (`YO_TEST_OLD_DORMANT`). Taken by the hubs started after it is set.
    dormant_hour: Option<&'static str>,
    old_dormant: Option<usize>,
    /// `[apps.yo.group_send]` in every hub's config, beside a second app `other`: its app then has a section, where the
    /// one of before has none.
    group_send: Option<&'static str>,
    /// `collect_deletes_s` of each hub's file; none: as a hub has it.
    collect_deletes_s: Option<u64>,
    apps: bool,
    /// The `oy` its hubs start with where not this one: a release before.
    bin: Option<String>,
    /// More environment variables of every hub started after they are set.
    env: Vec<(&'static str, String)>,
}

/// Where each hub of a relay cluster is: hub-0 in Europe, hub-1 in America, hub-2 in Asia.
const RELAY_COLOS: [&str; 3] = ["FRA", "ORD", "NRT"];

impl Drop for MurmCluster {
    fn drop(&mut self) {
        for hub in &mut self.hubs {
            let _ = hub.kill();
            let _ = hub.wait();
        }
        let _ = fs::remove_dir_all(&self.root);
    }
}

async fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) {
    tokio::time::timeout(timeout, async {
        while !pred() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("timed out waiting for Murmur cluster condition");
}

/// `wait_until`, naming what it waited for when it times out.
async fn wait_for(what: &str, timeout: Duration, mut pred: impl FnMut() -> bool) {
    let waited = tokio::time::timeout(timeout, async {
        while !pred() {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await;
    assert!(waited.is_ok(), "timed out after {timeout:?} waiting until {what}");
}

/// How a hub process starts its node.
enum Launch {
    New,
    Join(String),
    Again,
}

impl MurmCluster {
    async fn start(add_devices: bool) -> Self {
        Self::start_with(add_devices, false).await
    }

    /// `start`, its hubs measuring attestation (`attest`).
    async fn start_with(add_devices: bool, attest: bool) -> Self {
        Self::start_full(add_devices, attest, false, None, false).await
    }

    /// `start` adding devices, with the vault on: links of v1 and v2.
    async fn start_vault() -> Self {
        Self::start_full(true, false, false, None, true).await
    }

    /// `start`, its hubs flushing their counters every half second, with the admin token `test-admin`.
    async fn start_counting() -> Self {
        Self::start_full(false, false, true, None, false).await
    }

    /// `start` with `fetch_fast`.
    async fn start_fetch_fast() -> Self {
        Self::start_inner(false, false, false, None, false, true, false, None, None).await
    }

    async fn start_full(add_devices: bool, attest: bool, counting: bool, quiet: Option<usize>, vault: bool) -> Self {
        Self::start_inner(add_devices, attest, counting, quiet, vault, false, false, None, None).await
    }

    /// `start` adding devices, every hub's `[limits] max_pending_per_device` at `most`.
    async fn start_pending(most: u32) -> Self {
        Self::start_inner(true, false, false, None, false, false, false, None, Some(most)).await
    }

    /// `start` with every hub's `[limits] accounts_per_ip_per_day`.
    async fn start_limited(
        add_devices: bool,
        attest: bool,
        counting: bool,
        quiet: Option<usize>,
        vault: bool,
        accounts_per_ip: Option<u32>,
    ) -> Self {
        Self::start_inner(add_devices, attest, counting, quiet, vault, false, false, accounts_per_ip, None).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn start_inner(
        add_devices: bool,
        attest: bool,
        counting: bool,
        quiet: Option<usize>,
        vault: bool,
        fetch_fast: bool,
        old_fetch: bool,
        accounts_per_ip: Option<u32>,
        pending: Option<u32>,
    ) -> Self {
        Self::start_prepared(
            add_devices,
            attest,
            counting,
            quiet,
            vault,
            fetch_fast,
            old_fetch,
            accounts_per_ip,
            pending,
            |_| {},
        )
        .await
    }

    /// `start_inner`, the cluster changed by `prepare` before its first hub starts.
    #[allow(clippy::too_many_arguments)]
    async fn start_prepared(
        add_devices: bool,
        attest: bool,
        counting: bool,
        quiet: Option<usize>,
        vault: bool,
        fetch_fast: bool,
        old_fetch: bool,
        accounts_per_ip: Option<u32>,
        pending: Option<u32>,
        prepare: impl FnOnce(&mut Self),
    ) -> Self {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let root = std::env::temp_dir().join(format!("yo-murm-test-{}-{seq}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();

        let bin = env!("CARGO_BIN_EXE_oy");
        let keys = root.join("keys");
        assert!(Command::new(bin).env_clear().arg("test-keys").arg(&keys).status().unwrap().success());
        let mesh = format!("test-{}-{seq}", std::process::id());
        let mut cluster = Self {
            root: root.clone(),
            hubs: vec![],
            urls: vec![],
            add_devices,
            mesh,
            attest,
            counting,
            quiet,
            vault,
            fetch_fast,
            old_fetch,
            accounts_per_ip,
            pending,
            relay: false,
            push_log: false,
            inbox_moves: Some("0"),
            inbox_stays: None,
            dormant_hour: None,
            old_dormant: None,
            group_send: None,
            collect_deletes_s: None,
            apps: false,
            bin: None,
            env: vec![],
        };
        prepare(&mut cluster);
        cluster.apps |= cluster.group_send.is_some();
        if cluster.apps {
            // Both apps' certificates by one trust root, as a network has; the other's own parameters.
            for args in [
                &["trust-root", "new", "root.key"][..],
                &["trust-root", "server", "root.key", "1", "yo.cert"],
                &["trust-root", "server", "root.key", "2", "other.cert"],
                &["zk", "new", "other.params"],
            ] {
                let made = Command::new(bin).env_clear().current_dir(&keys).args(args).output().unwrap();
                assert!(made.status.success(), "{args:?}: {}", String::from_utf8_lossy(&made.stderr));
            }
        }
        // The operator's key (on the operator's machine in a real mesh, never on a node); every config pins it.
        let pin = cluster.operator_key("operator.key");
        for (i, region) in REGIONS.iter().enumerate() {
            cluster.configure(i, region, &pin);
            let launch = match i {
                0 => Launch::New,
                _ => Launch::Join(cluster.authorize(i, i - 1, &[])),
            };
            let (hub, url) = cluster.spawn(i, launch).await;
            cluster.hubs.push(hub);
            cluster.urls.push(url);
            cluster.wait_serving(i).await;
        }
        cluster
    }

    /// A new operator key in the test's root: its pin (what `[cluster] operator_keys` lists).
    fn operator_key(&self, file: &str) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .args(["operator-key", "new"])
            .arg(self.root.join(file))
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    /// Hub `i`'s murmur.toml (config-i/), its data dir hub-i/, pinning operator key `pin`.
    fn configure(&self, i: usize, zone: &str, pin: &str) {
        let mut config: toml::Table = toml::from_str(include_str!("fixtures/node.toml")).unwrap();
        let node = config["node"].as_table_mut().unwrap();
        node.insert("id".into(), format!("hub-{i}").into());
        node.insert("zone".into(), zone.into());
        // A fixed port: a hub started again must come back at the address the mesh admitted.
        let port = ports::free_port();
        node.insert("listen".into(), format!("127.0.0.1:{port}").into());
        node.insert("data_dir".into(), format!("../hub-{i}").into());
        let cluster = config["cluster"].as_table_mut().unwrap();
        cluster.insert("mesh".into(), self.mesh.clone().into());
        cluster.insert("operator_keys".into(), toml::Value::Array(vec![pin.into()]));
        let config_dir = self.root.join(format!("config-{i}"));
        fs::create_dir(&config_dir).unwrap();
        fs::write(config_dir.join("murmur.toml"), toml::to_string(&config).unwrap()).unwrap();
    }

    /// Hub `i` makes its node key (`oy node-key new`, or `public` if it has one), and the operator signs a join
    /// authorization for it (`oy authorize`, with operator.key) through member `via` (its `addr` and `key_id` from its
    /// status). `extra`: more flags for `oy authorize` (they come last and win).
    fn authorize(&self, i: usize, via: usize, extra: &[&str]) -> String {
        let made = self.try_command(i, &["node-key", "new"]);
        let key = match made.0 {
            Some(0) => made.1,
            _ => self.command(i, &["node-key", "public"]),
        };
        let member = self.status(via);
        let contact = format!("{}={}", member["addr"].as_str().unwrap(), member["key_id"].as_str().unwrap());
        let operator = self.root.join("operator.key");
        let mut args = vec!["authorize", "--operator-key", operator.to_str().unwrap(), "--node-pub", key.trim()];
        let name = format!("hub-{i}");
        args.extend(["--name", &name, "--mesh", &self.mesh, "--via", &contact]);
        args.extend(extra);
        let output = Command::new(env!("CARGO_BIN_EXE_oy")).env_clear().args(&args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    /// Starts hub `i`'s process on a fresh HTTP listener; `wait_serving` waits until it answers.
    async fn spawn(&self, i: usize, launch: Launch) -> (Child, String) {
        self.spawn_with(i, launch, &[]).await
    }

    /// `spawn` with more environment variables.
    async fn spawn_with(&self, i: usize, launch: Launch, env: &[(&str, &str)]) -> (Child, String) {
        // YO_TEST_BIN: another release's `oy` for this node; `bin` for all.
        let bin = self.bin.as_deref().unwrap_or(env!("CARGO_BIN_EXE_oy"));
        let bin = env.iter().find(|(name, _)| *name == "YO_TEST_BIN").map_or(bin, |(_, bin)| *bin);
        let (root, keys) = (&self.root, self.root.join("keys"));
        let config_dir = root.join(format!("config-{i}"));
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let url = format!("http://{addr}");
        // Pass the reserved listener as systemd would, so another cluster cannot claim the port.
        let fd = std::os::fd::OwnedFd::from(socket.into_std().unwrap());
        let mut cmd = Command::new("/bin/sh");
        cmd.args(["-c", r#"exec "$0" 3<&0 </dev/null"#, bin]).stdin(std::process::Stdio::from(fd));
        let hub_config = config_dir.join("hub.toml");
        let attestation = if self.attest { "[attestation]\nenabled = true\n" } else { "" };
        let diag = if self.counting { "[diag]\nenabled = true\n" } else { "" };
        let mut limits = String::new();
        if let Some(n) = self.accounts_per_ip {
            limits += &format!("accounts_per_ip_per_day = {n}\n");
        }
        if let Some(n) = self.pending {
            limits += &format!("max_pending_per_device = {n}\n");
        }
        if !limits.is_empty() {
            limits = format!("[limits]\n{limits}");
        }
        let relay = match self.relay {
            true => format!("[relay]\nhost = \"{addr}\"\ncolo = \"{}\"\n", RELAY_COLOS[i]),
            false => String::new(),
        };
        let collect = self.collect_deletes_s.map_or(String::new(), |s| format!("collect_deletes_s = {s}\n"));
        // With apps it is the app's.
        let push = match (self.push_log, self.apps) {
            (false, _) => String::new(),
            (true, apps) => {
                format!("[{}push]\nenabled = true\nunifiedpush = true\n", if apps { "apps.yo." } else { "" })
            }
        };
        let config = format!(
            "listen = \"{addr}\"\n{collect}[mail]\nenabled = true\n[support]\nenabled = true\n{attestation}{diag}{limits}{relay}"
        );
        let config = match self.apps {
            true => {
                let app = |name: &str, cert: &str, zk: &str| {
                    let (cert, zk) = (keys.join(cert), keys.join(zk));
                    format!("[apps.{name}]\nlink = true\nserver_certificate = {cert:?}\nzk_params = {zk:?}\n")
                };
                let on = self.group_send.map_or(String::new(), |builds| format!("[apps.yo.group_send]\n{builds}\n"));
                let (yo, other) = (app("yo", "yo.cert", "zk.params"), app("other", "other.cert", "other.params"));
                format!("{config}{yo}{on}{push}{other}")
            }
            false => config + &push,
        };
        fs::write(&hub_config, config).unwrap();
        cmd.env_clear()
            .env("LISTEN_PID", std::process::id().to_string())
            .env("LISTEN_FDS", "1")
            .current_dir(root)
            .env("TOKIO_WORKER_THREADS", "2")
            .env("YO_CONFIG", hub_config)
            .env("YO_DB", ":memory:")
            .env("YO_LIMITS", "unlimited")
            .env("YO_ADD_DEVICES", if self.add_devices { "1" } else { "0" })
            .env("YO_BLOB_DIR", root.join(format!("blobs-{i}")))
            .env("YO_BLOB_MIN_FREE_MB", "0")
            .env("YO_SERVER_CERT_FILE", keys.join("server.cert"))
            .env("YO_ZK_PARAMS_FILE", keys.join("zk.params"))
            // One OHTTP key on every hub, as in a mesh (the apps pin it): tickets open at each.
            .env("YO_OHTTP_KEY_FILE", keys.join("ohttp.key"));
        if self.attest {
            cmd.env("YO_NAME_ATTEST", "on");
        }
        if self.counting {
            cmd.env("YO_MINUTE_MS", "500").env("YO_ADMIN_TOKEN", "test-admin");
        }
        if self.quiet == Some(i) {
            cmd.env("YO_MESH_STATS", "0");
        }
        if self.vault {
            cmd.env("YO_VAULT", "1");
        }
        if self.relay {
            cmd.env("YO_TRUST_CLOUDFLARE", "1").env("YO_TEST_RELAY_SCHEME", "http");
        }
        if self.push_log {
            cmd.env("YO_TEST_PUSH_LOG", root.join(format!("push-{i}.log")));
        }
        if let Some(every) = self.inbox_moves {
            cmd.env("YO_TEST_INBOX_MOVES_MS", every);
        }
        if let Some(stays) = self.inbox_stays {
            cmd.env("YO_TEST_INBOX_STAYS_MS", stays);
        }
        if self.old_fetch && i == 2 {
            cmd.env("YO_TEST_OLD_FETCH", "1");
        }
        if let Some(hour) = self.dormant_hour {
            cmd.env("YO_TEST_DORMANT_HOUR_MS", hour);
        }
        if self.old_dormant == Some(i) {
            cmd.env("YO_TEST_OLD_DORMANT", "1");
        }
        if self.fetch_fast {
            cmd.env("YO_TEST_MOVED_MS", "1000");
            if i == 2 {
                cmd.env("YO_TEST_STALE_INBOX", "1");
            }
        }
        match launch {
            Launch::New => {
                cmd.env("YO_MURMUR_NEW_MESH", "1");
            }
            Launch::Join(authorization) => {
                cmd.env("YO_MURMUR_JOIN", authorization);
            }
            Launch::Again => {}
        }
        cmd.envs(self.env.iter().map(|(name, value)| (name, value)));
        cmd.envs(env.iter().copied());
        // A test that reads what the hub said: its stderr to that file.
        if let Some((_, path)) = env.iter().find(|(name, _)| *name == "TEST_STDERR") {
            cmd.stderr(fs::File::create(path).unwrap());
        }
        (cmd.spawn().unwrap(), url)
    }

    /// Starts hub `i` and waits up to `secs` for it to exit: its status (None: still running, then killed) and stderr.
    async fn run_to_exit(&self, i: usize, launch: Launch, secs: u64) -> (Option<i32>, String) {
        let log = self.root.join(format!("stderr-{i}-{}", SEQ.fetch_add(1, Ordering::Relaxed)));
        let (mut hub, _) = self.spawn_with(i, launch, &[("TEST_STDERR", log.to_str().unwrap())]).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
        let code = loop {
            if let Some(status) = hub.try_wait().unwrap() {
                break status.code();
            }
            if tokio::time::Instant::now() >= deadline {
                let _ = hub.kill();
                let _ = hub.wait();
                break None;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        (code, fs::read_to_string(log).unwrap_or_default())
    }

    async fn wait_serving(&mut self, i: usize) {
        let url = self.urls[i].clone();
        tokio::time::timeout(Duration::from_secs(25), async {
            loop {
                assert!(self.hubs[i].try_wait().unwrap().is_none(), "hub {i} exited before listening");
                if reqwest::get(&url).await.is_ok_and(|response| response.status().is_success()) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(40)).await;
            }
        })
        .await
        .unwrap();
    }

    /// Kills hub `i` (no shutdown) and waits for it.
    fn kill(&mut self, i: usize) {
        let _ = self.hubs[i].kill();
        let _ = self.hubs[i].wait();
    }

    /// Starts hub `i` again on its data dir; it serves before this returns.
    async fn restart(&mut self, i: usize) {
        self.restart_with(i, &[]).await
    }

    /// `restart` with more environment variables.
    async fn restart_with(&mut self, i: usize, env: &[(&str, &str)]) {
        // One still running would be forgotten here, and outlive the test.
        self.kill(i);
        let (hub, url) = self.spawn_with(i, Launch::Again, env).await;
        self.hubs[i] = hub;
        self.urls[i] = url;
        self.wait_serving(i).await;
    }

    /// Freezes (SIGSTOP) or thaws (SIGCONT) hub `i`: cut off without losing anything.
    fn signal(&self, i: usize, signal: &str) {
        let pid = self.hubs[i].id().to_string();
        assert!(Command::new("kill").args([signal, &pid]).status().unwrap().success());
    }

    /// Waits until all three are voters (a joined hub starts as a learner): only then do two make a majority.
    /// Until the mesh has three voters as every node knows it: a leader and two followers, and three voters in each
    /// node's own seats (a follower may call itself one before the leader's new membership is everywhere: until then
    /// the leader alone may still be a majority).
    async fn three_voters(&self) {
        wait_for("three voters", Duration::from_secs(30), || {
            let status: Vec<_> = (0..3).map(|i| self.status(i)).collect();
            status.iter().filter(|s| s["role"] == "follower").count() == 2
                && status.iter().filter(|s| s["role"] == "leader").count() == 1
                && status.iter().all(|s| s["seats"]["voters"].as_array().is_some_and(|v| v.len() == 3))
        })
        .await;
    }

    /// The leader's index, from the hubs' own status.
    async fn leader(&self) -> usize {
        let mut leader = None;
        wait_until(Duration::from_secs(20), || {
            leader = (0..self.hubs.len()).find(|&i| self.status(i)["role"] == "leader");
            leader.is_some()
        })
        .await;
        leader.unwrap()
    }

    /// The operator command's exit status, stdout and stderr, whatever they are.
    fn try_command(&self, i: usize, args: &[&str]) -> (Option<i32>, String, String) {
        let output = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .args(args)
            .arg("--config")
            .arg(self.root.join(format!("config-{i}")))
            .output()
            .unwrap();
        let text = |bytes: Vec<u8>| String::from_utf8_lossy(&bytes).into_owned();
        (output.status.code(), text(output.stdout), text(output.stderr))
    }

    /// `try_command`, ended if it has not after `limit`: what it was and how long, as the error. Its words are short.
    fn command_within(
        &self,
        i: usize,
        args: &[&str],
        limit: Duration,
    ) -> Result<(Option<i32>, String, String), String> {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .args(args)
            .arg("--config")
            .arg(self.root.join(format!("config-{i}")))
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Read meanwhile: a full pipe would hold it up.
        let read = |mut from: Box<dyn std::io::Read + Send>| {
            std::thread::spawn(move || {
                let mut bytes = Vec::new();
                let _ = from.read_to_end(&mut bytes);
                String::from_utf8_lossy(&bytes).into_owned()
            })
        };
        let out = read(Box::new(command.stdout.take().unwrap()));
        let error = read(Box::new(command.stderr.take().unwrap()));
        let started = std::time::Instant::now();
        loop {
            if let Some(status) = command.try_wait().unwrap() {
                return Ok((status.code(), out.join().unwrap(), error.join().unwrap()));
            }
            if started.elapsed() >= limit {
                let _ = command.kill();
                let _ = command.wait();
                return Err(format!("no answer to `oy {}` at hub-{i} in {limit:?}", args.join(" ")));
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    /// Rows of a stray table that are still there on any hub (`device`/`user_id` as hex).
    fn stray_rows(&self, sql: &str, hex: &str) -> i64 {
        (0..3)
            .map(|i| {
                rusqlite::Connection::open_with_flags(
                    self.root.join(format!("hub-{i}/stray.db")),
                    rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
                )
                .and_then(|db| {
                    db.busy_timeout(Duration::from_secs(5))?;
                    db.query_row(sql, [hex], |r| r.get::<_, i64>(0))
                })
                .unwrap_or_else(|e| panic!("hub-{i} stray.db: {e}"))
            })
            .sum()
    }

    fn command(&self, i: usize, args: &[&str]) -> String {
        let output = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "1")
            .args(args)
            .arg("--config")
            .arg(self.root.join(format!("config-{i}")))
            .output()
            .unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
        String::from_utf8(output.stdout).unwrap()
    }

    fn status(&self, i: usize) -> serde_json::Value {
        let output = self.command(i, &["status", "--json"]);
        assert_eq!(output.lines().count(), 1);
        serde_json::from_str(&output).unwrap()
    }

    fn db(&self, i: usize, name: &str) -> rusqlite::Connection {
        rusqlite::Connection::open_with_flags(
            self.root.join(format!("hub-{i}/{name}.db")),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap()
    }
}

#[tokio::test]
async fn operator_status_and_leader_leave() {
    let mut cluster = MurmCluster::start(false).await;
    let mut leader = None;
    wait_until(Duration::from_secs(20), || {
        let mut followers = 0;
        leader = None;
        for (i, zone) in REGIONS.iter().enumerate() {
            let st = cluster.status(i);
            assert_eq!(st["id"], format!("hub-{i}"));
            assert_eq!(st["zone"], *zone);
            let members = st["members"].as_array().unwrap();
            if !REGIONS.iter().enumerate().all(|(j, z)| {
                members.iter().any(|m| m["id"] == format!("hub-{j}") && m["zone"] == *z && m["reachable"] == true)
            }) {
                return false;
            }
            assert_eq!(st["media"], serde_json::json!({"starts_in": 0, "done": 0, "total": 0}));
            assert_eq!(st["pending_parity_copies"], 0);
            let done = st["sync"]["done"].as_u64().unwrap();
            let total = st["sync"]["total"].as_u64().unwrap();
            assert_eq!(st["lag"], total - done);
            if done == 0 || done != total {
                return false;
            }
            match st["role"].as_str().unwrap() {
                "leader" => {
                    leader = Some(i);
                }
                "follower" => followers += 1,
                "learner" => (),
                other => panic!("unknown role {other}"),
            }
        }
        followers == 2 && leader.is_some()
    })
    .await;
    let old = leader.unwrap();
    let uploader = Phone::register_with_prekeys(&cluster.urls[old], "uploader", [4; 16], 1).await;
    let blob_id = [0x42; 16];
    let payload = b"handoff test payload";
    uploader.upload_blob(&cluster.urls[old], blob_id, 1, payload).await;
    wait_until(Duration::from_secs(10), || {
        (0..3)
            .filter(|&i| {
                let media = &cluster.status(i)["media"];
                media["total"] == 1 && media["done"] == 1
            })
            .count()
            >= 2
    })
    .await;
    assert_eq!(cluster.command(old, &["leave"]).trim(), "ok");
    // Left, like removed: 78, which the units do not restart (0 would be, only to be refused by Murmur).
    wait_for("the hub that left exits 78", Duration::from_secs(10), || {
        cluster.hubs[old].try_wait().unwrap().is_some_and(|s| s.code() == Some(78))
    })
    .await;
    assert_eq!(cluster.command(old, &["leave"]).trim(), "ok", "left already");
    wait_until(Duration::from_secs(15), || {
        (0..3).filter(|i| *i != old).any(|i| {
            let st = cluster.status(i);
            st["role"] == "leader"
                && st["members"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|m| m["id"] == format!("hub-{old}") && m["reachable"] == false)
        })
    })
    .await;
    let survivor = &cluster.urls[(old + 1) % 3];
    let response = inside::get(format!("{survivor}{}", api::blob_path(&blob_id))).await.unwrap();
    assert_eq!(response.error_for_status().unwrap().bytes().await.unwrap().as_ref(), payload);

    // A member that is not running (stopped, crashed, refused at start) has not left: "ok" would tell the operator
    // it is gone while the mesh still counts it as a voter.
    let stopped = (old + 2) % 3;
    cluster.kill(stopped);
    let (code, stdout, stderr) = cluster.try_command(stopped, &["leave"]);
    assert!(code != Some(0) && stderr.contains("not running"), "leave on a stopped member: {code:?} {stdout} {stderr}");
}

fn public(pair: &KeyPair) -> [u8; 32] {
    pair.public_key.public_key_bytes().try_into().unwrap()
}

fn signed_prekey(id: u32) -> api::SignedPrekey {
    api::SignedPrekey { id, key: vec![(id & 0xff) as u8; 32].into(), signature: vec![0x5a; 64].into() }
}

fn build_register_body(
    account: &KeyPair,
    auth: &KeyPair,
    device_id: [u8; 16],
    device_key: [u8; 32],
    name: &str,
    prekeys: api::Prekeys,
) -> Vec<u8> {
    let handle = Handle::username(name);
    let sign =
        |msg: &[u8]| (*account.private_key.calculate_signature(msg, &mut rand::rng()).unwrap()).try_into().unwrap();
    let cert =
        cert::DeviceCertificate { account_key: public(account), signature: sign(&cert::to_be_signed(&device_key)) };
    let body = api::Register {
        username: handle.value.clone(),
        attest: None,
        device: api::NewDevice {
            device_id,
            device_key,
            auth_key: public(auth),
            certificate: cert.to_bytes().into(),
            push: api::Push::none(),
            registration_id: 1,
            proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(auth))),
            prekeys,
        },
    };
    oyip::encode(&body)
}

struct Phone {
    user: oyip::UserId,
    device: oyip::DeviceId,
    hash: [u8; 32],
    auth: KeyPair,
    last_time: AtomicU64,
}

impl Phone {
    async fn register_with_prekeys(url: &str, name: &str, device_id: [u8; 16], one_time_count: u32) -> Self {
        let account = KeyPair::generate(&mut rand::rng());
        Self::register_account(url, &account, name, device_id, one_time_count).await
    }

    /// Registers a device of `account` (the same key again: its user, the device replacing the others).
    async fn register_account(
        url: &str,
        account: &KeyPair,
        name: &str,
        device_id: [u8; 16],
        one_time_count: u32,
    ) -> Self {
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let prekeys = api::Prekeys {
            signed: Some(signed_prekey(1)),
            last_resort: Some(signed_prekey(2)),
            one_time: (10..10 + one_time_count)
                .map(|id| api::Prekey { id, key: vec![(id & 0xff) as u8; 32].into() })
                .collect(),
            kyber: (100..100 + one_time_count).map(signed_prekey).collect(),
        };
        let encoded = build_register_body(account, &auth, device_id, device_key, name, prekeys);
        let bytes = reqwest::Client::new()
            .post(format!("{url}{}", api::REGISTER))
            .body(encoded)
            .inside()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .bytes()
            .await
            .unwrap();
        let user = oyip::decode::<api::Registered>(&bytes).unwrap().user_id;
        Self {
            user,
            device: device_id,
            hash: devices::hash(&public(account), &[device_key]),
            auth,
            last_time: AtomicU64::new(0),
        }
    }

    fn next_time(&self) -> u64 {
        let now = now_ms();
        let mut prev = self.last_time.load(Ordering::Relaxed);
        loop {
            let next = now.max(prev + 1);
            match self.last_time.compare_exchange_weak(prev, next, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return next,
                Err(actual) => prev = actual,
            }
        }
    }

    fn headers_for_hash(&self, method: &str, path: &str, body_hash: &[u8; 32]) -> [(&'static str, String); 3] {
        let time = self.next_time();
        let data = request::to_be_signed_hash(method, path, time, body_hash);
        let sig = self.auth.private_key.calculate_signature(&data, &mut rand::rng()).unwrap();
        [
            (request::HEADER_TIME, time.to_string()),
            (request::HEADER_SIGNATURE, oyip::b64(&sig)),
            (request::HEADER_DEVICE, oyip::b64(&self.device)),
        ]
    }

    fn headers(&self, method: &str, path: &str, body: &[u8]) -> [(&'static str, String); 3] {
        let hash: [u8; 32] = Sha256::digest(body).into();
        self.headers_for_hash(method, path, &hash)
    }

    async fn signed(&self, url: &str, method: reqwest::Method, path: &str, body: Vec<u8>) -> reqwest::Response {
        let headers = self.headers(method.as_str(), path, &body);
        let mut req = reqwest::Client::new().request(method, format!("{url}{path}"));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        req.body(body).inside().await.unwrap()
    }

    async fn inbox(&self, url: &str, wait: u64) -> api::Inbox {
        let resp = self.signed(url, reqwest::Method::GET, &api::inbox_path(wait), vec![]).await;
        let status = resp.status();
        assert_eq!(status, 200, "{}", resp.text().await.unwrap_or_default());
        oyip::decode(&resp.bytes().await.unwrap()).unwrap()
    }

    async fn ack(&self, url: &str, ids: Vec<u64>) {
        let resp = self.signed(url, reqwest::Method::POST, api::INBOX_ACK, oyip::encode(&api::Ack { ids })).await;
        assert_eq!(resp.status(), 204);
    }

    async fn lookup_prekey(&self, url: &str, target: oyip::UserId) -> api::LookupResult {
        let body = oyip::encode(&api::Lookup {
            handle: Handle::user(&target),
            flags: api::LOOKUP_PREKEYS,
            except: Vec::new(),
        });
        let resp = self.signed(url, reqwest::Method::POST, api::LOOKUP, body).await;
        {
            let st = resp.status();
            if st != 200 {
                let b = resp.text().await.unwrap_or_default();
                panic!("lookup status {st}: {b}");
            }
        }
        oyip::decode(&resp.bytes().await.unwrap()).unwrap()
    }

    async fn deliver_to(url: &str, recipient: &Phone, marker: u8) {
        let mut body = vec![oyip::seal::envelope::SEALED; 1024];
        body[1] = marker;
        let resp = reqwest::Client::new()
            .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&recipient.user)))
            .header(api::HEADER_DEVICES, oyip::b64(&recipient.hash))
            .header(api::HEADER_COPIES, "1")
            .body(inside::copies(1, body))
            .inside()
            .await
            .unwrap();
        assert_eq!(resp.status(), 202);
    }

    async fn upload_blob(&self, url: &str, blob_id: [u8; 16], fetches: u32, payload: &[u8]) {
        self.upload_to(url, format!("{}/{}?fetches={fetches}", api::BLOBS, oyip::b64(&blob_id)), payload).await;
    }

    async fn upload_to(&self, url: &str, path: String, payload: &[u8]) {
        let body_hash: [u8; 32] = Sha256::digest(payload).into();
        let headers = self.headers_for_hash("PUT", &path, &body_hash);
        let mut req = reqwest::Client::new()
            .put(format!("{url}{path}"))
            .header(reqwest::header::CONTENT_LENGTH, payload.len().to_string())
            .header(api::HEADER_BODY_HASH, oyip::b64(&body_hash));
        for (k, v) in headers {
            req = req.header(k, v);
        }
        let resp = req.body(payload.to_vec()).inside().await.unwrap();
        assert_eq!(resp.status(), 201);
    }
}

/// `oy report` on one node: the check's result in every node's `ops_report` (the admin page's Problems): this node's by
/// default, the operator's with `--node`; a failure keeps the last success; what is not a check, result or short
/// printable reason is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_checks_result_reaches_every_node() {
    let cluster = MurmCluster::start(false).await;
    assert_eq!(cluster.command(0, &["report", "backup", "ok"]).trim(), "ok");
    assert_eq!(cluster.command(1, &["report", "restore-test", "ok", "--node", "operator"]).trim(), "ok");
    cluster.command(1, &["report", "restore-test", "fail", "export failed", "--node", "operator"]);
    let row = |i: usize, name: &str| -> Option<(String, bool, String, bool)> {
        cluster
            .db(i, "app")
            .query_row("SELECT node, ok, reason, last_ok IS NOT NULL FROM ops_report WHERE name = ?1", [name], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .ok()
    };
    wait_for("the checks reach every node", Duration::from_secs(10), || {
        (0..3).all(|i| row(i, "restore-test").is_some_and(|r| !r.1) && row(i, "backup").is_some())
    })
    .await;
    assert_eq!(row(2, "restore-test"), Some(("operator".into(), false, "export failed".into(), true)));
    assert_eq!(row(2, "backup"), Some(("hub-0".into(), true, String::new(), true)));
    for bad in [&["report", "nightly", "ok"][..], &["report", "backup", "maybe"], &["report", "backup", "fail", "a\tb"]]
    {
        let output = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .args(bad)
            .arg("--config")
            .arg(cluster.root.join("config-0"))
            .output()
            .unwrap();
        assert!(!output.status.success(), "{bad:?}");
    }
}

/// Name rules on a mesh: `name_reserved.kind` is added once and reaches every node; `oy names import` on one node
/// makes its rules every node's, which then refuse a matching new name (check and register) as a reserved one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn name_rules_reach_every_hub_of_the_mesh() {
    let cluster = MurmCluster::start(false).await;
    for i in 0..3 {
        let kinds: i64 = cluster
            .db(i, "app")
            .query_row("SELECT count(*) FROM pragma_table_info('name_reserved') WHERE name='kind'", [], |r| r.get(0))
            .unwrap();
        assert_eq!(kinds, 1, "hub-{i} has name_reserved.kind");
    }
    let file = cluster.root.join("rules.txt");
    fs::write(&file, "[en]\nporn\n=ass\n+scunthorpe\ncunt\n").unwrap();
    let answer = cluster.command(0, &["names", "import", file.to_str().unwrap()]);
    assert!(answer.starts_with("4 new of 4 rules"), "{answer}");
    // Again: nothing new.
    assert!(cluster.command(1, &["names", "import", file.to_str().unwrap()]).starts_with("0 new of 4"));
    wait_for("the rules reach every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            cluster
                .db(i, "app")
                .query_row("SELECT count(*) FROM name_reserved WHERE kind <> 'exact'", [], |r| r.get::<_, i64>(0))
                .unwrap_or(0)
                == 4
        })
    })
    .await;
    let client = reqwest::Client::new();
    for (name, expected) in [("PornAnime", 409), ("kick_ass", 409), ("Scunthorpe", 204), ("classic", 204)] {
        let status = client.get(format!("{}/v1/username/{name}", cluster.urls[2])).inside().await.unwrap().status();
        assert_eq!(status, expected, "{name}");
    }
    let account = KeyPair::generate(&mut rand::rng());
    let auth = KeyPair::generate(&mut rand::rng());
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let prekeys = api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: vec![],
        kyber: vec![],
    };
    let body = build_register_body(&account, &auth, [7; 16], device_key, "p0rn_anime", prekeys);
    let status =
        client.post(format!("{}{}", cluster.urls[1], api::REGISTER)).body(body).inside().await.unwrap().status();
    assert_eq!(status, 409, "a name a rule refuses is never registered");
    Phone::register_with_prekeys(&cluster.urls[1], "Scunthorpe", [8; 16], 1).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hubs_register_prekeys_mail_blobs_and_username_race() {
    let mut cluster = MurmCluster::start(false).await;
    let [url_a, url_b, url_c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];

    // 1. Register Alice at hub A (with 12 one-time + 12 kyber prekeys) and Bob at hub B.
    let alice = Arc::new(Phone::register_with_prekeys(url_a, "alice", [1; 16], 12).await);
    let bob = Arc::new(Phone::register_with_prekeys(url_b, "bob", [2; 16], 4).await);

    // Wait briefly for coordinated registration to be visible on all 3 hubs.
    let client = reqwest::Client::new();
    for url in [url_a, url_b, url_c] {
        wait_until(Duration::from_secs(5), || {
            (0..3).all(|i| {
                cluster.db(i, "app").query_row("SELECT count(*) FROM account", [], |r| r.get::<_, i64>(0)).unwrap_or(0)
                    == 2
            })
        })
        .await;
        let st = client.get(format!("{url}/v1/username/alice")).inside().await.unwrap().status();
        assert_eq!(st, 409, "alice must appear taken on {url}");
    }

    // 2. Prekeys: concurrent lookups of Alice across all 3 hubs MUST NEVER hand out any one-time or kyber key twice!
    let mut lookup_tasks = Vec::new();
    for i in 0..12usize {
        let bob = Arc::clone(&bob);
        let url = cluster.urls[i % 3].clone();
        let target = alice.user;
        lookup_tasks.push(tokio::spawn(async move { bob.lookup_prekey(&url, target).await }));
    }
    let mut seen_ot = HashSet::new();
    let mut seen_kyber = HashSet::new();
    for t in lookup_tasks {
        let res = t.await.unwrap();
        assert_eq!(res.bundles.len(), 1);
        let bundle = &res.bundles[0];
        if let Some(ot) = &bundle.one_time {
            assert!(seen_ot.insert(ot.id), "one-time prekey {} handed out twice!", ot.id);
        }
        if bundle.kyber.id != 2 {
            assert!(seen_kyber.insert(bundle.kyber.id), "kyber prekey {} handed out twice!", bundle.kyber.id);
        }
    }
    assert_eq!(seen_ot.len(), 12, "all 12 one-time prekeys must be dispensed across hubs");
    assert_eq!(seen_kyber.len(), 12, "all 12 kyber prekeys must be dispensed across hubs");

    // Upload fresh prekeys at hub C and verify lookup at hub A sees them.
    let fresh_prekeys = api::Prekeys {
        signed: None,
        last_resort: None,
        one_time: vec![api::Prekey { id: 500, key: vec![0x77; 32].into() }],
        kyber: vec![signed_prekey(501)],
    };
    let resp = alice.signed(url_c, reqwest::Method::PUT, api::PREKEYS, oyip::encode(&fresh_prekeys)).await;
    assert_eq!(resp.status(), 204);
    let after_upload = bob.lookup_prekey(url_a, alice.user).await;
    assert_eq!(after_upload.bundles[0].one_time.as_ref().map(|p| p.id), Some(500));
    assert_eq!(after_upload.bundles[0].kyber.id, 501);

    // Let heartbeats establish the new links before measuring delivery.
    tokio::time::sleep(Duration::from_secs(2)).await;
    // B is the recipient home. Its HTTP poll waits (POLL_S) before the write at A; the delivery must wake it, well
    // before its own wait would end it: a deadline of half that tells a wake from a poll that ran out, however slow
    // the machine (a fixed 200 ms failed under load).
    const POLL_S: u64 = 30;
    let poll = tokio::spawn({
        let phone = bob.clone();
        let url = url_b.clone();
        async move { phone.inbox(&url, POLL_S).await }
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(!poll.is_finished(), "an empty inbox answered at once");
    let inbox = tokio::time::timeout(Duration::from_secs(POLL_S / 2), async {
        Phone::deliver_to(url_a, &bob, 0xd0).await;
        poll.await.unwrap()
    })
    .await
    .expect("replicated delivery should wake B's waiting poll, not leave it to run out");
    assert!(!inbox.items.is_empty(), "B's poll ended without the delivery");
    assert_eq!(inbox.items[0].envelope.as_slice()[1], 0xd0);
    bob.ack(url_b, vec![inbox.items[0].id]).await;

    // 3. Send at hub A -> fetch at hub C -> ack at hub B removes everywhere!
    Phone::deliver_to(url_a, &alice, 0xaa).await;
    Phone::deliver_to(url_a, &alice, 0xbb).await;

    let fetched_c = alice.inbox(url_c, 0).await;
    assert_eq!(fetched_c.items.len(), 2, "fetching at hub C must pull messages delivered at hub A");
    assert_eq!(fetched_c.items[0].envelope.as_slice()[1], 0xaa);
    assert_eq!(fetched_c.items[1].envelope.as_slice()[1], 0xbb);

    // Ack both at hub B -> consumed on every holder; fetching at A, B, and C all see empty inbox.
    let ids: Vec<u64> = fetched_c.items.iter().map(|i| i.id).collect();
    alice.ack(url_b, ids).await;
    for url in [url_a, url_b, url_c] {
        let inbox = alice.inbox(url, 0).await;
        assert!(inbox.items.is_empty(), "acked envelopes must be gone on {url}");
    }

    // 4. Blob upload at hub A (multi-part) -> download at hub C -> delete at C removes everywhere!
    let blob_id = [0x42u8; 16];
    let payload: Vec<u8> = (0..(1536 * 1024)).map(|i| (i % 251) as u8).collect();
    alice.upload_blob(url_a, blob_id, 1, &payload).await;

    let blob_path = format!("{}/{}", api::BLOBS, oyip::b64(&blob_id));
    let dl = client.get(format!("{url_c}{blob_path}")).inside().await.unwrap();
    assert_eq!(dl.status(), 200, "blob uploaded at A must be downloadable at C");
    let got_bytes = dl.bytes().await.unwrap();
    assert_eq!(got_bytes.as_ref(), payload.as_slice());

    // Keep metadata visible so GET reaches the file lookup. Model the interval
    // between reading metadata and the holders releasing their files.
    let slots = || {
        (0..3)
            .filter_map(|i| {
                let slot = cluster
                    .db(i, "stray")
                    .query_row(
                        "SELECT slot FROM records WHERE id='message_blob'||char(0)||lower(hex(?)) AND blob=1",
                        [blob_id],
                        |r| r.get::<_, i64>(0),
                    )
                    .ok()?;
                Some(cluster.root.join(format!("hub-{i}/blobs/{slot}")))
            })
            .collect::<Vec<_>>()
    };
    wait_until(Duration::from_secs(10), || slots().len() == 2).await;
    let files = slots();
    for file in &files {
        fs::rename(file, file.with_extension("saved")).unwrap();
    }
    let missing = client.get(format!("{url_c}{blob_path}")).inside().await.unwrap();
    assert_eq!(missing.status(), 404);
    for file in &files {
        fs::rename(file.with_extension("saved"), file).unwrap();
    }

    let del = client.delete(format!("{url_c}{blob_path}")).inside().await.unwrap();
    assert_eq!(del.status(), 204);
    for url in [url_a, url_b, url_c] {
        let again = client.get(format!("{url}{blob_path}")).inside().await.unwrap();
        assert_eq!(again.status(), 404, "deleted blob must be gone immediately on {url}");
    }
    wait_until(Duration::from_secs(5), || {
        (0..3).all(|i| {
            cluster.db(i, "stray").query_row("SELECT NOT EXISTS(SELECT 1 FROM message_blob)", [], |r| r.get(0)).unwrap()
        })
    })
    .await;

    let group_id = [0x62; 16];
    let group_path = api::blob_path(&group_id);
    bob.upload_blob(url_c, group_id, 3, &payload).await;
    // The PUT confirms its first copy. Wait for placement, including the uploader's home.
    wait_until(Duration::from_secs(5), || {
        cluster
            .db(1, "stray")
            .query_row(
                "SELECT EXISTS(SELECT 1 FROM blob_day WHERE user_id=lower(hex(?)) AND count=1)",
                [bob.user],
                |r| r.get(0),
            )
            .unwrap()
    })
    .await;
    let (first, second) = tokio::join!(
        client.delete(format!("{url_a}{group_path}")).inside(),
        client.delete(format!("{url_b}{group_path}")).inside(),
    );
    assert_eq!(first.unwrap().status(), 204);
    assert_eq!(second.unwrap().status(), 204);
    wait_until(Duration::from_secs(5), || {
        let counts: Vec<(bool, usize)> = (0..3)
            .map(|i| {
                cluster.db(i, "stray").query_row(
            "SELECT EXISTS(SELECT 1 FROM message_blob WHERE id=?1), (SELECT count(*) FROM blob_done WHERE blob_id=?1)",
            ["62".repeat(16)], |r| Ok((r.get(0)?, r.get(1)?)),
        ).unwrap()
            })
            .collect();
        counts.iter().filter(|(present, _)| *present).count() >= 2
            && counts.iter().filter(|(present, _)| *present).all(|(_, done)| *done == 2)
    })
    .await;
    assert_eq!(
        client.get(format!("{url_c}{group_path}")).inside().await.unwrap().bytes().await.unwrap().as_ref(),
        payload
    );
    assert_eq!(client.delete(format!("{url_c}{group_path}")).inside().await.unwrap().status(), 204);
    for url in [url_a, url_b, url_c] {
        let again = client.get(format!("{url}{group_path}")).inside().await.unwrap();
        assert_eq!(again.status(), 404, "group blob must be gone immediately after final ack on {url}");
    }
    wait_until(Duration::from_secs(5), || {
        (0..3).all(|i| {
            cluster.db(i, "stray").query_row("SELECT NOT EXISTS(SELECT 1 FROM message_blob)", [], |r| r.get(0)).unwrap()
        })
    })
    .await;

    // 5. Concurrent username race on two hubs (A and B): EXACTLY ONE wins (200), the other loses (409)!
    let race_urls = [url_a.clone(), url_b.clone()];
    let mut race_tasks = Vec::new();
    for (idx, url) in race_urls.into_iter().enumerate() {
        race_tasks.push(tokio::spawn(async move {
            let account = KeyPair::generate(&mut rand::rng());
            let auth = KeyPair::generate(&mut rand::rng());
            let device_key = public(&KeyPair::generate(&mut rand::rng()));
            let prekeys = api::Prekeys {
                signed: Some(signed_prekey(1)),
                last_resort: Some(signed_prekey(2)),
                one_time: Vec::new(),
                kyber: Vec::new(),
            };
            let body = build_register_body(&account, &auth, [50 + idx as u8; 16], device_key, "satoshi", prekeys);
            let resp =
                reqwest::Client::new().post(format!("{url}{}", api::REGISTER)).body(body).inside().await.unwrap();
            let status = resp.status().as_u16();
            let bytes = resp.bytes().await.unwrap();
            (status, bytes)
        }));
    }
    let mut statuses = Vec::new();
    let mut winner_user = None;
    for t in race_tasks {
        let (st, bytes) = t.await.unwrap();
        statuses.push(st);
        if st == 200 {
            winner_user = Some(oyip::decode::<api::Registered>(&bytes).unwrap().user_id);
        }
    }
    statuses.sort();
    assert_eq!(statuses, vec![200, 409], "exactly one hub must win the username race");
    let winner = winner_user.unwrap();
    wait_until(Duration::from_secs(5), || {
        (0..3).all(|i| {
            cluster
                .db(i, "app")
                .query_row(
                    "SELECT user_id FROM account_name WHERE kind = 2 AND value = ?1",
                    [oyip::net::handle::skeleton("satoshi").as_bytes()],
                    |r| r.get::<_, Vec<u8>>(0),
                )
                .ok()
                .as_deref()
                == Some(winner.as_slice())
        })
    })
    .await;

    Phone::deliver_to(url_a, &bob, 0xcc).await;
    Phone::deliver_to(url_b, &alice, 0xcd).await;
    // Check physical parity before stopping the origin. A mesh read could still be served by A.
    wait_until(Duration::from_secs(15), || {
        cluster
            .db(1, "stray")
            .query_row(
                "SELECT count(*)=2 FROM records WHERE instr(id, 'message' || char(0)) = 1 AND deleted IS NULL",
                [],
                |r| r.get::<_, bool>(0),
            )
            .unwrap()
    })
    .await;
    let group_id = [0x73; 16];
    let group_path = api::blob_path(&group_id);
    alice.upload_blob(url_a, group_id, 2, &payload).await;
    assert_eq!(client.delete(format!("{url_c}{group_path}")).inside().await.unwrap().status(), 204);
    wait_until(Duration::from_secs(10), || {
        (1..3)
            .any(|i| cluster.db(i, "stray").query_row("SELECT count(*)=1 FROM message_blob", [], |r| r.get(0)).unwrap())
    })
    .await;
    let empty = Phone::register_with_prekeys(url_a, "empty", [8; 16], 1).await;
    wait_until(Duration::from_secs(5), || {
        cluster
            .db(2, "app")
            .query_row("SELECT EXISTS(SELECT 1 FROM account_device WHERE id=?)", [empty.device], |r| r.get(0))
            .unwrap()
    })
    .await;
    cluster.hubs[0].kill().unwrap();
    assert!(!cluster.hubs[0].wait().unwrap().success());
    let dl = client.get(format!("{url_c}{group_path}")).inside().await.unwrap();
    assert_eq!(dl.status(), 200);
    assert_eq!(dl.bytes().await.unwrap().as_ref(), payload.as_slice());
    let surviving = bob.inbox(url_c, 0).await;
    assert_eq!(surviving.items.len(), 1);
    assert_eq!(surviving.items[0].envelope.as_slice()[1], 0xcc);
    let away = alice.inbox(url_c, 0).await;
    assert_eq!(away.items.len(), 1);
    assert_eq!(away.items[0].envelope.as_slice()[1], 0xcd);
    assert!(empty.inbox(url_c, 0).await.items.is_empty(), "empty partial inbox is a successful poll");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn three_hubs_enforce_device_limits_network_wide() {
    let cluster = MurmCluster::start(true).await;
    let account = KeyPair::generate(&mut rand::rng());
    let client = reqwest::Client::new();

    // Register 16 devices across the 3 hubs for the same account; all 16 must succeed with distinct numbers.
    let mut numbers = HashSet::new();
    for i in 0..oyip::net::limits::MAX_DEVICES {
        let url = &cluster.urls[i % 3];
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let prekeys = api::Prekeys {
            signed: Some(signed_prekey(1)),
            last_resort: Some(signed_prekey(2)),
            one_time: Vec::new(),
            kyber: Vec::new(),
        };
        let body = build_register_body(&account, &auth, [100 + i as u8; 16], device_key, "multidev", prekeys);
        let resp = client.post(format!("{url}{}", api::REGISTER)).body(body).inside().await.unwrap();
        assert_eq!(resp.status(), 200, "device {i} should register");
        let reg: api::Registered = oyip::decode(&resp.bytes().await.unwrap()).unwrap();
        assert!(numbers.insert(reg.device_id), "duplicate device number {}", reg.device_id);
    }
    assert_eq!(numbers.len(), oyip::net::limits::MAX_DEVICES);

    // The 17th device on another hub MUST be refused with 409 device_limit.
    let auth = KeyPair::generate(&mut rand::rng());
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let prekeys = api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: Vec::new(),
        kyber: Vec::new(),
    };
    let body = build_register_body(&account, &auth, [200u8; 16], device_key, "multidev", prekeys);
    let resp = client.post(format!("{}{}", cluster.urls[2], api::REGISTER)).body(body).inside().await.unwrap();
    assert_eq!(resp.status(), 409);
    assert!(resp.bytes().await.unwrap().starts_with(api::DEVICE_LIMIT));
}

/// An account's devices registered at hubs `at` (one each), the same account key: each device's phone, and the
/// hash of the whole roster.
async fn devices_of_one_account(cluster: &MurmCluster, name: &str, at: &[usize]) -> (Vec<Phone>, [u8; 32]) {
    let account = KeyPair::generate(&mut rand::rng());
    let client = reqwest::Client::new();
    let (mut phones, mut keys) = (Vec::new(), Vec::new());
    for (n, &i) in at.iter().enumerate() {
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let device_id: [u8; 16] = rand::random();
        let body = build_register_body(&account, &auth, device_id, device_key, name, prekeys());
        let resp = client.post(format!("{}{}", cluster.urls[i], api::REGISTER)).body(body).inside().await.unwrap();
        assert_eq!(resp.status(), 200, "device {n} at hub-{i}");
        let user = oyip::decode::<api::Registered>(&resp.bytes().await.unwrap()).unwrap().user_id;
        keys.push(device_key);
        phones.push(Phone { user, device: device_id, hash: [0; 32], auth, last_time: AtomicU64::new(0) });
    }
    let hash = devices::hash(&public(&account), &keys);
    for phone in &mut phones {
        phone.hash = hash;
    }
    // Every hub knows all of them before a delivery reads its roster.
    let user = phones[0].user;
    wait_for("the roster on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            cluster
                .db(i, "app")
                .query_row("SELECT count(*) FROM account_device WHERE user_id=?1", [&user], |r| r.get::<_, i64>(0))
                .unwrap()
                == at.len() as i64
        })
    })
    .await;
    (phones, hash)
}

/// A device that never fetches (a phone thrown away, an instance never started) fills its inbox; its account's other
/// devices go on getting every Yo, through every hub, and the senders hear `202`. Before, one full device made every
/// delivery to the account `507` at the hubs that held its envelopes (where it signed up, where it fetched last), and
/// nothing was stored for any device.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_never_fetches_does_not_hold_up_the_accounts_others() {
    const MOST: u32 = 4;
    let cluster = MurmCluster::start_pending(MOST).await;
    // The one in use at hub-0; two dead ones that signed up at hub-1 and hub-2.
    let (phones, hash) = devices_of_one_account(&cluster, "deadphones", &[0, 1, 2]).await;
    let (alive, user) = (&phones[0], phones[0].user);
    let mut got = HashSet::new();
    let mut sent = 0;
    for round in 0..MOST + 2 {
        for (hub, url) in cluster.urls.iter().enumerate() {
            let status = definite(async || deliver_status(url, &user, &hash, 3).await).await;
            assert_eq!(status, 202, "round {round} through hub-{hub}: a dead device held up the delivery");
            sent += 1;
        }
        // The device in use fetches all of them, wherever they were taken.
        let want = sent;
        for _ in 0..100 {
            let inbox = alive.inbox(&cluster.urls[0], 1).await;
            let ids: Vec<u64> = inbox.items.iter().map(|i| i.id).collect();
            got.extend(ids.iter().copied());
            if !ids.is_empty() {
                alive.ack(&cluster.urls[0], ids).await;
            }
            if got.len() >= want {
                break;
            }
        }
        assert_eq!(got.len(), want, "round {round}: the device in use got every Yo");
    }
    // The dead ones hold no more than their room; where one fetched last (where it signed up) has a copy of every
    // hub's, and may hold a few more, taken before the other hubs asked it (`Db::ask_room`).
    for (inbox, dead) in phones.iter().enumerate().skip(1) {
        let hex = hex(&dead.device);
        for i in 0..3 {
            let held: i64 = cluster.db(i, "stray").query_row(WAITING, [&hex], |r| r.get(0)).unwrap();
            let room = if i == inbox { i64::from(MOST) + 3 } else { i64::from(MOST) };
            assert!(held <= room, "hub-{i} holds {held} for a dead device");
        }
    }
    // Sent at once (the hub's writer takes them together): the device in use has room for MOST, each counted once
    // whether stored in one batch or apart; the rest is `507`, never `202` for nothing.
    let burst = (0..2 * MOST).map(|_| definite(async || deliver_status(&cluster.urls[0], &user, &hash, 3).await));
    let mut statuses = futures_util::future::join_all(burst).await;
    statuses.sort_unstable();
    assert_eq!(statuses.iter().filter(|s| **s == 202).count(), MOST as usize, "{statuses:?}");
    assert!(statuses.iter().all(|s| *s == 202 || *s == 507), "{statuses:?}");
    let waiting: i64 = cluster.db(0, "stray").query_row(WAITING, [&hex(&alive.device)], |r| r.get(0)).unwrap();
    assert_eq!(waiting, i64::from(MOST));
    // A Yo no device has room for is `507` to its sender: nothing stored is never `202`.
    let (only_dead, hash) = devices_of_one_account(&cluster, "alldead", &[1, 2]).await;
    let user = only_dead[0].user;
    let mut statuses = Vec::new();
    for _ in 0..MOST + 2 {
        statuses.push(definite(async || deliver_status(&cluster.urls[1], &user, &hash, 2).await).await);
    }
    assert_eq!(statuses[..MOST as usize], [202; MOST as usize]);
    assert!(statuses[MOST as usize..].iter().all(|s| *s == 507), "{statuses:?}");
}

/// `max_pending_per_device` holds for the whole mesh, not for each hub: what one hub took counts at another too. The
/// hub a device fetches at has a copy of all of it, so with every hub counting its own it held up to three times that
/// (live: 9,216 with 5,000 allowed). Nothing accepted is lost, the rest is `507`, and there is room again right after a fetch.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_devices_room_is_the_same_through_every_hub() {
    const MOST: u32 = 10;
    let cluster = MurmCluster::start_pending(MOST).await;
    let (phones, hash) = devices_of_one_account(&cluster, "oneroom", &[0]).await;
    let (phone, user) = (&phones[0], phones[0].user);
    let held =
        |i: usize| -> i64 { cluster.db(i, "stray").query_row(WAITING, [&hex(&phone.device)], |r| r.get(0)).unwrap() };
    let mut accepted = 0;
    for hub in [1, 2, 0] {
        for _ in 0..MOST {
            match definite(async || deliver_status(&cluster.urls[hub], &user, &hash, 1).await).await {
                202 => accepted += 1,
                status => assert_eq!(status, 507, "through hub-{hub}"),
            }
        }
        wait_for("the copies where it fetches", Duration::from_secs(10), || held(0) >= accepted).await;
    }
    // One more through hub-2, which asks only once it holds some itself (`Db::ask_room`).
    assert!((i64::from(MOST)..=i64::from(MOST) + 1).contains(&accepted), "accepted {accepted} of {MOST}");
    let mut got = HashSet::new();
    for _ in 0..100 {
        let ids: Vec<u64> = phone.inbox(&cluster.urls[0], 1).await.items.iter().map(|i| i.id).collect();
        got.extend(ids.iter().copied());
        if !ids.is_empty() {
            phone.ack(&cluster.urls[0], ids).await;
        }
        if got.len() as i64 >= accepted && (0..3).all(|i| held(i) == 0) {
            break;
        }
    }
    assert_eq!(got.len() as i64, accepted, "every Yo accepted arrives");
    for hub in [2, 1, 0] {
        let status = definite(async || deliver_status(&cluster.urls[hub], &user, &hash, 1).await).await;
        assert_eq!(status, 202, "room again through hub-{hub}");
    }
}

/// A device left out for want of room hears so with its next fetch, at every hub, if it asks (`missed=1`), until it
/// says that it knows; one that got everything, and a client from before, hear nothing. A `507` is no message missed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_left_out_hears_of_it_once() {
    const MOST: u32 = 4;
    let cluster = MurmCluster::start_pending(MOST).await;
    let (phones, hash) = devices_of_one_account(&cluster, "leftout", &[0, 1]).await;
    let (used, off, user) = (&phones[0], &phones[1], phones[0].user);
    let ask = async |phone: &Phone, hub: usize, query: &str| {
        let path = format!("{}{query}", api::inbox_path(0));
        let mut request = reqwest::Client::new().get(format!("{}{path}", cluster.urls[hub]));
        for (name, value) in phone.headers("GET", &path, &[]) {
            request = request.header(name, value);
        }
        request.inside().await.unwrap().status().as_u16()
    };
    let told = async |phone: &Phone, want: u16| {
        for hub in 0..3 {
            let mut last = 0;
            for _ in 0..100 {
                last = ask(phone, hub, "&missed=1").await;
                if last == want {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            assert_eq!(last, want, "hub-{hub}");
        }
    };
    for again in [false, true] {
        for n in 0..MOST + 2 {
            let status = definite(async || deliver_status(&cluster.urls[1], &user, &hash, 2).await).await;
            assert_eq!(status, 202, "{n}");
            for _ in 0..100 {
                let ids: Vec<u64> = used.inbox(&cluster.urls[0], 1).await.items.iter().map(|i| i.id).collect();
                if !ids.is_empty() {
                    used.ack(&cluster.urls[0], ids).await;
                    break;
                }
            }
            if !again && n + 1 == MOST {
                let receipt = async || deliver_said(&cluster.urls[1], &user, &hash, 2, "false").await;
                assert_eq!(definite(receipt).await, 202);
                tokio::time::sleep(Duration::from_millis(500)).await;
                told(off, 200).await;
            }
        }
        told(off, api::status::MISSED).await;
        told(used, 200).await;
        assert_eq!(ask(off, 1, "").await, 200, "a client from before");
        let mut request = reqwest::Client::new().delete(format!("{}{}", cluster.urls[2], api::INBOX_MISSED));
        for (name, value) in off.headers("DELETE", api::INBOX_MISSED, &[]) {
            request = request.header(name, value);
        }
        assert_eq!(request.inside().await.unwrap().status(), 204);
        told(off, 200).await;
    }
    // No device has room: the Yo stays with its sender, and nothing is missing.
    let (alone, hash) = devices_of_one_account(&cluster, "alone507", &[1]).await;
    for n in 0..MOST + 2 {
        let status = definite(async || deliver_status(&cluster.urls[1], &alone[0].user, &hash, 1).await).await;
        assert_eq!(status, if n < MOST { 202 } else { 507 });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(ask(&alone[0], 1, "&missed=1").await, 200);
}

/// Messages missing at a device that was off for long, once for the whole mesh: a Yo it did not fetch while it was kept,
/// and one it got no copy of while dormant; neither for a receipt, and nothing for one that fetched in time, whichever
/// hub. One hour is 20 ms: away after 13, a Yo kept 30 days 14.4 s, dormant after a week and two days 4.3 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_off_for_long_hears_once_of_a_yo_past_its_time_and_of_one_while_dormant() {
    let cluster = MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
        cluster.dormant_hour = Some("20");
    })
    .await;
    cluster.three_voters().await;
    let ask_for = async |phone: &Phone, hub: usize, wait: u64| {
        let path = format!("{}&missed=1", api::inbox_path(wait));
        let mut request = reqwest::Client::new().get(format!("{}{path}", cluster.urls[hub]));
        for (name, value) in phone.headers("GET", &path, &[]) {
            request = request.header(name, value);
        }
        request.inside().await.unwrap().status().as_u16()
    };
    let ask = async |phone: &Phone, hub: usize| ask_for(phone, hub, 0).await;
    let send = async |phone: &Phone, hash: &[u8; 32], hub: usize, devices: u8, urgent: &str| {
        let send = async || deliver_said(&cluster.urls[hub], &phone.user, hash, devices, urgent).await;
        assert_eq!(definite(send).await, 202);
    };
    let notes = |phone: &Phone| -> Vec<Option<i64>> {
        let sql = "SELECT max(at) FROM device_left_out WHERE device_id = ?1";
        (0..3).map(|i| cluster.db(i, "app").query_row(sql, [&phone.device], |r| r.get(0)).unwrap()).collect()
    };
    let noted = async |phone: &Phone| {
        let same = || notes(phone)[0].is_some() && notes(phone).iter().all(|at| *at == notes(phone)[0]);
        wait_for("one note at every hub", Duration::from_secs(10), same).await;
        notes(phone)[0].unwrap()
    };
    let cleared = async |phone: &Phone| {
        let mut request = reqwest::Client::new().delete(format!("{}{}", cluster.urls[2], api::INBOX_MISSED));
        for (name, value) in phone.headers("DELETE", api::INBOX_MISSED, &[]) {
            request = request.header(name, value);
        }
        assert_eq!(request.inside().await.unwrap().status(), 204);
        wait_for("told", Duration::from_secs(10), || notes(phone) == [None; 3]).await;
    };
    let moment = || tokio::time::sleep(Duration::from_millis(1_000));

    // Alone, so never dormant.
    let (phones, hash) = devices_of_one_account(&cluster, "alone30", &[0]).await;
    let off = &phones[0];
    assert_eq!(ask(off, 0).await, 200);
    moment().await;
    send(off, &hash, 1, 1, "false").await;
    moment().await;
    assert_eq!(notes(off), [None; 3], "a receipt");
    send(off, &hash, 1, 1, "true").await;
    let at = noted(off).await;
    send(off, &hash, 2, 1, "true").await;
    moment().await;
    assert_eq!(noted(off).await, at, "one note, the first Yo's");
    assert_eq!(ask(off, 2).await, 200, "back in time");
    wait_for("the note gone", Duration::from_secs(10), || notes(off) == [None; 3]).await;
    moment().await;
    send(off, &hash, 0, 1, "true").await;
    let at = noted(off).await;
    let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    assert!(at > now());
    tokio::time::sleep(Duration::from_millis((at - now()).max(0) as u64 + 50)).await;
    for hub in 0..3 {
        assert_eq!(ask(off, hub).await, api::status::MISSED, "hub-{hub}");
    }
    cleared(off).await;
    moment().await;
    for hub in 0..3 {
        assert_eq!(ask(off, hub).await, 200, "once, hub-{hub}");
    }

    // Beside one in use, a week later.
    let (phones, hash) = devices_of_one_account(&cluster, "besides", &[0, 1]).await;
    let (used, off) = (&phones[0], &phones[1]);
    for _ in 0..25 {
        assert_eq!(ask(used, 0).await, 200);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    send(off, &hash, 1, 2, "false").await;
    moment().await;
    assert_eq!(notes(off), [None; 3], "a receipt");
    ask(used, 0).await;
    moment().await;
    ask(used, 0).await;
    send(off, &hash, 1, 2, "true").await;
    assert!(noted(off).await <= now(), "from now on, no copy waits");
    // A long poll says it at once, though nothing waits.
    let began = std::time::Instant::now();
    assert_eq!(ask_for(off, 2, 25).await, api::status::MISSED);
    assert!(began.elapsed() < Duration::from_secs(5), "{:?}", began.elapsed());
    assert_eq!(ask(used, 0).await, 200);
    cleared(off).await;
    moment().await;
    assert_eq!((ask(off, 0).await, ask(off, 1).await), (200, 200), "once");
}

/// A mesh of three for fetches at a hub the others do not hear, one hour of dormancy 200 ms (a fetch is noted again after
/// 2.4 s, waited for after 9.6 s, a week and two days 43 s): two phones that fetched once at that hub, which is no
/// leader, and are known at every hub; the hub; when they fetched.
async fn known_at_a_follower() -> (MurmCluster, Vec<Phone>, usize, std::time::Instant) {
    let cluster = MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
        cluster.dormant_hour = Some("200");
    })
    .await;
    cluster.three_voters().await;
    let hub = (cluster.leader().await + 1) % 3;
    let mut phones = Vec::new();
    for name in ["cutoffa", "cutoffb"] {
        phones.push(devices_of_one_account(&cluster, name, &[hub]).await.0.remove(0));
    }
    let fetched = std::time::Instant::now();
    for phone in &phones {
        assert_eq!(fetch_status(&cluster, phone, hub).await, 200);
        wait_for("its fetch at every hub", Duration::from_secs(5), || {
            (0..3).all(|i| last_fetch(&cluster, i, phone).is_some())
        })
        .await;
    }
    (cluster, phones, hub, fetched)
}

async fn fetch_status(cluster: &MurmCluster, phone: &Phone, hub: usize) -> u16 {
    let path = api::inbox_path(0);
    let asked = phone.signed(&cluster.urls[hub], reqwest::Method::GET, &path, vec![]);
    tokio::time::timeout(Duration::from_secs(30), asked).await.expect("no answer in 30 s").status().as_u16()
}

fn last_fetch(cluster: &MurmCluster, hub: usize, phone: &Phone) -> Option<i64> {
    let sql = "SELECT max(last_at) FROM device_fetched WHERE device_id = ?1";
    cluster.db(hub, "app").query_row(sql, [&phone.device], |r| r.get(0)).unwrap()
}

/// Cuts `hub` off (the two others stand still) or gives them back.
fn cut_off(cluster: &MurmCluster, hub: usize, signal: &str) {
    (0..3).filter(|i| *i != hub).for_each(|i| cluster.signal(i, signal));
}

/// A hub the others do not hear answers a fetch it cannot note, and the device never comes again: once the hub is back,
/// they know when it was. Before, the note was gone with its first failure, and the device dormant from the fetch before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_answered_by_a_hub_cut_off_is_noted_once_it_is_back() {
    let (cluster, phones, hub, _) = known_at_a_follower().await;
    let phone = &phones[0];
    tokio::time::sleep(Duration::from_millis(3_000)).await;
    cut_off(&cluster, hub, "-STOP");
    let at = unix_ms();
    let answered = fetch_status(&cluster, phone, hub).await;
    // The note's first try is given up while they stand still.
    tokio::time::sleep(Duration::from_secs(15)).await;
    cut_off(&cluster, hub, "-CONT");
    assert_eq!(answered, 200, "a device of the last two days is not held up");
    wait_for("the fetch at every hub, by its own time", Duration::from_secs(40), || {
        (0..3).all(|i| last_fetch(&cluster, i, phone).is_some_and(|last| (at..at + 10_000).contains(&last)))
    })
    .await;
}

/// A device the mesh has not heard of for two days is not answered by a hub that cannot tell it: "later", and through a
/// hub that can it is at once. Before, that hub answered it for 6.5 days, and the others took it for dormant.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_cut_off_answers_later_to_a_device_unheard_of_for_two_days() {
    let (cluster, phones, hub, fetched) = known_at_a_follower().await;
    let phone = &phones[1];
    tokio::time::sleep(Duration::from_millis(10_500).saturating_sub(fetched.elapsed())).await;
    cut_off(&cluster, hub, "-STOP");
    let answered = fetch_status(&cluster, phone, hub).await;
    cut_off(&cluster, hub, "-CONT");
    assert_eq!(answered, 503);
    cluster.three_voters().await;
    let at = unix_ms();
    assert_eq!(fetch_status(&cluster, phone, (hub + 1) % 3).await, 200);
    wait_for("its fetch in the mesh", Duration::from_secs(5), || {
        last_fetch(&cluster, (hub + 1) % 3, phone).is_some_and(|last| last >= at)
    })
    .await;
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// A dormant device wakes just after a Yo was taken, its fetch on the way: a sender that wrote it a copy did not write in
/// vain. It has the Yo once and nothing is missing. Before, the copy was taken back within a round trip of the answer. One
/// that sleeps on has its copy taken back and misses it. One hour is 20 ms: dormant after 4.3 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_waking_as_a_yo_is_taken_keeps_its_copy() {
    let cluster = MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
        cluster.dormant_hour = Some("20");
    })
    .await;
    cluster.three_voters().await;
    let (phones, hash) = devices_of_one_account(&cluster, "wakesnow", &[0, 1, 1]).await;
    let (used, waking, sleeping) = (&phones[0], &phones[1], &phones[2]);
    for _ in 0..25 {
        assert_eq!(fetch_status(&cluster, used, 0).await, 200);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let sent = async || deliver_status(&cluster.urls[0], &used.user, &hash, 3).await;
    assert_eq!(definite(sent).await, 202);
    tokio::time::sleep(Duration::from_millis(1_000)).await;
    let missed = |phone: &Phone| -> i64 {
        let sql = "SELECT count(*) FROM device_left_out WHERE device_id = ?1";
        cluster.db(0, "app").query_row(sql, [&phone.device], |r| r.get(0)).unwrap()
    };
    let mut had = 0;
    let until = std::time::Instant::now() + Duration::from_secs(9);
    while std::time::Instant::now() < until {
        let ids: Vec<u64> = waking.inbox(&cluster.urls[2], 1).await.items.iter().map(|item| item.id).collect();
        had += ids.len();
        if !ids.is_empty() {
            waking.ack(&cluster.urls[2], ids).await;
        }
    }
    assert_eq!((had, missed(waking)), (1, 0), "it has the Yo once, and nothing is missing");
    assert_eq!(missed(sleeping), 1, "one that slept on is noted");
    assert_eq!(sleeping.inbox(&cluster.urls[1], 0).await.items.len(), 0, "and has no copy");
}

/// A dormant device's copy that could not be stored holds up nothing: the sender is answered at once and never sends again what
/// the device in use has fetched meanwhile, which has each Yo once; the dormant one hears that it misses something.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dormant_devices_copy_that_fails_brings_no_yo_twice() {
    let cluster = MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
        cluster.dormant_hour = Some("20");
        cluster.env = vec![("YO_TEST_ASLEEP_FAILS", "1".into())];
    })
    .await;
    cluster.three_voters().await;
    let (phones, hash) = devices_of_one_account(&cluster, "asleepfails", &[0, 1]).await;
    let (used, off) = (&phones[0], &phones[1]);
    let sent = std::sync::atomic::AtomicBool::new(false);
    // Waits at one hub, as an app, and acknowledges what it has.
    let reads = async {
        let mut had = Vec::new();
        loop {
            let last = sent.load(Ordering::Relaxed);
            let items = used.inbox(&cluster.urls[1], 1).await.items;
            if !items.is_empty() {
                used.ack(&cluster.urls[1], items.iter().map(|item| item.id).collect()).await;
            } else if last {
                return had;
            }
            had.extend(items.iter().map(|item| (item.envelope.as_slice()[1], item.id)));
        }
    };
    let sends = async {
        tokio::time::sleep(Duration::from_millis(4_500)).await;
        let mut refused = 0;
        for marker in 0..12u8 {
            let mut envelope = vec![oyip::seal::envelope::SEALED; 1024];
            envelope[1] = marker;
            // "Later" goes again, twice at most.
            for hub in 0..3 {
                let answer = reqwest::Client::new()
                    .post(format!(
                        "{}{}/{}",
                        cluster.urls[(usize::from(marker) + hub) % 3],
                        api::INBOX,
                        oyip::b64(&used.user)
                    ))
                    .header(api::HEADER_DEVICES, oyip::b64(&hash))
                    .header(api::HEADER_COPIES, "1")
                    .header(api::HEADER_URGENT, "true")
                    .body(inside::copies(2, envelope.clone()))
                    .inside()
                    .await
                    .unwrap();
                if answer.status() == 202 {
                    break;
                }
                refused += 1;
            }
        }
        sent.store(true, Ordering::Relaxed);
        refused
    };
    let (had, refused) = tokio::join!(reads, sends);
    let times = |marker: u8| had.iter().filter(|(m, _)| *m == marker).count();
    assert_eq!((0..12).map(times).collect::<Vec<_>>(), [1; 12], "each once, {refused} refused");
    assert_eq!(refused, 0);
    let path = format!("{}&missed=1", api::inbox_path(0));
    wait_for("the note at every hub", Duration::from_secs(10), || {
        let sql = "SELECT count(*) FROM device_left_out WHERE device_id = ?1";
        (0..3).all(|i| cluster.db(i, "app").query_row(sql, [&off.device], |r| r.get::<_, i64>(0)).unwrap() == 1)
    })
    .await;
    let answer = off.signed(&cluster.urls[2], reqwest::Method::GET, &path, vec![]).await;
    assert_eq!(answer.status(), api::status::MISSED);
}

/// Dormant devices on a mesh (spec 2.1) through a rolling update: while a hub of a release before is in the mesh,
/// nobody is dormant (an unused phone beside one in use gets every Yo); once every hub decides it, the unused phone is
/// dormant after an idle week (here seconds), left out for a contact and given no copy, though an old sender names it;
/// its first fetch wakes it; dormant again 90 days (seconds) beside the phone in use, the leader removes it, gone at
/// every hub as `inactive`. One hour is 20 ms: a week and two days 4.3 s, 90 days 43 s; the hubs' hour 30 s
/// (`YO_MINUTE_MS`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_unused_beside_one_in_use_goes_dormant_wakes_and_is_removed_through_a_rolling_update() {
    fn waiting(cluster: &MurmCluster, phone: &Phone) -> i64 {
        (0..3)
            .map(|i| cluster.db(i, "stray").query_row(WAITING, [&hex(&phone.device)], |r| r.get::<_, i64>(0)).unwrap())
            .sum()
    }
    /// How often a hub said `503`: "later", as the apps take it.
    static LATER: AtomicU64 = AtomicU64::new(0);
    /// The phone's inbox. A machine whose disk stands still leaves the mesh without a majority for seconds, and a phone
    /// found dormant then is not woken: `503`. It asks again, for ten seconds at most; each is counted and named.
    async fn fetch(phone: &Phone, url: &str) -> api::Inbox {
        let until = std::time::Instant::now() + Duration::from_secs(10);
        loop {
            let resp = phone.signed(url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await;
            let status = resp.status();
            let body = resp.bytes().await.unwrap();
            if status == 200 {
                return oyip::decode(&body).unwrap();
            }
            assert_eq!(status, 503, "{}", String::from_utf8_lossy(&body));
            let nth = LATER.fetch_add(1, Ordering::Relaxed) + 1;
            eprintln!("LATER goes_dormant: 503 number {nth} at a fetch, asked again");
            assert!(std::time::Instant::now() < until, "503 for ten seconds, {nth} in all");
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    /// The phone in use fetches (and acks) for `ms`.
    async fn keep_using(cluster: &MurmCluster, used: &Phone, ms: u64) {
        let until = std::time::Instant::now() + Duration::from_millis(ms);
        while std::time::Instant::now() < until {
            let ids: Vec<u64> = fetch(used, &cluster.urls[0]).await.items.iter().map(|i| i.id).collect();
            if !ids.is_empty() {
                used.ack(&cluster.urls[0], ids).await;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    }
    /// Whether a contact finds device 2 of `user` through hub `i`.
    async fn listed(cluster: &MurmCluster, contact: &Phone, user: oyip::UserId, i: usize) -> bool {
        contact.lookup_prekey(&cluster.urls[i], user).await.devices.iter().any(|d| d.id == 2)
    }
    fn gone_inactive(cluster: &MurmCluster, i: usize, device: &[u8; 16]) -> bool {
        let app = cluster.db(i, "app");
        app.query_row("SELECT reason FROM device_gone_reason WHERE id=?1", [device], |r| r.get::<_, String>(0))
            .is_ok_and(|reason| reason == "inactive")
            && app.query_row("SELECT 1 FROM account_device_gone WHERE id=?1", [device], |_| Ok(())).is_ok()
    }

    // hub-2 of a release before from its first start: it never says that it decides dormancy.
    let mut cluster =
        MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
            cluster.dormant_hour = Some("20");
            cluster.old_dormant = Some(2);
        })
        .await;
    cluster.three_voters().await;
    let (phones, hash) = devices_of_one_account(&cluster, "dozer", &[0, 1]).await;
    let (used, unused, user) = (&phones[0], &phones[1], phones[0].user);
    let contact = Phone::register_with_prekeys(&cluster.urls[1], "contact", rand::random(), 4).await;
    // A hub of a release before in the mesh: an idle week and more, and the unused phone still gets every Yo.
    keep_using(&cluster, used, 4_000).await;
    let before = waiting(&cluster, unused);
    assert_eq!(definite(async || deliver_status(&cluster.urls[1], &user, &hash, 2).await).await, 202);
    assert!(waiting(&cluster, unused) > before, "stored for the unused phone while a hub does not decide dormancy");
    assert!(listed(&cluster, &contact, user, 2).await);
    // Every hub of this release: dormant an idle week (from then) later, the used phone in use.
    cluster.old_dormant = None;
    cluster.kill(2);
    cluster.restart(2).await;
    cluster.three_voters().await;
    keep_using(&cluster, used, 5_500).await;
    assert!(!listed(&cluster, &contact, user, 2).await, "left out for a contact");
    let before = waiting(&cluster, unused);
    for url in &cluster.urls {
        assert_eq!(
            definite(async || deliver_status(url, &user, &hash, 2).await).await,
            202,
            "an old sender's Yo is taken"
        );
    }
    // Stored with the others', and taken back on the mesh's word.
    let gone = || waiting(&cluster, unused) == before;
    wait_for("no copy is left for the dormant phone", Duration::from_secs(10), gone).await;
    // Its first fetch wakes it, at every hub: a Yo right after it is stored for it, whichever hub takes it.
    fetch(unused, &cluster.urls[2]).await;
    for url in &cluster.urls {
        let before = waiting(&cluster, unused);
        assert_eq!(definite(async || deliver_status(url, &user, &hash, 2).await).await, 202);
        assert!(waiting(&cluster, unused) > before, "a Yo right after the fetch");
    }
    let woken = std::time::Instant::now() + Duration::from_secs(10);
    while !listed(&cluster, &contact, user, 0).await {
        assert!(std::time::Instant::now() < woken, "the unused phone not listed again");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = waiting(&cluster, unused);
    assert_eq!(definite(async || deliver_status(&cluster.urls[0], &user, &hash, 2).await).await, 202);
    assert!(waiting(&cluster, unused) > before, "awake: its Yos again");
    // A hub goes back to the release before: nobody is dormant any more, at once.
    keep_using(&cluster, used, 5_500).await;
    assert!(!listed(&cluster, &contact, user, 0).await, "dormant again");
    cluster.old_dormant = Some(2);
    cluster.restart(2).await;
    cluster.three_voters().await;
    let back = std::time::Instant::now() + Duration::from_secs(10);
    while !listed(&cluster, &contact, user, 0).await {
        assert!(std::time::Instant::now() < back, "still dormant beside a hub of the release before");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let before = waiting(&cluster, unused);
    assert_eq!(definite(async || deliver_status(&cluster.urls[0], &user, &hash, 2).await).await, 202);
    assert!(waiting(&cluster, unused) > before, "its copies again, beside a hub of the release before");
    cluster.old_dormant = None;
    cluster.restart(2).await;
    cluster.three_voters().await;
    // Unused again: dormant a week later, removed 90 days after that, at every hub, as `inactive`.
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    while !(0..3).all(|i| gone_inactive(&cluster, i, &unused.device)) {
        assert!(std::time::Instant::now() < deadline, "the dormant phone was not removed");
        keep_using(&cluster, used, 2_000).await;
    }
    let app = cluster.db(0, "app");
    assert!(app.query_row("SELECT 1 FROM account_device WHERE id=?1", [&used.device], |_| Ok(())).is_ok());
    // Those a node still holds go with its next clean-up, after the device itself.
    wait_for("its envelopes went with it", Duration::from_secs(20), || waiting(&cluster, unused) == 0).await;
    eprintln!("LATER goes_dormant: {} times 503 in all", LATER.load(Ordering::Relaxed));
}

/// A registration whose answer was lost (a follower's 5xx after the leader committed it) is sent again with the same
/// account key: the name is bound to that key, so the answer is the first one's, never `409`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_retry_with_the_same_key_answers_as_the_first_time() {
    let cluster = MurmCluster::start(false).await;
    let account = KeyPair::generate(&mut rand::rng());
    let auth = KeyPair::generate(&mut rand::rng());
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let prekeys = || api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: Vec::new(),
        kyber: Vec::new(),
    };
    let body = build_register_body(&account, &auth, [60; 16], device_key, "retrying", prekeys());
    let client = reqwest::Client::new();
    let mut answers = Vec::new();
    // The same request at its hub and again at the others (the app fails over).
    for url in [&cluster.urls[0], &cluster.urls[0], &cluster.urls[1], &cluster.urls[2]] {
        let resp = client.post(format!("{url}{}", api::REGISTER)).body(body.clone()).inside().await.unwrap();
        assert_eq!(resp.status(), 200);
        answers.push(oyip::decode::<api::Registered>(&resp.bytes().await.unwrap()).unwrap());
    }
    for a in &answers[1..] {
        assert_eq!(
            (a.user_id, a.device_id, &a.username),
            (answers[0].user_id, answers[0].device_id, &answers[0].username)
        );
    }
    // The same key from a new install of the app: its user and name, not "name taken".
    let auth = KeyPair::generate(&mut rand::rng());
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let body = build_register_body(&account, &auth, [61; 16], device_key, "retrying", prekeys());
    let resp = client.post(format!("{}{}", cluster.urls[1], api::REGISTER)).body(body).inside().await.unwrap();
    assert_eq!(resp.status(), 200);
    let again: api::Registered = oyip::decode(&resp.bytes().await.unwrap()).unwrap();
    assert_eq!((again.user_id, &again.username), (answers[0].user_id, &answers[0].username));
    // Another key for the same name is still refused.
    let other = KeyPair::generate(&mut rand::rng());
    let body = build_register_body(&other, &auth, [62; 16], device_key, "retrying", prekeys());
    let resp = client.post(format!("{}{}", cluster.urls[2], api::REGISTER)).body(body).inside().await.unwrap();
    assert_eq!(resp.status(), 409);
}

/// An unsigned App Attest challenge (`GET /attest/challenge`), as `Yo-Attest-Challenge` names it.
async fn open_challenge(url: &str) -> String {
    let resp = inside::get(format!("{url}{}", api::ATTEST_CHALLENGE)).await.unwrap();
    assert_eq!(resp.status(), 200);
    let issued: api::AttestChallenge = oyip::decode(&resp.bytes().await.unwrap()).unwrap();
    oyip::b64(issued.challenge.as_slice())
}

/// `GET /username/{name}` at `url`, naming `challenge`: its status and `Yo-Name-Min`.
async fn name_check(url: &str, name: &str, challenge: Option<&str>) -> (u16, String) {
    let mut req = reqwest::Client::new().get(format!("{url}{}", api::username_path(name)));
    if let Some(challenge) = challenge {
        req = req.header(api::HEADER_ATTEST_CHALLENGE, challenge);
    }
    let resp = req.inside().await.unwrap();
    let min = resp.headers()[api::HEADER_NAME_MIN].to_str().unwrap().to_owned();
    (resp.status().as_u16(), min)
}

/// Waits until `url`'s name check finds `challenge` used (`Yo-Name-Min` 8 again).
async fn wait_used(url: &str, challenge: &str) {
    let started = std::time::Instant::now();
    while name_check(url, "abcd", Some(challenge)).await != (400, "8".into()) {
        assert!(started.elapsed() < Duration::from_secs(5), "still open at {url} after 5 s");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A registration of a new account named `name` at `url` with an attestation over `challenge` (one that does not
/// hold: no test has Apple's keys): its status.
async fn register_attesting(url: &str, name: &str, challenge: &str) -> u16 {
    let (account, auth) = (KeyPair::generate(&mut rand::rng()), KeyPair::generate(&mut rand::rng()));
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let prekeys = api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: Vec::new(),
        kyber: Vec::new(),
    };
    let body = build_register_body(&account, &auth, rand::random(), device_key, name, prekeys);
    let mut request: api::Register = oyip::decode(&body).unwrap();
    request.attest = Some(api::Attest { platform: api::ATTEST_IOS, payload: vec![0].into() });
    let resp = reqwest::Client::new()
        .post(format!("{url}{}", api::REGISTER))
        .header(api::HEADER_ATTEST_CHALLENGE, challenge)
        .body(oyip::encode(&request))
        .inside()
        .await
        .unwrap();
    resp.status().as_u16()
}

/// The App Attest challenges are the mesh's, not a hub's memory (db/challenge.rs): one issued at a hub is open at every
/// other, whose name check answers the attested minimum (4, else 8); a registration at another hub consumes it with its
/// account, after which no hub finds it open; a second registration with it counts as unattested.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_attestation_challenge_issued_at_one_hub_is_open_and_consumed_at_another() {
    let cluster = MurmCluster::start_with(false, true).await;
    let urls = &cluster.urls;
    let challenge = open_challenge(&urls[1]).await;
    for url in urls {
        assert_eq!(name_check(url, "abcd", Some(&challenge)).await, (204, "4".into()), "open at {url}");
        assert_eq!(name_check(url, "abcd", None).await, (400, "8".into()), "none named at {url}");
    }
    let never = oyip::b64(&[7; api::ATTEST_CHALLENGE_LEN]);
    assert_eq!(name_check(&urls[2], "abcd", Some(&never)).await, (400, "8".into()), "one never issued");
    // A short name with an attestation that does not hold: refused, nothing written, the challenge still open.
    assert_eq!(register_attesting(&urls[2], "abcd", &challenge).await, 400);
    assert_eq!(name_check(&urls[0], "abcd", Some(&challenge)).await, (204, "4".into()));
    // Registered at another hub than the one that issued it: consumed with the account.
    assert_eq!(register_attesting(&urls[2], "attested1", &challenge).await, 200);
    // A copy that has not applied the registration yet still shows it open (a hint: the registration decides, after
    // a read barrier, at the leader): closed at every hub once applied.
    for url in urls {
        wait_used(url, &challenge).await;
    }
    assert_eq!(register_attesting(&urls[0], "abcd", &challenge).await, 400, "single use");
    assert_eq!(register_attesting(&urls[0], "attested2", &challenge).await, 200, "a long name needs none");
    let rows: i64 = cluster
        .db(0, "app")
        .query_row("SELECT count(*) FROM attest_challenge WHERE device IS NULL", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 0, "no challenge left open");
}

/// Links are the mesh's, not a hub's memory (db/link.rs): opened at one hub, answered at a second and taken at a third,
/// once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_link_opened_at_one_hub_is_answered_and_taken_at_others() {
    let cluster = MurmCluster::start(true).await;
    let [a, b, c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let phone = Phone::register_with_prekeys(a, "linker", [12; 16], 1).await;
    let opened = reqwest::Client::new().post(format!("{b}{}", api::LINK)).inside().await.unwrap();
    assert_eq!(opened.status(), 200);
    let path = api::link_path(&opened.text().await.unwrap());
    let get = |url: &str, wait: u64| inside::get(format!("{url}{path}?wait={wait}"));
    for url in &cluster.urls {
        assert_eq!(get(url, 0).await.unwrap().status(), 204, "open at {url}");
    }
    // The new device already waits at one hub when the old one answers at another.
    let (taken, put) = tokio::join!(get(c, 20), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        phone.signed(a, reqwest::Method::PUT, &path, vec![5; 64]).await
    });
    assert_eq!(put.status(), 204);
    let taken = taken.unwrap();
    assert_eq!(taken.status(), 200);
    assert_eq!(taken.bytes().await.unwrap().as_ref(), [5; 64]);
    // A copy that has not applied the bundle yet still shows the link open (`204`): gone at every hub once applied.
    for url in &cluster.urls {
        let started = std::time::Instant::now();
        loop {
            let status = get(url, 0).await.unwrap().status();
            if status == 404 {
                break;
            }
            assert_eq!(status, 204, "taken once, not again at {url}");
            assert!(started.elapsed() < Duration::from_secs(5), "still open at {url} after 5 s");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// Link v2 (spec 2.5) across the mesh: opened with its ML-KEM key at one hub, the key fetched at a second right after
/// (a read barrier), the bundle put in there and taken at a third; a v1 link of the same app has no key anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_v2_links_key_and_bundle_are_found_at_other_hubs() {
    let cluster = MurmCluster::start_vault().await;
    let [a, b, c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let phone = Phone::register_with_prekeys(a, "linkertwo", [13; 16], 1).await;
    let key = oyip::seal::vault::MailboxKey::from_seed(&[9; 64]).public();
    let http = reqwest::Client::new();
    let opened = http.post(format!("{b}{}", api::LINK)).body(key.clone()).inside().await.unwrap();
    assert_eq!(opened.status(), 200);
    let answer = opened.text().await.unwrap();
    let id = answer.strip_suffix(".pq").expect("a v2 link");
    let fetched = inside::get(format!("{c}{}", api::link_key_path(id))).await.unwrap();
    assert_eq!(fetched.status(), 200);
    assert_eq!(fetched.bytes().await.unwrap().as_ref(), key.as_slice());
    let path = api::link_path(id);
    let put = phone.signed(c, reqwest::Method::PUT, &path, vec![6; 2000]).await;
    assert_eq!(put.status(), 204);
    let taken = inside::get(format!("{a}{path}?wait=10")).await.unwrap();
    assert_eq!(taken.status(), 200);
    assert_eq!(taken.bytes().await.unwrap().as_ref(), [6; 2000]);
    let v1 = http.post(format!("{a}{}", api::LINK)).inside().await.unwrap().text().await.unwrap();
    assert!(!v1.ends_with(".pq"));
    for url in &cluster.urls {
        let status = inside::get(format!("{url}{}", api::link_key_path(&v1))).await.unwrap().status();
        assert_eq!(status, 404, "a v1 link has no key at {url}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn download_with_recipient_home_and_hash_node_down() {
    let mut cluster = MurmCluster::start(false).await;
    let [a, b, c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let uploader = Phone::register_with_prekeys(a, "uploader", [10; 16], 1).await;
    let recipient = Phone::register_with_prekeys(b, "recipient", [11; 16], 1).await;
    let id = (0..=255)
        .map(|byte| [byte; 16])
        .find(|id| {
            ["hub-0", "hub-1", "hub-2"]
                .into_iter()
                .max_by_key(|name| Sha256::new().chain_update(id).chain_update(name).finalize())
                == Some("hub-1")
        })
        .unwrap();
    let data = vec![91; 100_000];
    uploader.upload_blob(a, id, 1, &data).await;
    wait_until(Duration::from_secs(10), || {
        [0, 1].into_iter().all(|i| {
            cluster
                .db(i, "stray")
                .query_row(
                    "SELECT EXISTS(SELECT 1 FROM message_blob WHERE from_node='hub-0' AND hash_node='hub-1')",
                    [],
                    |r| r.get(0),
                )
                .unwrap()
        })
    })
    .await;
    cluster.hubs[1].kill().unwrap();
    cluster.hubs[1].wait().unwrap();
    let path = api::blob_path(&id);
    let response = inside::get(format!("{c}{path}")).await.unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.bytes().await.unwrap().as_ref(), data.as_slice());
    // The recipient can ACK from another hub once the dead peer leaves the live set.
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(recipient.signed(c, reqwest::Method::DELETE, &path, vec![]).await.status(), 204);
    wait_until(Duration::from_secs(5), || {
        cluster.db(0, "stray").query_row("SELECT NOT EXISTS(SELECT 1 FROM message_blob)", [], |r| r.get(0)).unwrap()
    })
    .await;
}

/// A blob for several chats (spec 4.3) on a mesh: acknowledged, named and fetched at different hubs, in any order. It
/// stays while its number is not named or not reached, a tag counts once at whichever hub, and goes with the last.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_blob_stays_on_every_hub_until_all_it_is_for_have_it() {
    let cluster = MurmCluster::start(false).await;
    let [a, b, c] = [cluster.urls[0].as_str(), cluster.urls[1].as_str(), cluster.urls[2].as_str()];
    let sender = Phone::register_with_prekeys(a, "opener", [61; 16], 1).await;
    let other = Phone::register_with_prekeys(b, "notopener", [62; 16], 1).await;
    wait_for("both accounts on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            cluster.db(i, "app").query_row("SELECT count(*) FROM account", [], |r| r.get::<_, i64>(0)).unwrap_or(0) == 2
        })
    })
    .await;
    let client = reqwest::Client::new();
    let fetched = async |url: &str, id: &[u8; 16]| {
        client.get(format!("{url}{}", api::blob_path(id))).inside().await.unwrap().status().as_u16()
    };
    let ack = async |url: &str, id: &[u8; 16], tag: u8| {
        let request = client.delete(format!("{url}{}", api::blob_path(id)));
        let request = request.header(api::HEADER_BLOB_ACK, oyip::b64(&[tag; 16]));
        assert_eq!(request.inside().await.unwrap().status(), 204);
    };
    let named = async |url: &str, by: &Phone, id: &[u8; 16], fetches: u32| {
        let path = api::blob_close_path(id, fetches);
        by.signed(url, reqwest::Method::POST, &path, vec![]).await.status().as_u16()
    };
    let data = vec![7; 50_000];

    // The first has it, and says so twice, before the second is sent it.
    let id = [0x71; 16];
    assert_eq!(named(a, &sender, &id, 0).await, 404, "none yet: how a client asks whether a hub knows open blobs");
    sender.upload_to(a, api::blob_open_path(&id), &data).await;
    ack(c, &id, 1).await;
    ack(b, &id, 1).await;
    for url in [a, b, c] {
        assert_eq!(fetched(url, &id).await, 200, "nobody named the number");
    }
    assert_eq!(named(b, &other, &id, 1).await, 404, "not theirs");
    assert_eq!(named(b, &sender, &id, 2).await, 204);
    assert_eq!(named(c, &sender, &id, 1).await, 409, "once");
    ack(a, &id, 1).await;
    for url in [a, b, c] {
        assert_eq!(fetched(url, &id).await, 200, "the second still has to fetch it");
    }
    ack(c, &id, 2).await;
    for url in [a, b, c] {
        assert_eq!(fetched(url, &id).await, 404, "gone with the last");
    }

    // All of them before the number is named: gone with it.
    let id = [0x72; 16];
    sender.upload_to(b, api::blob_open_path(&id), &data).await;
    for (url, tag) in [(a, 1), (b, 2), (c, 3)] {
        ack(url, &id, tag).await;
    }
    assert_eq!(fetched(a, &id).await, 200);
    assert_eq!(named(c, &sender, &id, 3).await, 204);
    for url in [a, b, c] {
        assert_eq!(fetched(url, &id).await, 404);
    }
    wait_for("no copy left", Duration::from_secs(10), || {
        (0..3).all(|i| {
            cluster.db(i, "stray").query_row("SELECT NOT EXISTS(SELECT 1 FROM message_blob)", [], |r| r.get(0)).unwrap()
        })
    })
    .await;
    // One uploaded for a number has it already.
    let id = [0x73; 16];
    sender.upload_blob(a, id, 2, &data).await;
    assert_eq!(named(a, &sender, &id, 1).await, 409);
}

/// An open blob while a hub of the release before (`OY_OLD_BIN`, its `oy`) is in the mesh, updated or rolled back: that
/// one serves it, takes its acknowledgements and never deletes it, however many; it knows neither its number nor the
/// question (`405`). Once every hub is new, what was open meanwhile is named and goes as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs OY_OLD_BIN, the release before"]
async fn an_open_blob_beside_a_hub_of_the_release_before() {
    let old = std::env::var("OY_OLD_BIN").expect("OY_OLD_BIN");
    let mut cluster = MurmCluster::start(true).await;
    cluster.three_voters().await;
    let sender = Phone::register_with_prekeys(&cluster.urls[0], "openold", [63; 16], 1).await;
    wait_for("the account on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            cluster.db(i, "app").query_row("SELECT count(*) FROM account", [], |r| r.get::<_, i64>(0)).unwrap_or(0) == 1
        })
    })
    .await;
    let client = reqwest::Client::new();
    let fetched = async |url: &str, id: &[u8; 16]| {
        client.get(format!("{url}{}", api::blob_path(id))).inside().await.unwrap().status().as_u16()
    };
    // As a client from before does it with `None`.
    let ack = async |url: &str, id: &[u8; 16], tag: Option<u8>| {
        let mut request = client.delete(format!("{url}{}", api::blob_path(id)));
        if let Some(tag) = tag {
            request = request.header(api::HEADER_BLOB_ACK, oyip::b64(&[tag; 16]));
        }
        assert_eq!(request.inside().await.unwrap().status(), 204);
    };
    let named = async |url: &str, id: &[u8; 16], fetches: u32| {
        let path = api::blob_close_path(id, fetches);
        sender.signed(url, reqwest::Method::POST, &path, vec![]).await.status().as_u16()
    };
    let data = vec![7; 50_000];
    let (before, beside, at_old) = ([0x81; 16], [0x82; 16], [0x83; 16]);

    // Uploaded while all are new; then one is rolled back.
    sender.upload_to(&cluster.urls[2], api::blob_open_path(&before), &data).await;
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_BIN", &old)]).await;
    let urls = cluster.urls.clone();
    assert_eq!(named(&urls[2], &[0x80; 16], 0).await, 405, "how a client finds it is one from before");
    sender.upload_to(&urls[0], api::blob_open_path(&beside), &data).await;
    // A client asked a new hub, its upload came to the old one: that keeps it for its time.
    sender.upload_to(&urls[2], api::blob_open_path(&at_old), &data).await;
    for id in [&before, &beside, &at_old] {
        ack(&urls[2], id, None).await;
        ack(&urls[2], id, None).await;
        ack(&urls[0], id, Some(1)).await;
        for url in &urls {
            assert_eq!(fetched(url, id).await, 200, "{id:?}: three have it, the fourth may only now be sent it");
        }
    }
    assert_eq!(named(&urls[0], &at_old, 4).await, 409);
    assert_eq!(named(&urls[2], &beside, 4).await, 405);
    assert_eq!(named(&urls[1], &beside, 4).await, 204);
    for url in &urls {
        assert_eq!(fetched(url, &beside).await, 200, "the fourth still has to fetch it");
    }
    ack(&urls[1], &beside, Some(2)).await;
    for url in &urls[..2] {
        assert_eq!(fetched(url, &beside).await, 404, "gone with the last");
    }

    // Updated: all new again.
    cluster.kill(2);
    cluster.restart(2).await;
    let urls = cluster.urls.clone();
    for id in [&before, &at_old] {
        for url in &urls {
            wait_until_async(Duration::from_secs(20), async || fetched(url, id).await == 200).await;
        }
    }
    assert_eq!(named(&urls[2], &before, 4).await, 204);
    assert_eq!(fetched(&urls[2], &before).await, 200);
    ack(&urls[2], &before, Some(2)).await;
    for url in &urls {
        assert_eq!(fetched(url, &before).await, 404);
    }
}

/// Help threads are synced: a message posted through one node is in the thread read through another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_help_thread_is_the_same_through_every_node() {
    let cluster = MurmCluster::start(false).await;
    let install = "0123456789abcdef0123456789abcdef";
    let client = reqwest::Client::new();
    for (i, text) in [(0, "first"), (1, "second")] {
        let message =
            oyip::encode(&api::Feedback { text: text.as_bytes().to_vec().into(), app_version: b"1".to_vec().into() });
        let post = client
            .post(format!("{}{}", cluster.urls[i], api::HELP_MESSAGES))
            .header(api::HEADER_INSTALL, install)
            .body(message);
        assert_eq!(post.inside().await.unwrap().status(), 204, "posted through node {i}");
    }
    let thread = client.get(format!("{}{}", cluster.urls[2], api::HELP_MESSAGES)).header(api::HEADER_INSTALL, install);
    let thread = oyip::decode::<api::SupportThread>(&thread.inside().await.unwrap().bytes().await.unwrap()).unwrap();
    let texts: Vec<_> = thread.messages.iter().map(|m| m.text.as_slice().to_vec()).collect();
    assert_eq!(texts, [b"first".to_vec(), b"second".to_vec()], "both, read through node 2");
}

/// Each hub counts what it takes in its own local tables and adds them to the mesh's (db/mesh_stat.rs) once a
/// minute: every node's counters are there once, as its own, read at any node. A report taken by one node, and the
/// same report again by another, is one report of the mesh's group, seen at every node; marked done at one node it is
/// done at all, and a newer build's report opens it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_nodes_counts_and_reports_are_the_meshs() {
    let cluster = MurmCluster::start_counting().await;
    let client = reqwest::Client::new();
    for (i, n) in [(0, 3), (1, 5), (2, 7)] {
        for _ in 0..n {
            client.get(format!("{}/v1/username/nobody_here", cluster.urls[i])).inside().await.unwrap();
        }
    }
    let one = |i: usize, db: &str, sql: &str, node: Option<usize>| -> i64 {
        let conn = cluster.db(i, db);
        match node {
            Some(n) => conn.query_row(sql, [format!("hub-{n}")], |r| r.get(0)),
            None => conn.query_row(sql, [], |r| r.get(0)),
        }
        .unwrap_or(-1)
    };
    let local =
        |n| one(n, "local", "SELECT coalesce(sum(value), 0) FROM stat WHERE metric = 'http' AND key = ''", None);
    let mesh = |at, n| {
        one(at, "app", "SELECT coalesce(sum(value), 0) FROM stat_mesh WHERE node = ?1 AND metric = 'http'", Some(n))
    };
    wait_for(
        "every node's requests in the mesh's statistics, as its own, read at every node",
        Duration::from_secs(30),
        || {
            (0..3).all(|n| {
                let counted = local(n);
                counted >= 3 && (0..3).all(|at| mesh(at, n) == counted)
            })
        },
    )
    .await;
    for n in 0..3 {
        let minutes = one(0, "app", "SELECT count(*) FROM stat_mesh_minute WHERE node = ?1 AND kind = 'http'", Some(n));
        assert!(minutes >= 1, "hub-{n}'s live strip minutes in the mesh");
    }

    // A report through node 2, the same one again through node 1: one report of one group, at node 0 too.
    let report = |uuid: &str, app: &str| {
        serde_json::json!({"uuid": uuid, "app": app, "os": "26.1", "model": "iPhone", "domain": "Test", "code": "7",
            "place": "A.swift:1 f()"})
        .to_string()
    };
    let install = "0123456789abcdef0123456789abcdef";
    let send = async |i: usize, body: String| {
        let post = client.post(format!("{}{}", cluster.urls[i], api::HELP_ERROR)).header(api::HEADER_INSTALL, install);
        assert_eq!(post.body(body).inside().await.unwrap().status(), 204, "a report through node {i}");
    };
    let first = report("6f1c2a5e-0000-4000-8000-000000000001", "ios/202612050000");
    send(2, first.clone()).await;
    send(1, first).await;
    let group =
        |at| one(at, "app", "SELECT coalesce(sum(count), 0) * 10 + coalesce(sum(done), 0) FROM mesh_diag", None);
    wait_for("the report once in the mesh's group, at every node", Duration::from_secs(30), || {
        (0..3).all(|at| group(at) == 10)
    })
    .await;
    assert_eq!(one(0, "app", "SELECT count(*) FROM mesh_diag_install", None), 1, "its install, once");
    assert_eq!(one(0, "app", "SELECT count(*) FROM mesh_diag_seen", None), 1, "its uuid, once");
    let signature: String =
        cluster.db(0, "app").query_row("SELECT signature FROM mesh_diag", [], |r| r.get(0)).unwrap();

    // Marked done through node 0: done at every node; a newer build's report (through node 1) opens it again.
    let done = serde_json::json!({"signature": signature, "done": true}).to_string();
    let put = client.put(format!("{}/v1/admin/diagnostics", cluster.urls[0])).header("Yo-Admin-Token", "test-admin");
    assert_eq!(put.body(done).send().await.unwrap().status(), 200);
    wait_for("done at every node", Duration::from_secs(10), || (0..3).all(|at| group(at) == 11)).await;
    send(1, report("6f1c2a5e-0000-4000-8000-000000000002", "ios/202612060000")).await;
    wait_for("open again by a newer build, two reports", Duration::from_secs(30), || (0..3).all(|at| group(at) == 20))
        .await;
}

/// A device seen through one node is the mesh's (`device_seen`, db/mesh_stat.rs): its build and its day at every
/// node within a minute; seen again the same day through another node, its row stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_devices_build_and_day_reach_every_node() {
    let cluster = MurmCluster::start_counting().await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "seenhere", [0x5e; 16], 1).await;
    known_at(&cluster, 1, &phone).await;
    known_at(&cluster, 2, &phone).await;
    let ask = |at: usize, app: &'static str| {
        let path = api::inbox_path(0);
        let headers = phone.headers("GET", &path, &[]);
        let mut req = reqwest::Client::new().get(format!("{}{path}", cluster.urls[at])).header(api::HEADER_APP, app);
        for (k, v) in headers {
            req = req.header(k, v);
        }
        req.inside()
    };
    assert_eq!(ask(1, "ios/202612050000 1.0.0").await.unwrap().status(), 200);
    let seen = |at: usize| -> Option<(String, String, i64)> {
        cluster
            .db(at, "app")
            .query_row("SELECT app, version, seen_day FROM device_seen WHERE id = ?1", [[0x5e_u8; 16]], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .ok()
    };
    let today = (now_ms() / 86_400_000) as i64;
    let want = Some(("ios/202612050000".to_string(), "1.0.0".to_string(), today));
    wait_for("the device's build and day at every node", Duration::from_secs(30), || (0..3).all(|at| seen(at) == want))
        .await;
    // Through node 2, the same build that day: nothing new; a newer build: at every node.
    assert_eq!(ask(2, "ios/202612050000 1.0.0").await.unwrap().status(), 200);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(seen(0), want);
    assert_eq!(ask(2, "ios/202612060000 1.0.1").await.unwrap().status(), 200);
    let newer = Some(("ios/202612060000".to_string(), "1.0.1".to_string(), today));
    wait_for("its update at every node", Duration::from_secs(30), || (0..3).all(|at| seen(at) == newer)).await;
}

/// Each node names itself on its answers (`Oy-Node`) and times them: the minute's flush keeps a lookup's time in
/// the node's hour (`local.stat_answer`), and a finished hour of it reaches every node's mesh statistics once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_nodes_answer_times_are_its_own_and_reach_every_node() {
    let cluster = MurmCluster::start_counting().await;
    let client = reqwest::Client::new();
    for (i, url) in cluster.urls.iter().enumerate() {
        let answer = client.get(format!("{url}/v1/username/nobody_here")).inside().await.unwrap();
        assert_eq!(
            answer.headers().get(api::HEADER_NODE).unwrap(),
            &format!("hub-{i}"),
            "named by the node that answered"
        );
    }
    let local = |i: usize| -> i64 {
        cluster
            .db(i, "local")
            .query_row("SELECT count(*) FROM stat_answer WHERE kind = 'lookup'", [], |r| r.get(0))
            .unwrap_or(0)
    };
    wait_for("each node's lookup time in its hour", Duration::from_secs(30), || (0..3).all(|i| local(i) == 1)).await;
    let hour = (now_ms() / 3_600_000) as i64;
    {
        let local = rusqlite::Connection::open(cluster.root.join("hub-1/local.db")).unwrap();
        local.busy_timeout(Duration::from_secs(10)).unwrap();
        local.execute("INSERT INTO stat_answer(hour, kind, hist) VALUES(?1, 'send', '12:3,80:1')", [hour - 2]).unwrap();
    }
    let mesh = |at: usize| -> Option<String> {
        cluster
            .db(at, "app")
            .query_row(
                "SELECT hist FROM stat_hist WHERE node = 'hub-1' AND kind = 'send' AND hour = ?1",
                [hour - 2],
                |r| r.get(0),
            )
            .ok()
    };
    wait_for("the finished hour at every node", Duration::from_secs(30), || {
        (0..3).all(|at| mesh(at).as_deref() == Some("12:3,80:1"))
    })
    .await;
    let running: i64 =
        cluster.db(0, "app").query_row("SELECT count(*) FROM stat_hist WHERE hour = ?1", [hour], |r| r.get(0)).unwrap();
    assert_eq!(running, 0, "the running hour: not yet");
}

/// A user's signed requests counted at one node (its local stat_request) reach every node's mesh statistics once the
/// hour is over (metric `request`, key the user's id), the running hour not before it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_users_requests_of_an_hour_reach_every_node_after_it() {
    let cluster = MurmCluster::start_counting().await;
    let hour = (now_ms() / 3_600_000) as i64;
    {
        let local = rusqlite::Connection::open(cluster.root.join("hub-1/local.db")).unwrap();
        local.busy_timeout(Duration::from_secs(10)).unwrap();
        local
            .execute(
                "INSERT INTO stat_request(user_id, hour, n) VALUES(x'0707', ?1, 5), (x'0707', ?2, 3)",
                [hour - 2, hour],
            )
            .unwrap();
    }
    let request = |at: usize, h: i64| -> Option<i64> {
        cluster
            .db(at, "app")
            .query_row(
                "SELECT sum(value) FROM stat_mesh WHERE metric = 'request' AND key = '0707' AND hour = ?1",
                [h],
                |r| r.get(0),
            )
            .unwrap_or(None)
    };
    wait_for("the finished hour at every node", Duration::from_secs(30), || {
        (0..3).all(|at| request(at, hour - 2) == Some(5))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let running = (0..3).map(|at| request(at, hour)).collect::<Vec<_>>();
    // The hour this test began in: still running, so in no node's statistics yet; ended meanwhile (a run across the
    // hour's end), so finished and there as any other.
    if (now_ms() / 3_600_000) as i64 == hour {
        assert_eq!(running, [None, None, None], "the running hour: not yet");
    } else {
        wait_for("the hour that ended meanwhile at every node", Duration::from_secs(30), || {
            (0..3).all(|at| request(at, hour) == Some(3))
        })
        .await;
    }
}

/// A node down (no leave): new photos still go up on the others, whichever node their id hashes to, and come down
/// from another; the same upload again is still 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_photo_goes_up_while_a_node_is_down() {
    let mut cluster = MurmCluster::start(false).await;
    let [a, c] = [cluster.urls[0].clone(), cluster.urls[2].clone()];
    let uploader = Phone::register_with_prekeys(&a, "uploader", [12; 16], 1).await;
    wait_until(Duration::from_secs(10), || {
        cluster.db(2, "app").query_row("SELECT count(*) = 1 FROM account", [], |r| r.get(0)).unwrap()
    })
    .await;
    cluster.hubs[1].kill().unwrap();
    cluster.hubs[1].wait().unwrap();
    // The node killed may have led: until the other two elect one of them, a write is "later" (`503`), as it should
    // be. Two of three elect only with both votes, so hub-0 then knows the leader.
    wait_for("a leader among the nodes up", Duration::from_secs(20), || {
        [0, 2].into_iter().any(|i| cluster.status(i)["role"] == "leader")
    })
    .await;
    // Ids that hash to each node, the dead one among them.
    for target in ["hub-0", "hub-1", "hub-2"] {
        let id = (0..=255)
            .map(|byte| [byte; 16])
            .find(|id| {
                ["hub-0", "hub-1", "hub-2"]
                    .into_iter()
                    .max_by_key(|name| Sha256::new().chain_update(id).chain_update(name).finalize())
                    == Some(target)
            })
            .unwrap();
        let data = vec![id[0]; 50_000];
        uploader.upload_blob(&a, id, 1, &data).await;
        let path = api::blob_path(&id);
        let mut got = None;
        for _ in 0..50 {
            let response = inside::get(format!("{c}{path}")).await.unwrap();
            if response.status() == 200 {
                got = Some(response.bytes().await.unwrap());
                break;
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        assert_eq!(got.as_deref(), Some(data.as_slice()), "the photo hashed to {target} from another node");
        let body_hash: [u8; 32] = Sha256::digest(&data).into();
        let put = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&id));
        let mut req = reqwest::Client::new()
            .put(format!("{a}{put}"))
            .header(reqwest::header::CONTENT_LENGTH, data.len().to_string())
            .header(api::HEADER_BODY_HASH, oyip::b64(&body_hash));
        for (k, v) in uploader.headers_for_hash("PUT", &put, &body_hash) {
            req = req.header(k, v);
        }
        assert_eq!(req.body(data.clone()).inside().await.unwrap().status(), 409, "the same upload again");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookup_under_concurrent_device_replacement_never_omits_bundle() {
    let cluster = MurmCluster::start(false).await;
    let [url_a, url_b, url_c] = [cluster.urls[0].clone(), cluster.urls[1].clone(), cluster.urls[2].clone()];
    let account = KeyPair::generate(&mut rand::rng());
    let auth0 = KeyPair::generate(&mut rand::rng());
    let prekeys = || api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: vec![api::Prekey { id: 10, key: vec![0x11; 32].into() }],
        kyber: vec![signed_prekey(100)],
    };
    let body = build_register_body(
        &account,
        &auth0,
        [30; 16],
        public(&KeyPair::generate(&mut rand::rng())),
        "carol",
        prekeys(),
    );
    let resp = reqwest::Client::new().post(format!("{url_a}{}", api::REGISTER)).body(body).inside().await.unwrap();
    assert_eq!(resp.status(), 200);
    let carol_user = oyip::decode::<api::Registered>(&resp.bytes().await.unwrap()).unwrap().user_id;
    let bob = Arc::new(Phone::register_with_prekeys(&url_b, "bob2", [31; 16], 1).await);
    wait_until(Duration::from_secs(5), || {
        (0..3).all(|i| {
            cluster.db(i, "app").query_row("SELECT count(*) FROM account", [], |r| r.get::<_, i64>(0)).unwrap_or(0) == 2
        })
    })
    .await;

    let done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let done_reader = Arc::clone(&done);
    let bob_reader = Arc::clone(&bob);
    let reader = tokio::spawn(async move {
        let mut checked = 0usize;
        while !done_reader.load(Ordering::Relaxed) || checked < 20 {
            let res = bob_reader.lookup_prekey(&url_c, carol_user).await;
            assert_eq!(res.devices.len(), 1, "carol must always have one device");
            assert_eq!(res.bundles.len(), 1, "lookup must never return a device without its bundle");
            assert_eq!(res.bundles[0].device_key, res.devices[0].key, "bundle must match returned device");
            checked += 1;
        }
    });

    let client = reqwest::Client::new();
    for round in 1u8..=20 {
        let auth = KeyPair::generate(&mut rand::rng());
        let body = build_register_body(
            &account,
            &auth,
            [50 + round; 16],
            public(&KeyPair::generate(&mut rand::rng())),
            "carol",
            prekeys(),
        );
        let resp = client.post(format!("{url_a}{}", api::REGISTER)).body(body).inside().await.unwrap();
        assert_eq!(resp.status(), 200);
    }
    done.store(true, Ordering::Relaxed);
    reader.await.unwrap();
}

// ---- Murmur f7421e5: unknown outcomes, refusals, removal (oy14) ----

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    let _ = fs::remove_dir_all(to);
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else if entry.file_type().unwrap().is_file() {
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn prekeys() -> api::Prekeys {
    api::Prekeys {
        signed: Some(signed_prekey(1)),
        last_resort: Some(signed_prekey(2)),
        one_time: Vec::new(),
        kyber: Vec::new(),
    }
}

/// A sealed envelope for each of `user`'s `devices` devices, as `hash` names them: the status only.
async fn deliver_status(url: &str, user: &oyip::UserId, hash: &[u8; 32], devices: u8) -> u16 {
    deliver_said(url, user, hash, devices, "true").await
}

/// `deliver_status`, what the sender says of it (`Yo-Urgent`): "true" for what is shown, "false" for a receipt.
async fn deliver_said(url: &str, user: &oyip::UserId, hash: &[u8; 32], devices: u8, urgent: &str) -> u16 {
    reqwest::Client::new()
        .post(format!("{url}{}/{}", api::INBOX, oyip::b64(user)))
        .header(api::HEADER_DEVICES, oyip::b64(hash))
        .header(api::HEADER_COPIES, "1")
        .header(api::HEADER_URGENT, urgent)
        .body(inside::copies(devices, vec![oyip::seal::envelope::SEALED; 1024]))
        .inside()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// Sends `request` until its answer is not "later" (a 503 of a hub that waits for its majority): what the app does.
async fn definite(mut request: impl AsyncFnMut() -> u16) -> u16 {
    for _ in 0..60 {
        match request().await {
            503 => tokio::time::sleep(Duration::from_millis(500)).await,
            status => return status,
        }
    }
    request().await
}

/// Not those deleted that a node takes out of the table later (`collect_deletes_s`).
const WAITING: &str = "SELECT count(*) FROM message WHERE device=?1 AND NOT EXISTS
     (SELECT 1 FROM records r WHERE r.id='message'||char(0)||message.id AND r.deleted IS NOT NULL)";

/// A synced write on a leader that no majority answers fails in time, "later", with its outcome unknown: Murmur may
/// commit it once the others are back. Here: a new phone with the account key (the old device retired). Its replay
/// answers as the first time would have, and the old device's envelopes still go: before, only a first answer
/// cleared them, and a replay found the device already retired and left them for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replacement_on_a_cut_off_leader_is_503_in_time_and_still_clears_the_old_device() {
    let cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let account = KeyPair::generate(&mut rand::rng());
    let old = Phone::register_account(&url, &account, "dora", [70; 16], 1).await;
    Phone::deliver_to(&url, &old, 0x70).await;
    let device = hex(&old.device);
    wait_for("the envelope is stored", Duration::from_secs(10), || cluster.stray_rows(WAITING, &device) >= 1).await;

    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let auth = KeyPair::generate(&mut rand::rng());
    let body =
        build_register_body(&account, &auth, [71; 16], public(&KeyPair::generate(&mut rand::rng())), "dora", prekeys());
    let register = format!("{url}{}", api::REGISTER);
    let client = reqwest::Client::new();
    let started = std::time::Instant::now();
    let status = client.post(&register).body(body.clone()).inside().await.unwrap().status();
    let took = started.elapsed();
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(status, 503, "a write without a majority is \"later\"");
    assert!(took < Duration::from_secs(10), "and that in time, not for as long as the split lasts: {took:?}");

    // The app sends the same registration again.
    let replayed =
        definite(async || client.post(&register).body(body.clone()).inside().await.unwrap().status().as_u16());
    assert_eq!(replayed.await, 200);
    let inbox = old.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await;
    assert_eq!(inbox.status(), 410, "the old device is retired");
    wait_for("the old device's envelopes are gone", Duration::from_secs(30), || {
        cluster.stray_rows(WAITING, &device) == 0
    })
    .await;
}

/// An account deleted on a leader that no majority answers: "later", committed once the others are back, and its
/// replay answers 410 (the device is gone with it). Its envelopes and photos still go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_account_deleted_on_a_cut_off_leader_still_loses_its_rows() {
    let cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let phone = Phone::register_with_prekeys(&url, "erin", [72; 16], 1).await;
    Phone::deliver_to(&url, &phone, 0x72).await;
    phone.upload_blob(&url, [73; 16], 1, &[0x73; 4096]).await;
    let (device, user) = (hex(&phone.device), hex(&phone.user));
    let photos = "SELECT count(*) FROM message_blob WHERE user_id=?1";
    wait_for("the envelope and the photo are stored", Duration::from_secs(10), || {
        cluster.stray_rows(WAITING, &device) >= 1 && cluster.stray_rows(photos, &user) >= 1
    })
    .await;

    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let status = phone.signed(&url, reqwest::Method::DELETE, api::ACCOUNT, vec![]).await.status();
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(status, 503);
    let replayed =
        definite(async || phone.signed(&url, reqwest::Method::DELETE, api::ACCOUNT, vec![]).await.status().as_u16());
    let replayed = replayed.await;
    assert!(matches!(replayed, 204 | 410), "{replayed}");
    wait_for("the account's envelopes and photos are gone", Duration::from_secs(30), || {
        cluster.stray_rows(WAITING, &device) == 0 && cluster.stray_rows(photos, &user) == 0
    })
    .await;
}

/// A leader cut off from the others cannot know what was registered or replaced meanwhile: a delivery, a lookup and a
/// device it has not seen are "later", never "not on Yo" (404) or "unknown device" (401). Back together, a made-up
/// account is 404 again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_answers_later_not_unknown() {
    let cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let phone = Phone::register_with_prekeys(&url, "fynn", [74; 16], 1).await;
    let made_up = [0xEE; 16];
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let delivery = deliver_status(&url, &made_up, &phone.hash, 1).await;
    let lookup = oyip::encode(&api::Lookup { handle: Handle::username("nobody"), flags: 0, except: Vec::new() });
    let lookup = phone.signed(&url, reqwest::Method::POST, api::LOOKUP, lookup).await.status().as_u16();
    let stranger = Phone {
        user: made_up,
        device: [0xEF; 16],
        hash: [0; 32],
        auth: KeyPair::generate(&mut rand::rng()),
        last_time: AtomicU64::new(0),
    };
    let unknown_device =
        stranger.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status().as_u16();
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    assert_eq!((delivery, lookup, unknown_device), (503, 503, 503), "a cut-off leader cannot tell");
    assert_eq!(definite(async || deliver_status(&url, &made_up, &phone.hash, 1).await).await, 404);
}

/// How many threads hub `i` has.
fn threads(cluster: &MurmCluster, i: usize) -> usize {
    let status = fs::read_to_string(format!("/proc/{}/status", cluster.hubs[i].id())).unwrap();
    status.lines().find_map(|l| l.strip_prefix("Threads:")).unwrap().trim().parse().unwrap()
}

/// A device this hub does not know is asked after at the leader. However many ask at once while no leader answers, they
/// hold no thread each, and the hub answers everyone else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn devices_nobody_knows_hold_no_threads_while_the_leader_is_asked() {
    let cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let before = threads(&cluster, leader);
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let asking: Vec<_> = (0..200u8)
        .map(|n| {
            let url = url.clone();
            tokio::spawn(async move {
                let stranger = Phone {
                    user: [0xEE; 16],
                    device: [n; 16],
                    hash: [0; 32],
                    auth: KeyPair::generate(&mut rand::rng()),
                    last_time: AtomicU64::new(0),
                };
                stranger.signed(&url, reqwest::Method::GET, api::DEVICES, vec![]).await.status().as_u16()
            })
        })
        .collect();
    let (mut most, mut longest) = (0, Duration::ZERO);
    for _ in 0..20 {
        let asked = std::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(10), reqwest::get(&url)).await;
        assert_eq!(answer.expect("an answer").unwrap().status().as_u16(), 200);
        longest = longest.max(asked.elapsed());
        most = most.max(threads(&cluster, leader));
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    for one in asking {
        assert!(matches!(one.await.unwrap(), 401 | 503));
    }
    println!("{before} threads before, {most} at most, the others answered within {longest:?}");
    assert!(most < before + 40, "{before} threads before, {most} while they waited");
    assert!(longest < Duration::from_secs(1), "{longest:?}");
}

/// While no leader answers, fetches, sends, sign-ups and devices nobody knows all come at once: a phone this hub knows
/// still gets what waits for it here as fast as without them, and each of the others gets an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn fetches_and_sends_go_on_while_no_leader_answers() {
    let cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let phone = Phone::register_with_prekeys(&url, "gina", [72; 16], 1).await;
    Phone::deliver_to(&url, &phone, 7).await;
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let fetch = async || {
        let asked = std::time::Instant::now();
        let answer = tokio::time::timeout(Duration::from_secs(20), async {
            phone.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status().as_u16()
        })
        .await;
        assert_eq!(answer.expect("an answer"), 200);
        asked.elapsed()
    };
    let alone = fetch().await;
    let mut asking = Vec::new();
    for n in 0..240u8 {
        let (url, user, hash) = (url.clone(), phone.user, phone.hash);
        asking.push(tokio::spawn(async move {
            let stranger = Phone {
                user: [0xEE; 16],
                device: [n; 16],
                hash: [0; 32],
                auth: KeyPair::generate(&mut rand::rng()),
                last_time: AtomicU64::new(0),
            };
            let asked = std::time::Instant::now();
            let status = match n % 6 {
                0 | 1 => {
                    stranger.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status().as_u16()
                }
                2 => stranger.signed(&url, reqwest::Method::GET, api::DEVICES, vec![]).await.status().as_u16(),
                3 => {
                    let path = format!("/v1/blobs/{}?fetches=1", oyip::b64(&[n; 16]));
                    stranger.signed(&url, reqwest::Method::POST, &path, vec![]).await.status().as_u16()
                }
                4 => deliver_status(&url, &user, &hash, 1).await,
                _ => {
                    let (account, device) = (KeyPair::generate(&mut rand::rng()), KeyPair::generate(&mut rand::rng()));
                    let auth = KeyPair::generate(&mut rand::rng());
                    let name = format!("silent{n}");
                    let body = build_register_body(&account, &auth, [n; 16], public(&device), &name, prekeys());
                    let register = reqwest::Client::new().post(format!("{url}{}", api::REGISTER)).body(body);
                    register.inside().await.unwrap().status().as_u16()
                }
            };
            (n % 6, status, asked.elapsed())
        }));
    }
    let mut longest = Duration::ZERO;
    for _ in 0..8 {
        longest = longest.max(fetch().await);
    }
    let mut answers = std::collections::BTreeMap::<(u8, u16), (usize, Duration)>::new();
    for one in asking {
        let (kind, status, took) =
            tokio::time::timeout(Duration::from_secs(60), one).await.expect("no answer").unwrap();
        let seen = answers.entry((kind, status)).or_default();
        *seen = (seen.0 + 1, seen.1.max(took));
    }
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    println!("a fetch alone {alone:?}, among all of them {longest:?} at most; answers {answers:?}");
    assert!(longest < alone + Duration::from_secs(1), "alone {alone:?}, among them {longest:?}");
}

/// A hub that was cut off while a device was replaced, and comes back, has the old roster until it catches up. A
/// delivery addressed to the old roster must not be stored for the retired device there (`202`, then never read:
/// the Yo is lost): it is `409` with the new roster, or "later". Here the old leader, frozen while the others
/// replaced the device, answers the moment it is thawed, before any member has told it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_back_from_a_split_never_stores_for_a_replaced_device() {
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let old = cluster.leader().await;
    let account = KeyPair::generate(&mut rand::rng());
    let first = Phone::register_account(&cluster.urls[old], &account, "hedy", [76; 16], 1).await;
    wait_for("the account on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            let db = cluster.db(i, "app");
            db.query_row("SELECT count(*) FROM account WHERE id=?1", [&first.user], |r| r.get::<_, i64>(0)).unwrap()
                == 1
        })
    })
    .await;
    cluster.signal(old, "-STOP");
    let others: Vec<usize> = (0..3).filter(|&i| i != old).collect();
    let mut new_leader = None;
    wait_for("a new leader", Duration::from_secs(20), || {
        new_leader = others.iter().copied().find(|&i| cluster.status(i)["role"] == "leader");
        new_leader.is_some()
    })
    .await;
    let new_leader = new_leader.unwrap();
    // A new phone with the account key: the first device is retired.
    let auth = KeyPair::generate(&mut rand::rng());
    let body =
        build_register_body(&account, &auth, [77; 16], public(&KeyPair::generate(&mut rand::rng())), "hedy", prekeys());
    let register = format!("{}{}", cluster.urls[new_leader], api::REGISTER);
    let client = reqwest::Client::new();
    let registered =
        definite(async || client.post(&register).body(body.clone()).inside().await.unwrap().status().as_u16());
    assert_eq!(registered.await, 200);
    // The new leader goes quiet too, and the old one comes back: it has not heard of the new phone.
    cluster.signal(new_leader, "-STOP");
    cluster.signal(old, "-CONT");
    let url = cluster.urls[old].clone();
    let at_once = deliver_status(&url, &first.user, &first.hash, 1).await;
    let settled = definite(async || deliver_status(&url, &first.user, &first.hash, 1).await).await;
    cluster.signal(new_leader, "-CONT");
    assert_ne!(at_once, 202, "stored for the retired device");
    assert!(matches!(at_once, 409 | 503), "{at_once}");
    assert_eq!(settled, 409, "the new roster");
}

/// A Yo through a follower does not wait for the leader: it is read at the follower's own read point, which the
/// hub keeps at most 2 s old (`mail::READ_POINT_AGE`). With the leader and the other follower frozen (no majority
/// for the follower), a Yo through it is taken at once and arrives, exactly once; "no such recipient" is still never
/// said without the leader ("later", not 404); and once the read point is older than that, a Yo is "later" too,
/// until the others are back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_through_a_follower_does_not_wait_for_the_leader() {
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let url = cluster.urls[follower].clone();
    // Homed at the leader: its home holds every envelope it gets.
    let phone = Phone::register_with_prekeys(&cluster.urls[leader], "ines", [78; 16], 1).await;
    wait_for("the account on the follower", Duration::from_secs(10), || {
        let db = cluster.db(follower, "app");
        db.query_row("SELECT count(*) FROM account WHERE id=?1", [&phone.user], |r| r.get::<_, i64>(0)).unwrap() == 1
    })
    .await;
    // A read point of the follower's own (it keeps one every second).
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let others = [leader, (leader + 2) % 3];
    for i in others {
        cluster.signal(i, "-STOP");
    }
    let started = std::time::Instant::now();
    Phone::deliver_to(&url, &phone, 0x31).await;
    let taken = started.elapsed();
    let made_up = deliver_status(&url, &[0xED; 16], &phone.hash, 1).await;
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let stale = deliver_status(&url, &phone.user, &phone.hash, 1).await;
    for i in others {
        cluster.signal(i, "-CONT");
    }
    assert!(taken < Duration::from_millis(1500), "the Yo waited for the leader: {taken:?}");
    assert_eq!(made_up, 503, "\"not on Yo\" without the leader");
    assert_eq!(stale, 503, "a read point older than 2 s");
    let mut got = vec![];
    for _ in 0..40 {
        got.extend(phone.inbox(&cluster.urls[leader], 1).await.items);
        if !got.is_empty() {
            break;
        }
    }
    assert_eq!(got.iter().map(|item| item.envelope.as_slice()[1]).collect::<Vec<_>>(), [0x31]);
    phone.ack(&cluster.urls[leader], got.iter().map(|item| item.id).collect()).await;
    assert!(phone.inbox(&url, 0).await.items.is_empty(), "once");
}

/// Tells the hub at `url` the check of `phone`'s access key, as a client does: the status.
async fn tell_access_key(phone: &Phone, url: &str, key: [u8; 16]) -> u16 {
    let user = libsignal_protocol::Aci::from_uuid_bytes(phone.user);
    let commitment = zkgroup::serialize(&zkgroup::profiles::ProfileKey::create([key[0]; 32]).get_commitment(user));
    let body = api::AccessKey { check: api::access_check(&key), requests_open: 1, commitment: commitment.into() };
    phone.signed(url, reqwest::Method::PUT, api::ACCESS_KEY, oyip::encode(&body)).await.status().as_u16()
}

/// Spec 3.3, earlier keys, over the mesh: what shows one is taken at any hub as what it is, marked, with no push. The
/// device's word that it knows this holds at every hub, whichever it fetched from; and so does an app of before again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_shows_a_key_of_before_is_the_same_at_every_node() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.push_log = true;
    for i in 0..3 {
        cluster.kill(i);
        cluster.restart(i).await;
    }
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let (follower, other) = ((leader + 1) % 3, (leader + 2) % 3);
    let (told, elsewhere) = (cluster.urls[leader].clone(), cluster.urls[follower].clone());
    let phone = Phone::register_with_prekeys(&told, "changer", [79; 16], 1).await;
    let push = oyip::encode(&unifiedpush("changer"));
    assert!(phone.signed(&told, reqwest::Method::PUT, api::PUSH, push).await.status().is_success());
    push_known(&cluster, phone.device).await;
    let fetch = async |url: &str, takes: bool| -> Vec<u8> {
        let path = api::inbox_path(0);
        let mut ask = reqwest::Client::new().get(format!("{url}{path}"));
        for (name, value) in phone.headers("GET", &path, &[]) {
            ask = ask.header(name, value);
        }
        if takes {
            ask = ask.header(api::HEADER_TAKES, api::TAKES_EARLIER);
        }
        let answer = ask.inside().await.unwrap();
        let inbox: api::Inbox = oyip::decode(&answer.bytes().await.unwrap()).unwrap();
        inbox.items.iter().map(|item| item.envelope.as_slice()[0]).collect()
    };
    let word = async |url: &str, key: [u8; 16]| {
        let answer = reqwest::Client::new()
            .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&phone.user)))
            .header(api::HEADER_DEVICES, oyip::b64(&phone.hash))
            .header(api::HEADER_COPIES, "1")
            .header(api::HEADER_ACCESS, oyip::b64(&key))
            .header(api::HEADER_RETIRED, api::RETIRED_WORD)
            .body(inside::copies(1, vec![oyip::seal::envelope::SEALED; 1024]))
            .inside()
            .await;
        answer.unwrap().status().as_u16()
    };
    let (before, now) = ([5; 16], [6; 16]);
    assert_eq!(tell_access_key(&phone, &told, before).await, 204);
    let has = |i: usize, key: [u8; 16]| {
        let read = "SELECT current FROM account_contact_key WHERE user_id=?1";
        let current = cluster.db(i, "app").query_row(read, [&phone.user[..]], |r| r.get::<_, Vec<u8>>(0));
        current.is_ok_and(|c| c == api::access_check(&key))
    };
    let takes = |i: usize| {
        let read = "SELECT count(*) FROM device_takes_earlier";
        cluster.db(i, "app").query_row(read, [], |r| r.get::<_, i64>(0)).is_ok_and(|n| n == 1)
    };
    fetch(&told, true).await;
    let known = || (0..3).all(|i| has(i, before) && takes(i));
    wait_for("the first key and what the phone takes on every hub", Duration::from_secs(10), known).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(tell_access_key(&phone, &told, now).await, 204);
    let taken = definite(async || word(&elsewhere, before).await).await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!((taken, pushes(&cluster, "changer")), (202, 0), "taken as what it is, no push");
    // At a third hub it comes marked to a device that knows it.
    let got = std::cell::RefCell::new(Vec::new());
    wait_until_async(Duration::from_secs(20), async || {
        *got.borrow_mut() = fetch(&cluster.urls[other], true).await;
        !got.borrow().is_empty()
    })
    .await;
    assert_eq!(*got.borrow(), [oyip::seal::envelope::EARLIER]);
    // An app of before again: nothing, and what waited goes; then refused at every hub.
    wait_until_async(Duration::from_secs(20), async || {
        assert!(fetch(&told, false).await.is_empty());
        !(0..3).any(takes)
    })
    .await;
    for url in &cluster.urls {
        assert_eq!(definite(async || word(url, before).await).await, 403);
    }
}

/// The sender certificate and a lookup with prekeys read the hub's read point, not a read barrier of their own
/// (release-5): with the leader and the other follower frozen, a follower issues a certificate at once while its read
/// point is fresh (≤ 2 s), "later" once it is older; a lookup with prekeys of an account nobody has is "later", never
/// "not on Yo", without a majority.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_certificate_and_a_claims_account_read_do_not_wait_for_the_leader() {
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let url = cluster.urls[follower].clone();
    let phone = Phone::register_with_prekeys(&cluster.urls[leader], "ottilie", [81; 16], 1).await;
    wait_for("the device on the follower", Duration::from_secs(10), || {
        let db = cluster.db(follower, "app");
        db.query_row("SELECT count(*) FROM account_device WHERE id=?1", [&phone.device[..]], |r| r.get::<_, i64>(0))
            .unwrap()
            == 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    let others = [leader, (leader + 2) % 3];
    for i in others {
        cluster.signal(i, "-STOP");
    }
    let started = std::time::Instant::now();
    let certificate = phone.signed(&url, reqwest::Method::GET, api::CERTIFICATE, vec![]).await.status().as_u16();
    let took = started.elapsed();
    let nobody = oyip::encode(&api::Lookup {
        handle: Handle::user(&[0xEC; 16]),
        flags: api::LOOKUP_PREKEYS,
        except: Vec::new(),
    });
    let unknown = phone.signed(&url, reqwest::Method::POST, api::LOOKUP, nobody).await.status().as_u16();
    tokio::time::sleep(Duration::from_millis(2500)).await;
    let stale = phone.signed(&url, reqwest::Method::GET, api::CERTIFICATE, vec![]).await.status().as_u16();
    for i in others {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(certificate, 200, "a certificate at the follower's read point");
    assert!(took < Duration::from_millis(1500), "the certificate waited for the leader: {took:?}");
    assert_eq!(unknown, 503, "\"not on Yo\" without the leader");
    assert_eq!(stale, 503, "a read point older than 2 s");
}

/// A device fetches at the hub it reaches (release-4): that hub answers a short fetch with `split=1` at once with
/// what it holds (`206`), and `split=2` with what the others add, never one twice. Once the device has fetched
/// there, its envelopes are kept there and where they were taken (two copies, no longer at its home): a Yo sent
/// through another hub is in the first answer. An ACK there removes every copy.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_fetches_where_it_is_and_its_yos_come_there() {
    let cluster = MurmCluster::start(false).await;
    let (home, sender, near) = (0, 1, 2);
    let phone = Phone::register_with_prekeys(&cluster.urls[home], "noriko", [79; 16], 1).await;
    let hex = hex(&phone.device);
    wait_for("the account on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            let db = cluster.db(i, "app");
            db.query_row("SELECT count(*) FROM account WHERE id=?1", [&phone.user], |r| r.get::<_, i64>(0)).unwrap()
                == 1
        })
    })
    .await;
    // Before it fetched at `near`: a Yo at the sender and its home (where it fetched so far) only; a short fetch at
    // `near`, where it only now fetches, has it in `split=2` (the others asked and waited for).
    Phone::deliver_to(&cluster.urls[sender], &phone, 0x41).await;
    let split = async |n: u8| {
        let path = format!("{}&split={n}", api::inbox_path(0));
        let resp = phone.signed(&cluster.urls[near], reqwest::Method::GET, &path, vec![]).await;
        let status = resp.status().as_u16();
        let inbox: api::Inbox = oyip::decode(&resp.bytes().await.unwrap()).unwrap();
        (status, inbox.items.iter().map(|i| (i.id, i.envelope.as_slice()[1])).collect::<Vec<_>>())
    };
    let (first, local) = split(1).await;
    let (second, rest) = split(2).await;
    assert_eq!((first, second), (206, 200));
    assert!(local.iter().all(|(id, _)| !rest.iter().any(|(r, _)| r == id)), "one in both answers: {local:?} {rest:?}");
    let all: Vec<u8> = local.iter().chain(&rest).map(|(_, m)| *m).collect();
    assert_eq!(all, [0x41]);
    phone.ack(&cluster.urls[near], local.iter().chain(&rest).map(|(id, _)| *id).collect()).await;
    // The fetch noted `near` as where the device fetches: the next Yo through the sender gets a copy there.
    let device = phone.device;
    wait_for("the device's inbox node on every hub", Duration::from_secs(10), || {
        (0..3).all(|i| {
            let db = cluster.db(i, "app");
            db.query_row("SELECT inbox_node FROM account_device WHERE id=?1", [&device[..]], |r| {
                r.get::<_, Option<String>>(0)
            })
            .unwrap()
                == Some(format!("hub-{near}"))
        })
    })
    .await;
    Phone::deliver_to(&cluster.urls[sender], &phone, 0x42).await;
    let copies = |i: usize| {
        let db = cluster.db(i, "stray");
        db.query_row(WAITING, [&hex], |r| r.get::<_, i64>(0)).unwrap()
    };
    wait_for("its copies at the sender and near", Duration::from_secs(10), || copies(sender) == 1 && copies(near) == 1)
        .await;
    assert_eq!(copies(home), 0, "two copies: not at its home any more");
    let (first, local) = split(1).await;
    let (_, rest) = split(2).await;
    assert_eq!((first, local.iter().map(|(_, m)| *m).collect::<Vec<_>>(), rest), (206, vec![0x42], vec![]));
    phone.ack(&cluster.urls[near], vec![local[0].0]).await;
    assert_eq!(cluster.stray_rows(WAITING, &hex), 0, "an ACK where it fetches removes every copy");
}

/// A registration sent again after its first try was taken (its answer lost, or "later" and committed after all)
/// answers as the first time did, also when that device took the account's last place.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_registration_sent_again_into_the_last_place_answers_as_the_first_time() {
    let cluster = MurmCluster::start(true).await;
    let url = cluster.urls[0].clone();
    let account = KeyPair::generate(&mut rand::rng());
    for n in 1..oyip::net::limits::MAX_DEVICES as u8 {
        Phone::register_account(&url, &account, "ivo", [n; 16], 0).await;
    }
    let auth = KeyPair::generate(&mut rand::rng());
    let last =
        build_register_body(&account, &auth, [99; 16], public(&KeyPair::generate(&mut rand::rng())), "ivo", prekeys());
    let client = reqwest::Client::new();
    let mut answers = Vec::new();
    for _ in 0..2 {
        let resp = client.post(format!("{url}{}", api::REGISTER)).body(last.clone()).inside().await.unwrap();
        answers.push(resp.status().as_u16());
    }
    assert_eq!(answers, [200, 200], "the last place, then the same registration again");
}

/// `DELETE /v1/devices/{n}` sent again (after a "later" whose removal was committed after all) must not retire a
/// device registered meanwhile: a number its account removed is not given to a new device for a while, and the
/// removal sent again answers `204`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removal_sent_again_never_retires_a_newer_device() {
    let cluster = MurmCluster::start(true).await;
    let url = cluster.urls[0].clone();
    let account = KeyPair::generate(&mut rand::rng());
    let first = Phone::register_account(&url, &account, "jola", [80; 16], 0).await;
    Phone::register_account(&url, &account, "jola", [81; 16], 0).await;
    let path = "/v1/devices/2";
    assert_eq!(first.signed(&url, reqwest::Method::DELETE, path, vec![]).await.status(), 204);
    let newer = Phone::register_account(&url, &account, "jola", [82; 16], 0).await;
    assert_eq!(first.signed(&url, reqwest::Method::DELETE, path, vec![]).await.status(), 204, "sent again");
    let inbox = newer.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status();
    assert_eq!(inbox, 200, "the newer device is still there");
}

/// `DELETE /v1/devices/{n}` on a leader no majority answers: "later", with the outcome unknown (it is committed once
/// the others are back). A device registered before the app sends the removal again does not take that number, and
/// the removal sent again answers `204` without retiring it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_removal_with_an_unknown_outcome_sent_again_retires_nothing_else() {
    let cluster = MurmCluster::start(true).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let account = KeyPair::generate(&mut rand::rng());
    let first = Phone::register_account(&url, &account, "lino", [84; 16], 0).await;
    let second = Phone::register_account(&url, &account, "lino", [85; 16], 0).await;
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    let path = "/v1/devices/2";
    let removal = first.signed(&url, reqwest::Method::DELETE, path, vec![]).await.status();
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(removal, 503, "\"later\", the outcome unknown");
    let newer = Phone::register_account(&url, &account, "lino", [86; 16], 0).await;
    let again = definite(async || first.signed(&url, reqwest::Method::DELETE, path, vec![]).await.status().as_u16());
    assert_eq!(again.await, 204, "sent again");
    let gone = second.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status();
    let kept = newer.signed(&url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await.status();
    assert_eq!((gone.as_u16(), kept.as_u16()), (410, 200), "the second device retired, the newer one kept");
}

/// `oy remove NODE` is the operator's answer to Murmur's refusals ("remove this member and join with an empty
/// data dir and a new key"). A remove or leave that would take away the voters' majority is refused with Murmur's
/// own words. A removed hub started again is refused for good: it exits 78, which its unit does not restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_remove_keeps_the_majority_and_a_removed_hub_exits_78() {
    let mut cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let (gone, staying) = ((leader + 1) % 3, (leader + 2) % 3);
    // Both others voters (a learner's removal needs no majority check), every member reachable.
    wait_for("three voters, all reachable", Duration::from_secs(30), || {
        (0..3).filter(|&i| cluster.status(i)["role"] == "follower").count() == 2
            && cluster.status(leader)["members"].as_array().unwrap().iter().all(|m| m["reachable"] == true)
    })
    .await;
    cluster.kill(gone);
    let (gone_name, staying_name) = (format!("hub-{gone}"), format!("hub-{staying}"));

    let (code, _, stderr) = cluster.try_command(leader, &["remove", &staying_name]);
    assert!(code != Some(0) && stderr.contains("refused"), "remove {staying_name}: {code:?} {stderr}");
    let (code, _, stderr) = cluster.try_command(staying, &["leave"]);
    assert!(code != Some(0) && stderr.contains("refused"), "leave {staying_name}: {code:?} {stderr}");

    let mut removed = cluster.try_command(leader, &["remove", &gone_name, "--accept-loss"]);
    for _ in 0..40 {
        if removed.0 == Some(0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        removed = cluster.try_command(leader, &["remove", &gone_name, "--accept-loss"]);
    }
    assert!(removed.0 == Some(0) && removed.1.starts_with("ok: removed"), "{removed:?}");
    let members = cluster.status(leader)["members"].clone();
    assert!(members.as_array().unwrap().iter().all(|m| m["id"] != gone_name.as_str()), "{members}");

    let (mut hub, _) = cluster.spawn(gone, Launch::Again).await;
    let status = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            if let Some(status) = hub.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a removed hub does not serve");
    assert_eq!(status.code(), Some(78), "{status}");
}

/// Removes hub `i`, up, at the hub that leads, which is never `i` itself; what it said.
async fn remove_where_it_leads(cluster: &MurmCluster, i: usize) -> String {
    let (name, mut last) = (format!("hub-{i}"), String::new());
    for _ in 0..40 {
        let up = (0..cluster.hubs.len()).filter(|&at| cluster.try_command(at, &["status", "--json"]).0 == Some(0));
        match up.into_iter().find(|&at| cluster.status(at)["role"] == "leader") {
            Some(at) if at == i => drop(cluster.command(i, &["leader-handoff"])),
            Some(at) => match cluster.command_within(at, &["remove", &name], Duration::from_secs(40)).unwrap() {
                (Some(0), out, _) => return out,
                said => last = format!("{said:?}"),
            },
            None => {}
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    panic!("{name} is not removed: {last}");
}

/// What a phone is handed at `url`, by id.
async fn handed(phone: &Phone, url: &str) -> Vec<u64> {
    let answer = phone.signed(url, reqwest::Method::GET, &api::inbox_path(0), vec![]).await;
    assert_eq!(answer.status(), 200);
    let items = oyip::decode::<api::Inbox>(&answer.bytes().await.unwrap()).unwrap().items;
    items.iter().map(|item| item.id).collect()
}

/// `handed`, once it is `n`: each once, never more.
async fn handed_all(phone: &Phone, url: &str, n: usize) {
    let mut had = Vec::new();
    for _ in 0..40 {
        had = handed(phone, url).await;
        if had.len() >= n {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let ids: std::collections::BTreeSet<u64> = had.iter().copied().collect();
    assert_eq!((had.len(), ids.len()), (n, n));
}

/// A hub that is down may hold the only copy of an ordinary Yo it took. `oy remove` of it does nothing but say so, by
/// name and by id, at any hub; started again it hands over, and no Yo is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_does_not_answer_goes_only_at_the_operators_word() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
    let phone = Phone::register_with_prekeys(&cluster.urls[gone], "wordlena", [91; 16], 1).await;
    for _ in 0..5 {
        let sent = definite(async || deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1).await).await;
        assert_eq!(sent, 202);
    }
    handed_all(&phone, &cluster.urls[third], 5).await;
    // One more while both others stand still: only it has that one.
    for i in [leader, third] {
        cluster.signal(i, "-STOP");
    }
    let only = deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1);
    let only = tokio::time::timeout(Duration::from_secs(20), only).await;
    let member = cluster.status(gone);
    cluster.kill(gone);
    for i in [leader, third] {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(only, Ok(202));
    let name = format!("hub-{gone}");
    let (id, generation) = (member["member_id"].as_str().unwrap(), member["generation"].as_str().unwrap());
    for via in [leader, third] {
        for args in [&["remove", &name][..], &["remove", "--id", id, "--generation", generation]] {
            let (code, out, err) = cluster.try_command(via, args);
            assert!(code != Some(0) && out.is_empty(), "{args:?} at hub-{via}: {code:?} {out} {err}");
            assert!(err.contains("does not answer") && err.contains("ordinary ones too"), "{err}");
            assert!(err.contains(&format!("oy remove --id {id} --generation {generation} --accept-loss")), "{err}");
        }
    }
    let members = cluster.status(leader)["members"].clone();
    let listed = members.as_array().unwrap().iter().find(|m| m["id"] == name.as_str()).unwrap().clone();
    assert_eq!(listed["retired"], false, "nothing begun: {listed}");
    cluster.restart(gone).await;
    cluster.three_voters().await;
    let mut removed = cluster.try_command(leader, &["remove", &name]);
    for _ in 0..20 {
        if removed.0 == Some(0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        removed = cluster.try_command(leader, &["remove", &name]);
    }
    assert_eq!(removed.1, format!("ok: removed {name} (member id {id}, generation {generation})\n"), "{removed:?}");
    handed_all(&phone, &cluster.urls[third], 6).await;
}

/// The hub to be removed leads: another says so and what to type, and that is done. On itself it is `oy leave`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_leads_hands_that_on_and_is_removed() {
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let gone = cluster.leader().await;
    let name = format!("hub-{gone}");
    let (code, _, err) = cluster.try_command((gone + 1) % 3, &["remove", &name]);
    assert!(code != Some(0) && err.contains(&format!("run `oy leader-handoff` on {name}, then this")), "{err}");
    let (code, _, err) = cluster.try_command(gone, &["remove", &name]);
    assert!(code != Some(0) && err.contains("`oy leave` here"), "{err}");
    let handed = cluster.command(gone, &["leader-handoff"]);
    assert!(handed.starts_with("ok: leadership handed to hub-"), "{handed}");
    let said = remove_where_it_leads(&cluster, gone).await;
    assert!(said.starts_with(&format!("ok: removed {name} ")), "{said}");
}

/// `connect` that refuses the ports the file `YO_TEST_CUT` lists: one direction between two hubs cut, the others not.
const CUT: &str = r#"
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
int connect(int fd, const struct sockaddr *to, socklen_t len) {
    int (*real)(int, const struct sockaddr *, socklen_t) = dlsym(RTLD_NEXT, "connect");
    const char *path = getenv("YO_TEST_CUT");
    FILE *cut = path && to->sa_family == AF_INET ? fopen(path, "r") : NULL;
    int port, refused = 0;
    while (cut && fscanf(cut, "%d", &port) == 1)
        refused |= port == ntohs(((const struct sockaddr_in *)to)->sin_port);
    if (cut) fclose(cut);
    if (refused) { errno = ECONNREFUSED; return -1; }
    return real(fd, to, len);
}
"#;

/// A mesh of three whose connections `CUT` can cut: the library, the file each hub's cuts are in, each hub's mesh port.
async fn cuttable() -> (MurmCluster, String, [String; 3], [String; 3]) {
    let mut cluster = MurmCluster::start(false).await;
    let (source, shim) = (cluster.root.join("cut.c"), cluster.root.join("cut.so"));
    fs::write(&source, CUT).unwrap();
    let built = Command::new("cc").args(["-shared", "-fPIC", "-o"]).arg(&shim).arg(&source).arg("-ldl").status();
    assert!(built.unwrap().success());
    let cut = |i: usize| cluster.root.join(format!("cut-{i}")).to_str().unwrap().to_owned();
    let (cuts, shim) = ([cut(0), cut(1), cut(2)], shim.to_str().unwrap().to_owned());
    for (i, cut) in cuts.iter().enumerate() {
        cluster.restart_with(i, &[("LD_PRELOAD", &shim), ("YO_TEST_CUT", cut)]).await;
    }
    cluster.three_voters().await;
    let port = |i: usize| -> String {
        let config = fs::read_to_string(cluster.root.join(format!("config-{i}/murmur.toml"))).unwrap();
        let config: toml::Table = toml::from_str(&config).unwrap();
        config["node"]["listen"].as_str().unwrap().rsplit_once(':').unwrap().1.to_owned()
    };
    let ports = [port(0), port(1), port(2)];
    (cluster, shim, cuts, ports)
}

/// What a removed hub says last, once it has handed over everything and not before: `oy-deploy remove` stops it, and has
/// its server deleted, by these words (`REMOVED_SAID` in steps.py). Of this release and of a real one before
/// (`OY_OLD_BIN`); asked to hand over by the leader, or not asked, for the leader did not reach it: then it does so by
/// itself. One of a release before that is cut off as it starts is refused with the bare words and what only it holds still
/// there: no sign, but this release on it hands that over. Started once it is through, it is refused, and the sign stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_hub_says_at_its_end_that_it_handed_over() {
    let steps = include_str!("../../ops/deploy/oy_deploy/steps.py");
    let words = steps.split_once("\nREMOVED_SAID = (").unwrap().1.split_once(")\n").unwrap().0;
    let words: String = words.split('"').skip(1).step_by(2).collect();
    let old = std::env::var("OY_OLD_BIN").ok();
    for (bin, asked) in [(None, true), (None, false), (old.as_deref(), true), (old.as_deref(), false)]
        .iter()
        .take(if old.is_some() { 4 } else { 2 })
    {
        let case = format!("{} asked: {asked}", bin.unwrap_or("this release"));
        let (mut cluster, shim, cuts, ports) = cuttable().await;
        let leader = cluster.leader().await;
        let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
        let name = format!("hub-{gone}");
        let phone = Phone::register_with_prekeys(&cluster.urls[gone], "lastlena", [94; 16], 1).await;
        for i in [leader, third] {
            cluster.signal(i, "-STOP");
        }
        let only = deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1);
        let only = tokio::time::timeout(Duration::from_secs(20), only).await;
        cluster.kill(gone);
        if !asked {
            fs::write(&cuts[leader], &ports[gone]).unwrap();
            fs::write(&cuts[gone], format!("{} {}", ports[leader], ports[third])).unwrap();
        }
        for i in [leader, third] {
            cluster.signal(i, "-CONT");
        }
        assert_eq!(only, Ok(202), "{case}");
        // Its journal: what each of its starts said, one after the other.
        let log = |start: usize| cluster.root.join(format!("said-{start}")).to_str().unwrap().to_owned();
        let logs: [String; 3] = std::array::from_fn(log);
        let env = |start: usize| {
            let mut env =
                vec![("LD_PRELOAD", shim.as_str()), ("YO_TEST_CUT", &cuts[gone]), ("TEST_STDERR", &logs[start])];
            // Started again it is of this release, as OPERATING.md says: one before ends without a word.
            env.extend(bin.filter(|_| start == 0).map(|bin| ("YO_TEST_BIN", bin)));
            env
        };
        (cluster.hubs[gone], cluster.urls[gone]) = cluster.spawn_with(gone, Launch::Again, &env(0)).await;
        // As oy-deploy reads it: true once the last of these lines is the one with the words, and no more.
        let through = |starts: usize| {
            let said: String = logs[..=starts].iter().map(|log| fs::read_to_string(log).unwrap()).collect();
            let marks = ["oy: listening on ", "oy: Murmur node stopped: "];
            let last = said.lines().rfind(|line| marks.iter().any(|mark| line.starts_with(mark)));
            last == Some(format!("oy: Murmur node stopped: {words}").as_str())
        };
        if *asked {
            cluster.wait_serving(gone).await;
            assert!(!through(0), "{case}");
            remove_where_it_leads(&cluster, gone).await;
        } else {
            wait_for("the third reaches it", Duration::from_secs(40), || {
                let members = cluster.status(third)["members"].clone();
                members.as_array().unwrap().iter().any(|m| m["id"] == name.as_str() && m["reachable"] == true)
            })
            .await;
            wait_for("the same leads", Duration::from_secs(40), || cluster.status(leader)["role"] == "leader").await;
            let remove = ["remove", &name, "--accept-loss"];
            let said = cluster.command_within(leader, &remove, Duration::from_secs(40)).unwrap();
            assert!(said.0 == Some(0), "{case}: {said:?}");
            // It reaches nobody; the third reaches it, and may have fetched the Yo meanwhile. Not through before that.
            tokio::time::sleep(Duration::from_secs(5)).await;
            let sign = through(0);
            assert!(
                !sign || handed(&phone, &cluster.urls[third]).await.len() == 1,
                "{case}: said to be through, and lost"
            );
            fs::remove_file(&cuts[gone]).unwrap();
        }
        let mut start = 0;
        let mut was_through = false;
        loop {
            let mut ended = None;
            wait_for("it ends", Duration::from_secs(90), || {
                ended = cluster.hubs[gone].try_wait().unwrap();
                ended.is_some()
            })
            .await;
            assert_eq!(ended.unwrap().code(), Some(78), "{case}: start {start}");
            let (sign, bare) = (through(start), fs::read_to_string(&logs[start]).unwrap().contains(&words));
            let at_third = handed(&phone, &cluster.urls[third]).await.len();
            eprintln!(
                "LAST WORDS {case}: start {start}: the sign {sign}, the bare words {bare}, {at_third} at the third"
            );
            assert!(!sign || at_third == 1, "{case}: said to be through, and lost");
            assert!(sign || bin.is_some(), "{case}: this release says it at its first end");
            // One before may have ended without the words, and with nothing left: then this release finds nothing to hand
            // over, and Murmur refuses it with words that do not say so. No sign, but nothing is lost either.
            assert!(start == 0 || at_third == 1, "{case}: this release ran on it, and it is lost");
            // Once through it stays so, also after the start its socket may bring.
            assert!(sign || !was_through, "{case}");
            if was_through || start == 2 {
                break;
            }
            (was_through, start) = (sign, start + 1);
            (cluster.hubs[gone], _) = cluster.spawn_with(gone, Launch::Again, &env(start)).await;
        }
    }
}

/// A hub that answers all but the leader, and reaches nobody, with the only copy of a Yo. The leader would take it out
/// without a word of what it holds, whichever hub is asked: so the others send the operator to the leader, and the leader
/// says that it does not answer. Reached again it hands over, and no Yo is lost.
#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_only_the_leader_does_not_reach_is_not_removed() {
    let (mut cluster, shim, cuts, ports) = cuttable().await;
    let leader = cluster.leader().await;
    let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
    let name = format!("hub-{gone}");
    let phone = Phone::register_with_prekeys(&cluster.urls[gone], "cutlena", [93; 16], 1).await;
    let sent = definite(async || deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1).await).await;
    assert_eq!(sent, 202);
    handed_all(&phone, &cluster.urls[third], 1).await;
    for i in [leader, third] {
        cluster.signal(i, "-STOP");
    }
    let only = deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1);
    let only = tokio::time::timeout(Duration::from_secs(20), only).await;
    cluster.kill(gone);
    // From here on: the leader to it cut, and it to both.
    fs::write(&cuts[leader], &ports[gone]).unwrap();
    fs::write(&cuts[gone], format!("{} {}", ports[leader], ports[third])).unwrap();
    for i in [leader, third] {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(only, Ok(202));
    let env = [("LD_PRELOAD", shim.as_str()), ("YO_TEST_CUT", cuts[gone].as_str())];
    (cluster.hubs[gone], cluster.urls[gone]) = cluster.spawn_with(gone, Launch::Again, &env).await;
    let member = |at: usize| {
        let members = cluster.status(at)["members"].clone();
        members.as_array().unwrap().iter().find(|m| m["id"] == name.as_str()).cloned()
    };
    wait_for("the third reaches it", Duration::from_secs(40), || {
        cluster.status(leader)["role"] == "leader" && member(third).is_some_and(|m| m["reachable"] == true)
    })
    .await;
    // Its status may still be that of before the end; asked now, it answers once it is up again.
    let mut at_third = (None, String::new(), String::new());
    wait_for("it answers the third", Duration::from_secs(40), || {
        at_third = cluster.command_within(third, &["remove", &name], Duration::from_secs(40)).unwrap();
        !at_third.2.contains("does not answer")
    })
    .await;
    assert!(at_third.0 != Some(0) && at_third.2.contains(&format!("hub-{leader} leads the mesh")), "{at_third:?}");
    let word = ["remove", &name, "--accept-loss"];
    let at_third = cluster.command_within(third, &word, Duration::from_secs(40)).unwrap();
    assert!(at_third.0 != Some(0) && at_third.2.contains(&format!("hub-{leader} leads the mesh")), "{at_third:?}");
    let at_leader = cluster.command_within(leader, &["remove", &name], Duration::from_secs(40)).unwrap();
    assert!(at_leader.0 != Some(0) && at_leader.2.contains("does not answer"), "{at_leader:?}");
    assert_eq!(member(leader).unwrap()["retired"], false, "nothing begun");
    for cut in [&cuts[leader], &cuts[gone]] {
        fs::remove_file(cut).unwrap();
    }
    cluster.wait_serving(gone).await;
    cluster.three_voters().await;
    remove_where_it_leads(&cluster, gone).await;
    handed_all(&phone, &cluster.urls[third], 2).await;
}

/// A hub that was removed while it was down holds Yos no other hub has: started again it hands them over, all of them,
/// says so and ends. It ended at once, with whatever had not gone by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removed_hub_that_starts_again_hands_over_before_it_ends() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
    let phone = Phone::register_with_prekeys(&cluster.urls[gone], "startlena", [95; 16], 1).await;
    for i in [leader, third] {
        cluster.signal(i, "-STOP");
    }
    let url = cluster.urls[gone].clone();
    let sent = (0..60).map(|_| deliver_status(&url, &phone.user, &phone.hash, 1));
    let sent = tokio::time::timeout(Duration::from_secs(20), futures_util::future::join_all(sent)).await;
    cluster.kill(gone);
    for i in [leader, third] {
        cluster.signal(i, "-CONT");
    }
    let taken = sent.unwrap().into_iter().filter(|status| *status == 202).count();
    assert!(taken > 0);
    let name = format!("hub-{gone}");
    wait_for("removed", Duration::from_secs(40), || {
        (0..3).filter(|i| *i != gone).any(|i| cluster.try_command(i, &["remove", &name, "--accept-loss"]).0 == Some(0))
    })
    .await;
    assert_eq!(handed(&phone, &cluster.urls[third]).await.len(), 0);
    let log = cluster.root.join("said").to_str().unwrap().to_owned();
    (cluster.hubs[gone], _) = cluster.spawn_with(gone, Launch::Again, &[("TEST_STDERR", &log)]).await;
    let mut ended = None;
    wait_for("it ends", Duration::from_secs(90), || {
        ended = cluster.hubs[gone].try_wait().unwrap();
        ended.is_some()
    })
    .await;
    assert_eq!(ended.unwrap().code(), Some(78));
    let said = fs::read_to_string(&log).unwrap();
    let last = said.lines().find(|line| line.starts_with("oy: Murmur node stopped: ")).unwrap_or_default();
    assert!(last.contains("removed from the mesh") && !last.contains("not handed over"), "{said}");
    let mut had = handed(&phone, &cluster.urls[third]).await;
    had.sort_unstable();
    had.dedup();
    assert_eq!(had.len(), taken);
}

/// A hub that is not removed starts as it always did, whatever only it holds, and also once its `oy leave` was cut short:
/// it says nothing of handing over, holds nothing up and serves. `handover_pending` is that of a removed one alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_is_not_removed_starts_as_before() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let (again, third) = ((leader + 1) % 3, (leader + 2) % 3);
    let phone = Phone::register_with_prekeys(&cluster.urls[again], "staylena", [96; 16], 1).await;
    for i in [leader, third] {
        cluster.signal(i, "-STOP");
    }
    let only = deliver_status(&cluster.urls[again], &phone.user, &phone.hash, 1);
    let only = tokio::time::timeout(Duration::from_secs(20), only).await;
    cluster.kill(again);
    for i in [leader, third] {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(only, Ok(202));
    let logs = ["kept", "leaving"].map(|name| cluster.root.join(name).to_str().unwrap().to_owned());
    let says_nothing = |log: &str| {
        let said = fs::read_to_string(log).unwrap();
        assert!(said.contains("oy: listening on ") && !said.contains("handing over"), "{said}");
    };
    cluster.restart_with(again, &[("TEST_STDERR", &logs[0])]).await;
    let status = cluster.status(again);
    assert!(status["handover_pending"].is_null() && status["leaving"] == false, "{status}");
    says_nothing(&logs[0]);
    handed_all(&phone, &cluster.urls[again], 1).await;
    cluster.three_voters().await;

    // Its leave is cut short once it is retired, while it hands over, row by row.
    for _ in 0..20 {
        let more = (0..50).map(|_| deliver_status(&cluster.urls[again], &phone.user, &phone.hash, 1));
        assert!(futures_util::future::join_all(more).await.iter().all(|status| *status == 202));
    }
    let config = cluster.root.join(format!("config-{again}"));
    let mut leave = Command::new(env!("CARGO_BIN_EXE_oy"));
    let mut leave = leave.env_clear().args(["leave", "--config"]).arg(config).spawn().unwrap();
    let name = format!("hub-{again}");
    wait_for("retired", Duration::from_secs(30), || {
        let members = cluster.status(leader)["members"].clone();
        members.as_array().unwrap().iter().any(|m| m["id"] == name.as_str() && m["retired"] == true)
    })
    .await;
    cluster.kill(again);
    assert!(!leave.wait().unwrap().success(), "it was cut short");
    (cluster.hubs[again], cluster.urls[again]) =
        cluster.spawn_with(again, Launch::Again, &[("TEST_STDERR", &logs[1])]).await;
    let mut status = serde_json::Value::Null;
    wait_for("it runs", Duration::from_secs(30), || {
        let (code, out, _) = cluster.try_command(again, &["status", "--json"]);
        status = serde_json::from_str(&out).unwrap_or_default();
        code == Some(0)
    })
    .await;
    assert!(status["handover_pending"].is_null() && status["leaving"] == true, "{status}");
    says_nothing(&logs[1]);
    // Left for good now.
    wait_for("the leave goes on", Duration::from_secs(60), || cluster.try_command(again, &["leave"]).0 == Some(0))
        .await;
    let mut kept = std::collections::BTreeSet::new();
    for i in [leader, third] {
        let db = cluster.db(i, "stray");
        let sql = "SELECT id FROM records WHERE id>='message' AND id<'message'||char(1) AND deleted IS NULL";
        let mut ids = db.prepare(sql).unwrap();
        kept.extend(ids.query_map([], |r| r.get::<_, String>(0)).unwrap().map(Result::unwrap));
    }
    assert_eq!(kept.len(), 1001, "every Yo at one that stays");
}

/// A hub whose data dir was restored from an older copy (a backup, a VM snapshot) is refused by Murmur at start:
/// it exits 78, and the unit leaves it stopped for the operator instead of asking the mesh again every two seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_restored_from_an_older_copy_exits_78() {
    let mut cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let dir = cluster.root.join(format!("hub-{follower}"));
    let copy = cluster.root.join("copy");
    cluster.kill(follower);
    copy_dir(&dir, &copy);
    cluster.restart(follower).await;
    Phone::register_with_prekeys(&cluster.urls[follower], "gina", [75; 16], 1).await;
    tokio::time::sleep(Duration::from_secs(6)).await;
    cluster.kill(follower);
    copy_dir(&copy, &dir);
    let (mut hub, _) = cluster.spawn(follower, Launch::Again).await;
    let status = tokio::time::timeout(Duration::from_secs(40), async {
        loop {
            if let Some(status) = hub.try_wait().unwrap() {
                return status;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("an older copy does not serve");
    assert_eq!(status.code(), Some(78), "{status}");
}

/// A running hub that the mesh removes (the operator's `oy remove`) hands over its rows, and then its node stops
/// on its own (`Node::fault`, REMOVED). The hub answers "later" from the moment it knows, never from its copy that
/// no longer follows, and exits 78, which its unit does not restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_whose_node_stops_on_its_own_answers_503_and_exits_78() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let gone = (leader + 1) % 3;
    let phone = Phone::register_with_prekeys(&cluster.urls[leader], "kira", [83; 16], 1).await;
    let (code, out, err) = cluster.try_command(leader, &["remove", &format!("hub-{gone}")]);
    assert!(code == Some(0) && out.starts_with("ok: removed"), "{code:?} {out} {err}");
    let url = cluster.urls[gone].clone();
    let mut last = None;
    let status = tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if let Some(status) = cluster.hubs[gone].try_wait().unwrap() {
                return status;
            }
            let inbox = api::inbox_path(0);
            let headers = phone.headers("GET", &inbox, &[]);
            let mut ask = reqwest::Client::new().get(format!("{url}{inbox}"));
            for (k, v) in headers {
                ask = ask.header(k, v);
            }
            if let Ok(response) = ask.inside().await {
                last = Some(response.status().as_u16());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await
    .expect("a removed hub stops");
    assert_eq!(status.code(), Some(78), "{status}");
    assert_ne!(last, Some(200), "the last answer came from a copy that no longer follows");
}

fn signal(hub: &Child, signal: &str) {
    assert!(Command::new("kill").args([signal, &hub.id().to_string()]).status().unwrap().success());
}

async fn ack_status(phone: &Phone, url: &str, ids: Vec<u64>) -> reqwest::StatusCode {
    phone.signed(url, reqwest::Method::POST, api::INBOX_ACK, oyip::encode(&api::Ack { ids })).await.status()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ack_sent_again_while_the_home_is_down_is_done() {
    let mut cluster = MurmCluster::start(false).await;
    let [a, b] = [&cluster.urls[0], &cluster.urls[1]];
    let c = cluster.urls[2].clone();
    let bob = Phone::register_with_prekeys(&c, "bob", [21; 16], 1).await;
    Phone::deliver_to(a, &bob, 0x51).await;
    wait_until(Duration::from_secs(10), || {
        [0, 2].into_iter().all(|i| {
            cluster.db(i, "stray").query_row("SELECT EXISTS(SELECT 1 FROM message)", [], |r| r.get(0)).unwrap()
        })
    })
    .await;
    cluster.hubs[2].kill().unwrap();
    cluster.hubs[2].wait().unwrap();
    // Past the liveness window: hub-2 is a member that does not answer.
    tokio::time::sleep(Duration::from_secs(5)).await;
    let inbox = bob.inbox(a, 0).await;
    assert_eq!(inbox.items.len(), 1);
    let ids = vec![inbox.items[0].id];
    assert_eq!(ack_status(&bob, a, ids.clone()).await, 204);
    // The answer was lost, say: the app sends the same ACK again, at the same hub or the next one.
    assert_eq!(ack_status(&bob, a, ids.clone()).await, 204, "a repeated ACK of a deleted envelope is done");
    assert_eq!(ack_status(&bob, b, ids).await, 204, "also at a hub that never held it");
    for url in [a, b] {
        assert!(bob.inbox(url, 0).await.items.is_empty(), "acked envelope must be gone on {url}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ack_at_a_home_that_missed_the_envelope_deletes_it_where_it_is() {
    let cluster = MurmCluster::start(false).await;
    let [a, b, c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let bob = Arc::new(Phone::register_with_prekeys(c, "bob", [22; 16], 1).await);
    // Stop bob's home: the envelope is confirmed at hub-0 and routed around hub-2.
    signal(&cluster.hubs[2], "-STOP");
    Phone::deliver_to(a, &bob, 0x52).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let inbox = bob.inbox(a, 0).await;
    assert_eq!(inbox.items.len(), 1);
    let ids = vec![inbox.items[0].id];
    // The ACK reaches the home first thing when it runs again, before the envelope's copy does.
    let ack = tokio::spawn({
        let bob = bob.clone();
        let (c, ids) = (c.clone(), ids.clone());
        async move { ack_status(&bob, &c, ids).await }
    });
    tokio::time::sleep(Duration::from_millis(300)).await;
    signal(&cluster.hubs[2], "-CONT");
    let mut status = ack.await.unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while status != 204 {
        assert_eq!(status, 503, "an ACK that cannot reach the envelope yet is refused, not dropped");
        assert!(tokio::time::Instant::now() < deadline, "the ACK never went through");
        tokio::time::sleep(Duration::from_millis(250)).await;
        status = ack_status(&bob, c, ids.clone()).await;
    }
    // A 204 means the envelope is gone: no hub hands it out again.
    tokio::time::sleep(Duration::from_secs(3)).await;
    for url in [a, b, c] {
        assert!(bob.inbox(url, 0).await.items.is_empty(), "acked envelope came again on {url}");
    }
}

/// A fourth hub joins with its own key and an authorization the operator signed for it, and only so: an invite
/// token of before, an expired authorization, one for another key, one by an operator key the mesh does not pin and
/// one for another mesh are each refused for good (exit 78, the reason said), and `oy invite` says invites are gone.
/// Its status names its key id (what the authorization named), its address, the mesh and the pinned operator keys.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_joins_only_with_an_operator_authorization_for_its_own_key() {
    let mut cluster = MurmCluster::start(false).await;
    let pin = fs::read_to_string(cluster.root.join("config-0/murmur.toml")).unwrap();
    let pin = pin.split("operator_keys = [\"").nth(1).unwrap().split('"').next().unwrap().to_owned();
    cluster.configure(3, "eu", &pin);
    let (code, _, said) = cluster.try_command(0, &["invite"]);
    assert!(code != Some(0) && said.contains("invites are gone"), "{code:?} {said}");

    cluster.operator_key("stranger.key");
    let stranger = cluster.root.join("stranger.key");
    let other = MurmCluster::start(false).await;
    let foreign_mesh = other.mesh.clone();
    let refused = [
        ("aW52aXRl".to_owned(), "invite tokens are gone"),
        (cluster.authorize(3, 0, &["--valid", "1s"]), "expired"),
        (cluster.authorize(3, 0, &["--node-pub", &"ab".repeat(32)]), "is for node key"),
        (
            cluster.authorize(3, 0, &["--operator-key", stranger.to_str().unwrap()]),
            "operator key this mesh does not trust",
        ),
        (cluster.authorize(3, 0, &["--mesh", &foreign_mesh]), "for mesh"),
    ];
    tokio::time::sleep(Duration::from_secs(2)).await;
    for (authorization, why) in refused {
        let (code, said) = cluster.run_to_exit(3, Launch::Join(authorization), 40).await;
        assert_eq!(code, Some(78), "{why}: {said}");
        assert!(said.contains(why), "{why}: {said}");
    }

    let authorization = cluster.authorize(3, 1, &[]);
    let (hub, url) = cluster.spawn(3, Launch::Join(authorization)).await;
    cluster.hubs.push(hub);
    cluster.urls.push(url);
    cluster.wait_serving(3).await;
    let st = cluster.status(3);
    assert_eq!(st["key_id"].as_str().unwrap(), cluster.command(3, &["node-key", "public"]).trim(), "{st}");
    assert_eq!(st["trust"], serde_json::json!({"mesh": cluster.mesh, "operator_keys": [pin]}), "{st}");
    assert!(st["addr"].as_str().unwrap().starts_with("127.0.0.1:"), "{st}");
    let ids: HashSet<String> = (0..4).map(|i| cluster.status(i)["key_id"].as_str().unwrap().to_owned()).collect();
    assert_eq!(ids.len(), 4, "every hub its own key: {ids:?}");
    wait_for("four members", Duration::from_secs(20), || {
        cluster.status(0)["members"].as_array().unwrap().iter().any(|m| m["id"] == "hub-3")
    })
    .await;
}

/// A photo for two, deleted while the node its id hashes to is down: both DELETEs count once each and answer 204 (a
/// 503 after its fetch was marked would be sent again and count as the other recipient's), and once that node is
/// back the photo is gone from every holder, not left until its time runs out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_photo_deleted_while_a_holder_is_down_is_gone_everywhere_once_it_is_back() {
    let mut cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let (down, other) = ((leader + 1) % 3, (leader + 2) % 3);
    let down_name = format!("hub-{down}");
    let uploader = Phone::register_with_prekeys(&cluster.urls[leader], "ines", [76; 16], 1).await;
    let id = (0..=255)
        .map(|byte| [byte, 0x5a, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])
        .find(|id| {
            ["hub-0", "hub-1", "hub-2"]
                .into_iter()
                .max_by_key(|name| Sha256::new().chain_update(id).chain_update(name).finalize())
                == Some(down_name.as_str())
        })
        .unwrap();
    let key = hex(&id);
    let data = vec![0x76; 50_000];
    uploader.upload_blob(&cluster.urls[leader], id, 2, &data).await;
    let copies = "SELECT count(*) FROM message_blob WHERE id=?1";
    wait_for("both holders have the photo", Duration::from_secs(10), || cluster.stray_rows(copies, &key) >= 2).await;
    cluster.kill(down);
    // Out of the live set, so that it is routed around.
    tokio::time::sleep(Duration::from_secs(5)).await;

    let client = reqwest::Client::new();
    let path = api::blob_path(&id);
    let url = cluster.urls[other].clone();
    for fetch in 0..2 {
        let status = client.delete(format!("{url}{path}")).inside().await.unwrap().status();
        assert_eq!(status, 204, "DELETE {fetch}");
    }
    // Not served again; "later" while a holder is out of reach (Murmur cannot tell gone from there yet).
    let status = client.get(format!("{url}{path}")).inside().await.unwrap().status();
    assert!(matches!(status.as_u16(), 404 | 503), "{status}");
    cluster.restart(down).await;
    wait_for("no holder keeps the photo", Duration::from_secs(30), || cluster.stray_rows(copies, &key) == 0).await;
    for (i, url) in cluster.urls.iter().enumerate() {
        let status = client.get(format!("{url}{path}")).inside().await.unwrap().status();
        assert_eq!(status, 404, "hub-{i}");
    }
}

// ---- operator rules: a lost or restored node never comes back (oy14, "tooling forbids risky ops") ----

/// A data dir an operator marked `restored-from-backup` does not start: exit 78 (not restarted), and the hub says to
/// remove the member and join anew.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_dir_marked_restored_from_backup_does_not_start() {
    let mut cluster = MurmCluster::start(false).await;
    let follower = (cluster.leader().await + 1) % 3;
    cluster.kill(follower);
    fs::write(cluster.root.join(format!("hub-{follower}/restored-from-backup")), "").unwrap();
    let (code, said) = cluster.run_to_exit(follower, Launch::Again, 30).await;
    assert_eq!(code, Some(78), "{said}");
    assert!(said.contains("restored from a backup") && said.contains("oy remove"), "{said}");
}

/// Envelopes in `yo.db`, as oy 0.10.0 keeps them: exit 78 with what to do, never the advice to delete the data dir, and
/// not a byte of its databases is another. Once that store ended the hub starts, and the file and its mark go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_dir_with_envelopes_in_yo_db_does_not_start_and_stays_as_it_is() {
    let mut cluster = MurmCluster::start(false).await;
    let follower = (cluster.leader().await + 1) % 3;
    cluster.kill(follower);
    let dir = cluster.root.join(format!("hub-{follower}"));
    let (file, mark) = (dir.join("yo.db"), dir.join("restored-from-backup"));
    let db = rusqlite::Connection::open(&file).unwrap();
    db.execute_batch(
        "CREATE TABLE segment(n INTEGER PRIMARY KEY, opened INTEGER NOT NULL, seq INTEGER NOT NULL, leaving INTEGER NOT NULL);
         CREATE TABLE mark(name TEXT PRIMARY KEY, n INTEGER NOT NULL) WITHOUT ROWID;
         INSERT INTO segment VALUES(1,0,0,0);",
    )
    .unwrap();
    drop(db);
    // Murmur 0.7.7's text.
    let text = "yo.db holds waiting Yos an older version does not know: `oy yo-store off` first. Not a backup.\n";
    fs::write(&mark, text).unwrap();
    let databases = || -> Vec<(String, Vec<u8>)> {
        let mut all: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| path.is_file() && !path.to_str().unwrap().ends_with("-shm"))
            .map(|path| (path.file_name().unwrap().to_str().unwrap().to_owned(), fs::read(&path).unwrap()))
            .collect();
        all.sort();
        all
    };
    let before = databases();
    let (code, said) = cluster.run_to_exit(follower, Launch::Again, 30).await;
    assert_eq!(code, Some(78), "{said}");
    assert!(said.contains("yo.db holds rows") && said.contains("oy yo-store off"), "{said}");
    assert!(!said.contains("oy remove") && !said.contains("node-key new"), "{said}");
    let after = databases();
    let names = |all: &[(String, Vec<u8>)]| all.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>();
    assert_eq!(names(&after), names(&before));
    for (was, is) in before.iter().zip(&after) {
        assert!(was == is, "{} was changed", was.0);
    }

    let db = rusqlite::Connection::open(&file).unwrap();
    db.execute("INSERT INTO mark VALUES('void',1)", []).unwrap();
    drop(db);
    cluster.restart(follower).await;
    assert!(!file.exists() && !mark.exists());
}

/// A data dir restored from a copy taken before its last run, started while no member answers (Murmur cannot ask
/// anyone whether it is an older copy): the run ledger beside it refuses it at once, exit 78.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_dir_older_than_its_recorded_runs_does_not_start() {
    let mut cluster = MurmCluster::start(false).await;
    let follower = (cluster.leader().await + 1) % 3;
    let dir = cluster.root.join(format!("hub-{follower}"));
    let copy = cluster.root.join("backup");
    cluster.kill(follower);
    copy_dir(&dir, &copy);
    cluster.restart(follower).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    for i in 0..3 {
        cluster.kill(i);
    }
    copy_dir(&copy, &dir);
    let (code, said) = cluster.run_to_exit(follower, Launch::Again, 40).await;
    assert_eq!(code, Some(78), "{said}");
    assert!(said.contains("older than its last recorded run"), "{said}");
}

/// A node that lost its disk but kept (or copied back) its node.key does not join with it, even with a fresh
/// authorization for that key: its old member is in the mesh with that key, and a key that was a member never joins
/// again (Murmur's leader refuses it). Exit 78, saying so. Started without a join, the hub refuses the lone key itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_with_a_key_that_was_a_member_is_refused() {
    let mut cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let dir = cluster.root.join(format!("hub-{follower}"));
    cluster.kill(follower);
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.file_name().is_some_and(|name| name != "node.key") {
            if path.is_dir() {
                fs::remove_dir_all(&path).unwrap()
            } else {
                fs::remove_file(&path).unwrap()
            }
        }
    }
    let (code, said) = cluster.run_to_exit(follower, Launch::Again, 30).await;
    assert_eq!(code, Some(78), "{said}");
    assert!(said.contains("node.key is there but the data it belongs to is gone"), "{said}");
    let authorization = cluster.authorize(follower, leader, &[]);
    let (code, said) = cluster.run_to_exit(follower, Launch::Join(authorization), 40).await;
    assert_eq!(code, Some(78), "{said}");
    assert!(said.contains("was a member"), "{said}");
}

/// `PUT /v1/storage` sent again after its first try was stored (its answer lost, or "later" with the outcome unknown
/// and committed after all) finds its own write: `204`, not `409` with its own data. Another write at the old
/// version is still `409`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_storage_write_sent_again_after_it_was_stored_is_done() {
    let cluster = MurmCluster::start(false).await;
    let url = cluster.urls[1].clone();
    let phone = Phone::register_with_prekeys(&url, "mona", [87; 16], 1).await;
    let write = |data: &[u8]| oyip::encode(&api::Storage { version: 0, data: data.to_vec().into() });
    let put =
        async |body: Vec<u8>| phone.signed(&url, reqwest::Method::PUT, api::STORAGE, body).await.status().as_u16();
    assert_eq!(put(write(b"first")).await, 204);
    assert_eq!(put(write(b"first")).await, 204, "the same write again: done");
    assert_eq!(put(write(b"other")).await, 409, "another write at the old version");
}

/// A hub that joined already and starts again with its join authorization still set (the unit's join environment not
/// dropped yet): Murmur refuses a join of a data dir that has a member list, for good, so the hub starts it as the
/// member it is instead of exiting 78.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_started_again_with_its_authorization_still_set_starts_as_the_member() {
    let mut cluster = MurmCluster::start(false).await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let authorization = cluster.authorize(follower, leader, &[]);
    cluster.kill(follower);
    let (hub, url) = cluster.spawn(follower, Launch::Join(authorization)).await;
    cluster.hubs[follower] = hub;
    cluster.urls[follower] = url;
    cluster.wait_serving(follower).await;
    let st = cluster.status(follower);
    assert_eq!(st["id"], format!("hub-{follower}"), "{st}");
}

/// A hub that starts while no leader answers (here: the others frozen for a while; a learner restarted while its
/// far leader is unreachable) waits at startup and serves soon after the leader is back. (The busy loop a startup wait
/// could fall into, release-1, is pinned down by murmur.rs's `a_wait_from_inside_a_task_sleeps_as_long_as_it_needs_and_ends`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_starts_while_no_leader_answers_serves_once_the_leader_is_back() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let restarted = (leader + 1) % 3;
    let others: Vec<usize> = (0..3).filter(|&i| i != restarted).collect();
    cluster.kill(restarted);
    for &i in &others {
        cluster.signal(i, "-STOP");
    }
    let (hub, url) = cluster.spawn(restarted, Launch::Again).await;
    cluster.hubs[restarted] = hub;
    cluster.urls[restarted] = url;
    // Long enough for well over a cooperative budget's worth (128) of 50 ms sleeps at startup, and well within its
    // 15 s wait for a leader.
    tokio::time::sleep(Duration::from_secs(9)).await;
    for &i in &others {
        cluster.signal(i, "-CONT");
    }
    let back = tokio::time::Instant::now();
    cluster.wait_serving(restarted).await;
    assert!(back.elapsed() < Duration::from_secs(15), "served {:?} after the leader was back", back.elapsed());
    wait_for("the restarted hub caught up", Duration::from_secs(10), || cluster.status(restarted)["lag"] == 0).await;
}

/// A leave that cannot finish (here: the other voters do not answer) is an error, and the hub keeps running: the
/// operator is told that it is still counted and what to do, never "ok".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leave_that_cannot_finish_says_what_to_do_and_the_hub_keeps_running() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let leaving = (leader + 1) % 3;
    let others: Vec<usize> = (0..3).filter(|&i| i != leaving).collect();
    for &i in &others {
        cluster.signal(i, "-STOP");
    }
    let (code, out, err) = cluster.try_command(leaving, &["leave"]);
    for &i in &others {
        cluster.signal(i, "-CONT");
    }
    assert_ne!(code, Some(0), "{out}");
    assert!(err.contains("leave did not finish") && err.contains("oy remove"), "{err}");
    assert!(cluster.hubs[leaving].try_wait().unwrap().is_none(), "the hub keeps running");
}

/// RUST_LOG brings Murmur's and openraft's own lines (leader changes, elections) to stderr; without it the output
/// stays as before (warnings only).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_log_shows_murmur_and_openraft_lines_and_none_without_it() {
    let mut cluster = MurmCluster::start(false).await;
    let follower = (cluster.leader().await + 1) % 3;
    let mut said = Vec::new();
    for env in [&[("RUST_LOG", "info")][..], &[][..]] {
        cluster.kill(follower);
        let log = cluster.root.join(format!("log-{}", said.len()));
        let mut env = env.to_vec();
        env.push(("TEST_STDERR", log.to_str().unwrap()));
        let (hub, url) = cluster.spawn_with(follower, Launch::Again, &env).await;
        cluster.hubs[follower] = hub;
        cluster.urls[follower] = url;
        cluster.wait_serving(follower).await;
        tokio::time::sleep(Duration::from_secs(2)).await;
        said.push(fs::read_to_string(&log).unwrap());
    }
    let traced =
        |text: &str| text.lines().any(|l| l.contains(" INFO ") && (l.contains("murmur") || l.contains("openraft")));
    assert!(traced(&said[0]), "with RUST_LOG=info: {}", said[0]);
    assert!(!said[1].lines().any(|l| l.contains(" INFO ")), "without it: {}", said[1]);
}

/// `oy remove NAME` resolves the name to the member id and generation, removes by both and names them. Repeating
/// with them is safe (that admission is gone already, which is no error); the name is no member any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_remove_names_the_member_id_and_a_repeat_by_id_is_safe() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let gone = (leader + 1) % 3;
    let st = cluster.status(gone);
    let (id, generation) =
        (st["member_id"].as_str().unwrap().to_owned(), st["generation"].as_str().unwrap().to_owned());
    cluster.kill(gone);
    let name = format!("hub-{gone}");
    let mut removed = cluster.try_command(leader, &["remove", &name, "--accept-loss"]);
    for _ in 0..40 {
        if removed.0 == Some(0) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
        removed = cluster.try_command(leader, &["remove", &name, "--accept-loss"]);
    }
    assert_eq!(
        removed.1.trim(),
        format!("ok: removed {name} (member id {id}, generation {generation})"),
        "{removed:?}"
    );
    let again = cluster.try_command(leader, &["remove", "--id", &id, "--generation", &generation]);
    assert!(again.0 == Some(0) && again.1.contains("is no member any more"), "{again:?}");
    let by_name = cluster.try_command(leader, &["remove", &name]);
    assert!(by_name.0 != Some(0) && by_name.2.contains("no member named"), "{by_name:?}");
}

/// `oy status --json` names this node's member id, whether it is leaving, and the rows it still has to hand
/// over (null: no handover under way).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn asking_a_stopped_node_ends_with_a_word_and_not_ok() {
    let cluster = MurmCluster::start(false).await;
    cluster.signal(1, "-STOP");
    let config = cluster.root.join("config-1");
    let asked: Vec<_> = [&["status", "--json"][..], &["service", "list"], &["service", "secret", "ls", "yo"]]
        .into_iter()
        .map(|args| {
            // `timeout` only ends one that hangs (124).
            let mut oy = Command::new("timeout");
            oy.args(["50", env!("CARGO_BIN_EXE_oy")]).args(args).arg("--config").arg(&config);
            oy.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::piped());
            (args, oy.spawn().unwrap())
        })
        .collect();
    let answers: Vec<_> = asked.into_iter().map(|(args, oy)| (args, oy.wait_with_output().unwrap())).collect();
    cluster.signal(1, "-CONT");
    for (args, answer) in answers {
        let said = String::from_utf8_lossy(&answer.stderr);
        assert_eq!(answer.status.code(), Some(2), "{args:?}: {said}");
        assert!(said.contains("this node does not answer") && answer.stdout.is_empty(), "{args:?}: {said}");
    }
    assert!(cluster.status(1)["id"].is_string(), "asked again once it goes on");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_names_the_member_id_and_the_handover_left() {
    let cluster = MurmCluster::start(false).await;
    let st = cluster.status(0);
    assert!(st["member_id"].as_str().is_some_and(|id| id.parse::<u64>().is_ok()), "{st}");
    assert!(st["generation"].as_str().is_some_and(|g| g.parse::<u64>().is_ok()), "{st}");
    assert!(st["members"].as_array().unwrap().iter().all(|m| m["generation"].is_string()), "{st}");
    assert_eq!(
        (st["leaving"].clone(), st["handover_pending"].clone()),
        (serde_json::json!(false), serde_json::Value::Null)
    );
    assert!(st["members"].as_array().unwrap().iter().all(|m| m["member_id"].is_string()), "{st}");
}

/// `oy status --json` says whether the mesh is safe to update (Murmur's upgrade blockers): not right after two
/// nodes joined, naming why. It reports sync from Murmur's own progress (applied, the leader's commit, how far behind,
/// when the leader was heard) and every member's `retired`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_says_whether_an_update_is_safe_and_why_not() {
    let cluster = MurmCluster::start(false).await;
    let st = cluster.status(1);
    assert_eq!(st["upgrade"]["safe"], false, "{st}");
    let blockers = st["upgrade"]["blockers"].as_array().unwrap();
    assert!(blockers.iter().any(|b| b.as_str().unwrap().contains("joined less than 5 minutes ago")), "{st}");
    assert!(st["lag"].is_u64() && st["leader_heard_ms"].is_u64(), "{st}");
    assert!(st["sync"]["done"].as_u64().unwrap() > 0, "{st}");
    assert!(st["members"].as_array().unwrap().iter().all(|m| m["retired"] == false), "{st}");
}

/// A read barrier that fails (here: a follower whose leader and other voter are frozen) answers 503, and status names
/// why it failed, Murmur's reason.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_read_barrier_is_503_and_status_names_its_reason() {
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let follower = (leader + 1) % 3;
    let others: Vec<usize> = (0..3).filter(|&i| i != follower).collect();
    for &i in &others {
        cluster.signal(i, "-STOP");
    }
    let made_up = [0xEE; 16];
    let delivery = deliver_status(&cluster.urls[follower], &made_up, &[0; 32], 1).await;
    let st = cluster.status(follower);
    for &i in &others {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(delivery, 503);
    let reason = st["read_barrier_failed"]["reason"].as_str().unwrap_or_default().to_owned();
    assert!(!reason.is_empty() && st["read_barrier_failed"]["ago_ms"].is_u64(), "{st}");
    assert!(["leader", "majority", "read point", "applying"].iter().any(|w| reason.contains(w)), "{reason}");
}

/// `oy grant`, the operator's role change (release-8): a hub that joined as a learner in a zone of its own is made a
/// voter (it waits for a seat: nobody is pushed out), then a voter is made a learner and its seat goes to it in the
/// same change: three voters at every moment (sampled throughout), one per zone, writes going on. Refused: a demotion
/// nobody can take the seat of. The same role again is done already.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn operator_grant_promotes_a_learner_and_swaps_a_voter_keeping_three_voters() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let operator = cluster.root.join("operator.key");
    let pin = {
        let out = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .args(["operator-key", "public"])
            .arg(&operator)
            .output()
            .unwrap();
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    // hub-3 joins as a learner, in a zone of its own.
    cluster.configure(3, "z4", &pin);
    let join = cluster.authorize(3, 0, &["--role", "learner"]);
    let (hub, url) = cluster.spawn(3, Launch::Join(join)).await;
    cluster.hubs.push(hub);
    cluster.urls.push(url);
    cluster.wait_serving(3).await;
    wait_for("hub-3 a learner", Duration::from_secs(20), || cluster.status(3)["role"] == "learner").await;
    // A role change must be signed in a later second than the one that set the role (the join's): Murmur orders them
    // by `issued`, in seconds.
    tokio::time::sleep(Duration::from_millis(1100)).await;

    // The operator signs (here: the operator key is never on a node) and a member applies.
    let seq = AtomicU64::new(0);
    let grant = |node: usize, role: &str, at: usize| {
        let key = cluster.status(node)["key_id"].as_str().unwrap().to_owned();
        let name = format!("hub-{node}");
        let output = Command::new(env!("CARGO_BIN_EXE_oy"))
            .env_clear()
            .args(["grant", &name, role, "--operator-key", operator.to_str().unwrap(), "--node-pub", &key])
            .args(["--mesh", &cluster.mesh, "--pin", &pin])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let file = cluster.root.join(format!("grant-{}", seq.fetch_add(1, Ordering::Relaxed)));
        fs::write(&file, &output.stdout).unwrap();
        cluster.try_command(at, &["grant", "--apply", file.to_str().unwrap()])
    };
    let voters = |at: usize| {
        let mut v: Vec<String> = cluster.status(at)["seats"]["voters"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["id"].as_str().unwrap().to_owned())
            .collect();
        v.sort();
        v
    };
    let member = |at: usize, name: &str| {
        cluster.status(at)["members"].as_array().unwrap().iter().find(|m| m["id"] == name).cloned().unwrap()
    };
    let leader = cluster.leader().await;
    let demoted = (leader + 1) % 3;

    // While hub-3 is a learner nobody can take a voter's seat: refused, nothing changed.
    let (code, _, stderr) = grant(demoted, "learner", 3);
    assert!(code != Some(0) && stderr.contains("refused") && stderr.contains("would leave 2"), "{code:?} {stderr}");
    assert_eq!(voters(leader), ["hub-0", "hub-1", "hub-2"]);

    // Promoted (applied through a member that is not the leader): the seats are full, it waits for one.
    let (code, out, stderr) = grant(3, "voter", demoted);
    assert_eq!(code, Some(0), "{out} {stderr}");
    assert!(out.starts_with("ok: hub-3 is voter"), "{out}");
    wait_for("hub-3's role voter everywhere", Duration::from_secs(10), || {
        (0..4).all(|i| member(i, "hub-3")["role"] == "voter")
    })
    .await;
    assert_eq!(voters(leader), ["hub-0", "hub-1", "hub-2"]);
    // The same again (a new signature, the same role): done already; applied on hub-3 itself, it keeps the
    // authorization to show from its next start on (Murmur's `[cluster] verify`).
    let (code, out, _) = grant(3, "voter", 3);
    assert_eq!((code, out.trim()), (Some(0), "ok: hub-3 is voter already; on that node its authorization is kept"));

    // The swap, while a sampler counts the seats as each member sees them.
    let root = cluster.root.clone();
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let sampler = {
        let stop = stop.clone();
        tokio::task::spawn_blocking(move || {
            let mut seen = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                for i in 0..4 {
                    let output = Command::new(env!("CARGO_BIN_EXE_oy"))
                        .env_clear()
                        .env("TOKIO_WORKER_THREADS", "1")
                        .args(["status", "--json", "--config"])
                        .arg(root.join(format!("config-{i}")))
                        .output()
                        .unwrap();
                    if let Ok(st) = serde_json::from_slice::<serde_json::Value>(&output.stdout) {
                        seen.push(st["seats"]["voters"].as_array().map_or(0, Vec::len));
                    }
                }
            }
            seen
        })
    };
    let demoted_name = format!("hub-{demoted}");
    let (code, out, stderr) = grant(demoted, "learner", leader);
    tokio::time::sleep(Duration::from_secs(2)).await;
    stop.store(true, Ordering::Relaxed);
    let seen = sampler.await.unwrap();
    assert_eq!(code, Some(0), "{out} {stderr}");
    assert!(out.contains(&format!("{demoted_name} is learner")), "{out}");
    assert!(!seen.is_empty() && seen.iter().all(|&n| n >= 3), "seats seen during the swap: {seen:?}");
    let mut expected: Vec<String> = (0..4).filter(|&i| i != demoted).map(|i| format!("hub-{i}")).collect();
    expected.sort();
    wait_for("the new voters everywhere", Duration::from_secs(15), || (0..4).all(|i| voters(i) == expected)).await;
    let st = cluster.status(3);
    assert_eq!(st["seats"]["survives_zone_loss"], true, "{st}");
    let leader = cluster.leader().await;
    assert_eq!(member(leader, &demoted_name)["voter"], false);

    // Writes go on through the new voter, and through the demoted hub (a learner sends them on).
    for (i, name) in [(3, "fritz"), (demoted, "greta")] {
        let phone = Phone::register_with_prekeys(&cluster.urls[i], name, [80 + i as u8; 16], 1).await;
        let leader = cluster.leader().await;
        wait_for("the account at the leader", Duration::from_secs(10), || {
            let db = cluster.db(leader, "app");
            db.query_row("SELECT count(*) FROM account WHERE id=?1", [&phone.user], |r| r.get::<_, i64>(0)).unwrap()
                == 1
        })
        .await;
    }
}

/// Until hub `i`'s copy has the device: a hub that has not replicated a device registered elsewhere a moment ago
/// answers it "later" (`503`, `Hub::authenticate`: the leader knows it), as it should; a test that fetches there next
/// waits for the device first.
async fn known_at(cluster: &MurmCluster, i: usize, phone: &Phone) {
    wait_for("the device in this hub's copy", Duration::from_secs(10), || !fetches_at(cluster, i, phone).is_empty())
        .await;
}

/// Where a device fetches, as the mesh has it (`account_device.inbox_node`, at hub `i`).
fn fetches_at(cluster: &MurmCluster, i: usize, phone: &Phone) -> String {
    cluster
        .db(i, "app")
        .query_row(
            "SELECT coalesce(inbox_node, home_node) FROM account_device WHERE lower(hex(id))=?1",
            [hex(&phone.device)],
            |r| r.get(0),
        )
        .unwrap_or_default()
}

/// `split=1` answers whole (`200`, no `split=2` needed) once the others' last ask found nothing anywhere; a Yo kept
/// only elsewhere since comes with the next fetch, and the answer is `206` again until an ask is clean again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn split_one_is_whole_when_the_others_were_clean() {
    let cluster = MurmCluster::start_fetch_fast().await;
    let (signup, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(signup, "ines", [84; 16], 1).await;
    known_at(&cluster, 1, &phone).await;
    assert!(phone.inbox(here, 0).await.items.is_empty());
    wait_for("the device fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-1")
        .await;
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let split = async |part: u8| {
        let path = format!("{}&split={part}", api::inbox_path(0));
        let resp = phone.signed(here, reqwest::Method::GET, &path, vec![]).await;
        let status = resp.status().as_u16();
        let inbox: api::Inbox = oyip::decode(&resp.bytes().await.unwrap()).unwrap();
        (status, inbox.items.iter().map(|i| (i.id, i.envelope.as_slice()[1])).collect::<Vec<_>>())
    };
    split(1).await;
    let mut answer = split(1).await;
    let started = std::time::Instant::now();
    while answer.0 != 200 {
        assert!(started.elapsed() < Duration::from_secs(5), "clean: whole at once");
        tokio::time::sleep(Duration::from_millis(100)).await;
        answer = split(1).await;
    }
    assert!(answer.1.is_empty());
    // Taken at hub-2, which keeps it to itself (a second copy follows where redundancy puts it, maybe hub-1): the next
    // fetches have it, once, either way.
    Phone::deliver_to(far, &phone, 0x84).await;
    let mut got = vec![];
    let started = std::time::Instant::now();
    while got.is_empty() {
        assert!(started.elapsed() < Duration::from_secs(5), "the next fetches have it");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (status, part) = split(1).await;
        got = part;
        if status == 206 {
            got.extend(split(2).await.1);
        }
    }
    assert_eq!(got.iter().map(|(_, m)| *m).collect::<Vec<_>>(), [0x84]);
    phone.ack(here, got.iter().map(|(id, _)| *id).collect()).await;
}

/// What the others answered is kept until it is handed out, also for a device that just moved here. A phone moves to
/// hub-1, which holds one Yo for it; another is held at hub-0 and hub-2 only. A long poll answers with what hub-1
/// holds and asks the others meanwhile; the next one has theirs too, though the phone acknowledged nothing and still
/// counts as just moved. Before, each fetch in the 30 s after a move dropped the answer to the one before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_held_elsewhere_comes_with_the_next_fetch_right_after_a_move() {
    let cluster = MurmCluster::start(false).await;
    let (before, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(before, "mover", [90; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    let device = hex(&phone.device);
    let copies = |i: usize| cluster.db(i, "stray").query_row(WAITING, [&device], |r| r.get::<_, i64>(0)).unwrap();
    Phone::deliver_to(here, &phone, 0x91).await;
    Phone::deliver_to(far, &phone, 0x92).await;
    wait_for("each Yo where it was taken and at hub-0", Duration::from_secs(10), || {
        (copies(0), copies(1), copies(2)) == (2, 1, 1)
    })
    .await;
    assert_eq!(markers(&phone.inbox(here, 10).await), [0x91], "what hub-1 holds, at once");
    // The others have answered by then.
    tokio::time::sleep(Duration::from_millis(700)).await;
    let got = phone.inbox(here, 10).await;
    assert_eq!(markers(&got), [0x91, 0x92], "the next fetch has what the others hold");
    // Acknowledged here: gone everywhere, and not handed out again from an answer of the others.
    phone.ack(here, got.items.iter().map(|i| i.id).collect()).await;
    assert_eq!(cluster.stray_rows(WAITING, &device), 0);
    for wait in [0, 1] {
        assert!(markers(&phone.inbox(here, wait).await).is_empty(), "once");
    }
}

/// The same phone acknowledging, as the apps do, and asking again while the others have not answered yet: the ask
/// under way is this fetch's too and wakes it. Before, its answer was dropped and none followed: the long poll waited
/// its whole time beside a Yo the others held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_poll_right_after_a_move_is_woken_by_the_ask_under_way() {
    let cluster = MurmCluster::start(false).await;
    let (before, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(before, "movertwo", [91; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    Phone::deliver_to(here, &phone, 0x93).await;
    Phone::deliver_to(far, &phone, 0x94).await;
    // hub-2 slow to answer: the ask of the first poll is still under way at the second.
    cluster.signal(2, "-STOP");
    let first = phone.inbox(here, 15).await;
    assert_eq!(first.items.iter().map(|i| i.envelope.as_slice()[1]).collect::<Vec<_>>(), [0x93]);
    phone.ack(here, first.items.iter().map(|i| i.id).collect()).await;
    let started = std::time::Instant::now();
    let (second, ()) = tokio::join!(phone.inbox(here, 15), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        cluster.signal(2, "-CONT");
    });
    assert_eq!(second.items.iter().map(|i| i.envelope.as_slice()[1]).collect::<Vec<_>>(), [0x94]);
    assert!(started.elapsed() < Duration::from_secs(6), "woken, not at its end: {:?}", started.elapsed());
    phone.ack(here, second.items.iter().map(|i| i.id).collect()).await;
    assert!(phone.inbox(here, 0).await.items.is_empty(), "once");
}

/// A phone that left hub-1 and comes back there gets nothing from an answer of the others hub-1 kept from before:
/// what it acknowledged elsewhere meanwhile is not handed out again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_kept_from_before_a_move_away_is_not_handed_out_after_it() {
    let cluster = MurmCluster::start(false).await;
    let (before, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(before, "returner", [92; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    Phone::deliver_to(far, &phone, 0x96).await;
    Phone::deliver_to(here, &phone, 0x95).await;
    assert_eq!(phone.inbox(here, 10).await.items.len(), 1, "what hub-1 holds");
    wait_for("it fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 1, &phone) == "hub-1").await;
    // Kept at hub-1 from the ask of this poll: what the others hold.
    assert!(!phone.inbox(here, 10).await.items.is_empty());
    tokio::time::sleep(Duration::from_millis(300)).await;
    let all = phone.inbox(before, 0).await;
    assert_eq!(all.items.len(), 2, "both, at hub-0");
    phone.ack(before, all.items.iter().map(|i| i.id).collect()).await;
    wait_for("it fetches at hub-0", Duration::from_secs(10), || fetches_at(&cluster, 1, &phone) == "hub-0").await;
    for wait in [1, 0] {
        assert!(phone.inbox(here, wait).await.items.is_empty(), "acknowledged at hub-0: not again");
    }
}

/// The bytes 1 of the envelopes of an inbox, in order: which Yos these are (`Phone::deliver_to`).
fn markers(inbox: &api::Inbox) -> Vec<u8> {
    inbox.items.iter().map(|i| i.envelope.as_slice()[1]).collect()
}

/// A phone back at hub-1 within 5 minutes: its note is not written again, so for the mesh it fetches at hub-2 all the
/// while. What the others hold comes with the next fetch all the same, poll after poll, each once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_held_elsewhere_comes_though_the_mesh_says_the_phone_is_at_another_node() {
    let cluster = MurmCluster::start(false).await;
    let (before, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(before, "flapper", [93; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    // A long poll, as the apps': no fetch that waits for the others.
    phone.inbox(here, 1).await;
    wait_for("it fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 2, &phone) == "hub-1").await;
    phone.inbox(far, 0).await;
    wait_for("it fetches at hub-2", Duration::from_secs(10), || fetches_at(&cluster, 1, &phone) == "hub-2").await;
    Phone::deliver_to(here, &phone, 0x97).await;
    Phone::deliver_to(before, &phone, 0x98).await;
    assert_eq!(markers(&phone.inbox(here, 10).await), [0x97], "what hub-1 holds, at once");
    for _ in 0..3 {
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert_eq!(markers(&phone.inbox(here, 10).await), [0x97, 0x98], "and what the others do");
    }
    let got = phone.inbox(here, 0).await;
    phone.ack(here, got.items.iter().map(|i| i.id).collect()).await;
    assert!(phone.inbox(here, 1).await.items.is_empty(), "once");
    Phone::deliver_to(before, &phone, 0x99).await;
    let started = std::time::Instant::now();
    assert_eq!(markers(&phone.inbox(here, 15).await), [0x99]);
    assert!(started.elapsed() < Duration::from_secs(5), "woken by the ask: {:?}", started.elapsed());
    assert_eq!(fetches_at(&cluster, 1, &phone), "hub-2", "never noted again");
}

/// The same with the leader out of reach: the note waits, and hub-1 asks two of which one never answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_held_elsewhere_comes_though_the_leader_does_not_take_the_note() {
    let cluster = MurmCluster::start(false).await;
    let (here, home) = (&cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(home, "leaderless", [94; 16], 1).await;
    for i in 0..2 {
        known_at(&cluster, i, &phone).await;
    }
    Phone::deliver_to(here, &phone, 0x9a).await;
    Phone::deliver_to(home, &phone, 0x9b).await;
    cluster.signal(0, "-STOP");
    let started = std::time::Instant::now();
    let mut got = vec![];
    while !got.contains(&0x9b) && started.elapsed() < Duration::from_secs(12) {
        got = markers(&phone.inbox(here, 10).await);
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    let took = started.elapsed();
    cluster.signal(0, "-CONT");
    eprintln!("after {took:?}");
    assert_eq!(got, [0x9a, 0x9b], "after {took:?}");
}

/// One long poll at hub-1, then away: fetched and acknowledged at hub-0, and back at hub-1 within seconds, its fetch
/// node moved there and back. What hub-1 still has of the others' answer, kept or (hub-2 slow) still on its way, comes
/// with none of its fetches: the first one cut off or not, then two at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn away_and_back_brings_back_nothing_acknowledged() {
    let cluster = MurmCluster::start(false).await;
    let (before, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    for (n, (slow, cut_off)) in [(false, false), (true, false), (false, true), (true, true)].into_iter().enumerate() {
        let what = format!("slow {slow}, cut off {cut_off}");
        let id = u8::try_from(n).unwrap();
        let phone = Phone::register_with_prekeys(before, &format!("roundtrip{n}"), [0xa0 + id; 16], 1).await;
        for i in 1..3 {
            known_at(&cluster, i, &phone).await;
        }
        let device = hex(&phone.device);
        let copies = |i: usize| cluster.db(i, "stray").query_row(WAITING, [&device], |r| r.get::<_, i64>(0)).unwrap();
        Phone::deliver_to(far, &phone, 0x9c).await;
        Phone::deliver_to(here, &phone, 0x9d).await;
        wait_for("both at hub-0", Duration::from_secs(10), || copies(0) == 2).await;
        if slow {
            cluster.signal(2, "-STOP");
        }
        assert_eq!(markers(&phone.inbox(here, 10).await), [0x9d], "{what}: the only fetch at hub-1");
        wait_for("it fetches at hub-1", Duration::from_secs(3), || fetches_at(&cluster, 1, &phone) == "hub-1").await;
        let got = phone.inbox(before, 10).await;
        assert_eq!(markers(&got).len(), 2, "{what}: both at hub-0");
        let ids = got.items.iter().map(|i| i.id).collect();
        let resumed = async {
            tokio::time::sleep(Duration::from_millis(500)).await;
            cluster.signal(2, "-CONT");
        };
        let back = async {
            wait_for("it fetches at hub-0", Duration::from_secs(3), || fetches_at(&cluster, 1, &phone) == "hub-0")
                .await;
            assert_eq!(ack_status(&phone, before, ids).await, 204, "{what}");
            let first =
                tokio::time::timeout(Duration::from_millis(if cut_off { 3 } else { 9000 }), phone.inbox(here, 1));
            if let Ok(first) = first.await {
                assert!(first.items.is_empty(), "{what}: acknowledged at hub-0, back with the first fetch");
            }
            for wait in [1, 0] {
                let (a, b) = tokio::join!(phone.inbox(here, wait), phone.inbox(here, wait));
                assert!(a.items.is_empty() && b.items.is_empty(), "{what}: acknowledged at hub-0, back later");
            }
        };
        tokio::join!(resumed, back);
    }
}

/// The living copies of `phone`'s envelopes at hub `i`.
fn copies_at(cluster: &MurmCluster, i: usize, phone: &Phone) -> i64 {
    cluster.db(i, "stray").query_row(WAITING, [&hex(&phone.device)], |r| r.get(0)).unwrap()
}

/// A phone whose Yos (0 to 7, taken at `taken`) lie there and at hub-1, where it fetched; then hub-1 goes, and the phone
/// takes and acknowledges them at hub-2. Hub-1 is back with its copies, which it knows no delete of. The ids.
async fn acknowledged_while_hub_1_was_down(cluster: &mut MurmCluster, phone: &Phone, taken: usize) -> Vec<u64> {
    for i in 0..3 {
        known_at(cluster, i, phone).await;
    }
    phone.inbox(&cluster.urls[1], 0).await;
    for i in [0, 2] {
        wait_for("it fetches at hub-1", Duration::from_secs(5), || fetches_at(cluster, i, phone) == "hub-1").await;
    }
    for marker in 0..8 {
        Phone::deliver_to(&cluster.urls[taken], phone, marker).await;
    }
    wait_for("at both", Duration::from_secs(10), || {
        copies_at(cluster, taken, phone) == 8 && copies_at(cluster, 1, phone) == 8
    })
    .await;
    cluster.kill(1);
    let (mut had, until) = (std::collections::BTreeSet::new(), std::time::Instant::now() + Duration::from_secs(40));
    while had.len() < 8 {
        assert!(std::time::Instant::now() < until, "all of them at hub-2, acknowledged: {had:?}");
        let ids: Vec<u64> = phone.inbox(&cluster.urls[2], 1).await.items.iter().map(|i| i.id).collect();
        if !ids.is_empty() && ack_status(phone, &cluster.urls[2], ids.clone()).await == 204 {
            had.extend(ids);
        }
    }
    assert_eq!(copies_at(cluster, taken, phone), 0);
    owe_no_delete(cluster).await;
    cluster.restart(1).await;
    assert_eq!(copies_at(cluster, 1, phone), 8);
    had.into_iter().collect()
}

/// Murmur brings the deletes to a member that is back, at once or minutes later (chaos, 24 Dec 2026): here not at all.
async fn owe_no_delete(cluster: &MurmCluster) {
    for i in [0, 2] {
        let db = rusqlite::Connection::open(cluster.root.join(format!("hub-{i}/stray.db"))).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        // Those there, and any noted from now on.
        db.execute_batch(
            "CREATE TRIGGER owes_no_delete AFTER INSERT ON spread
             WHEN (SELECT deleted FROM records WHERE slot=NEW.slot) IS NOT NULL
             BEGIN DELETE FROM spread WHERE slot=NEW.slot; END;
             DELETE FROM spread WHERE slot IN (SELECT slot FROM records WHERE deleted IS NOT NULL);",
        )
        .unwrap();
    }
    // One on its way already gives up on a member that is down.
    tokio::time::sleep(Duration::from_secs(4)).await;
}

/// A node back from being down has copies of what was acknowledged meanwhile. A node that knows they are deleted hands
/// none of them out, though it asks the one that is back, and has them deleted there. What nobody acknowledged comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_that_was_down_brings_back_nothing_acknowledged() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "wasdown", [0xb1; 16], 1).await;
    // Taken at hub-2, which so keeps the deletes itself.
    let had = acknowledged_while_hub_1_was_down(&mut cluster, &phone, 2).await;
    Phone::deliver_to(&cluster.urls[1], &phone, 0x77).await;
    let (mut new, until) = (Vec::new(), std::time::Instant::now() + Duration::from_secs(20));
    while std::time::Instant::now() < until && (new.is_empty() || copies_at(&cluster, 1, &phone) > 1) {
        for item in phone.inbox(&cluster.urls[2], 1).await.items {
            assert!(!had.contains(&item.id), "acknowledged, handed out again");
            new.push(item.envelope.as_slice()[1]);
        }
    }
    assert!(!new.is_empty() && new.iter().all(|m| *m == 0x77), "the one not acknowledged: {new:?}");
    assert_eq!(copies_at(&cluster, 1, &phone), 1, "the others are deleted at hub-1 too");
}

/// The same with the phone at a node that knows of no delete: a copy may come once more, and its acknowledgement deletes
/// it where it lies, though another node has it as deleted already. Only the phone's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acknowledged_again_deletes_the_copy_of_a_node_that_was_down() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "ackagain", [0xb2; 16], 1).await;
    let other = Phone::register_with_prekeys(&cluster.urls[0], "ackother", [0xb3; 16], 2).await;
    let had = acknowledged_while_hub_1_was_down(&mut cluster, &phone, 0).await;
    known_at(&cluster, 1, &other).await;
    Phone::deliver_to(&cluster.urls[1], &other, 0x78).await;
    let theirs = phone_ids(&other, &cluster.urls[1]).await;
    assert_eq!(theirs.len(), 1);
    // As a phone does that got them once more.
    let ids = had.iter().chain(&theirs).copied().collect();
    assert_eq!(ack_status(&phone, &cluster.urls[2], ids).await, 204);
    assert_eq!(copies_at(&cluster, 1, &phone), 0, "deleted at hub-1 with this acknowledgement");
    assert_eq!(phone_ids(&other, &cluster.urls[1]).await, theirs, "another phone's stays");
}

async fn phone_ids(phone: &Phone, url: &str) -> Vec<u64> {
    phone.inbox(url, 0).await.items.iter().map(|i| i.id).collect()
}

/// Messages follow the reader: a Yo is kept where it was taken and where its device last fetched; a fetch answers
/// with what its node holds at once and gathers the rest from the others in the background. A Yo held only by a far
/// node (hub-2 keeps what it takes) comes with the next fetch, once, acknowledged there and gone everywhere; one held
/// here and there comes once; a node that does not answer holds nothing up, and its Yo comes once it is back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_on_a_far_node_comes_with_the_next_fetch_once_and_a_node_down_holds_nothing_up() {
    let cluster = MurmCluster::start_fetch_fast().await;
    let (signup, here, far) = (&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]);
    let phone = Phone::register_with_prekeys(signup, "faye", [80; 16], 1).await;
    known_at(&cluster, 1, &phone).await;
    let device = hex(&phone.device);
    assert!(phone.inbox(here, 0).await.items.is_empty());
    wait_for("the device fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-1")
        .await;
    // Just moved there (a second here): its fetches wait for the others; then they answer with what is here at once.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let copies = |i: usize| cluster.db(i, "stray").query_row(WAITING, [&device], |r| r.get::<_, i64>(0)).unwrap();

    // Taken at hub-0: kept there and at hub-1, where the device fetches; fetched there at once, once.
    Phone::deliver_to(signup, &phone, 0x80).await;
    wait_for("its copy at hub-1", Duration::from_secs(10), || copies(1) == 1).await;
    assert_eq!(copies(2), 0, "two copies: where it was taken and where the device fetches");
    for _ in 0..2 {
        let got = phone.inbox(here, 0).await.items;
        assert_eq!(got.len(), 1, "here and in the others' answer: once");
    }
    let got = phone.inbox(here, 0).await.items;
    phone.ack(here, got.iter().map(|i| i.id).collect()).await;
    wait_for("acknowledged, gone everywhere", Duration::from_secs(10), || cluster.stray_rows(WAITING, &device) == 0)
        .await;

    // Taken at hub-2, which keeps it to itself; the mesh's redundancy (2 copies in 2 zones) adds a second copy in the
    // background where the row's id puts it, hub-0 or hub-1: both settled first, then the next fetches at hub-1 have
    // it (the one before asked the others, or it is here), once, either way.
    Phone::deliver_to(far, &phone, 0x81).await;
    assert_eq!(copies(2), 1, "its first copy where it was taken, before the 202");
    wait_for("its second copy", Duration::from_secs(10), || cluster.stray_rows(WAITING, &device) == 2).await;
    let started = std::time::Instant::now();
    let mut got = phone.inbox(here, 0).await.items;
    while got.is_empty() {
        assert!(started.elapsed() < Duration::from_secs(5), "the next fetches have it");
        tokio::time::sleep(Duration::from_millis(100)).await;
        got = phone.inbox(here, 0).await.items;
    }
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].envelope.as_slice()[1], 0x81);
    // Not acknowledged yet: it may come again (from the next answer of the others), never twice in one.
    let again = phone.inbox(here, 0).await.items;
    assert!(again.len() <= 1 && again.iter().all(|i| i.id == got[0].id), "not twice");
    phone.ack(here, got.iter().map(|i| i.id).collect()).await;
    wait_for("acknowledged at hub-1, gone everywhere", Duration::from_secs(10), || {
        cluster.stray_rows(WAITING, &device) == 0
    })
    .await;
    assert!(phone.inbox(here, 0).await.items.is_empty(), "not again");

    // A long poll at hub-1 with nothing here: what the others hold wakes it.
    Phone::deliver_to(far, &phone, 0x82).await;
    let started = std::time::Instant::now();
    let got = phone.inbox(here, 10).await.items;
    assert_eq!(got.len(), 1, "the long poll has it");
    assert!(started.elapsed() < Duration::from_secs(5), "at once, not at its end: {:?}", started.elapsed());
    phone.ack(here, got.iter().map(|i| i.id).collect()).await;
    wait_for("the long poll's Yo gone everywhere", Duration::from_secs(10), || {
        cluster.stray_rows(WAITING, &device) == 0
    })
    .await;

    // hub-2 stopped: a fetch at hub-1 answers at once with what is here; hub-2's Yo comes once it is back.
    Phone::deliver_to(far, &phone, 0x83).await;
    cluster.signal(2, "-STOP");
    let started = std::time::Instant::now();
    // (hub-2 may have answered an ask just before it stopped: then its Yo is here already; nothing else is.)
    for _ in 0..2 {
        let got: Vec<u8> = phone.inbox(here, 0).await.items.iter().map(|i| i.envelope.as_slice()[1]).collect();
        assert!(got.is_empty() || got == [0x83], "{got:?}");
    }
    assert!(started.elapsed() < Duration::from_secs(2), "never held up by a node down: {:?}", started.elapsed());
    cluster.signal(2, "-CONT");
    let started = std::time::Instant::now();
    let mut got = vec![];
    while got.is_empty() {
        assert!(started.elapsed() < Duration::from_secs(10), "back: the next fetches have it");
        tokio::time::sleep(Duration::from_millis(200)).await;
        got = phone.inbox(here, 0).await.items;
    }
    assert_eq!(got[0].envelope.as_slice()[1], 0x83);
}

/// The device's fetch node follows it: new Yos land where it fetches now. One that alternates writes at most once per
/// node in `INBOX_NOTE_EVERY`: back at hub-1 within it, the mesh still has hub-2.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_fetch_node_follows_the_device_and_a_flapping_one_writes_little() {
    let cluster = MurmCluster::start(false).await;
    let urls = &cluster.urls;
    let phone = Phone::register_with_prekeys(&urls[0], "gus", [81; 16], 1).await;
    let device = hex(&phone.device);
    assert_eq!(fetches_at(&cluster, 0, &phone), "hub-0", "at first where it signed up");
    known_at(&cluster, 1, &phone).await;
    known_at(&cluster, 2, &phone).await;
    phone.inbox(&urls[1], 0).await;
    wait_for("hub-1", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-1").await;
    phone.inbox(&urls[2], 0).await;
    wait_for("then hub-2", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-2").await;
    Phone::deliver_to(&urls[0], &phone, 0x90).await;
    let copies = |i: usize| cluster.db(i, "stray").query_row(WAITING, [&device], |r| r.get::<_, i64>(0)).unwrap();
    wait_for("a copy where it fetches now", Duration::from_secs(10), || copies(2) == 1).await;
    assert_eq!((copies(0), copies(1)), (1, 0), "where it was taken, not where it fetched before");
    // Back at hub-1 within 5 minutes of hub-1's note: not written again.
    phone.inbox(&urls[1], 0).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(fetches_at(&cluster, 0, &phone), "hub-2", "a flapping device: one write per node in 5 minutes");
}

/// A phone whose requests go to one node and another gets its Yos while it waits, though the mesh has the other one as
/// its fetch node (`INBOX_NOTE_EVERY`: hub-1 does not write again): the waiting node asks the others again. Before, it
/// asked once at the start, and a Yo sent later came only with the next fetch, up to 25 s after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_poll_back_at_a_node_gets_the_yos_that_still_go_to_the_other() {
    let cluster = MurmCluster::start(false).await;
    let urls = &cluster.urls;
    let phone = Phone::register_with_prekeys(&urls[0], "swinger", [93; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    for i in [1, 2] {
        phone.inbox(&urls[i], 0).await;
        let there = format!("hub-{i}");
        wait_for("it fetches there", Duration::from_secs(10), || {
            (0..3).all(|n| fetches_at(&cluster, n, &phone) == there)
        })
        .await;
    }
    // Back at hub-1, twice: the Yo sent while it waits is kept at hub-0, which took it, and hub-2.
    for marker in [0x97, 0x98] {
        let sent = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            Phone::deliver_to(&urls[0], &phone, marker).await;
            std::time::Instant::now()
        };
        let waits = async { (phone.inbox(&urls[1], 20).await, std::time::Instant::now()) };
        let ((got, answered), sent) = tokio::join!(waits, sent);
        assert_eq!(fetches_at(&cluster, 0, &phone), "hub-2", "not written again");
        assert_eq!(markers(&got), [marker], "in the answer of the fetch that waited");
        let took = answered.saturating_duration_since(sent);
        assert!(took < Duration::from_secs(5), "woken, not at its end: {took:?}");
        phone.ack(&urls[1], got.items.iter().map(|i| i.id).collect()).await;
        assert!(phone.inbox(&urls[1], 1).await.items.is_empty(), "once");
    }
}

/// The same when the phone's fetch node changes only while it waits: a short fetch of its goes to another node. What was
/// asked before the hub saw it come back is not handed out (`Arrivals`), so the poll woken may be answered with nothing,
/// once: the next one, which a client sends at once, has the Yo.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_long_poll_gets_the_yos_that_go_elsewhere_since_it_waits() {
    let cluster = MurmCluster::start(false).await;
    let urls = &cluster.urls;
    let phone = Phone::register_with_prekeys(&urls[0], "splitter", [94; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    phone.inbox(&urls[1], 0).await;
    wait_for("it fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-1").await;
    let sent = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        phone.inbox(&urls[2], 0).await;
        wait_for("then at hub-2", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-2").await;
        Phone::deliver_to(&urls[0], &phone, 0x99).await;
        std::time::Instant::now()
    };
    let waits = async {
        let mut got = phone.inbox(&urls[1], 20).await;
        if got.items.is_empty() {
            got = phone.inbox(&urls[1], 20).await;
        }
        (got, std::time::Instant::now())
    };
    let ((got, answered), sent) = tokio::join!(waits, sent);
    assert_eq!(markers(&got), [0x99], "in the answer of the fetch that waited, or the next");
    let took = answered.saturating_duration_since(sent);
    assert!(took < Duration::from_secs(5), "woken, not at its end: {took:?}");
}

/// Many phones wait at a node their Yos do not go to, and the third node is slow, then dead: each gets its Yo well
/// before its poll ends, and the waiting node asks each other one at most once a round for all of them together, the one
/// that does not answer hardly at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn waiting_phones_are_asked_for_together_and_a_slow_or_dead_node_is_left_alone() {
    const PHONES: u8 = 24;
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    // The leader takes the Yos: neither it nor the waiting node is the one that fails.
    let taking = cluster.leader().await;
    let (waiting, failing) = ((taking + 1) % 3, (taking + 2) % 3);
    let log = cluster.root.join("asked");
    cluster.kill(waiting);
    cluster.restart_with(waiting, &[("YO_TEST_ASK_LOG", log.to_str().unwrap())]).await;
    let urls = cluster.urls.clone();
    let mut phones = Vec::new();
    for n in 0..PHONES {
        let phone = Phone::register_with_prekeys(&urls[taking], &format!("crowd{n}"), [100 + n; 16], 1).await;
        known_at(&cluster, waiting, &phone).await;
        phones.push(phone);
    }
    // To the waiting node, back to the taking one: that is where their Yos go, and the waiting node does not write again.
    for at in [waiting, taking] {
        for phone in &phones {
            phone.inbox(&urls[at], 0).await;
        }
        let there = format!("hub-{at}");
        wait_for("they fetch there", Duration::from_secs(20), || {
            phones.iter().all(|p| [waiting, taking].iter().all(|n| fetches_at(&cluster, *n, p) == there))
        })
        .await;
    }
    let asked = |node: usize| {
        let lines = std::fs::read_to_string(&log).unwrap_or_default();
        lines.lines().filter(|l| l.starts_with(&format!("hub-{node} "))).count()
    };
    for (round, how) in ["slow", "dead"].into_iter().enumerate() {
        match how {
            "slow" => cluster.signal(failing, "-STOP"),
            _ => cluster.kill(failing),
        }
        let (before, began) = ([asked(taking), asked(failing)], std::time::Instant::now());
        let marker = 0xa0 + round as u8;
        let polls = futures_util::future::join_all(phones.iter().map(|phone| {
            let url = &urls[waiting];
            async move {
                let mut got = phone.inbox(url, 25).await;
                if got.items.is_empty() {
                    got = phone.inbox(url, 25).await;
                }
                assert_eq!(markers(&got), [marker], "{how}: the Yo, once");
                let took = began.elapsed();
                phone.ack(url, got.items.iter().map(|i| i.id).collect()).await;
                took
            }
        }));
        let sends = async {
            // Past the ask each poll began itself (5 s at most) and a round after it (0.6 s, and what its answers take).
            tokio::time::sleep(Duration::from_secs(8)).await;
            for phone in &phones {
                Phone::deliver_to(&urls[taking], phone, marker).await;
            }
        };
        let (took, ()) = tokio::join!(polls, sends);
        let longest = took.into_iter().max().unwrap();
        assert!(longest < Duration::from_secs(16), "{how}: woken, not at the poll's end: {longest:?}");
        let secs = began.elapsed().as_secs_f64();
        let now = [asked(taking) - before[0], asked(failing) - before[1]];
        // A round takes 0.4 s at least, and the one under way at the start counts too.
        assert!(now[0] >= 1 && now[0] as f64 <= secs / 0.4 + 2.0, "{how}: {now:?} questions in {secs:.0} s");
        assert!(now[1] as f64 <= secs / 15.0 + 2.0, "{how}: the node that does not answer: {now:?} in {secs:.0} s");
    }
    // Nobody waits: nobody is asked.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let before = asked(taking) + asked(failing);
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(asked(taking) + asked(failing), before, "no question without a device that waits");
}

/// A rolling update: while a member of a release before is in the mesh (its fetches ask the device's home only), a
/// Yo keeps a copy at the device's home too (`node_feature`); with every member new, two copies (see
/// `a_device_fetches_where_it_is_and_its_yos_come_there`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_keeps_its_home_copy_while_a_node_of_a_release_before_is_in_the_mesh() {
    let cluster = MurmCluster::start_inner(false, false, false, None, false, false, true, None, None).await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "hal", [82; 16], 1).await;
    let device = hex(&phone.device);
    wait_for("the account on hub-1", Duration::from_secs(10), || fetches_at(&cluster, 1, &phone) == "hub-0").await;
    phone.inbox(&cluster.urls[1], 0).await;
    wait_for("it fetches at hub-1", Duration::from_secs(10), || fetches_at(&cluster, 0, &phone) == "hub-1").await;
    let copies = |i: usize| cluster.db(i, "stray").query_row(WAITING, [&device], |r| r.get::<_, i64>(0)).unwrap();
    Phone::deliver_to(&cluster.urls[2], &phone, 0xa0).await;
    wait_for("taken at hub-2, at hub-1 where it fetches, and at its home hub-0", Duration::from_secs(10), || {
        (copies(0), copies(1), copies(2)) == (1, 1, 1)
    })
    .await;
}

/// New accounts per address count mesh-wide (`account_ip_day`): with 30 a day, 30 at two hubs leave none at a third,
/// whose own count in memory is still 0.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn new_accounts_per_address_count_across_the_mesh() {
    let cluster = MurmCluster::start_limited(false, false, false, None, false, Some(30)).await;
    let register = async |i: usize, n: u8| {
        let (account, auth) = (KeyPair::generate(&mut rand::rng()), KeyPair::generate(&mut rand::rng()));
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let body = build_register_body(&account, &auth, [90 + n; 16], device_key, &format!("limit{n}"), prekeys());
        let url = format!("{}{}", cluster.urls[i], api::REGISTER);
        reqwest::Client::new().post(url).body(body).inside().await.unwrap().status().as_u16()
    };
    for n in 1..=30 {
        assert_eq!(register(usize::from(n % 2), n).await, 200, "account {n}");
    }
    wait_for("all counted on hub-2", Duration::from_secs(10), || {
        cluster
            .db(2, "app")
            .query_row("SELECT coalesce(sum(n), 0) FROM account_ip_day", [], |r| r.get::<_, i64>(0))
            .unwrap()
            == 30
    })
    .await;
    assert_eq!(register(2, 31).await, 429, "the address's 31st account today, at a hub it never used");
}

/// Every hub stopped at once (SIGTERM on each, as `systemctl stop` on every node): the other voters no longer answer
/// the leader, its handoff finds none to take over, and the requests under way at it wait for a majority that does
/// not answer. Here the followers are frozen (they answer nothing, as stopping ones) under Yos through the leader,
/// which is then stopped: it ends soon after `CUT_OFF_ON_STOP` (1.2 s), not when those requests' own bounds (a read
/// point's 5 s) or the stop's grace (10 s) run out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_leader_whose_voters_stop_too_ends_its_stop_within_seconds() {
    let mut cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let url = cluster.urls[leader].clone();
    let phone = Arc::new(Phone::register_with_prekeys(&url, "stopall", [0x51; 16], 1).await);
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let client = reqwest::Client::builder().timeout(Duration::from_secs(30)).build().unwrap();
    let mut load = vec![];
    for _ in 0..8 {
        let (phone, stop, client, url) = (phone.clone(), stop.clone(), client.clone(), url.clone());
        load.push(tokio::spawn(async move {
            while !stop.load(Ordering::Relaxed) {
                let mut body = vec![oyip::seal::envelope::SEALED; 1024];
                body[1] = 0x57;
                let sent = client
                    .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&phone.user)))
                    .header(api::HEADER_DEVICES, oyip::b64(&phone.hash))
                    .header(api::HEADER_COPIES, "1")
                    .body(inside::copies(1, body))
                    .inside()
                    .await;
                if sent.is_err() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            }
        }));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let followers: Vec<usize> = (0..3).filter(|&i| i != leader).collect();
    for &i in &followers {
        cluster.signal(i, "-STOP");
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let began = std::time::Instant::now();
    cluster.signal(leader, "-TERM");
    let mut ended = None;
    while ended.is_none() && began.elapsed() < Duration::from_secs(20) {
        if cluster.hubs[leader].try_wait().unwrap().is_some() {
            ended = Some(began.elapsed());
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    stop.store(true, Ordering::Relaxed);
    for task in load {
        task.abort();
    }
    for &i in &followers {
        cluster.signal(i, "-CONT");
    }
    assert!(ended.is_some_and(|e| e < Duration::from_secs(3)), "the leader's stop ended in {ended:?}");
}

impl Phone {
    /// A ticket for this phone's upload of `payload` as `blob_id` (spec 4.1), asked inside OHTTP at `url`.
    async fn upload_ticket(&self, url: &str, blob_id: [u8; 16], payload: &[u8]) -> String {
        let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&blob_id));
        let body_hash: [u8; 32] = Sha256::digest(payload).into();
        let mut ask = reqwest::Client::new()
            .put(format!("{url}{path}"))
            .header(api::HEADER_BODY_HASH, oyip::b64(&body_hash))
            .header(api::HEADER_TICKET, "1")
            .header(api::HEADER_BLOB_LENGTH, payload.len());
        for (name, value) in self.headers_for_hash("PUT", &path, &body_hash) {
            ask = ask.header(name, value);
        }
        let answer = ask.inside().await.unwrap();
        assert_eq!(answer.status(), 200, "a ticket");
        answer.text().await.unwrap()
    }
}

/// The transfer of a ticket's upload, direct, to `url`: its status.
async fn transfer_upload(url: &str, ticket: &str, payload: &[u8]) -> u16 {
    reqwest::Client::new()
        .put(format!("{url}{}", api::ticket_path(ticket)))
        .header(reqwest::header::CONTENT_LENGTH, payload.len().to_string())
        .body(payload.to_vec())
        .send()
        .await
        .expect("an answer, never a closed connection")
        .status()
        .as_u16()
}

/// A ticket asked at one hub is taken at the others (spec 4.1): the TLS proxy sends a transfer to any hub of the
/// mesh, and a ticket only the issuing hub knew failed at the others (two of three first tries with three
/// connectors). The blob then follows the mesh's own path. A ticket works once on each hub; a changed one is no
/// ticket, answered after its body.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ticket_asked_at_one_hub_is_taken_at_every_hub() {
    let cluster = MurmCluster::start(false).await;
    let [url_a, url_b, url_c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let alice = Phone::register_with_prekeys(url_a, "alice", [1; 16], 1).await;
    let client = reqwest::Client::new();
    for (n, url) in [(1u8, url_b), (2, url_c)] {
        let (blob_id, payload) = ([n; 16], vec![n; 300_000]);
        let ticket = alice.upload_ticket(url_a, blob_id, &payload).await;
        assert_eq!(transfer_upload(url, &ticket, &payload).await, 201, "asked at A, taken at {url}");
        assert_eq!(transfer_upload(url, &ticket, &payload).await, 404, "once on a hub");
        let fetched = client.get(format!("{url_a}{}", api::blob_path(&blob_id))).inside().await.unwrap();
        assert_eq!((fetched.status().as_u16(), fetched.bytes().await.unwrap().len()), (200, payload.len()));
    }
    // Changed, or another mesh's: no ticket, answered after its body (never a closed connection: a proxy's 502).
    let payload = vec![3u8; 2_000_000];
    let ticket = alice.upload_ticket(url_a, [3; 16], &payload).await;
    let mut changed = oyip::unb64(&ticket).unwrap();
    *changed.last_mut().unwrap() ^= 1;
    assert_eq!(transfer_upload(url_b, &oyip::b64(&changed), &payload).await, 404);
    assert_eq!(transfer_upload(url_c, &ticket, &payload).await, 201, "the real one still goes");
}

/// The same upload twice at the same moment (the first on a connection that seemed dead), at one hub and at two: the
/// blob is there once and whole, both are told it is, and nothing is left over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_upload_sent_twice_at_the_same_moment_is_kept_once() {
    let cluster = MurmCluster::start(false).await;
    let [url_a, url_b, url_c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let alice = Phone::register_with_prekeys(url_a, "alice", [1; 16], 1).await;
    let client = reqwest::Client::new();
    for n in 0..20u8 {
        let (blob_id, payload) = ([n + 1; 16], vec![n; 400_000]);
        let other = if n % 2 == 0 { url_a } else { url_b };
        let first = alice.upload_ticket(url_a, blob_id, &payload).await;
        let second = alice.upload_ticket(url_c, blob_id, &payload).await;
        let (x, y) = tokio::join!(transfer_upload(url_a, &first, &payload), transfer_upload(other, &second, &payload));
        let mut got = [x, y];
        got.sort();
        println!("upload {n}, {}: {got:?}", if n % 2 == 0 { "one hub" } else { "two hubs" });
        assert!(got.contains(&201) && got.iter().all(|s| [201, 409].contains(s)), "{got:?}");
        assert!(n % 2 == 1 || got == [201, 409], "at one hub kept, and counted, once: {got:?}");
        let fetched = client.get(format!("{url_b}{}", api::blob_path(&blob_id))).inside().await.unwrap();
        assert_eq!((fetched.status().as_u16(), fetched.bytes().await.unwrap().to_vec()), (200, payload));
    }
    // The day's uploads and bytes, wherever they are counted (the account's home), once every copy is in place.
    let counted = || -> Vec<(u32, u64)> {
        (0..3)
            .map(|i| {
                cluster
                    .db(i, "stray")
                    .query_row(
                        "SELECT coalesce(sum(count),0),coalesce(sum(bytes),0) FROM blob_day WHERE user_id=lower(hex(?))",
                        [alice.user],
                        |r| Ok((r.get(0)?, r.get(1)?)),
                    )
                    .unwrap()
            })
            .collect()
    };
    wait_until(Duration::from_secs(10), || counted().iter().map(|c| c.0).sum::<u32>() >= 20).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let (count, size) = counted().into_iter().fold((0, 0), |sum, c| (sum.0 + c.0, sum.1 + c.1));
    println!("upload counts {:?}", counted());
    assert_eq!(size % count as u64, 0);
    assert_eq!((count, size / count as u64), (20, size / 20), "each photo counted once");
}

/// One upload hangs twice at one hub, and is sent four times at once, at that hub and at another: the third there ends
/// a silent one, and however they meet the blob is there once and whole, and counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_that_hung_and_came_at_several_hubs_is_kept_once() {
    use tokio::io::AsyncWriteExt;
    let cluster = MurmCluster::start(false).await;
    let [url_a, url_b, url_c] = [&cluster.urls[0], &cluster.urls[1], &cluster.urls[2]];
    let alice = Phone::register_with_prekeys(url_a, "alice", [1; 16], 1).await;
    let client = reqwest::Client::new();
    for n in 0..6u8 {
        let (blob_id, payload) = ([n + 1; 16], vec![n; 400_000]);
        let mut hanging = Vec::new();
        for _ in 0..2 {
            let ticket = alice.upload_ticket(url_a, blob_id, &payload).await;
            let mut tcp = tokio::net::TcpStream::connect(url_a.trim_start_matches("http://")).await.unwrap();
            let head = format!(
                "PUT {} HTTP/1.1\r\nhost: hub\r\ncontent-length: {}\r\n\r\n",
                api::ticket_path(&ticket),
                payload.len()
            );
            tcp.write_all(head.as_bytes()).await.unwrap();
            tcp.write_all(&payload[..200_000]).await.unwrap();
            hanging.push(tcp);
        }
        tokio::time::sleep(Duration::from_millis(3_300)).await;
        let mut sends = Vec::new();
        for url in [url_a, url_b, url_b, url_c] {
            let ticket = alice.upload_ticket(url_c, blob_id, &payload).await;
            let (url, payload) = (url.clone(), payload.clone());
            sends.push(tokio::spawn(async move { transfer_upload(&url, &ticket, &payload).await }));
        }
        let mut got = Vec::new();
        for send in sends {
            got.push(send.await.unwrap());
        }
        println!("upload {n}: {got:?}");
        assert!(got.contains(&201) && got.iter().all(|s| [201, 409].contains(s)), "{got:?}");
        // What still hung wakes: nothing more is stored.
        for mut tcp in hanging {
            let _ = tcp.write_all(&payload[200_000..]).await;
        }
        for url in [url_a, url_b, url_c] {
            let fetched = client.get(format!("{url}{}", api::blob_path(&blob_id))).inside().await.unwrap();
            assert_eq!((fetched.status().as_u16(), fetched.bytes().await.unwrap().to_vec()), (200, payload.clone()));
        }
    }
    let counted = || -> u32 {
        (0..3)
            .map(|i| {
                cluster
                    .db(i, "stray")
                    .query_row(
                        "SELECT coalesce(sum(count),0) FROM blob_day WHERE user_id=lower(hex(?))",
                        [alice.user],
                        |r| r.get::<_, u32>(0),
                    )
                    .unwrap()
            })
            .sum()
    };
    wait_until(Duration::from_secs(10), || counted() >= 6).await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(counted(), 6, "each counted once");
}

/// Every answer through the proxy names the mesh's live node nearest the data centre the request came in through
/// (`Oy-Relay`, spec 4.1 Relay), whichever node answers it; a node down is named no more, and again once back. Each
/// hub's relay host is its own address here (`[relay] host`), checked by the hub itself before it is named.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_answer_names_the_live_node_nearest_its_data_centre() {
    let mut cluster = MurmCluster::start(false).await;
    // None before `[relay]`: a node without one names nobody.
    assert_eq!(relay_named(&cluster.urls[0], "AMS").await, None);
    // `[relay]` node by node, as an operator rolls it out.
    cluster.relay = true;
    for i in 0..3 {
        cluster.kill(i);
        cluster.restart(i).await;
    }
    cluster.three_voters().await;
    let host = |url: &str| url.trim_start_matches("http://").to_owned();
    // From AMS the European node, from LAX the American, from KIX the Asian: asked at any node.
    for (ray, node) in [("AMS", 0), ("LAX", 1), ("KIX", 2)] {
        for url in &cluster.urls {
            named_soon(url, ray, Some(&host(&cluster.urls[node]))).await;
        }
    }
    // The European node down: AMS gets the next nearest (America), from the nodes still up.
    cluster.kill(0);
    for url in &cluster.urls[1..] {
        named_soon(url, "AMS", Some(&host(&cluster.urls[1]))).await;
        named_soon(url, "KIX", Some(&host(&cluster.urls[2]))).await;
    }
    // Back (at a new address, its own relay host): named again, by every node.
    cluster.restart(0).await;
    cluster.three_voters().await;
    for url in &cluster.urls {
        named_soon(url, "AMS", Some(&host(&cluster.urls[0]))).await;
    }
    // Not through the proxy (no CF-Connecting-IP): nothing.
    let plain = reqwest::get(format!("{}/.well-known/yo-hub", cluster.urls[1])).await.unwrap();
    assert!(plain.headers().get(api::HEADER_RELAY).is_none());
}

/// `GET /.well-known/yo-hub` as through Cloudflare from data centre `colo`: the answer's `Oy-Relay`.
async fn relay_named(url: &str, colo: &str) -> Option<String> {
    let answer = reqwest::Client::new()
        .get(format!("{url}/.well-known/yo-hub"))
        .header("cf-ray", format!("8f1e2d3c4b5a6978-{colo}"))
        .header("cf-connecting-ip", "192.0.2.7")
        .send()
        .await
        .unwrap();
    assert!(answer.status().is_success());
    answer.headers().get(api::HEADER_RELAY).map(|v| v.to_str().unwrap().to_owned())
}

/// Until `url` names `want` for data centre `colo` (a node's row and its liveness take seconds to reach every node).
async fn named_soon(url: &str, colo: &str, want: Option<&str>) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    loop {
        let named = relay_named(url, colo).await;
        if named.as_deref() == want {
            return;
        }
        assert!(tokio::time::Instant::now() < deadline, "{url} from {colo}: {named:?}, not {want:?}");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// A mesh of three with the relay on (each hub's own host its address) and pushes noted (`push_log`).
async fn relay_mesh() -> MurmCluster {
    let mut cluster = MurmCluster::start(false).await;
    cluster.relay = true;
    cluster.push_log = true;
    for i in 0..3 {
        cluster.kill(i);
        cluster.restart(i).await;
    }
    cluster.three_voters().await;
    cluster
}

/// The relay a phone gets from the data centre `colo` (as hubs 0 and 1 name it, both with the relay): its URL, once
/// named.
async fn relay_url(cluster: &MurmCluster, colo: &str, node: usize) -> String {
    let host = cluster.urls[node].trim_start_matches("http://").to_owned();
    for url in &cluster.urls[..2] {
        named_soon(url, colo, Some(&host)).await;
    }
    format!("http://{host}")
}

/// RFC 8291's device keys (webpush.rs' test keys): a UnifiedPush token whose pushes the hubs note (`push_log`).
fn unifiedpush(name: &str) -> api::Push {
    let token = format!(
        "https://push.example/{name} BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4 \
         BTBZMqHH6r4Tts7J_aSIgg"
    );
    api::Push { platform: api::PUSH_UNIFIEDPUSH, token: token.into_bytes().into() }
}

/// The pushes to `name`'s endpoint over every hub's log.
fn pushes(cluster: &MurmCluster, name: &str) -> usize {
    // The hubs note a push's URL by its SHA-256 only.
    let endpoint = hex(&sha2::Sha256::digest(format!("https://push.example/{name}").as_bytes()));
    (0..cluster.hubs.len())
        .map(|i| fs::read_to_string(cluster.root.join(format!("push-{i}.log"))).unwrap_or_default())
        .map(|log| log.lines().filter(|l| *l == endpoint).count())
        .sum()
}

/// A device's home and fetch node as every hub has them, once they agree.
async fn homes(cluster: &MurmCluster, device: [u8; 16]) -> (String, Option<String>) {
    let read = |i: usize| -> (String, Option<String>) {
        cluster
            .db(i, "app")
            .query_row("SELECT home_node, inbox_node FROM account_device WHERE id=?1", [&device[..]], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .unwrap_or_default()
    };
    let mut seen = read(0);
    wait_for("the same home and fetch node on every hub", Duration::from_secs(10), || {
        seen = read(0);
        !seen.0.is_empty() && (1..3).all(|i| read(i) == seen)
    })
    .await;
    seen
}

/// Waits until every hub has the device's push token.
async fn push_known(cluster: &MurmCluster, device: [u8; 16]) {
    const TOKEN: &str = "SELECT length(push_token) > 0 FROM account_device WHERE id=?1";
    let known = |i: usize| cluster.db(i, "app").query_row(TOKEN, [&device[..]], |r| r.get(0)).unwrap_or(false);
    wait_for("the push token on every hub", Duration::from_secs(10), || (0..3).all(known)).await;
}

/// Fetches at `url`, acknowledging each answer at once, until every marker of `want` came (and a few fetches more find
/// nothing): each marker it got, in order. A marker twice, or one not sent, fails.
async fn drain(phone: &Phone, url: &str, want: &[u8], got: &mut Vec<u8>) {
    let before = got.len();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    let mut quiet = 0;
    while quiet < 3 {
        let inbox = phone.inbox(url, 0).await;
        for item in &inbox.items {
            let marker = item.envelope.as_slice()[1];
            assert!(!got.contains(&marker), "Yo {marker:#x} a second time at {url} (got {got:?})");
            got.push(marker);
        }
        if !inbox.items.is_empty() {
            phone.ack(url, inbox.items.iter().map(|i| i.id).collect()).await;
        }
        let all = want.iter().all(|m| got.contains(m));
        quiet = if all && inbox.items.is_empty() { quiet + 1 } else { 0 };
        assert!(tokio::time::Instant::now() < deadline, "at {url}: {got:?}, want {want:?}");
        tokio::time::sleep(Duration::from_millis(if all { 300 } else { 100 })).await;
    }
    assert!(got[before..].iter().all(|m| want.contains(m)), "{got:?}: more than {want:?} at {url}");
}

/// The home hub with the relay (spec 4.1 Relay, "Messages follow the reader"): a device registered through its
/// relay has that node as its home; a sender through another relay, a reader through a third, the reader's relay
/// changing mid-session and falling back to the shared host (any node, each request another): every Yo comes exactly
/// once, nothing stays behind, one push per Yo, and the fetch node follows where the reader fetches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_readers_home_and_fetch_node_with_the_relay_every_yo_once_one_push_each() {
    let cluster = relay_mesh().await;
    let via =
        [relay_url(&cluster, "AMS", 0).await, relay_url(&cluster, "LAX", 1).await, relay_url(&cluster, "KIX", 2).await];
    // Signed up through the relay of KIX: the node behind it is its home, and where it fetches until it fetches elsewhere.
    let reader = Phone::register_with_prekeys(&via[2], "relayreader", [81; 16], 1).await;
    let push = oyip::encode(&unifiedpush("relayreader"));
    assert_eq!(reader.signed(&via[2], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(&cluster, reader.device).await;
    assert_eq!(homes(&cluster, reader.device).await, ("hub-2".to_owned(), None));
    let hex = hex(&reader.device);
    let mut got = Vec::new();

    // A sender through its relay (LAX, node 1) to a reader at home on node 2: on the node that took it and the reader's
    // fetch node, one push each.
    for m in [1, 2, 3] {
        Phone::deliver_to(&via[1], &reader, m).await;
    }
    wait_for("a push per Yo", Duration::from_secs(10), || pushes(&cluster, "relayreader") == 3).await;
    // Fetched through another relay (AMS, node 0): each once; acknowledged there, gone from every node.
    drain(&reader, &via[0], &[1, 2, 3], &mut got).await;
    wait_for("nothing left anywhere", Duration::from_secs(10), || cluster.stray_rows(WAITING, &hex) == 0).await;
    assert_eq!(homes(&cluster, reader.device).await, ("hub-2".to_owned(), Some("hub-0".to_owned())), "fetches at 0");

    // Its relay changing mid-session, A → B → C, with Yos through every node meanwhile.
    for (m, send, fetch) in [(4, 1, 0), (5, 2, 1), (6, 0, 2), (7, 1, 1)] {
        Phone::deliver_to(&via[send], &reader, m).await;
        drain(&reader, &via[fetch], &[m], &mut got).await;
    }
    // The fallback to the shared host: Cloudflare hands each request to any node.
    for (m, send, fetch) in [(8, 0, 1), (9, 2, 0), (10, 1, 2)] {
        Phone::deliver_to(&cluster.urls[send], &reader, m).await;
        drain(&reader, &cluster.urls[fetch], &[m], &mut got).await;
    }
    assert_eq!(got, (1..=10).collect::<Vec<u8>>(), "every Yo exactly once, in order");
    wait_for("nothing left anywhere", Duration::from_secs(10), || cluster.stray_rows(WAITING, &hex) == 0).await;
    wait_for("a push per Yo", Duration::from_secs(10), || pushes(&cluster, "relayreader") >= 10).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(pushes(&cluster, "relayreader"), 10, "one push per Yo, never two");
    // The home stays where it signed up (the fetch node follows the reader).
    assert_eq!(homes(&cluster, reader.device).await.0, "hub-2");
}

/// A cluster as hubs run: a device's fetch node changes once an hour; pushes noted.
async fn hourly_mesh() -> MurmCluster {
    MurmCluster::start_prepared(false, false, false, None, false, false, false, None, None, |cluster| {
        (cluster.inbox_moves, cluster.push_log) = (None, true);
    })
    .await
}

/// A phone that waits at `at` while Yo `marker` is taken at `taken`: how long after that its fetch has it; acknowledged.
async fn comes_while_it_waits(cluster: &MurmCluster, phone: &Phone, at: usize, taken: usize, marker: u8) -> Duration {
    let sent = async {
        tokio::time::sleep(Duration::from_millis(500 + u64::from(marker) * 137 % 1000)).await;
        Phone::deliver_to(&cluster.urls[taken], phone, marker).await;
        std::time::Instant::now()
    };
    let waits = async {
        let mut got = phone.inbox(&cluster.urls[at], 20).await;
        if got.items.is_empty() {
            got = phone.inbox(&cluster.urls[at], 20).await;
        }
        (got, std::time::Instant::now())
    };
    let ((got, answered), sent) = tokio::join!(waits, sent);
    assert_eq!(markers(&got), [marker], "at hub-{at}, taken at hub-{taken}");
    phone.ack(&cluster.urls[at], got.items.iter().map(|i| i.id).collect()).await;
    answered.saturating_duration_since(sent)
}

/// A phone whose requests go to one node after another: its first move is noted at once, then none for an hour,
/// whichever node it fetches at, and no fetch is refused. Every Yo comes once, while it waits too, with one push. Once
/// the node noted is down, or left the mesh, its next fetch elsewhere is noted at once.
/// `old`: another release's `oy` for the node noted.
async fn a_swinging_phone(old: Option<&str>) {
    let mut cluster = hourly_mesh().await;
    cluster.three_voters().await;
    let away = (cluster.leader().await + 1) % 3;
    let (home, third) = ((away + 1) % 3, (away + 2) % 3);
    if let Some(old) = old {
        cluster.kill(away);
        cluster.restart_with(away, &[("YO_TEST_BIN", old)]).await;
    }
    let phone = Phone::register_with_prekeys(&cluster.urls[home], "hourly", [97; 16], 1).await;
    for i in 0..3 {
        known_at(&cluster, i, &phone).await;
    }
    let push = oyip::encode(&unifiedpush("hourly"));
    assert_eq!(phone.signed(&cluster.urls[home], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(&cluster, phone.device).await;
    let everywhere = |cluster: &MurmCluster, node: usize, up: &[usize]| {
        up.iter().all(|i| fetches_at(cluster, *i, &phone) == format!("hub-{node}"))
    };
    phone.inbox(&cluster.urls[away], 1).await;
    wait_for("the first move, at once", Duration::from_secs(5), || everywhere(&cluster, away, &[0, 1, 2])).await;
    let (mut marker, mut sent) = (0, 0);
    let mut late = Vec::new();
    for _ in 0..4 {
        for at in [third, home, away] {
            for taken in 0..3 {
                late.push(comes_while_it_waits(&cluster, &phone, at, taken, marker).await);
                (marker, sent) = (marker + 1, sent + 1);
            }
            assert!(everywhere(&cluster, away, &[0, 1, 2]), "not noted again at hub-{at}");
        }
    }
    late.sort();
    eprintln!("SWING {sent} Yos: median {:?}, longest {:?}", late[late.len() / 2], late[late.len() - 1]);
    assert!(late[late.len() - 1] < Duration::from_secs(5), "{late:?}");
    let device = hex(&phone.device);
    wait_for("nothing left anywhere", Duration::from_secs(10), || cluster.stray_rows(WAITING, &device) == 0).await;
    wait_for("a push per Yo", Duration::from_secs(10), || pushes(&cluster, "hourly") >= sent).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(pushes(&cluster, "hourly"), sent, "one push per Yo, never two");

    // The node noted goes down with a Yo it has a copy of; the other copy is where it was taken.
    Phone::deliver_to(&cluster.urls[home], &phone, 0xf0).await;
    wait_for("at both", Duration::from_secs(5), || copies_at(&cluster, away, &phone) == 1).await;
    cluster.kill(away);
    let began = std::time::Instant::now();
    let mut got = Vec::new();
    while !everywhere(&cluster, third, &[home, third]) || got.is_empty() {
        assert!(began.elapsed() < Duration::from_secs(30), "noted at hub-{third}: {got:?}");
        let inbox = phone.inbox(&cluster.urls[third], 1).await;
        got.extend(markers(&inbox));
        phone.ack(&cluster.urls[third], inbox.items.iter().map(|i| i.id).collect()).await;
    }
    eprintln!("SWING noted elsewhere {:?} after its node went down", began.elapsed());
    assert_eq!(got, [0xf0], "once, from where it was taken");
    let late = comes_while_it_waits(&cluster, &phone, third, home, 0xf1).await;
    assert!(late < Duration::from_secs(1), "a copy goes to its new fetch node: {late:?}");
    match old {
        Some(old) => cluster.restart_with(away, &[("YO_TEST_BIN", old)]).await,
        None => cluster.restart(away).await,
    }
    // Murmur brings it the delete of its copy; until then that may come once more, wherever it is noted
    // (`acknowledged_again_deletes_the_copy_of_a_node_that_was_down`).
    wait_for("nothing left anywhere", Duration::from_secs(60), || cluster.stray_rows(WAITING, &device) == 0).await;
    for _ in 0..3 {
        for at in [away, home, third] {
            assert!(phone.inbox(&cluster.urls[at], 1).await.items.is_empty(), "nothing again, at hub-{at}");
        }
    }

    // The node back up knows no note from before and noted the phone once more. Now it leaves the mesh for good.
    wait_for("noted there", Duration::from_secs(5), || everywhere(&cluster, away, &[0, 1, 2])).await;
    assert_eq!(cluster.command(away, &["leave"]).trim(), "ok");
    let began = std::time::Instant::now();
    while !everywhere(&cluster, home, &[home, third]) {
        assert!(began.elapsed() < Duration::from_secs(30), "noted at hub-{home}");
        phone.inbox(&cluster.urls[home], 1).await;
    }
    eprintln!("SWING noted elsewhere {:?} after its node left", began.elapsed());
    comes_while_it_waits(&cluster, &phone, home, third, 0xf2).await;
    assert!(phone.inbox(&cluster.urls[third], 1).await.items.is_empty(), "once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_swinging_phones_fetch_node_is_noted_once_an_hour_and_every_yo_comes_once() {
    a_swinging_phone(None).await;
}

/// A phone that goes to and fro within the hour its move is not noted again: what a node still has of the others' answer
/// is not handed out once it was acknowledged at another, whichever of them is noted and however it is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn to_and_fro_within_the_hour_brings_back_nothing_acknowledged() {
    let cluster = hourly_mesh().await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "toandfro", [96; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    phone.inbox(&cluster.urls[1], 1).await;
    for i in 0..3 {
        wait_for("noted at hub-1", Duration::from_secs(5), || fetches_at(&cluster, i, &phone) == "hub-1").await;
    }
    let mut marker = 0;
    for wait in [0, 1] {
        for (at, acked) in [(2, 1), (0, 1), (2, 0), (0, 2)] {
            let what = format!("at hub-{at}, wait {wait}, acknowledged at hub-{acked}");
            // One taken where it fetches, handed out at once, and one it asks the others for meanwhile.
            for taken in [at, 3 - at - usize::from(at != 1)] {
                Phone::deliver_to(&cluster.urls[taken], &phone, marker).await;
                marker += 1;
            }
            wait_for("both at hub-1", Duration::from_secs(5), || copies_at(&cluster, 1, &phone) == 2).await;
            assert!(!phone.inbox(&cluster.urls[at], 10).await.items.is_empty(), "{what}");
            tokio::time::sleep(Duration::from_millis(300)).await;
            let all = phone.inbox(&cluster.urls[acked], 0).await;
            assert_eq!(markers(&all), [marker - 2, marker - 1], "{what}: both, wherever they lie");
            let ids = all.items.iter().map(|i| i.id).collect();
            assert_eq!(ack_status(&phone, &cluster.urls[acked], ids).await, 204, "{what}");
            let back = markers(&phone.inbox(&cluster.urls[at], wait).await);
            assert!(back.is_empty(), "{what}: {back:?} again");
        }
        assert_eq!(fetches_at(&cluster, 1, &phone), "hub-1", "noted once");
    }
}

/// The same with the node noted of the release before (`OY_OLD_BIN`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs OY_OLD_BIN, the release before"]
async fn a_swinging_phone_noted_at_a_hub_of_the_release_before() {
    a_swinging_phone(Some(&std::env::var("OY_OLD_BIN").expect("OY_OLD_BIN"))).await;
}

/// A phone that moves for good is noted at its first fetch there, and one that moved lately once its time is over, by
/// its fetches alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_stays_is_noted_once_its_time_is_over() {
    let cluster = MurmCluster::start_prepared(false, false, false, None, false, false, false, None, None, |cluster| {
        cluster.inbox_moves = Some("6000");
    })
    .await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "stays", [98; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    let moved = std::time::Instant::now();
    phone.inbox(&cluster.urls[1], 0).await;
    wait_for("at once", Duration::from_secs(3), || (0..3).all(|i| fetches_at(&cluster, i, &phone) == "hub-1")).await;
    while fetches_at(&cluster, 0, &phone) == "hub-1" {
        assert!(moved.elapsed() < Duration::from_secs(10), "noted at hub-2 once its time is over");
        phone.inbox(&cluster.urls[2], 0).await;
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert!(moved.elapsed() >= Duration::from_secs(6), "not before: {:?}", moved.elapsed());
    assert_eq!(fetches_at(&cluster, 0, &phone), "hub-2");
}

/// A phone that moved twice within the hour and stays on its long polls is noted there once it stayed long enough, and its
/// Yos come there of themselves; the next time in that hour it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_that_stays_after_its_second_move_is_noted_within_the_hour_once() {
    let cluster = MurmCluster::start_prepared(false, false, false, None, false, false, false, None, None, |cluster| {
        (cluster.inbox_moves, cluster.inbox_stays) = (None, Some("3000"));
    })
    .await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "settles", [97; 16], 1).await;
    for i in 1..3 {
        known_at(&cluster, i, &phone).await;
    }
    phone.inbox(&cluster.urls[1], 0).await;
    wait_for("at once", Duration::from_secs(3), || (0..3).all(|i| fetches_at(&cluster, i, &phone) == "hub-1")).await;
    let moved = std::time::Instant::now();
    while fetches_at(&cluster, 2, &phone) == "hub-1" {
        assert!(moved.elapsed() < Duration::from_secs(8), "noted at hub-2 as it stays there");
        phone.inbox(&cluster.urls[2], 1).await;
    }
    assert!(moved.elapsed() >= Duration::from_secs(3), "not before: {:?}", moved.elapsed());
    wait_for("everywhere", Duration::from_secs(3), || (0..3).all(|i| fetches_at(&cluster, i, &phone) == "hub-2")).await;
    Phone::deliver_to(&cluster.urls[0], &phone, 0x77).await;
    wait_for("its copy there", Duration::from_secs(5), || copies_at(&cluster, 2, &phone) == 1).await;
    let back = std::time::Instant::now();
    while back.elapsed() < Duration::from_secs(5) {
        let got = phone.inbox(&cluster.urls[1], 1).await;
        phone.ack(&cluster.urls[1], got.items.iter().map(|i| i.id).collect()).await;
    }
    assert_eq!(fetches_at(&cluster, 1, &phone), "hub-2", "once in the hour");
}

/// `held` acknowledged at `url` all at once, each again while told "later" (`503`): the slowest answer, the most under way
/// at once, and how many were told "later". An answer that does not come is a hub that hangs.
async fn ack_storm(url: String, held: Vec<(Arc<Phone>, u64)>) -> (Duration, usize, usize) {
    let (now, most) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
    let start = Arc::new(tokio::sync::Barrier::new(held.len()));
    let acks: Vec<_> = held
        .into_iter()
        .map(|(phone, id)| {
            let (url, now, most, start) = (url.clone(), now.clone(), most.clone(), start.clone());
            tokio::spawn(async move {
                let (mut slowest, mut later) = (Duration::ZERO, 0);
                start.wait().await;
                loop {
                    let began = std::time::Instant::now();
                    most.fetch_max(now.fetch_add(1, Ordering::Relaxed) + 1, Ordering::Relaxed);
                    let answer =
                        tokio::time::timeout(Duration::from_secs(30), ack_status(&phone, &url, vec![id])).await;
                    now.fetch_sub(1, Ordering::Relaxed);
                    slowest = slowest.max(began.elapsed());
                    match answer.expect("an acknowledgement without an answer: the hub hangs").as_u16() {
                        204 => return (slowest, later),
                        503 => later += 1,
                        other => panic!("acknowledged: {other}"),
                    }
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
            })
        })
        .collect();
    let (mut slowest, mut later) = (Duration::ZERO, 0);
    for ack in acks {
        let (took, told) = ack.await.unwrap();
        (slowest, later) = (slowest.max(took), later + told);
    }
    (slowest, most.load(Ordering::Relaxed) as usize, later)
}

/// Far more acknowledgements at once than a hub has places for its database (32):
/// all answered, and a Yo, a fetch and `oy status` go on beside them. With all nodes there, with one cut off, and while
/// the leader is lost and another elected. Nothing is left at any node after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn five_hundred_acknowledgements_at_once_hold_up_nobody() {
    const PHONES: u8 = 20;
    const EACH: u8 = 25;
    let cluster = MurmCluster::start(false).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let [here, other] = [(leader + 1) % 3, (leader + 2) % 3];
    let url = cluster.urls[here].clone();
    let mut phones = Vec::new();
    for n in 0..PHONES {
        phones.push(Arc::new(Phone::register_with_prekeys(&url, &format!("storm{n}"), [100 + n; 16], 1).await));
    }
    let beside = Phone::register_with_prekeys(&url, "beside", [99; 16], 1).await;
    for what in ["all there", "all there again", "one cut off", "the leader lost"] {
        for phone in &phones {
            futures_util::future::join_all((0..EACH).map(|n| Phone::deliver_to(&url, phone, n))).await;
        }
        let mut held = Vec::new();
        for phone in &phones {
            let items = phone.inbox(&url, 0).await.items;
            assert_eq!(items.len(), usize::from(EACH));
            held.extend(items.iter().map(|item| (phone.clone(), item.id)));
        }
        let away = match what {
            "one cut off" => Some(other),
            "the leader lost" => Some(leader),
            _ => None,
        };
        if let Some(i) = away {
            cluster.signal(i, "-STOP");
        }
        let storm = tokio::spawn(ack_storm(url.clone(), held));
        // The most a Yo, a fetch and the status took, and how often each went.
        let (mut worst, mut rounds, mut elected) = ([Duration::ZERO; 3], 0, away != Some(leader));
        while !storm.is_finished() || !elected {
            let within = Duration::from_secs(15);
            let began = std::time::Instant::now();
            tokio::time::timeout(within, Phone::deliver_to(&url, &beside, 1)).await.expect("no Yo goes");
            let sent = began.elapsed();
            let items = tokio::time::timeout(within, beside.inbox(&url, 0)).await.expect("no fetch is answered").items;
            assert!(!items.is_empty(), "{what}: the Yo is not there");
            let fetched = began.elapsed() - sent;
            beside.ack(&url, items.iter().map(|item| item.id).collect()).await;
            let asked = std::time::Instant::now();
            let status = tokio::task::block_in_place(|| cluster.status(here));
            // Not of a stopped node: its status would never answer.
            if !elected {
                elected = status["role"] == "leader"
                    || tokio::task::block_in_place(|| cluster.status(other))["role"] == "leader";
            }
            for (worst, took) in worst.iter_mut().zip([sent, fetched, asked.elapsed()]) {
                *worst = took.max(*worst);
            }
            rounds += 1;
            assert!(began.elapsed() < Duration::from_secs(60) && rounds < 2000, "{what}: no new leader");
        }
        let (slowest, at_once, later) = storm.await.unwrap();
        eprintln!(
            "{what}: {at_once} at once, slowest {slowest:?}, told later {later}; beside them {rounds} rounds, the worst \
             Yo {:?}, fetch {:?}, status {:?}",
            worst[0], worst[1], worst[2]
        );
        if let Some(i) = away {
            cluster.signal(i, "-CONT");
            cluster.three_voters().await;
        }
        for phone in &phones {
            let hex = hex(&phone.device);
            wait_for("nothing left anywhere", Duration::from_secs(70), || cluster.stray_rows(WAITING, &hex) == 0).await;
            assert!(phone.inbox(&url, 0).await.items.is_empty(), "{what}: handed out again");
        }
    }
}

/// A Yo taken by a node that does not have the reader's push token yet, set at another a moment before (a new phone, a
/// token replaced): pushed all the same, once per Yo; none for one fetched meanwhile, and none to a device without a token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_at_a_node_without_the_new_push_token_still_pushes_once() {
    let mut cluster = relay_mesh().await;
    let gone = String::from_utf8(unifiedpush("gone-old").token.as_slice().to_vec()).unwrap();
    for (n, stale) in [(1u8, ""), (2, gone.as_str())] {
        cluster.restart_with(2, &[("YO_TEST_STALE_PUSH", stale)]).await;
        cluster.three_voters().await;
        let (name, late) = (format!("latetoken{n}"), cluster.urls[2].clone());
        let reader = Phone::register_with_prekeys(&cluster.urls[0], &name, [100 + n; 16], 1).await;
        homes(&cluster, reader.device).await;
        let push = oyip::encode(&unifiedpush(&name));
        assert_eq!(reader.signed(&cluster.urls[0], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
        for m in 1..=3 {
            Phone::deliver_to(&late, &reader, m).await;
            wait_for("the push of each Yo", Duration::from_secs(10), || pushes(&cluster, &name) >= usize::from(m))
                .await;
            // Longer than the node waits before it looks for the next one's.
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(pushes(&cluster, &name), usize::from(m), "one push per Yo ({stale:?})");
        }
        drain(&reader, &late, &[1, 2, 3], &mut Vec::new()).await;
        if stale.is_empty() {
            // Several at once: a push says "there is mail", never more of them than Yos.
            for m in 4..=8 {
                Phone::deliver_to(&late, &reader, m).await;
            }
            wait_for("a push for those at once", Duration::from_secs(10), || pushes(&cluster, &name) > 3).await;
            tokio::time::sleep(Duration::from_secs(4)).await;
            assert!((4..=8).contains(&pushes(&cluster, &name)), "{}", pushes(&cluster, &name));
            drain(&reader, &late, &[4, 5, 6, 7, 8], &mut Vec::new()).await;
            // Fetched at once, as an app in front does: nothing is left to push for.
            let before = pushes(&cluster, &name);
            Phone::deliver_to(&late, &reader, 9).await;
            let inbox = reader.inbox(&late, 0).await;
            reader.ack(&late, inbox.items.iter().map(|i| i.id).collect()).await;
            tokio::time::sleep(Duration::from_secs(3)).await;
            assert_eq!(pushes(&cluster, &name), before, "fetched already");
        }
    }
}

/// No leader answers as a node looks for a push token it lacks: it looks again a few times. One push for a Yo, also for
/// two that wait together; none for one fetched meanwhile; and with no answer at all it ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_push_token_is_looked_for_again_while_no_leader_answers() {
    let mut cluster = relay_mesh().await;
    for (id, fails, name) in
        [(120, "1", "again1"), (122, "2", "again2"), (123, "2", "againfetched"), (124, "4", "againnever")]
    {
        cluster.restart_with(2, &[("YO_TEST_STALE_PUSH", ""), ("YO_TEST_LATE_LOOKS", fails)]).await;
        cluster.three_voters().await;
        let node = cluster.urls[2].clone();
        let reader = Phone::register_with_prekeys(&cluster.urls[0], name, [id; 16], 1).await;
        homes(&cluster, reader.device).await;
        let push = oyip::encode(&unifiedpush(name));
        assert_eq!(reader.signed(&cluster.urls[0], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
        push_known(&cluster, reader.device).await;
        Phone::deliver_to(&node, &reader, 1).await;
        let want = match name {
            // A second one while the first waits for its next look: one push for both.
            "again2" => {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Phone::deliver_to(&node, &reader, 2).await;
                1
            }
            "againfetched" => {
                drain(&reader, &node, &[1], &mut Vec::new()).await;
                0
            }
            "againnever" => 0,
            _ => 1,
        };
        if want > 0 {
            wait_for("its push", Duration::from_secs(20), || pushes(&cluster, name) >= want).await;
        }
        // Past every look (0.25, 1, 5 and 20 s) of the one that never gets an answer.
        tokio::time::sleep(Duration::from_secs(if name == "againnever" { 30 } else { 9 })).await;
        assert_eq!(pushes(&cluster, name), want, "{name}");
    }
}

/// The same with the others really gone for a while: the push goes, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_yo_taken_as_the_leader_goes_still_pushes_once() {
    let mut cluster = relay_mesh().await;
    cluster.restart_with(2, &[("YO_TEST_STALE_PUSH", "")]).await;
    cluster.three_voters().await;
    let node = cluster.urls[2].clone();
    let reader = Phone::register_with_prekeys(&cluster.urls[0], "leadergone", [121; 16], 1).await;
    homes(&cluster, reader.device).await;
    let push = oyip::encode(&unifiedpush("leadergone"));
    assert_eq!(reader.signed(&cluster.urls[0], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(&cluster, reader.device).await;
    // A read point of its own, so that it takes the Yo without the others.
    tokio::time::sleep(Duration::from_millis(1500)).await;
    for i in [0, 1] {
        cluster.signal(i, "-STOP");
    }
    let taken = deliver_status(&node, &reader.user, &reader.hash, 1).await;
    tokio::time::sleep(Duration::from_secs(8)).await;
    for i in [0, 1] {
        cluster.signal(i, "-CONT");
    }
    assert_eq!(taken, 202);
    wait_for("its push", Duration::from_secs(40), || pushes(&cluster, "leadergone") >= 1).await;
    tokio::time::sleep(Duration::from_secs(9)).await;
    assert_eq!(pushes(&cluster, "leadergone"), 1, "once");
}

/// Delivers a kilobyte of `marker` that shows `key`, as what may be a key of before (`Yo-Retired`) if `word`.
async fn showing(phone: &Phone, url: &str, key: [u8; 16], marker: u8, word: bool) -> u16 {
    let mut body = vec![oyip::seal::envelope::SEALED; 1024];
    body[1] = marker;
    let mut ask = reqwest::Client::new()
        .post(format!("{url}{}/{}", api::INBOX, oyip::b64(&phone.user)))
        .header(api::HEADER_DEVICES, oyip::b64(&phone.hash))
        .header(api::HEADER_COPIES, "1")
        .header(api::HEADER_ACCESS, oyip::b64(&key));
    if word {
        ask = ask.header(api::HEADER_RETIRED, api::RETIRED_WORD);
    }
    ask.body(inside::copies(1, body)).inside().await.unwrap().status().as_u16()
}

/// The inbox of a device that knows what comes with a key of before.
async fn inbox_with_earlier(phone: &Phone, url: &str) -> api::Inbox {
    let path = api::inbox_path(0);
    let mut ask = reqwest::Client::new().get(format!("{url}{path}")).header(api::HEADER_TAKES, api::TAKES_EARLIER);
    for (name, value) in phone.headers("GET", &path, &[]) {
        ask = ask.header(name, value);
    }
    oyip::decode(&ask.inside().await.unwrap().bytes().await.unwrap()).unwrap()
}

/// A phone at hub 0 whose key was `[5; 16]` and is `[6; 16]`, and that takes what comes with the one before; every hub
/// knows it, and its push token.
async fn phone_with_a_key_of_before(cluster: &MurmCluster, name: &str, seed: u8) -> Phone {
    let url = &cluster.urls[0];
    let phone = Phone::register_with_prekeys(url, name, [seed; 16], 1).await;
    homes(cluster, phone.device).await;
    let push = oyip::encode(&unifiedpush(name));
    assert_eq!(phone.signed(url, reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(cluster, phone.device).await;
    for key in [[5; 16], [6; 16]] {
        assert_eq!(tell_access_key(&phone, url, key).await, 204);
    }
    assert!(inbox_with_earlier(&phone, url).await.items.is_empty());
    let known = |i: usize| {
        let read = "SELECT (SELECT count(*) FROM account_retired_key WHERE user_id=?1)
                         + (SELECT count(*) FROM device_takes_earlier WHERE device_id=?2)";
        let args = rusqlite::params![&phone.user[..], &phone.device[..]];
        cluster.db(i, "app").query_row(read, args, |r| r.get::<_, i64>(0)).is_ok_and(|n| n == 2)
    };
    wait_for("both keys on every hub", Duration::from_secs(10), || (0..3).all(known)).await;
    phone
}

/// A key of before told late, twice, is one of before at every hub, once; the present one stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_of_before_told_late_is_only_that_at_every_hub() {
    let cluster = relay_mesh().await;
    let phone = phone_with_a_key_of_before(&cluster, "toldlate", 112).await;
    for url in &cluster.urls[..2] {
        let check = api::access_check(&[4; 16]).to_vec();
        assert_eq!(phone.signed(url, reqwest::Method::PUT, api::ACCESS_KEY_EARLIER, check).await.status(), 204);
        let known = |i: usize| {
            let read = "SELECT count(*) FROM account_retired_key WHERE user_id=?1";
            cluster.db(i, "app").query_row(read, [&phone.user[..]], |r| r.get::<_, i64>(0)).is_ok_and(|n| n == 2)
        };
        wait_for("both keys of before on every hub", Duration::from_secs(10), || (0..3).all(known)).await;
    }
    for (marker, url) in cluster.urls.iter().enumerate() {
        let marker = marker as u8;
        assert_eq!(definite(async || showing(&phone, url, [6; 16], marker, false).await).await, 202, "the present one");
        assert_eq!(definite(async || showing(&phone, url, [4; 16], 10 + marker, false).await).await, 403);
        assert_eq!(
            definite(async || showing(&phone, url, [4; 16], 20 + marker, true).await).await,
            202,
            "one of before"
        );
    }
}

/// Beside a hub of the release before (`OY_OLD_BIN`, its `oy`): that one takes what it took, the new ones each key of
/// before by itself, and what they took is read at any of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs OY_OLD_BIN, the release before"]
async fn keys_of_before_beside_a_hub_of_the_release_before() {
    let old = std::env::var("OY_OLD_BIN").expect("OY_OLD_BIN");
    let mut cluster = relay_mesh().await;
    let phone = phone_with_a_key_of_before(&cluster, "besideold", 113).await;
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_BIN", &old)]).await;
    cluster.three_voters().await;
    let check = api::access_check(&[4; 16]).to_vec();
    let new = cluster.urls[0].clone();
    assert_eq!(phone.signed(&new, reqwest::Method::PUT, api::ACCESS_KEY_EARLIER, check).await.status(), 204);
    for n in 0..32 {
        assert_eq!(definite(async || showing(&phone, &new, [4; 16], n, true).await).await, 202, "{n}");
    }
    assert_eq!(definite(async || showing(&phone, &new, [4; 16], 32, true).await).await, 429);
    assert_eq!(definite(async || showing(&phone, &new, [5; 16], 33, true).await).await, 202, "another key's");
    assert_eq!(definite(async || showing(&phone, &cluster.urls[2], [5; 16], 34, true).await).await, 403, "as ever");
    assert_eq!(definite(async || showing(&phone, &cluster.urls[2], [6; 16], 35, false).await).await, 202);
    wait_until_async(Duration::from_secs(20), async || {
        inbox_with_earlier(&phone, &cluster.urls[1]).await.items.len() == 34
    })
    .await;
}

/// What shows a key of before never pushes, not later either: at a node without the device's push token, which looks for
/// it again after a Yo, neither by itself nor as what still waits once the Yo it looked for was fetched.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_shows_a_key_of_before_gets_no_late_push() {
    let mut cluster = relay_mesh().await;
    cluster.restart_with(2, &[("YO_TEST_STALE_PUSH", "")]).await;
    cluster.three_voters().await;
    let phone = phone_with_a_key_of_before(&cluster, "latebefore", 111).await;
    let (late, hex) = (cluster.urls[2].clone(), hex(&phone.device));
    assert_eq!(definite(async || showing(&phone, &late, [5; 16], 1, true).await).await, 202);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(pushes(&cluster, "latebefore"), 0, "by itself");
    // A friend's Yo, fetched before the node looks for the token (250 ms): only the other one waits then. On a slow run it
    // still waits itself, and its push is right: the next one is looked at.
    let mut looked = false;
    for marker in 2..12 {
        let before = pushes(&cluster, "latebefore");
        let began = std::time::Instant::now();
        assert_eq!(showing(&phone, &late, [6; 16], marker, false).await, 202);
        let inbox = inbox_with_earlier(&phone, &late).await;
        let yo = |i: &&api::InboxItem| i.envelope.as_slice()[0] == oyip::seal::envelope::SEALED;
        let ids: Vec<u64> = inbox.items.iter().filter(yo).map(|i| i.id).collect();
        assert_eq!((ids.len(), inbox.items.len()), (1, 2));
        phone.ack(&late, ids).await;
        let in_time = began.elapsed() < Duration::from_millis(200);
        tokio::time::sleep(Duration::from_secs(3)).await;
        assert!(cluster.stray_rows(WAITING, &hex) > 0, "the other one still waits");
        if in_time {
            assert_eq!(pushes(&cluster, "latebefore"), before, "as what still waits");
            looked = true;
            break;
        }
    }
    assert!(looked, "never fetched in time");
    // A friend's Yo that waits has its push.
    let before = pushes(&cluster, "latebefore");
    assert_eq!(showing(&phone, &late, [6; 16], 12, false).await, 202);
    wait_for("the push of a friend's Yo", Duration::from_secs(10), || pushes(&cluster, "latebefore") == before + 1)
        .await;
}

/// Nor after a restart of the node that holds it, killed: not at its start, and not for the next one it takes then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_shows_a_key_of_before_gets_no_push_after_a_restart() {
    let mut cluster = relay_mesh().await;
    let phone = phone_with_a_key_of_before(&cluster, "againbefore", 112).await;
    let hex = hex(&phone.device);
    let url = cluster.urls[2].clone();
    assert_eq!(definite(async || showing(&phone, &url, [5; 16], 1, true).await).await, 202);
    cluster.kill(2);
    cluster.restart(2).await;
    cluster.three_voters().await;
    let url = cluster.urls[2].clone();
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert!(cluster.stray_rows(WAITING, &hex) > 0, "it still waits");
    assert_eq!(pushes(&cluster, "againbefore"), 0, "at the start");
    assert_eq!(definite(async || showing(&phone, &url, [5; 16], 2, true).await).await, 202);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(pushes(&cluster, "againbefore"), 0, "for the next one");
    assert_eq!(definite(async || showing(&phone, &url, [6; 16], 3, false).await).await, 202);
    wait_for("the push of a friend's Yo", Duration::from_secs(10), || pushes(&cluster, "againbefore") == 1).await;
}

/// A mixed mesh: one node with the relay off (as a node before `[relay]`, or one taken out): it is never named, the
/// others still are, and Yos through every kind of node, read through every kind, come exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mesh_with_one_node_without_the_relay_loses_and_doubles_nothing() {
    let mut cluster = relay_mesh().await;
    cluster.relay = false;
    cluster.kill(2);
    cluster.restart(2).await;
    cluster.three_voters().await;
    // KIX's nearest named node now: node 0 (node 2 names none and is named by none).
    let kix = relay_url(&cluster, "KIX", 0).await;
    let lax = relay_url(&cluster, "LAX", 1).await;
    let reader = Phone::register_with_prekeys(&kix, "mixedreader", [82; 16], 1).await;
    let push = oyip::encode(&unifiedpush("mixedreader"));
    assert_eq!(reader.signed(&kix, reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(&cluster, reader.device).await;
    assert_eq!(homes(&cluster, reader.device).await.0, "hub-0");
    let hex = hex(&reader.device);
    let mut got = Vec::new();
    // Through the node without the relay (the shared host) and through relays, read through each of them.
    for (m, send, fetch) in [(1, &cluster.urls[2], &lax), (2, &lax, &cluster.urls[2]), (3, &kix, &cluster.urls[2])] {
        Phone::deliver_to(send, &reader, m).await;
        drain(&reader, fetch, &[m], &mut got).await;
    }
    assert_eq!(got, [1, 2, 3]);
    wait_for("nothing left anywhere", Duration::from_secs(10), || cluster.stray_rows(WAITING, &hex) == 0).await;
    wait_for("a push per Yo", Duration::from_secs(10), || pushes(&cluster, "mixedreader") >= 3).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(pushes(&cluster, "mixedreader"), 3);
}

/// The storage's pages (spec 4.3) only once every node keeps them (`node_feature` level): with a node of the release
/// before in the mesh none is taken or handed out (`404`, as a hub of before), so no page reaches a node without a
/// table for it; once it is new again, they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn storage_pages_wait_until_every_node_keeps_them() {
    let mut cluster = MurmCluster::start(false).await;
    let url = cluster.urls[0].clone();
    let phone = Phone::register_with_prekeys(&url, "paige", [88; 16], 1).await;
    let page = |version: u64, data: &[u8]| {
        oyip::encode(&api::StoragePages {
            pages: vec![api::StoragePage { page: 0, version, change: 0, data: data.to_vec().into() }],
            more: 0,
        })
    };
    let put = async |body: Vec<u8>| {
        phone.signed(&url, reqwest::Method::PUT, api::STORAGE_PAGES, body).await.status().as_u16()
    };
    let get = async || {
        let response = phone.signed(&url, reqwest::Method::GET, "/v1/storage/pages/0", vec![]).await;
        let status = response.status().as_u16();
        let pages = match status {
            200 => oyip::decode::<api::StoragePages>(&response.bytes().await.unwrap()).unwrap().pages,
            _ => Vec::new(),
        };
        (status, pages.into_iter().map(|p| (p.version, p.data.as_slice().to_vec())).collect::<Vec<_>>())
    };
    // Every node new: taken (once every node's level row is in).
    wait_until_async(Duration::from_secs(30), async || put(page(0, b"one")).await == 200).await;
    assert_eq!(get().await, (200, vec![(1, b"one".to_vec())]));
    // hub-2 as a node of 0.6 (level 1), stopped first: no page taken or handed out at hub-0.
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_OLD_SERVICES", "1")]).await;
    wait_until_async(Duration::from_secs(30), async || put(page(1, b"two")).await == 404).await;
    assert_eq!(get().await.0, 404, "none handed out either");
    // New again: taken, and what was written before the old node came is still there.
    cluster.kill(2);
    cluster.restart_with(2, &[]).await;
    wait_until_async(Duration::from_secs(30), async || put(page(1, b"three")).await == 200).await;
    assert_eq!(get().await, (200, vec![(2, b"three".to_vec())]), "the page of before, then replaced at its version");
}

/// A backup record under recovery key `key`, as an app makes one.
fn backup_of(key: u8) -> Vec<u8> {
    oyip::encode(&api::Backup {
        version: api::BACKUP_VERSION,
        by_passkey: vec![].into(),
        by_code: vec![key; 60].into(),
        sealed: vec![key; 100].into(),
        locator: vec![key; 16].into(),
        auth_passkey: vec![].into(),
        auth_code: public(&KeyPair::generate(&mut rand::rng())).to_vec().into(),
    })
}

/// What a device's own list says of its account's backup (`Yo-Backup`).
async fn said(phone: &Phone, url: &str) -> (u16, Option<String>) {
    let answer = phone.signed(url, reqwest::Method::GET, api::DEVICES, vec![]).await;
    let said = answer.headers().get(api::HEADER_BACKUP).map(|v| v.to_str().unwrap().to_owned());
    (answer.status().as_u16(), said)
}

async fn put_first(phone: &Phone, url: &str, body: Vec<u8>) -> u16 {
    phone.signed(url, reqwest::Method::POST, api::BACKUP, body).await.status().as_u16()
}

/// A node started again on a release before, whose first word to the mesh fails, does not serve before it is said: no
/// node counts on what it no longer does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_serves_only_once_the_mesh_has_its_features() {
    let mut cluster = MurmCluster::start(true).await;
    cluster.three_voters().await;
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "goesback", [92; 16], 1).await;
    wait_until_async(Duration::from_secs(30), async || {
        said(&phone, &cluster.urls[2]).await == (200, Some("0".to_owned()))
    })
    .await;
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_OLD_SERVICES", "1"), ("YO_TEST_NOTE_FAILS", "1")]).await;
    for url in &cluster.urls {
        wait_until_async(Duration::from_secs(10), async || said(&phone, url).await == (200, None)).await;
    }
}

/// A node rolled back to the release before (`OY_OLD_BIN`, its `oy`) between the question and the save: it refuses the
/// first backup (`405`), also inside OHTTP, and what another device saved meanwhile stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "needs OY_OLD_BIN, the release before"]
async fn a_node_of_the_release_before_refuses_a_first_backup() {
    let old = std::env::var("OY_OLD_BIN").expect("OY_OLD_BIN");
    let mut cluster = MurmCluster::start(true).await;
    cluster.three_voters().await;
    let (phones, _) = devices_of_one_account(&cluster, "rolled", &[0, 1]).await;
    wait_until_async(Duration::from_secs(30), async || {
        said(&phones[0], &cluster.urls[2]).await == (200, Some("0".to_owned()))
    })
    .await;
    assert_eq!(put_first(&phones[1], &cluster.urls[1], backup_of(2)).await, 204);
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_BIN", &old)]).await;
    assert_eq!(put_first(&phones[0], &cluster.urls[2], backup_of(1)).await, 405);
    let there = |key: u8| -> i64 {
        let sql = "SELECT count(*) FROM account_backup WHERE locator = ?1";
        cluster.db(0, "app").query_row(sql, [vec![key; 16]], |r| r.get(0)).unwrap()
    };
    assert_eq!((there(1), there(2)), (0, 1), "the other device's key stays");
    for url in &cluster.urls {
        wait_until_async(Duration::from_secs(10), async || said(&phones[0], url).await == (200, None)).await;
    }
}

/// Whether an account has a backup (`Yo-Backup`, spec 2.4), told to its own devices only once every node stores a first
/// one only as one; and of two devices' first backups, sent at once to two nodes, one is stored and the other refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_first_backup_replaces_none_on_any_node_and_waits_for_a_rolling_update() {
    let mut cluster = MurmCluster::start(true).await;
    cluster.three_voters().await;
    let (phones, _) = devices_of_one_account(&cluster, "firsts", &[0, 1]).await;
    let none = || (200, Some("0".to_owned()));
    wait_until_async(Duration::from_secs(30), async || said(&phones[0], &cluster.urls[0]).await == none()).await;
    // hub-2 as a node of a release before: no node says anything, so no app counts on the condition.
    cluster.kill(2);
    cluster.restart_with(2, &[("YO_TEST_OLD_SERVICES", "1")]).await;
    for url in &cluster.urls {
        wait_until_async(Duration::from_secs(30), async || said(&phones[0], url).await == (200, None)).await;
    }
    cluster.kill(2);
    cluster.restart_with(2, &[]).await;
    for url in &cluster.urls {
        wait_until_async(Duration::from_secs(30), async || said(&phones[0], url).await == none()).await;
    }
    // Both were told "none", and both save, each at its own node.
    let (one, two) = (backup_of(1), backup_of(2));
    let (a, b) = tokio::join!(
        put_first(&phones[0], &cluster.urls[0], one.clone()),
        put_first(&phones[1], &cluster.urls[1], two.clone())
    );
    assert!((a, b) == (204, 409) || (a, b) == (409, 204), "{a} {b}");
    // The one stored, sent again (its answer lost), is taken; the other's still is not, at any node.
    let ((winner, kept), (loser, refused)) =
        if a == 204 { ((&phones[0], &one), (&phones[1], &two)) } else { ((&phones[1], &two), (&phones[0], &one)) };
    for url in &cluster.urls {
        assert_eq!(put_first(winner, url, kept.clone()).await, 204);
        assert_eq!(put_first(loser, url, refused.clone()).await, 409);
        assert_eq!(said(loser, url).await, (200, Some("1".to_owned())));
    }
    // A passkey added under the same key while the first write is under way again: done, and the passkey stays.
    let locator = vec![if a == 204 { 1 } else { 2 }; 16];
    let mut with_passkey: api::Backup = oyip::decode(kept).unwrap();
    with_passkey.by_passkey = vec![7; 60].into();
    with_passkey.auth_passkey = public(&KeyPair::generate(&mut rand::rng())).to_vec().into();
    let with_passkey = oyip::encode(&with_passkey);
    let put = winner.signed(&cluster.urls[0], reqwest::Method::PUT, api::BACKUP, with_passkey.clone()).await;
    assert_eq!(put.status().as_u16(), 204);
    assert_eq!(put_first(winner, &cluster.urls[1], kept.clone()).await, 204);
    let record = |i: usize| -> Vec<u8> {
        let sql = "SELECT record FROM account_backup WHERE locator = ?1";
        cluster.db(i, "app").query_row(sql, [&locator], |r| r.get(0)).unwrap()
    };
    wait_for("the passkey's record at every node", Duration::from_secs(10), || {
        (0..3).all(|i| record(i) == with_passkey)
    })
    .await;
    // A node cut off while another account's backup is made: back, and asked at once, it never says "none".
    let phone = Phone::register_with_prekeys(&cluster.urls[0], "behind", [91; 16], 1).await;
    wait_until_async(Duration::from_secs(30), async || said(&phone, &cluster.urls[2]).await == none()).await;
    let behind = (0..3).find(|&i| cluster.status(i)["role"] == "follower").unwrap();
    let other = (0..3).find(|&i| i != behind).unwrap();
    cluster.signal(behind, "-STOP");
    let saved = put_first(&phone, &cluster.urls[other], backup_of(3)).await;
    cluster.signal(behind, "-CONT");
    assert_eq!(saved, 204);
    let answer = said(&phone, &cluster.urls[behind]).await;
    assert!(answer.1 != Some("0".to_owned()), "{answer:?}");
    // Alone it can know nothing: no answer, which is no "none" either.
    for i in (0..3).filter(|&i| i != behind) {
        cluster.kill(i);
    }
    let answer = said(&phone, &cluster.urls[behind]).await;
    assert!(answer.0 == 503 && answer.1.is_none(), "{answer:?}");
}

async fn wait_until_async(timeout: Duration, mut pred: impl AsyncFnMut() -> bool) {
    tokio::time::timeout(timeout, async {
        while !pred().await {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    })
    .await
    .expect("timed out waiting for the mesh");
}
