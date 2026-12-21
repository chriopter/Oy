//! A rolling change on a three-node mesh, as an operator runs it: each node with its own oy.toml and key files, joined
//! by an authorization the operator signs for its node key (`oy authorize`). A new app goes in by `oy reload` one node at a time: a node that does not know it yet answers
//! "later" (503) for it while another serves it, `oy status` shows the drift until the last node is done, and yo is
//! served by every node throughout. Then a rolling restart (a new binary): each node stopped and started again on its
//! data dir, the others serving meanwhile.

#[path = "support/ports.rs"]
mod ports;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn oy(dir: &Path, args: &[&str]) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_oy"))
        .current_dir(dir)
        .env_clear()
        .env("TOKIO_WORKER_THREADS", "1")
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "oy {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

const YO: &str = r#"
[mail]
enabled = true

[apps.yo]
min_build = ["ios/200"]
"#;

const GAMMA: &str = r#"
[apps.gamma]
link = true
"#;

struct Node {
    dir: PathBuf,
    url: String,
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
        let child = Command::new(env!("CARGO_BIN_EXE_oy"))
            .current_dir(&self.dir)
            .env_clear()
            .env("TOKIO_WORKER_THREADS", "2")
            .env("YO_BLOB_MIN_FREE_MB", "0")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .args(["--config", "oy.toml"])
            .stdout(Stdio::null())
            .stderr(fs::File::create(self.dir.join("oy.log")).unwrap())
            .spawn()
            .unwrap();
        self.child = Some(child);
    }

    /// SIGTERM, as systemd stops it, and waits.
    fn stop(&mut self) {
        let mut child = self.child.take().unwrap();
        assert!(Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap().success());
        child.wait().unwrap();
    }

    fn command(&self, args: &[&str]) -> String {
        let mut args = args.to_vec();
        args.extend(["--config", "oy.toml"]);
        oy(&self.dir, &args)
    }

    fn status(&self) -> serde_json::Value {
        serde_json::from_str(&self.command(&["status", "--json"])).unwrap()
    }

    fn write_config(&self, apps: &str) {
        fs::write(self.dir.join("oy.toml"), format!("listen = \"{}\"\n{apps}", &self.url["http://".len()..])).unwrap();
    }
}

/// `GET /.well-known/yo-hub` as a client of `app`: the status, 0 for no answer.
async fn features(url: &str, app: &str) -> u16 {
    let answer = reqwest::Client::new()
        .get(format!("{url}{}", oyip::net::api::FEATURES_PATH))
        .header(oyip::net::api::HEADER_APP, format!("{app}/ios/300"))
        .timeout(Duration::from_secs(5))
        .send()
        .await;
    answer.map(|a| a.status().as_u16()).unwrap_or(0)
}

async fn until(what: &str, secs: u64, mut ok: impl AsyncFnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(secs);
    while tokio::time::Instant::now() < end {
        if ok().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("timed out after {secs} s waiting until {what}");
}

fn port() -> u16 {
    ports::free_port()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_added_node_by_node_and_a_rolling_restart() {
    let root = tempfile::tempdir().unwrap();
    // The operator's keys, once: the trust root signs each app's server certificate.
    let keys = root.path().join("keys");
    fs::create_dir_all(keys.join("yo")).unwrap();
    fs::create_dir_all(keys.join("gamma")).unwrap();
    oy(&keys, &["trust-root", "new", "root.key"]);
    // As a node of a release before has it, its unit naming it: read by nobody, whatever it holds.
    fs::write(keys.join("hub.key"), "no key").unwrap();
    oy(&keys, &["trust-root", "server", "root.key", "1", "yo/server.cert"]);
    oy(&keys, &["zk", "new", "yo/zk.params"]);
    oy(&keys, &["trust-root", "server", "root.key", "2", "gamma/server.cert"]);
    oy(&keys, &["zk", "new", "gamma/zk.params"]);
    // The operator's key: on the operator's machine, never on a node; every murmur.toml pins it.
    let operator = root.path().join("operator.key");
    let pin = oy(root.path(), &["operator-key", "new", operator.to_str().unwrap()]).trim().to_owned();
    let mesh = "rolling";
    let copy = |to: &Path, file: &str| {
        fs::create_dir_all(to.join(file).parent().unwrap()).unwrap();
        fs::copy(keys.join(file), to.join(file)).unwrap();
    };

    let mut nodes: Vec<Node> = Vec::new();
    for i in 0..3 {
        let dir = root.path().join(format!("node-{i}"));
        fs::create_dir_all(&dir).unwrap();
        for file in ["yo/server.cert", "yo/zk.params"] {
            copy(&dir, file);
        }
        if i == 0 {
            copy(&dir, "hub.key");
        }
        let mut murmur: toml::Table = toml::from_str(include_str!("fixtures/node.toml")).unwrap();
        let node = murmur["node"].as_table_mut().unwrap();
        node.insert("id".into(), format!("hub-{i}").into());
        node.insert("zone".into(), format!("zone-{i}").into());
        node.insert("listen".into(), format!("127.0.0.1:{}", port()).into());
        node.insert("data_dir".into(), "data".into());
        let cluster = murmur["cluster"].as_table_mut().unwrap();
        cluster.insert("mesh".into(), mesh.into());
        cluster.insert("operator_keys".into(), toml::Value::Array(vec![pin.clone().into()]));
        fs::write(dir.join("murmur.toml"), toml::to_string(&murmur).unwrap()).unwrap();
        let node = Node { dir, url: format!("http://127.0.0.1:{}", port()), child: None };
        node.write_config(YO);
        nodes.push(node);
    }
    let old_unit = |i: usize| match i {
        0 => vec![("YO_HUB_KEY_FILE", "hub.key".to_owned()), ("YO_DIRECT_GONE", "1".to_owned())],
        _ => Vec::new(),
    };
    nodes[0].start(&[old_unit(0), vec![("YO_MURMUR_NEW_MESH", "1".to_owned())]].concat());
    let url = nodes[0].url.clone();
    until("node 0 serves yo", 30, async || features(&url, "yo").await == 200).await;
    for i in 1..3 {
        // The new node's own key; the operator authorizes it through node 0.
        let key = nodes[i].command(&["node-key", "new"]).trim().to_owned();
        let member = nodes[0].status();
        let via = format!("{}={}", member["addr"].as_str().unwrap(), member["key_id"].as_str().unwrap());
        let name = format!("hub-{i}");
        let args = ["authorize", "--operator-key", operator.to_str().unwrap(), "--node-pub", &key, "--name", &name];
        let token = oy(root.path(), &[&args[..], &["--mesh", mesh, "--via", &via]].concat()).trim().to_owned();
        nodes[i].start(&[("YO_MURMUR_JOIN", token)]);
        let url = nodes[i].url.clone();
        until(&format!("node {i} joined and serves yo"), 60, async || features(&url, "yo").await == 200).await;
    }
    let urls: Vec<String> = nodes.iter().map(|n| n.url.clone()).collect();
    for url in &urls {
        assert_eq!(features(url, "gamma").await, 404, "no gamma anywhere yet");
    }
    assert_eq!(nodes[2].status()["apps"]["same_everywhere"], true);

    // The rolling reload: gamma's keys and section on one node after another, `oy reload` on each.
    for i in 0..3 {
        copy(&nodes[i].dir, "gamma/server.cert");
        copy(&nodes[i].dir, "gamma/zk.params");
        nodes[i].write_config(&format!("{YO}{GAMMA}"));
        let digest = nodes[i].command(&["reload"]);
        assert!(!digest.trim().is_empty(), "oy reload answers the digest it serves now");
        assert_eq!(features(&urls[i], "gamma").await, 200, "node {i} serves gamma once reloaded");
        for (j, url) in urls.iter().enumerate() {
            assert_eq!(features(url, "yo").await, 200, "yo served by node {j} during the reload of node {i}");
        }
        for (j, url) in urls.iter().enumerate().skip(i + 1) {
            let url = url.clone();
            // Once the mesh knows a node serves gamma, the others answer "later", not "no such app".
            until(&format!("node {j} answers gamma with 503"), 20, async || features(&url, "gamma").await == 503).await;
        }
        if i < 2 {
            until("the drift shows in oy status", 20, async || nodes[2].status()["apps"]["same_everywhere"] == false)
                .await;
        }
    }
    for (j, node) in nodes.iter().enumerate() {
        until(&format!("node {j}: every node serves the same apps"), 20, async || {
            node.status()["apps"]["same_everywhere"] == true
        })
        .await;
        assert_eq!(node.status()["apps"]["names"], serde_json::json!(["gamma", "yo"]));
    }

    // The rolling restart: one node at a time, the others serving meanwhile; each back on its data dir alone.
    for i in 0..3 {
        nodes[i].stop();
        for (j, url) in urls.iter().enumerate().filter(|(j, _)| *j != i) {
            let url = url.clone();
            until(&format!("node {j} serves yo while node {i} is down"), 30, async || {
                features(&url, "yo").await == 200 && features(&url, "gamma").await == 200
            })
            .await;
        }
        nodes[i].start(&old_unit(i));
        let url = urls[i].clone();
        until(&format!("node {i} serves again after its restart"), 60, async || {
            features(&url, "yo").await == 200 && features(&url, "gamma").await == 200
        })
        .await;
        until(&format!("node {i} is a voter again"), 60, async || {
            matches!(nodes[i].status()["role"].as_str(), Some("leader" | "follower"))
        })
        .await;
    }
}
