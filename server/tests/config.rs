//! oy.toml with [apps.NAME] (SPEC.md, Apps): the binary `oy` reads each app's section and its key files, serves
//! them, and reads [apps.*] again on SIGHUP; a section that does not check is refused and the apps stay.

#[path = "support/inside.rs"]
mod inside;
#[path = "support/ports.rs"]
mod ports;

use inside::Inside;
use std::fs;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn oy(dir: &Path, args: &[&str]) {
    let out = Command::new(env!("CARGO_BIN_EXE_oy")).current_dir(dir).env_clear().args(args).output().unwrap();
    assert!(out.status.success(), "oy {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

/// An app's keys under the network's trust root: its server certificate (key id) and zk params.
fn app_keys(dir: &Path, name: &str, key_id: &str) {
    fs::create_dir_all(dir.join(name)).unwrap();
    oy(dir, &["trust-root", "server", "root.key", key_id, &format!("{name}/server.cert")]);
    oy(dir, &["zk", "new", &format!("{name}/zk.params")]);
}

const BASE: &str = r#"
listen = "LISTEN"
[mail]
enabled = true
[support]
enabled = true
[diag]
enabled = true

[apps.yo]
min_build = ["ios/200"]
[apps.yo.push]
alert = "You may have received a Yo"

[apps.alpha]
link = true
[apps.alpha.names]
min = 5
[apps.alpha.limits]
anonymous_per_ip_minute = 100
group_size = 8
[apps.alpha.retention]
envelope_days = 7
[apps.alpha.totals]
accounts = 1000
"#;

const GAMMA: &str = r#"
[apps.gamma]
disabled = false
"#;

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `GET /.well-known/yo-hub` as a client of `app`: the status and the answer.
async fn features(url: &str, app: &str) -> (u16, serde_json::Value) {
    let answer = reqwest::Client::new()
        .get(format!("{url}{}", oyip::net::api::FEATURES_PATH))
        .header(oyip::net::api::HEADER_APP, format!("{app}/ios/300"))
        .send()
        .await;
    match answer {
        Ok(answer) => {
            let status = answer.status().as_u16();
            (status, answer.json().await.unwrap_or_default())
        }
        Err(_) => (0, serde_json::Value::Null),
    }
}

async fn until(url: &str, app: &str, want: impl Fn(u16, &serde_json::Value) -> bool) -> (u16, serde_json::Value) {
    for _ in 0..200 {
        let (status, body) = features(url, app).await;
        if want(status, &body) {
            return (status, body);
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    features(url, app).await
}

/// `oy check-config` in `dir`: its exit status and what it said (stdout, else stderr).
fn check_config(dir: &Path) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_oy"))
        .current_dir(dir)
        .env_clear()
        .args(["check-config", "--config", "oy.toml"])
        .output()
        .unwrap();
    let said = if out.status.success() { &out.stdout } else { &out.stderr };
    (out.status.success(), String::from_utf8_lossy(said).into_owned())
}

/// 8 Dec: the service keys went into a live hub.toml below `[killswitch]`, so they were that table's; the running hub
/// never read the file again, and the next binary refused to start, 72 times. `oy check-config` reads the files as the
/// start does and says so before anything restarts.
#[test]
fn check_config_refuses_what_the_start_refuses() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    oy(dir, &["trust-root", "new", "root.key"]);
    app_keys(dir, "yo", "1");
    app_keys(dir, "alpha", "2");
    let base = BASE.replace("LISTEN", "127.0.0.1:1");
    fs::write(dir.join("oy.toml"), &base).unwrap();
    let mut murmur: toml::Table = toml::from_str(include_str!("fixtures/node.toml")).unwrap();
    murmur["node"].as_table_mut().unwrap().insert("data_dir".into(), "data".into());
    fs::write(dir.join("murmur.toml"), toml::to_string(&murmur).unwrap()).unwrap();
    // The node key the start reads: missing, refused (the start would refuse it for good); made, as `oy node-key new`.
    let (ok, said) = check_config(dir);
    assert!(!ok && said.contains("node key"), "{said}");
    oy(dir, &["node-key", "new", "--config", "oy.toml"]);

    let (ok, said) = check_config(dir);
    assert!(ok, "{said}");
    assert!(said.starts_with("ok: ") && said.contains("apps: alpha, yo") && said.contains("node hub-1"), "{said}");
    let made: Vec<_> = fs::read_dir(dir.join("data")).unwrap().map(|e| e.unwrap().file_name()).collect();
    assert_eq!(made, ["node.key"], "nothing opened or made");

    // Two apps with one key id: `Hub::open` refuses it, so does the check.
    fs::copy(dir.join("alpha/server.cert"), dir.join("alpha/server.cert.mine")).unwrap();
    fs::copy(dir.join("yo/server.cert"), dir.join("alpha/server.cert")).unwrap();
    let (ok, said) = check_config(dir);
    assert!(!ok && said.contains("key id"), "{said}");
    fs::rename(dir.join("alpha/server.cert.mine"), dir.join("alpha/server.cert")).unwrap();

    // The incident: top-level keys written after a table header are that table's.
    let broken = format!("{base}\n[killswitch]\nenabled = false\nservice_checkout = \"services/checkout\"\n");
    fs::write(dir.join("oy.toml"), &broken).unwrap();
    let (ok, said) = check_config(dir);
    assert!(!ok && said.contains("unknown field `service_checkout`"), "{said}");
    // The same keys at the top level, before the first table: as the start reads them.
    fs::write(dir.join("oy.toml"), format!("service_checkout = \"services/checkout\"\n{base}")).unwrap();
    let (ok, said) = check_config(dir);
    assert!(ok, "{said}");

    // Limits by their names of before load, as `BASE` has one; a limit that is none any more is passed over, and said.
    for (name, right) in [("requests_per_pair", true), ("expensive_per_ip_day", false)] {
        fs::write(dir.join("oy.toml"), base.replace("group_size = 8", &format!("{name} = 8"))).unwrap();
        let out = Command::new(env!("CARGO_BIN_EXE_oy"))
            .current_dir(dir)
            .env_clear()
            .args(["check-config", "--config", "oy.toml"])
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&out.stderr);
        assert_eq!(out.status.success(), right, "{said}");
        assert!(said.contains(name), "{said}");
        assert!(!right || said.lines().filter(|line| line.contains(name)).count() == 1, "one line: {said}");
    }

    // A group size no group can have, or more than the software takes: refused, not quietly another.
    for (size, right) in [(0, false), (1, false), (101, false), (2, true), (100, true)] {
        let sized = base.replace("group_size = 8", &format!("group_size = {size}"));
        fs::write(dir.join("oy.toml"), sized).unwrap();
        let (ok, said) = check_config(dir);
        assert_eq!(ok, right, "{size}: {said}");
        assert!(ok || said.contains(&format!("group_size = {size}: 2 to 100")), "{said}");
    }
    fs::write(dir.join("oy.toml"), &base).unwrap();

    // An app's key file missing, and a murmur.toml that does not read: refused too, naming what.
    fs::rename(dir.join("alpha/zk.params"), dir.join("zk.params.away")).unwrap();
    let (ok, said) = check_config(dir);
    assert!(!ok && said.contains("zk.params"), "{said}");
    fs::rename(dir.join("zk.params.away"), dir.join("alpha/zk.params")).unwrap();
    fs::write(dir.join("murmur.toml"), "[node]\nid = 3\n").unwrap();
    let (ok, said) = check_config(dir);
    assert!(!ok && said.contains("murmur.toml"), "{said}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apps_come_from_their_sections_and_a_sighup_reads_them_again() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    oy(dir, &["trust-root", "new", "root.key"]);
    fs::write(dir.join("ohttp.key"), oy_hub::config::TEST_OHTTP_KEY).unwrap();
    app_keys(dir, "yo", "1");
    app_keys(dir, "alpha", "2");
    let port = ports::free_port();
    let url = format!("http://127.0.0.1:{port}");
    let base = BASE.replace("LISTEN", &format!("127.0.0.1:{port}"));
    fs::write(dir.join("oy.toml"), &base).unwrap();
    // Beside it, a one-node mesh.
    let mut murmur: toml::Table = toml::from_str(include_str!("fixtures/node.toml")).unwrap();
    let node = murmur["node"].as_table_mut().unwrap();
    node.insert("id".into(), "hub-0".into());
    node.insert("listen".into(), format!("127.0.0.1:{}", ports::free_port()).into());
    node.insert("data_dir".into(), "data".into());
    fs::write(dir.join("murmur.toml"), toml::to_string(&murmur).unwrap()).unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_oy"))
        .current_dir(dir)
        .env_clear()
        .env("YO_MURMUR_NEW_MESH", "1")
        .env("YO_OHTTP_KEY_FILE", "ohttp.key")
        .args(["--config", "oy.toml"])
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let server = Server(child);
    let (status, body) = until(&url, "alpha", |s, _| s == 200).await;
    assert_eq!(status, 200);
    assert_eq!(body["apps"], serde_json::json!(["alpha", "yo"]));
    assert_eq!(body["link"], true, "alpha links");
    assert_eq!(features(&url, "yo").await.1["link"], false);
    assert_eq!(features(&url, "yo").await.1["group_size"], 20, "the default");
    assert_eq!(features(&url, "alpha").await.1["group_size"], 8);
    assert_eq!(features(&url, "gamma").await.0, 404, "no such app yet");
    // yo's minimum build is its own: build 100 of yo is too old, of alpha not.
    let name = |app: &str| {
        let req = reqwest::Client::new()
            .get(format!("{url}{}", oyip::net::api::username_path("Robin")))
            .header(oyip::net::api::HEADER_APP, format!("{app}/ios/100"));
        async move { req.inside().await.unwrap().status().as_u16() }
    };
    assert_eq!(name("yo").await, 426);
    assert_eq!(name("alpha").await, 204);

    // A new app: its keys and section, then SIGHUP.
    app_keys(dir, "gamma", "3");
    fs::write(dir.join("oy.toml"), format!("{base}{GAMMA}")).unwrap();
    let hup = || assert!(Command::new("kill").args(["-HUP", &server.0.id().to_string()]).status().unwrap().success());
    hup();
    let (status, body) = until(&url, "gamma", |s, _| s == 200).await;
    assert_eq!(status, 200, "gamma after the reload");
    assert_eq!(body["apps"], serde_json::json!(["alpha", "gamma", "yo"]));
    // `oy status` shows this node's apps, noted in the mesh, and that every node has the same.
    let out = Command::new(env!("CARGO_BIN_EXE_oy"))
        .current_dir(dir)
        .env_clear()
        .args(["status", "--json", "--config", "oy.toml"])
        .output()
        .unwrap();
    let status: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|_| panic!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr)));
    assert_eq!(status["apps"]["names"], serde_json::json!(["alpha", "gamma", "yo"]), "{status}");
    assert_eq!(status["apps"]["same_everywhere"], true, "{status}");

    // A section that does not check (a key id another app has): refused, the apps stay as they were.
    fs::copy(dir.join("alpha/server.cert"), dir.join("gamma/server.cert")).unwrap();
    hup();
    tokio::time::sleep(Duration::from_millis(500)).await;
    let (status, body) = features(&url, "gamma").await;
    assert_eq!((status, body["apps"].clone()), (200, serde_json::json!(["alpha", "gamma", "yo"])));
}
