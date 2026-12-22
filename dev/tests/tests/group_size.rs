//! What a group costs by its size (spec 3.4, issue YoAgain/yo#56): real nodes, a phone (this process, its state on
//! disk as an app's), and everyone else in the group in a process of their own. `#[ignore]`d: run on purpose, alone.
//!
//! ```text
//! cargo build --release -p oy-hub --bin oy
//! OY_BIN=target/release/oy cargo test --release -p oy-tests --test group_size -- --ignored --nocapture --test-threads 1 cost
//! ```
//! Knobs: OY_SIZES (`5,20,50`), OY_DEVICES (1; devices per member), OY_NODES (1 or 3), OY_RTT_MS (80; added to each of
//! the phone's requests), OY_PHONE_CPUS (`20,21`: the phone's cores), OY_DEFAULT_LIMITS (the hub's own rates instead
//! of none), OY_BURST (ten Yos, everyone answering each), OY_OUT (a file each result is added to as a JSON line).
//! `group_day`: days of a group whose members all write: OY_YOS (`1,20` a day each), OY_DAYS (1; how much of a day is
//! measured, `0.15` for a part), OY_RECEIPTS (`every`, or the wait of `Receipts::Rare` in hours), OY_OLD (every n-th
//! member's app is an old one: a receipt for each message; 0: none).
//! Each result is printed as `GROUP-SIZE {json}`: per step the time, the phone's CPU, its requests by kind, the bytes
//! as wrapped, the largest request and answer, the nodes' CPU and what they wrote.

mod mesh_harness;

use mesh_harness::*;
use oy_client::demo::Demo;
use oy_client::receipts::Receipts;
use oy_client::statedb::StateDb;
use oy_client::Event;
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Write};
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

const STATE_KEY: [u8; 32] = [7; 32];

fn env_or(name: &str, default: &str) -> String {
    std::env::var(name).unwrap_or_else(|_| default.into())
}

// ---- everyone else ----

struct Member {
    client: Client,
    traffic: Arc<Traffic>,
}

/// Runs `f` for each of `members`, eight at a time.
fn each(members: &mut [Member], f: impl Fn(usize, &mut Member) + Sync) {
    let next = std::sync::Mutex::new(members.iter_mut().enumerate());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| loop {
                let Some((i, member)) = next.lock().unwrap().next() else { return };
                f(i, member)
            });
        }
    });
}

/// Everyone reads until nothing more comes for anyone: how many texts to a group they got.
fn read_all(members: &mut [Member]) -> u64 {
    let texts = std::sync::atomic::AtomicU64::new(0);
    let mut quiet = 0;
    for _ in 0..40 {
        let got = std::sync::atomic::AtomicBool::new(false);
        each(members, |_, m| {
            let events = m.client.sync(0).unwrap_or_default();
            m.client.acknowledge_only(|_| true);
            let to_group = |e: &&Event<Demo>| matches!(e, Event::GroupMessage { content: Demo::Text(_), .. });
            texts.fetch_add(events.iter().filter(to_group).count() as u64, std::sync::atomic::Ordering::Relaxed);
            if !events.is_empty() {
                got.store(true, std::sync::atomic::Ordering::Relaxed);
            }
        });
        quiet = if got.into_inner() { 0 } else { quiet + 1 };
        if quiet == 3 {
            break;
        }
    }
    texts.into_inner()
}

/// The other members: commands on stdin, an answer each (`CROWD {json}`).
#[test]
#[ignore]
fn crowd_child() {
    let Ok(urls) = std::env::var("OY_CROWD_HUBS") else { return };
    let urls: Vec<&str> = urls.split(',').collect();
    let zk = oyip::unb64(&std::env::var("OY_CROWD_ZK").unwrap()).unwrap();
    let count: usize = env_or("OY_CROWD_MEMBERS", "1").parse().unwrap();
    let devices: usize = env_or("OY_DEVICES", "1").parse().unwrap();
    let answer = |value: Value| println!("\nCROWD {value}");
    // The first device of each member first, then their second ones.
    let made = std::sync::Mutex::new(Vec::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                if i >= count {
                    return;
                }
                let name = format!("MEMBER{i:04}");
                let mut secret = None;
                for device in 0..devices {
                    let line = Inside::new(urls[(i + device) % urls.len()], 0);
                    let traffic = line.traffic.clone();
                    let client = register(line, &name, secret, &zk);
                    secret = Some(client.account_secret());
                    made.lock().unwrap().push(((device, i), Member { client, traffic }));
                }
            });
        }
    });
    let mut made = made.into_inner().unwrap();
    made.sort_by_key(|(at, _)| *at);
    let mut members: Vec<Member> = made.into_iter().map(|(_, m)| m).collect();
    read_all(&mut members);
    answer(json!(members[..count].iter().map(|m| m.client.user_id()).collect::<Vec<_>>()));
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let words: Vec<&str> = line.split(' ').collect();
        members.iter().for_each(|m| drop(m.traffic.take()));
        let started = Instant::now();
        let mut out = match words[..] {
            ["sync"] => json!({ "texts": read_all(&mut members) }),
            // Friends of the phone: each says yes to it and writes back, so each has the other's profile key.
            ["befriend", phone] => {
                each(&mut members[..count], |_, m| {
                    m.client.accept(phone).unwrap();
                    m.client.send_ping(phone).unwrap();
                });
                json!({ "texts": read_all(&mut members) })
            }
            // Everyone in the group, each once (the last one is not in it).
            ["say", group] => {
                each(&mut members[..count - 1], |i, m| {
                    m.client.send_group(group, Demo::Text(format!("from {i}"))).unwrap();
                });
                json!({})
            }
            // A group of them all, made by the first.
            ["found", ref others @ ..] => {
                let others: Vec<String> = others.iter().map(|id| id.to_string()).collect();
                members[0].client.set_group_size(count);
                let (id, _) = members[0].client.create_group("DAYS", &others).unwrap();
                read_all(&mut members);
                each(&mut members[1..count], |_, m| drop(m.client.accept_group(&id).unwrap()));
                read_all(&mut members);
                json!({ "group": id })
            }
            // When their apps send receipts for a group's messages; every `old`-th member's as before the choice.
            ["receipts", hours, old] => {
                let old: usize = old.parse().unwrap();
                for (i, m) in
                    members.iter_mut().enumerate().filter(|(i, _)| old == 0 || !(i % count).is_multiple_of(old))
                {
                    let hours: u64 = hours.parse().unwrap();
                    let rare = Receipts::Rare { after: Duration::from_secs(hours * 3600) };
                    m.client.set_receipts(Receipts::Every, rare).unwrap_or_else(|e| panic!("{i}: {e}"));
                }
                json!({})
            }
            // Every `of`-th member says something from the first device, everyone reads, and `ms` pass.
            ["some", group, tick, of, ms] => {
                let [tick, of, ms] = [tick, of, ms].map(|n| n.parse::<usize>().unwrap());
                each(&mut members[..count], |i, m| {
                    if i % of == tick {
                        m.client.send_group(group, Demo::Text(format!("from {i}"))).unwrap();
                    }
                });
                let texts = read_all(&mut members);
                members.iter_mut().for_each(|m| m.client.pass_receipt_time_for_tests(ms as u64));
                json!({ "texts": texts })
            }
            // How the first member sees the group.
            ["group", group] => {
                let view = members[0].client.groups().into_iter().find(|g| g.id == group);
                json!({ "group": view.map(|g| json!({ "members": g.members.len(), "name": g.name, "left": g.left })) })
            }
            _ => panic!("no command {line}"),
        };
        out["ms"] = json!(started.elapsed().as_millis() as u64);
        let taken: Vec<Value> = members.iter().map(|m| m.traffic.take()).collect();
        let sum = |key: &str| taken.iter().filter_map(|t| t[key].as_u64()).sum::<u64>();
        let most = |key: &str| taken.iter().filter_map(|t| t[key].as_u64()).max().unwrap_or(0);
        for key in ["requests", "out", "in", "limited"] {
            out[key] = json!(sum(key));
        }
        out["most_requests_of_one"] = json!(most("requests"));
        let posts = |t: &Value| t["kinds"]["POST /v1/inbox"].as_u64().unwrap_or(0);
        out["sent"] = json!(taken.iter().map(posts).sum::<u64>());
        let lookups = |t: &Value| t["kinds"]["POST /v1/lookup"].as_u64().unwrap_or(0);
        out["lookups"] = json!(taken.iter().map(lookups).sum::<u64>());
        let mut refused = std::collections::BTreeMap::<String, u64>::new();
        for (kind, n) in taken.iter().filter_map(|t| t["kinds"].as_object()).flatten() {
            if kind.starts_with("429") {
                *refused.entry(kind.clone()).or_default() += n.as_u64().unwrap_or(0);
            }
        }
        out["refused"] = json!(refused);
        answer(out);
    }
}

struct Crowd {
    child: std::process::Child,
    input: Option<ChildStdin>,
    output: BufReader<ChildStdout>,
    ids: Vec<String>,
}

impl Drop for Crowd {
    fn drop(&mut self) {
        self.input.take();
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Crowd {
    fn start(mesh: &Mesh, members: usize, devices: usize) -> Crowd {
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args(["crowd_child", "--exact", "--ignored", "--nocapture", "--test-threads", "1"])
            .env("OY_CROWD_HUBS", mesh.urls().join(","))
            .env("OY_CROWD_ZK", oyip::b64(&mesh.zk))
            .env("OY_CROWD_MEMBERS", members.to_string())
            .env("OY_DEVICES", devices.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (input, output) = (child.stdin.take(), BufReader::new(child.stdout.take().unwrap()));
        let mut crowd = Crowd { child, input, output, ids: Vec::new() };
        crowd.ids = serde_json::from_value(crowd.answer()).unwrap();
        crowd
    }

    fn answer(&mut self) -> Value {
        loop {
            let mut line = String::new();
            assert!(self.output.read_line(&mut line).unwrap() > 0, "the others' process ended");
            if let Some(json) = line.strip_prefix("CROWD ") {
                return serde_json::from_str(json).unwrap();
            }
        }
    }

    fn ask(&mut self, command: &str) -> Value {
        writeln!(self.input.as_mut().unwrap(), "{command}").unwrap();
        self.answer()
    }
}

// ---- the phone ----

/// This thread, and every one it starts from now on, on these CPUs.
fn pin(cpus: &str) {
    let pid = std::process::id().to_string();
    let done = Command::new("taskset").args(["-a", "-c", "-p", cpus, &pid]).stdout(Stdio::null()).status();
    assert!(done.unwrap().success());
}

struct Steps<'a> {
    mesh: &'a Mesh,
    traffic: Arc<Traffic>,
    all: Vec<(String, Value)>,
}

impl Steps<'_> {
    /// `f` as the step `name`: its time, CPU, traffic and what it cost the nodes.
    fn step<T>(&mut self, name: &str, f: impl FnOnce() -> T) -> T {
        self.traffic.take();
        let (hub_cpu, hub_wrote) = self.mesh.used();
        let (started, cpu) = (Instant::now(), cpu_ms());
        let result = f();
        let ms = started.elapsed().as_millis() as u64;
        let used = cpu_ms() - cpu;
        // What the nodes still do for it (a group commit, the mesh's copies).
        std::thread::sleep(std::time::Duration::from_millis(400));
        let hub = self.mesh.used();
        let mut out =
            json!({ "ms": ms, "cpu_ms": used, "hub_cpu_ms": hub.0 - hub_cpu, "hub_wrote": hub.1 - hub_wrote });
        out.as_object_mut().unwrap().extend(self.traffic.take().as_object().unwrap().clone());
        self.all.push((name.into(), out));
        result
    }

    /// What the others did, as a step.
    fn others(&mut self, name: &str, crowd: &mut Crowd, command: &str) -> Value {
        let (hub_cpu, hub_wrote) = self.mesh.used();
        let mut out = crowd.ask(command);
        std::thread::sleep(std::time::Duration::from_millis(400));
        let hub = self.mesh.used();
        out["hub_cpu_ms"] = json!(hub.0 - hub_cpu);
        out["hub_wrote"] = json!(hub.1 - hub_wrote);
        self.all.push((name.into(), out.clone()));
        out
    }
}

/// Reads until nothing more comes; the texts to a group among it.
fn read(phone: &mut Client) -> usize {
    let (mut texts, mut quiet) = (0, 0);
    while quiet < 2 {
        let events = phone.sync(0).unwrap();
        phone.acknowledge_only(|_| true);
        quiet = if events.is_empty() { quiet + 1 } else { 0 };
        texts += events.iter().filter(|e| matches!(e, Event::GroupMessage { content: Demo::Text(_), .. })).count();
    }
    texts
}

fn cost(size: usize, devices: usize, nodes: usize) {
    let rtt: u64 = env_or("OY_RTT_MS", "80").parse().unwrap();
    // The rates off (loopback has none per address): what a group costs shows in the requests.
    let huge = 4_000_000_000u64;
    let mut limits = format!("group_size = {size}\naccounts_per_ip_per_day = 100000\nexpensive_per_ip_hour = {huge}\n");
    if std::env::var_os("OY_DEFAULT_LIMITS").is_none() {
        limits += &format!(
            "anonymous_per_ip_minute = {huge}\nsigned_per_device_minute = {huge}\n\
             requests_per_pair = 1000000\n"
        );
    }
    // The strangers a phone writes to in an hour (20): off in both, the first group here is of strangers only.
    limits += "request_recipients_per_sender = 1000000\n";
    let mesh = Mesh::start(&binary(), nodes, "", &limits, true);
    // One more than the group takes beside the phone: in no group.
    let mut crowd = Crowd::start(&mesh, size, devices);
    pin(&env_or("OY_PHONE_CPUS", "20,21"));
    let base = std::env::var_os("OY_GATE_TMP").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let dir = base.join(format!("oy-phone-{}-{size}-{devices}-{nodes}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let line = Inside::new(&mesh.nodes[0].url, rtt);
    let traffic = line.traffic.clone();
    let made = register(line.clone(), "PHONE", None, &mesh.zk);
    let secret = made.account_secret();
    drop(made);
    // On disk, as an app's; the account's second device is this one then.
    let db = Arc::new(StateDb::open_fresh(dir.join("state.db"), STATE_KEY, Arc::new(|_| {})).unwrap());
    let store = Arc::new(oy_client::statedb::DbStore::new(db.clone(), None, None).read_on_demand());
    let mut phone = Client::register_username_saved(
        line,
        store,
        STATE_KEY,
        "PHONE",
        Some(secret),
        None,
        None,
        oy_client::Push::none(),
        None,
    )
    .unwrap();
    phone.set_zk_params(&mesh.zk).unwrap();
    phone.set_group_size(size);
    read(&mut phone);
    let me = phone.user_id().to_owned();
    let others: Vec<String> = crowd.ids[..size - 1].to_vec();
    let last = crowd.ids[size - 1].clone();
    let mut steps = Steps { mesh: &mesh, traffic, all: Vec::new() };

    // Nobody known: every session new (a lookup with a prekey each), everyone invited.
    let (cold, _) = steps.step("create, strangers", || phone.create_group("COLD", &others).unwrap());
    steps.step("first Yo, to strangers", || phone.send_group(&cold, Demo::Text("cold".into())).unwrap());
    phone.send(&last, Demo::Ping).unwrap();
    steps.others("others: befriend the phone", &mut crowd, &format!("befriend {me}"));
    read(&mut phone);
    // Friends: a session and a profile key of each here (a credential each from the hub).
    let (id, _) = steps.step("create, friends", || phone.create_group("WARM", &others[..size - 2]).unwrap());
    steps.others("others: join (keys to each other)", &mut crowd, "sync");
    steps.step("phone reads the joins", || read(&mut phone));
    crowd.ask("sync");
    read(&mut phone);
    steps.step("add one", || phone.add_to_group(&id, &others[size - 2..]).unwrap());
    crowd.ask("sync");
    read(&mut phone);
    crowd.ask("sync");
    read(&mut phone);
    let want = ((size - 1) * devices) as u64;
    for (i, name) in ["Yo", "Yo again", "Yo, third"].into_iter().enumerate() {
        steps.step(name, || phone.send_group(&id, Demo::Text(format!("warm {i}"))).unwrap());
        let got = steps.others(&format!("others: read it ({name})"), &mut crowd, "sync");
        assert_eq!(got["texts"], want, "every device of every member got {name}");
        read(&mut phone);
    }
    let plain: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    steps.step("photo", || {
        let fetches = phone.open_group(&id).unwrap().0;
        let (media, sealed) = oy_client::media::seal(&plain, 640, 480).unwrap();
        phone.upload(&media, fetches).unwrap().send(&sealed).unwrap();
        phone.send_group(&id, Demo::Media(media)).unwrap()
    });
    crowd.ask("sync");
    read(&mut phone);
    // Everyone answers once.
    steps.others("others: everyone answers", &mut crowd, &format!("say {id}"));
    let texts = steps.step("phone reads the answers", || read(&mut phone));
    assert_eq!(texts, size - 1, "an answer of each");
    let got = steps.others("others: read the answers", &mut crowd, "sync");
    // The sender's own other devices get no copy of a Yo to a group.
    assert_eq!(got["texts"], ((size - 1) * (size - 2) * devices) as u64);
    read(&mut phone);
    if std::env::var_os("OY_BURST").is_some() {
        // Ten Yos of the phone, one after the other, and an answer of everyone to each.
        steps.step("burst: ten Yos of the phone", || {
            for i in 0..10 {
                phone.send_group(&id, Demo::Text(format!("burst {i}"))).unwrap();
            }
        });
        for i in 0..10 {
            steps.others(&format!("burst: everyone answers, {i}"), &mut crowd, &format!("say {id}"));
        }
        let got = steps.others("burst: others read it", &mut crowd, "sync");
        let texts = steps.step("burst: phone reads it", || read(&mut phone));
        assert_eq!(texts, 10 * (size - 1), "every answer");
        assert_eq!(got["texts"], (10 * (size - 1) * (size - 1) * devices) as u64);
    }
    steps.step("rename", || phone.rename_group(&id, "RENAMED").unwrap());
    steps.step("remove one", || phone.remove_from_group(&id, &others[size - 2..]).unwrap());
    crowd.ask("sync");
    let seen = crowd.ask(&format!("group {id}"));
    assert_eq!(seen["group"], json!({ "members": size - 1, "name": "RENAMED", "left": false }));
    let state = std::fs::metadata(dir.join("state.db")).map_or(0, |m| m.len());
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let result = json!({
        "size": size, "devices": devices, "nodes": nodes, "rtt_ms": rtt, "load": load.trim(),
        "phone_peak_kib": peak_kib(), "phone_state_db": state, "node_peak_kib": mesh.peak_kib(), "steps": steps.all,
    });
    println!("\nGROUP-SIZE {result}");
    if let Some(file) = std::env::var_os("OY_OUT") {
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
        writeln!(file, "{result}").unwrap();
    }
    drop((phone, db));
    let _ = std::fs::remove_dir_all(dir);
}

/// Everyone in the group reads: how many got the text `wanted`.
fn got(members: &mut [Member], wanted: &str) -> usize {
    let texts = std::sync::atomic::AtomicUsize::new(0);
    for _ in 0..3 {
        each(members, |_, m| {
            let events = m.client.sync(0).unwrap();
            m.client.acknowledge_only(|_| true);
            let is = |e: &&Event<Demo>| matches!(e, Event::GroupMessage { content: Demo::Text(t), .. } if t == wanted);
            texts.fetch_add(events.iter().filter(is).count(), std::sync::atomic::Ordering::Relaxed);
        });
    }
    texts.into_inner()
}

/// The way there on a live mesh: three nodes of the release before (`OY_OLD_BIN`), configured for 50 already, with a
/// group of 20 on them, each updated in turn. The limit stays 20 until the last one is, then the group grows to 50. And
/// back: one node on the release before again (the limit 20 at the others; there the group is read and written to, not
/// changed), then new again; the limit lowered by the configuration, the group of 50 used, left and made smaller. The
/// group's messages arrive at each step, from a member at every node.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN (the release before)"]
fn a_mesh_updated_node_by_node_then_takes_larger_groups() {
    let old = std::path::PathBuf::from(std::env::var_os("OY_OLD_BIN").expect("OY_OLD_BIN: the `oy` of before"));
    let limits = "request_recipients_per_sender = 1000000\naccounts_per_ip_per_day = 1000";
    let larger = format!("{limits}\ngroup_size = 50");
    let mut mesh = Mesh::start(&old, 3, "", &larger, false);
    let mut names: Vec<String> = (0..50).map(|i| format!("ROLLING{i:03}")).collect();
    let made = std::sync::Mutex::new(Vec::new());
    let (urls, zk) = (mesh.urls(), mesh.zk.clone());
    std::thread::scope(|scope| {
        for chunk in names.chunks_mut(7) {
            let (urls, zk, made) = (&urls, &zk, &made);
            scope.spawn(move || {
                for name in chunk {
                    let i: usize = name[7..].parse().unwrap();
                    let line = Inside::new(&urls[i % 3], 0);
                    let traffic = line.traffic.clone();
                    made.lock().unwrap().push((i, Member { client: register(line, name, None, zk), traffic }));
                }
            });
        }
    });
    let mut members = made.into_inner().unwrap();
    members.sort_by_key(|(i, _)| *i);
    let mut members: Vec<Member> = members.into_iter().map(|(_, m)| m).collect();
    let ids: Vec<String> = members.iter().map(|m| m.client.user_id().to_owned()).collect();
    let id = members[0].client.create_group("ROLLING", &ids[1..20]).unwrap().0;
    got(&mut members[..20], "");
    each(&mut members[1..20], |_, m| drop(m.client.accept_group(&id).unwrap()));
    got(&mut members[..20], "");
    let everywhere = |members: &mut [Member], when: &str| {
        for sender in 0..3 {
            let text = format!("{when}, from node {sender}");
            members[sender].client.send_group(&id, Demo::Text(text.clone())).unwrap();
            assert_eq!(got(members, &text), members.len() - 1, "{text}");
        }
    };
    everywhere(&mut members[..20], "all old");
    let limit = |mesh: &Mesh, i: usize| mesh.nodes[i].features().unwrap()["group_size"].as_u64();
    assert_eq!(limit(&mesh, 0), None, "the release before names none");
    // Once a node says so at its start, the others know it at once (its row in the mesh).
    let comes = |mesh: &Mesh, i: usize, size: u64| {
        let end = Instant::now() + Duration::from_secs(20);
        while limit(mesh, i) != Some(size) {
            assert!(Instant::now() < end, "node {i} never said {size}: {:?}", limit(mesh, i));
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    for client in [0, 1] {
        members[client].client.set_group_size(50);
    }
    for i in 0..3 {
        mesh.nodes[i].bin = binary();
        mesh.restart(i);
        if i < 2 {
            assert_eq!(limit(&mesh, i), Some(20), "a node of before is still there");
            assert!(members[0].client.add_to_group(&id, &ids[20..30]).is_err(), "not past it either");
        }
        everywhere(&mut members[..20], &format!("{} of 3 updated", i + 1));
    }
    (0..3).for_each(|i| comes(&mesh, i, 50));
    members[0].client.add_to_group(&id, &ids[20..30]).unwrap();
    got(&mut members[..30], "");
    each(&mut members[20..30], |_, m| drop(m.client.accept_group(&id).unwrap()));
    got(&mut members[..30], "");
    everywhere(&mut members[..30], "30");
    members[1].client.add_to_group(&id, &ids[30..]).unwrap();
    got(&mut members, "");
    each(&mut members[30..], |_, m| drop(m.client.accept_group(&id).unwrap()));
    got(&mut members, "");
    everywhere(&mut members, "50");
    // Node 2 back on the release before: it refuses any change of the group, and nothing else.
    mesh.nodes[2].bin = old;
    mesh.restart(2);
    (0..2).for_each(|i| comes(&mesh, i, 20));
    everywhere(&mut members, "50, one node on the release before");
    let there = members[2].client.rename_group(&id, "AT THE OLD NODE").unwrap_err();
    assert_eq!(there, oy_client::Error::Refused(400));
    members[1].client.rename_group(&id, "AT A NEW NODE").unwrap();
    everywhere(&mut members, "after it");
    mesh.nodes[2].bin = binary();
    mesh.restart(2);
    (0..3).for_each(|i| comes(&mesh, i, 50));
    for i in 0..3 {
        mesh.nodes[i].configure("", limits);
        mesh.restart(i);
    }
    everywhere(&mut members, "50, the limit lowered again");
    members[2].client.rename_group(&id, "STILL").unwrap();
    members[49].client.leave_group(&id).unwrap();
    members.pop();
    got(&mut members, "");
    assert!(members[0].client.add_to_group(&id, &ids[49..]).is_err(), "never larger again");
    everywhere(&mut members, "49 after one left");
    let view = members[7].client.groups().into_iter().find(|g| g.id == id).unwrap();
    assert_eq!((view.members.len(), view.name.as_str()), (49, "STILL"));
}

/// Days of a group of `size` whose members each say something `yos` times a day, at their own time in each round; the
/// second devices only read. Every message must arrive at every device, whoever answers when.
#[test]
#[ignore = "a measurement: needs OY_BIN"]
fn group_day() {
    let [devices, nodes, old] = [("OY_DEVICES", "2"), ("OY_NODES", "1"), ("OY_OLD", "0")]
        .map(|(name, usual)| env_or(name, usual).parse::<usize>().unwrap());
    let (receipts, days) = (env_or("OY_RECEIPTS", "every"), env_or("OY_DAYS", "1").parse::<f64>().unwrap());
    const DAY: u64 = 24 * 3600 * 1000;
    const TICKS: u64 = 5;
    for size in env_or("OY_SIZES", "20").split(',').map(|n| n.parse::<usize>().unwrap()) {
        let huge = 4_000_000_000u64;
        let limits = format!(
            "group_size = {size}\naccounts_per_ip_per_day = 100000\nexpensive_per_ip_hour = {huge}\n\
             anonymous_per_ip_minute = {huge}\nsigned_per_device_minute = {huge}\nrequests_per_pair = 1000000\n\
             request_recipients_per_sender = 1000000\n"
        );
        let mesh = Mesh::start(&binary(), nodes, "", &limits, true);
        let mut crowd = Crowd::start(&mesh, size, devices);
        if receipts != "every" {
            crowd.ask(&format!("receipts {receipts} {old}"));
        }
        let others = crowd.ids[1..].join(" ");
        let id = crowd.ask(&format!("found {others}"))["group"].as_str().unwrap().to_owned();
        let due = (size * (size * devices - devices)) as u64;
        let round = |crowd: &mut Crowd, gap: u64| {
            let mut sum = std::collections::BTreeMap::<&str, u64>::new();
            for tick in 0..TICKS {
                let out = crowd.ask(&format!("some {id} {tick} {TICKS} {}", gap / TICKS));
                for key in ["texts", "requests", "sent", "out", "in", "ms"] {
                    *sum.entry(key).or_default() += out[key].as_u64().unwrap();
                }
            }
            sum
        };
        // The sessions made and answered, then a day of two rounds: from here on it is a day like any other.
        for _ in 0..4 {
            round(&mut crowd, DAY / 2);
        }
        for yos in env_or("OY_YOS", "1,20").split(',').map(|n| n.parse::<u64>().unwrap()) {
            let rounds = ((yos as f64 * days).round() as u64).max(1);
            std::thread::sleep(Duration::from_secs(8));
            crowd.ask("sync");
            let (before, mut sum) = (mesh.used(), std::collections::BTreeMap::<&str, u64>::new());
            for _ in 0..rounds {
                for (key, n) in round(&mut crowd, DAY / yos) {
                    *sum.entry(key).or_default() += n;
                }
            }
            // What the nodes still do for it.
            std::thread::sleep(Duration::from_secs(8));
            let after = mesh.used();
            // A late copy between nodes comes with the next round; none may be missing in the end.
            sum.entry("texts").and_modify(|n| *n += crowd.ask("sync")["texts"].as_u64().unwrap());
            assert_eq!(sum["texts"], due * rounds, "every message at every device");
            let result = json!({
                "size": size, "devices": devices, "nodes": nodes, "receipts": receipts, "old": old, "yos": yos,
                "rounds": rounds, "hub_cpu_ms": after.0 - before.0, "hub_wrote": after.1 - before.1, "all": sum,
            });
            println!("\nGROUP-DAY {result}");
            if let Some(file) = std::env::var_os("OY_OUT") {
                let mut file = std::fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
                writeln!(file, "{result}").unwrap();
            }
        }
    }
}

#[test]
#[ignore = "a measurement: needs OY_BIN"]
fn group_cost() {
    let devices = env_or("OY_DEVICES", "1").parse().unwrap();
    let nodes = env_or("OY_NODES", "1").parse().unwrap();
    for size in env_or("OY_SIZES", "20").split(',') {
        cost(size.parse().unwrap(), devices, nodes);
    }
}
