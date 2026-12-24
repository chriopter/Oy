//! Deleted envelopes collected and taken out of the database file together (`collect_deletes_s`, Murmur's
//! `Config::collect_deletes`): nothing is lost, shown twice or counted wrongly, whatever ends in between and whichever
//! release runs beside or after it. Real nodes, `#[ignore]`d: `OY_BIN` this build's `oy`, `OY_OLD_BIN` a release's
//! before; `--test-threads 1`. `cost` measures: `OY_COLLECT_S` (none: the usual), `OY_SIZES` (group sizes, `1`: Yos
//! between two), `OY_OUT` (a file each result is added to as a JSON line), `OY_HUB_CPU` (the first node's CPU).

mod mesh_harness;

use mesh_harness::*;
use oy_client::demo::Demo;
use oy_client::receipts::Receipts;
use oy_client::Event;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

const HUGE: u64 = 4_000_000_000;

fn limits(more: &str) -> String {
    format!(
        "group_size = 50\naccounts_per_ip_per_day = 100000\nexpensive_per_ip_hour = {HUGE}\n\
         anonymous_per_ip_minute = {HUGE}\nsigned_per_device_minute = {HUGE}\nrequests_per_pair = 1000000\n\
         request_recipients_per_sender = 1000000\n{more}\n"
    )
}

fn texts(events: &[Event<Demo>]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            Event::GroupMessage { content: Demo::Text(t), .. } => Some(t.clone()),
            Event::Message { content: Demo::Text(t), .. } => Some(t.clone()),
            _ => None,
        })
        .collect()
}

/// What an app does with a push: fetch, show, acknowledge.
fn read(client: &mut Client) -> Vec<String> {
    let mut got = Vec::new();
    for _ in 0..2 {
        let events = client.sync(0).unwrap();
        client.acknowledge_only(|_| true);
        got.extend(texts(&events));
    }
    got
}

fn read_until_quiet(clients: &mut [Client]) -> usize {
    let (mut all, mut quiet) = (0, 0);
    while quiet < 2 {
        let some = Mutex::new((0, false));
        each(clients, 0, |_, c| {
            let events = c.sync(0).unwrap();
            c.acknowledge_only(|_| true);
            let mut some = some.lock().unwrap();
            some.0 += texts(&events).len();
            some.1 |= !events.is_empty();
        });
        let (n, any) = some.into_inner().unwrap();
        all += n;
        quiet = if any { 0 } else { quiet + 1 };
    }
    all
}

/// `f` for each client, sixteen at a time; with `spread_ms` each at its own moment of that time.
fn each(clients: &mut [Client], spread_ms: u64, f: impl Fn(usize, &mut Client) + Sync) {
    let count = clients.len().max(1) as u64;
    let started = Instant::now();
    let next = Mutex::new(clients.iter_mut().enumerate());
    std::thread::scope(|scope| {
        for _ in 0..16 {
            scope.spawn(|| loop {
                let Some((i, client)) = next.lock().unwrap().next() else { return };
                let at = Duration::from_millis(spread_ms * i as u64 / count);
                std::thread::sleep(at.saturating_sub(started.elapsed()));
                f(i, client)
            });
        }
    });
}

fn clients(mesh: &Mesh, count: usize, devices: usize) -> Vec<Client> {
    let made = Mutex::new(Vec::new());
    let next = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| loop {
                let i = next.fetch_add(1, Ordering::Relaxed);
                if i >= count {
                    return;
                }
                let mut secret = None;
                for device in 0..devices {
                    let url = &mesh.nodes[(i + device) % mesh.nodes.len()].url;
                    let client = register(Inside::new(url, 0), &format!("COLLECT{i:04}"), secret, &mesh.zk);
                    secret = Some(client.account_secret());
                    made.lock().unwrap().push(((device, i), client));
                }
            });
        }
    });
    let mut made = made.into_inner().unwrap();
    made.sort_by_key(|(at, _)| *at);
    made.into_iter().map(|(_, c)| c).collect()
}

/// Two who know each other.
fn befriend(clients: &mut [Client], a: usize, b: usize) {
    let (ida, idb) = (clients[a].user_id().to_owned(), clients[b].user_id().to_owned());
    clients[a].send_ping(&idb).unwrap();
    read(&mut clients[b]);
    clients[b].accept(&ida).unwrap();
    clients[b].send_ping(&ida).unwrap();
    read(&mut clients[a]);
}

fn group(clients: &mut [Client], members: usize) -> String {
    let ids: Vec<String> = clients[1..members].iter().map(|c| c.user_id().to_owned()).collect();
    clients[0].set_group_size(50);
    let id = clients[0].create_group("COLLECT", &ids).unwrap().0;
    read_until_quiet(clients);
    each(&mut clients[1..members], 0, |_, c| drop(c.accept_group(&id).unwrap()));
    read_until_quiet(clients);
    id
}

fn percentiles(mut ms: Vec<u64>) -> Value {
    ms.sort_unstable();
    let at = |p: usize| ms.get((ms.len().max(1) - 1) * p / 100).copied().unwrap_or(0);
    json!({ "p50": at(50), "p95": at(95), "max": at(100) })
}

/// From a Yo to a fetch it wakes. A fetch in the same moment may come before the copy at the device's node.
const WAKE: Duration = Duration::from_millis(100);

/// What the nodes do by themselves: taken off by whoever reads the results.
fn idle(mesh: &Mesh, size: usize) {
    case(mesh, "Leerlauf", size, 1, |_, _| {
        std::thread::sleep(Duration::from_secs(40));
        0
    });
}

/// Longer than anything is collected: the next Yo is one by itself, and all is written.
const GAP: Duration = Duration::from_millis(11_500);

fn case(mesh: &Mesh, name: &str, size: usize, yos: usize, f: impl FnOnce(&Mutex<Vec<u64>>, &Mutex<Vec<u64>>) -> usize) {
    std::thread::sleep(GAP);
    let (sends, reads) = (Mutex::default(), Mutex::default());
    let (cpu, wrote) = mesh.used();
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64();
    let started = Instant::now();
    let got = f(&sends, &reads);
    let seconds = started.elapsed().as_secs_f64();
    std::thread::sleep(GAP);
    let (cpu_after, wrote_after) = mesh.used();
    let load = std::fs::read_to_string("/proc/loadavg").unwrap_or_default();
    let result = json!({
        "case": name, "at": at, "size": size, "yos": yos, "got": got, "seconds": seconds, "cpu_ms": cpu_after - cpu,
        "wrote": wrote_after - wrote, "send_ms": percentiles(sends.into_inner().unwrap()),
        "read_ms": percentiles(reads.into_inner().unwrap()), "node_peak_kib": mesh.peak_kib(),
        "bin": std::env::var("OY_NAME").unwrap_or_default(), "round": std::env::var("OY_ROUND").unwrap_or_default(),
        "load": load.trim(),
    });
    println!("COLLECTED-DELETES {result}");
    if let Some(file) = std::env::var_os("OY_OUT") {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new().create(true).append(true).open(file).unwrap();
        writeln!(file, "{result}").unwrap();
    }
}

fn timed<T>(into: &Mutex<Vec<u64>>, f: impl FnOnce() -> T) -> T {
    let started = Instant::now();
    let result = f();
    into.lock().unwrap().push(started.elapsed().as_millis() as u64);
    result
}

#[test]
#[ignore = "a measurement: needs OY_BIN"]
fn cost() {
    if let Ok(seconds) = std::env::var("OY_COLLECT_S") {
        COLLECT_DELETES_S.store(seconds.parse().unwrap(), Ordering::Relaxed);
    }
    for size in std::env::var("OY_SIZES").unwrap_or("5,20,50".into()).split(',').map(|n| n.parse::<usize>().unwrap()) {
        let mesh = Mesh::start(&binary(), 3, "", &limits(""), true);
        if size == 1 {
            two(&mesh);
            continue;
        }
        let mut all = clients(&mesh, size, 2);
        let others = (size - 1) * 2;
        for client in &mut all {
            client.set_receipts(Receipts::Every, Receipts::Rare { after: Duration::from_secs(6 * 3600) }).unwrap();
        }
        let id = group(&mut all, size);
        // Everyone has written once: the sessions are answered.
        for _ in 0..2 {
            each(&mut all[..size], 0, |i, c| drop(c.send_group(&id, Demo::Text(format!("first {i}"))).unwrap()));
            read_until_quiet(&mut all);
        }
        idle(&mesh, size);
        for (name, spread) in [("ein Yo, alle lesen sofort", 0), ("ein Yo, verteilt gelesen", 6000)] {
            case(&mesh, name, size, 4, |sends, reads| {
                let mut got = 0;
                for i in 0..4 {
                    if i > 0 {
                        std::thread::sleep(GAP);
                    }
                    timed(sends, || all[i].send_group(&id, Demo::Text(format!("{name} {i}"))).unwrap());
                    std::thread::sleep(WAKE);
                    let n = AtomicUsize::new(0);
                    each(&mut all, spread, |_, c| {
                        n.fetch_add(timed(reads, || read(c)).len(), Ordering::Relaxed);
                    });
                    got += n.into_inner();
                }
                let got = got + read_until_quiet(&mut all);
                assert_eq!(got, 4 * others, "each once at every device");
                got
            });
        }
        case(&mesh, "Abend", size, 30, |sends, reads| {
            let mut got = 0;
            for i in 0..30 {
                timed(sends, || all[i * 7 % size].send_group(&id, Demo::Text(format!("evening {i}"))).unwrap());
                std::thread::sleep(WAKE);
                let n = AtomicUsize::new(0);
                // The first devices at once in the talk, the second ones when it is over.
                each(&mut all[..size], 2000, |_, c| {
                    n.fetch_add(timed(reads, || read(c)).len(), Ordering::Relaxed);
                });
                got += n.into_inner();
            }
            let got = got + read_until_quiet(&mut all);
            assert_eq!(got, 30 * others, "each once at every device");
            got
        });
        case(&mesh, "alle zugleich", size, 3 * size, |sends, reads| {
            let mut got = 0;
            for round in 0..3 {
                if round > 0 {
                    std::thread::sleep(GAP);
                }
                each(&mut all[..size], 0, |i, c| {
                    timed(sends, || c.send_group(&id, Demo::Text(format!("round {round} {i}"))).unwrap());
                });
                std::thread::sleep(WAKE);
                let n = AtomicUsize::new(0);
                each(&mut all, 0, |_, c| {
                    n.fetch_add(timed(reads, || read(c)).len(), Ordering::Relaxed);
                });
                got += n.into_inner() + read_until_quiet(&mut all);
            }
            assert_eq!(got, 3 * size * others);
            got
        });
    }
}

/// Yos between two: one by itself, and many pairs in an evening. A receipt for each, as today.
fn two(mesh: &Mesh) {
    const PAIRS: usize = 20;
    let mut all = clients(mesh, 2 * PAIRS, 1);
    for pair in 0..PAIRS {
        befriend(&mut all, 2 * pair, 2 * pair + 1);
    }
    read_until_quiet(&mut all);
    let ids: Vec<String> = all.iter().map(|c| c.user_id().to_owned()).collect();
    let one = |all: &mut [Client], from: usize, text: String, sends: &_, reads: &_| {
        let to = from ^ 1;
        timed(sends, || all[from].send(&ids[to], Demo::Text(text)).unwrap());
        std::thread::sleep(WAKE / 5);
        let got = timed(reads, || read_all(&mut all[to], 1, "a Yo between two")).len();
        assert_eq!(got, 1);
        // Its receipt.
        std::thread::sleep(WAKE / 5);
        read(&mut all[from]);
        got
    };
    idle(mesh, 2);
    case(mesh, "1:1 ein Yo", 2, 8, |sends, reads| {
        (0..8)
            .map(|i| {
                if i > 0 {
                    std::thread::sleep(GAP);
                }
                one(&mut all, i, format!("lone {i}"), sends, reads)
            })
            .sum()
    });
    for (name, count, gap) in [("1:1 ein Yo je Sekunde", 60, 1000), ("1:1 viele", 600, 60)] {
        case(mesh, name, 2, count, |sends, reads| {
            let started = Instant::now();
            let mut got = 0;
            for i in 0..count {
                let at = Duration::from_millis((i * gap) as u64);
                std::thread::sleep(at.saturating_sub(started.elapsed()));
                got += one(&mut all, i * 7 % (2 * PAIRS), format!("{name} {i}"), sends, reads);
            }
            assert_eq!(got + read_until_quiet(&mut all), count, "each once");
            got
        });
    }
}

// ---- nothing lost, nothing twice ----

/// So many deletes in a row a node does not collect (Murmur's `COLLECTED_FROM`).
const AT_ONCE: usize = 4;

/// Of a node's envelopes: all that lie in its table, and those of them that are deleted already.
fn rows(mesh: &Mesh, i: usize) -> (u64, u64) {
    let deleted = "EXISTS(SELECT 1 FROM records r WHERE r.id='message'||char(0)||m.id AND r.deleted IS NOT NULL)";
    mesh.nodes[i].stray(&format!("SELECT count(*), coalesce(sum({deleted}),0) FROM message m"))
}

fn all_rows(mesh: &Mesh) -> Vec<(u64, u64)> {
    (0..mesh.nodes.len()).map(|i| rows(mesh, i)).collect()
}

fn deleted(mesh: &Mesh) -> u64 {
    all_rows(mesh).iter().map(|r| r.1).sum()
}

fn until(what: &str, mut ok: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !ok() {
        assert!(Instant::now() < end, "never: {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn say(all: &mut [Client], from: usize, to: usize, what: &str, n: usize) -> Vec<String> {
    let id = all[to].user_id().to_owned();
    let said: Vec<String> = (0..n).map(|i| format!("{what} {i}")).collect();
    for text in &said {
        all[from].send(&id, Demo::Text(text.clone())).unwrap();
    }
    said
}

/// Reads until `n` came, each once: a node just started may answer a first fetch with nothing though another
/// holds them.
fn read_all(client: &mut Client, n: usize, what: &str) -> Vec<String> {
    let started = Instant::now();
    let mut got = read(client);
    while got.len() < n && started.elapsed() < Duration::from_secs(30) {
        std::thread::sleep(Duration::from_millis(50));
        got.extend(read(client));
        println!("LATE {what}: {} of {n} after {:?}", got.len(), started.elapsed());
    }
    got
}

fn old() -> std::path::PathBuf {
    std::env::var_os("OY_OLD_BIN").expect("OY_OLD_BIN: a release before").into()
}

/// The nodes collect for `seconds` from their next start on. `OY_COLLECT_S=-1`: the same on a release that does not
/// collect, to compare.
fn collect(seconds: i64) {
    let seconds = std::env::var("OY_COLLECT_S").map_or(seconds, |s| s.parse().unwrap());
    COLLECT_DELETES_S.store(seconds, Ordering::Relaxed);
}

/// Whether some lie there, where any do.
fn some_lie_there(mesh: &Mesh) -> bool {
    COLLECT_DELETES_S.load(Ordering::Relaxed) <= 0 || deleted(mesh) > 0
}

/// Two friends whose nodes collect for `seconds`.
fn two_friends(bin: &std::path::Path, seconds: i64, more: &str) -> (Mesh, Vec<Client>) {
    collect(seconds);
    let mesh = Mesh::start(bin, 3, "", &limits(more), false);
    let mut all = clients(&mesh, 2, 1);
    befriend(&mut all, 0, 1);
    read_until_quiet(&mut all);
    (mesh, all)
}

/// Every node killed while deleted envelopes lie there: what waited comes, what was seen does not; at the next start of
/// this release, of the one before it (what was fetched may be handed out once more, unseen, and then goes), and of
/// this one after that.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN"]
fn a_crash_and_the_way_back_lose_and_repeat_nothing() {
    for back in [false, true] {
        let (mut mesh, mut all) = two_friends(&binary(), 60, "");
        let seen = say(&mut all, 0, 1, "seen", 7);
        assert_eq!(read(&mut all[1]), seen);
        let waiting = say(&mut all, 0, 1, "waiting", 5);
        std::thread::sleep(Duration::from_secs(2));
        let before = all_rows(&mesh);
        assert!(deleted(&mesh) >= 2 * (7 - AT_ONCE) as u64, "the crash comes while they lie there: {before:?}");
        mesh.nodes.iter_mut().for_each(|n| n.kill());
        if back {
            mesh.nodes.iter_mut().for_each(|n| n.bin = old());
        }
        mesh.start_all();
        let started = all_rows(&mesh);
        assert_eq!(read(&mut all[1]), waiting, "back {back}");
        for _ in 0..3 {
            assert!(read(&mut all[1]).is_empty() && read(&mut all[0]).is_empty(), "back {back}: nothing twice");
        }
        println!("CRASH back {back}: before {before:?}, started {started:?}, read {:?}", all_rows(&mesh));
        if back {
            until("the release before is rid of them", || deleted(&mesh) == 0);
        } else {
            assert!(started.iter().all(|r| r.1 == 0), "the start takes them out: {started:?}");
        }
        let more = say(&mut all, 0, 1, "after", 3);
        assert_eq!(read(&mut all[1]), more);
        if back {
            mesh.nodes.iter_mut().for_each(|n| n.bin = binary());
            (0..3).for_each(|i| mesh.restart(i));
            assert!(read(&mut all[1]).is_empty());
        }
    }
}

/// Stopped as an update stops it, a node leaves nothing that is deleted to the release before.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN"]
fn a_stop_leaves_nothing_deleted() {
    let (mut mesh, mut all) = two_friends(&binary(), 60, "");
    for (round, bin) in [old(), binary(), old()].into_iter().enumerate() {
        let seen = say(&mut all, 0, 1, &format!("seen {round}"), 6);
        assert_eq!(read_all(&mut all[1], 6, "seen"), seen);
        let waiting = say(&mut all, 0, 1, &format!("waiting {round}"), 4);
        for i in 0..3 {
            mesh.nodes[i].stop();
            assert_eq!(rows(&mesh, i).1, 0, "round {round}, node {i}");
            mesh.nodes[i].bin = bin.clone();
            mesh.nodes[i].begin();
            mesh.nodes[i].ready();
        }
        assert_eq!(read_all(&mut all[1], 4, "waiting"), waiting, "round {round}");
        assert!(read(&mut all[1]).is_empty());
    }
}

/// What only still lies there takes no room: an inbox read empty has room for as many as before.
#[test]
#[ignore = "needs OY_BIN"]
fn deleted_envelopes_take_no_room() {
    const ROOM: usize = 20;
    let (mesh, mut all) = two_friends(&binary(), 60, &format!("max_pending_per_device = {ROOM}"));
    for round in 0..4 {
        // Two places for what the apps say to each other themselves (a receipt).
        let said = say(&mut all, 0, 1, &format!("full {round}"), ROOM - 2);
        std::thread::sleep(Duration::from_millis(500));
        let mut got = read(&mut all[1]);
        got.extend(read(&mut all[1]));
        assert_eq!(got, said, "round {round}: room for all");
    }
    println!("ROOM {:?}", all_rows(&mesh));
    let collects = COLLECT_DELETES_S.load(Ordering::Relaxed) > 0;
    assert!(
        !collects || deleted(&mesh) >= 2 * (4 * (ROOM - 2) - AT_ONCE) as u64,
        "all lie there yet: {:?}",
        all_rows(&mesh)
    );
    // The limit itself still holds. The receipts that wait for the sender are not of this inbox.
    read_until_quiet(&mut all[..1]);
    let id = all[1].user_id().to_owned();
    for i in 0..ROOM + 5 {
        let _ = all[0].send(&id, Demo::Text(format!("over {i}")));
    }
    let most = all_rows(&mesh).iter().map(|r| r.0 - r.1).max().unwrap();
    assert!((ROOM as u64..=ROOM as u64 + 1).contains(&most), "{most} wait");
}

/// A node gone while others delete hears of it when it is back, and takes out what it held.
#[test]
#[ignore = "needs OY_BIN"]
fn a_node_that_was_away_takes_out_what_was_deleted_meanwhile() {
    let (mut mesh, mut all) = two_friends(&binary(), 2, "");
    all.push(register(Inside::new(&mesh.nodes[2].url, 0), "COLLECTTHIRD", None, &mesh.zk));
    befriend(&mut all, 2, 1);
    read_until_quiet(&mut all);
    let said = say(&mut all, 2, 1, "through 2", 6);
    std::thread::sleep(Duration::from_secs(1));
    assert!(rows(&mesh, 2).0 >= 6);
    mesh.nodes[2].kill();
    let mut got = Vec::new();
    until("it reads them without node 2", || {
        got.extend(all[1].sync(0).map(|e| texts(&e)).unwrap_or_default());
        all[1].acknowledge_only(|_| true);
        got.len() >= said.len()
    });
    assert_eq!(got, said);
    for _ in 0..10 {
        let _ = all[1].sync(0);
        std::thread::sleep(Duration::from_millis(300));
    }
    mesh.nodes[2].begin();
    mesh.nodes[2].ready();
    until("every node is rid of all", || {
        assert!(all.iter_mut().all(|c| read(c).is_empty()), "nothing twice");
        all_rows(&mesh).iter().all(|r| r.0 == 0)
    });
}

/// `n` Yos of each to each other, read by all: every one once, whichever node takes, holds and deletes it.
fn everyone(all: &mut [Client], what: &str, n: usize) {
    let mut want = vec![Vec::new(); all.len()];
    for from in 0..all.len() {
        for to in (0..all.len()).filter(|to| *to != from) {
            want[to].extend(say(all, from, to, &format!("{what}, {from} to {to}"), n));
        }
    }
    let mut got = vec![Vec::new(); all.len()];
    let end = Instant::now() + Duration::from_secs(20);
    while got.iter().map(Vec::len).sum::<usize>() < want.iter().map(Vec::len).sum() && Instant::now() < end {
        for (client, got) in all.iter_mut().zip(&mut got) {
            got.extend(read(client));
        }
    }
    for client in all.iter_mut() {
        assert!(read(client).is_empty(), "{what}: nothing twice");
    }
    for (got, want) in got.iter_mut().zip(&mut want) {
        got.sort();
        want.sort();
    }
    assert_eq!(got, want, "{what}");
}

/// A mesh of a release before, updated node by node, with nodes of both beside each other at each step; then one node
/// back after a crash, and forward again.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN"]
fn nodes_of_the_release_before_beside_it() {
    COLLECT_DELETES_S.store(30, Ordering::Relaxed);
    let mut mesh = Mesh::start(&old(), 3, "", &limits(""), false);
    let mut all = clients(&mesh, 3, 1);
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        befriend(&mut all, a, b);
    }
    read_until_quiet(&mut all);
    everyone(&mut all, "all old", 3);
    for i in 0..3 {
        // One waits while its node is updated.
        let waiting = say(&mut all, (i + 1) % 3, i, &format!("while {i} is updated"), 3);
        mesh.nodes[i].stop();
        mesh.nodes[i].bin = binary();
        mesh.nodes[i].begin();
        mesh.nodes[i].ready();
        assert_eq!(read(&mut all[i]), waiting);
        everyone(&mut all, &format!("{} of 3 updated", i + 1), 4);
        assert!(rows(&mesh, i).1 > 0, "node {i} collects: {:?}", all_rows(&mesh));
        assert!((i + 1..3).all(|j| rows(&mesh, j).1 == 0), "an old one does not: {:?}", all_rows(&mesh));
    }
    // One crashes while they lie there, and comes back as the release before.
    let waiting = say(&mut all, 0, 1, "over the crash", 3);
    mesh.nodes[1].kill();
    mesh.nodes[1].bin = old();
    mesh.nodes[1].begin();
    mesh.nodes[1].ready();
    println!("MIXED back: {:?}", all_rows(&mesh));
    assert_eq!(read(&mut all[1]), waiting);
    everyone(&mut all, "one back", 4);
    // Those of devices that fetch elsewhere lie there until they are handed out again or their tombstones go; this
    // release takes them out at its start.
    println!("MIXED later: {:?}", all_rows(&mesh));
    COLLECT_DELETES_S.store(0, Ordering::Relaxed);
    mesh.nodes[1].bin = binary();
    mesh.restart(1);
    assert_eq!(rows(&mesh, 1).1, 0);
    everyone(&mut all, "all new again", 4);
}

/// The mesh's leader handed over, then killed, while deleted envelopes lie there: what a node collects is its own.
#[test]
#[ignore = "needs OY_BIN"]
fn another_leader_while_they_lie_there() {
    collect(30);
    let mut mesh = Mesh::start(&binary(), 3, "", &limits(""), false);
    let mut all = clients(&mesh, 3, 1);
    for (a, b) in [(0, 1), (0, 2), (1, 2)] {
        befriend(&mut all, a, b);
    }
    read_until_quiet(&mut all);
    let leader = |mesh: &Mesh, without: Option<usize>| {
        let mut found = None;
        let end = Instant::now() + Duration::from_secs(60);
        while found.is_none() {
            let up = (0..3).filter(|i| Some(*i) != without);
            let said: Vec<_> = up.map(|i| (i, mesh.nodes[i].status())).collect();
            found = said.iter().find(|(_, s)| s["role"] == "leader").map(|(i, _)| *i);
            assert!(Instant::now() < end, "never a leader without {without:?}: {said:?}");
        }
        found.unwrap()
    };
    // With two of them voters only, the one left after a kill has no majority.
    until("three voters", || {
        let status = mesh.nodes[0].status();
        status["members"].as_array().unwrap().iter().filter(|m| m["voter"] == true).count() == 3
    });
    everyone(&mut all, "before", 4);
    let first = leader(&mesh, None);
    let said = mesh.nodes[first].command(&["leader-handoff"]);
    assert!(some_lie_there(&mesh));
    until("another leads", || leader(&mesh, None) != first);
    everyone(&mut all, &format!("handed over ({})", said.trim()), 4);
    let second = leader(&mesh, None);
    let to = (second + 1) % 3;
    let waiting = say(&mut all, (second + 2) % 3, to, "over the election", 4);
    let lay = all_rows(&mesh);
    mesh.nodes[second].kill();
    let third = leader(&mesh, Some(second));
    assert_ne!(third, second);
    let mut got = Vec::new();
    until("they come", || {
        got.extend(all[to].sync(0).map(|e| texts(&e)).unwrap_or_default());
        all[to].acknowledge_only(|_| true);
        got.len() >= waiting.len()
    });
    assert_eq!(got, waiting);
    mesh.nodes[second].begin();
    mesh.nodes[second].ready();
    println!("LEADER {first}, {second}, {third}: {lay:?}, back {:?}", all_rows(&mesh));
    everyone(&mut all, "all back", 4);
}

/// `collect_deletes_s = 0`: each envelope leaves with its own acknowledgement, as before; and more than 60 is refused.
#[test]
#[ignore = "needs OY_BIN"]
fn switched_off_each_leaves_at_once() {
    let (mut mesh, mut all) = two_friends(&binary(), 60, "");
    let said = say(&mut all, 0, 1, "on", 5);
    assert_eq!(read(&mut all[1]), said);
    assert!(some_lie_there(&mesh));
    collect(0);
    (0..3).for_each(|i| mesh.restart(i));
    for round in 0..5 {
        let said = say(&mut all, 0, 1, &format!("off {round}"), 5);
        assert_eq!(read_all(&mut all[1], 5, "off"), said);
        assert_eq!(deleted(&mesh), 0);
    }
}

/// A phone's line, which goes to one node or another.
struct Swing {
    at: AtomicUsize,
    lines: Vec<std::sync::Arc<Inside>>,
}

impl oy_client::Transport for Swing {
    fn request(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<oy_client::Response, String> {
        self.lines[self.at.load(Ordering::Relaxed)].request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        true
    }
}

/// While the versions are mixed: a phone back at a node of the release before (its fetch node stays the other one for
/// five minutes) waits there, and a Yo comes to the new nodes, in which envelopes it acknowledged still lie. The old node
/// asks them for the oldest one with a query that does not know of those. How late the Yo comes, five times.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN"]
fn a_phone_waiting_at_the_release_before_gets_its_yo() {
    collect(10);
    let mut mesh = Mesh::start(&old(), 3, "", &limits(""), false);
    for i in [0, 2] {
        mesh.nodes[i].stop();
        mesh.nodes[i].bin = binary();
        mesh.nodes[i].begin();
        mesh.nodes[i].ready();
    }
    let mut late = Vec::new();
    for round in 0..5 {
        let lines = mesh.urls().iter().map(|url| Inside::new(url, 0)).collect();
        let swing = std::sync::Arc::new(Swing { at: AtomicUsize::new(2), lines });
        let sender = register(Inside::new(&mesh.nodes[0].url, 0), &format!("SENDER{round}"), None, &mesh.zk);
        let phone = register(swing.clone(), &format!("PHONE{round}"), None, &mesh.zk);
        let mut all = vec![sender, phone];
        befriend(&mut all, 0, 1);
        read_until_quiet(&mut all);
        // At the old node, then at a new one: that is its fetch node now, and stays it.
        for at in [1, 2] {
            swing.at.store(at, Ordering::Relaxed);
            read(&mut all[1]);
            std::thread::sleep(Duration::from_secs(2));
        }
        let first = say(&mut all, 0, 1, "read before", 9);
        assert_eq!(read_all(&mut all[1], 9, "before"), first);
        let lying = all_rows(&mesh);
        swing.at.store(1, Ordering::Relaxed);
        read(&mut all[1]);
        let (sender, phone) = all.split_at_mut(1);
        let id = phone[0].user_id().to_owned();
        let (sent, came) = std::thread::scope(|scope| {
            let waits = scope.spawn(|| {
                let started = Instant::now();
                while started.elapsed() < Duration::from_secs(60) {
                    let events = phone[0].sync(25).unwrap();
                    phone[0].acknowledge_only(|_| true);
                    if texts(&events).iter().any(|text| text == "while it waits") {
                        return Instant::now();
                    }
                }
                panic!("never came");
            });
            std::thread::sleep(Duration::from_millis(1500));
            sender[0].send(&id, Demo::Text("while it waits".into())).unwrap();
            let sent = Instant::now();
            (sent, waits.join().unwrap())
        });
        let took = came.saturating_duration_since(sent).as_millis() as u64;
        println!("MIXED-WAIT round {round}: {took} ms; rows and deleted ones before: {lying:?}");
        late.push(took);
        assert!(read(&mut all[1]).is_empty(), "once");
    }
    late.sort_unstable();
    println!("MIXED-WAIT collected {} s: {late:?}", COLLECT_DELETES_S.load(Ordering::Relaxed));
    // 0.8.0 wakes no fetch that waits away from its fetch node (0.9.1 does): up to 25 s there, also with nothing collected
    // and with no other release beside it. There only that it comes, once.
    let said = std::process::Command::new(old()).arg("--version").output().unwrap().stdout;
    if String::from_utf8_lossy(&said).starts_with("oy 0.8.") {
        return;
    }
    // 4.4 to 6.1 s when the old node's query saw them, 0.03 to 2.3 s without any lying there.
    assert!(late[2] < 3_000, "{late:?}");
}
