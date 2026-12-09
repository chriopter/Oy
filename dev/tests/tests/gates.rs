//! The release gates of Oy 0.7.0 (#37, "Any number of contacts, a thousand services"), against a real hub over
//! HTTP. Each is `#[ignore]`d: run on purpose.
//!
//! ```text
//! # cheap (CI job `gates`): seconds
//! cargo test --no-fail-fast -p oy-tests --test gates --test gates_prekeys -- --ignored friends_complete prekeys
//! # heavy (local, through ~/.cache/yo-cloud/slot.sh): 10k about 5 s, 100k about 20 s
//! cargo test -p oy-tests --test gates -- --ignored --nocapture --test-threads 1 big_account_10k big_account_100k
//! ```
//! Knobs: OY_GATE_SIZES (`10,10000`: other sizes, the first is the base), OY_GATE_LINK_MS (5000), OY_GATE_ANSWER_MS
//! (3000), OY_GATE_RSS_PERCENT (110), OY_GATE_REQUEST_SLACK (5), OY_GATE_OUT (a file each result is added to as a
//! JSON line). Each result is printed as `GATE-RESULT {json}` too.
//!
//! - `friends_complete_*` (cheap, CI's gates step): an account of 2,000 / 6,000 friends, 1 % of them blocked, writes
//!   its storage; a second device of it has every friend and every block.
//! - `big_account_*` (heavy, local): an account of 10k / 100k friends (blocks, groups, real contacts among them) links
//!   a new device and that device answers a Yo after a restart. The device runs in a process of its own (see the
//!   harness): its time to ready, to the first answer, its requests and its peak memory, against the same for an
//!   account of 10 (flat: the same within 10 %, the same requests within 5).

mod gate_harness;

use gate_harness::*;
use oy_client::demo::Demo;
use oy_client::Transport;
use serde_json::{json, Value};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// The child side of every gate: does nothing unless the harness started this binary as a child.
#[test]
#[ignore = "a gate's child process (the harness runs it)"]
fn gate_child() {
    child_main(|_| None);
}

/// Every 100th of the account's first `ghosts` friends blocked, written to the storage as a block from the app would
/// write it (a block of a user id no account has would ask the hub for it first: the storage's field directly).
fn block_every_100th(a: Client, transport: Arc<dyn Transport>, zk: &[u8], ghosts: u64) -> (Client, usize) {
    let mut saved = a.saved();
    let now = oy_client::wall_ms();
    let mut blocked = 0;
    for i in (0..ghosts).step_by(100) {
        if let Some(mut friend) = saved.state.lists.friend(&ghost(i)) {
            friend.blocked = oyip::seal::storage::Field { value: true, at: now };
            saved.state.insert_friend_for_tests(&ghost(i), friend);
            blocked += 1;
        }
    }
    saved.state.storage_dirty = true;
    (ready(Client::restore(transport, &saved).unwrap(), zk), blocked)
}

fn friends_complete(n: u64) {
    let hub = hub();
    let transport: Arc<dyn Transport> = http(&hub.url);
    let name = format!("FRIENDS{n}");
    let mut a = register(transport.clone(), &name, None, &hub.zk);
    for i in 0..n {
        a.set_friend(&ghost(i), None, None).unwrap();
    }
    let (mut a, blocked) = block_every_100th(a, transport.clone(), &hub.zk, n);
    let written = a.write_storage();
    // A storage too large for the hub is not written (`write_storage` keeps it due): what a new device gets then is
    // the last one written.
    assert!(written.is_ok(), "the storage of {n} friends: {written:?}");
    assert!(!a.saved().state.storage_dirty, "the storage of {n} friends was not written (still due)");
    let mut b = register(transport, &name, Some(a.account_secret()), &hub.zk);
    b.sync(0).unwrap();
    b.maintenance().unwrap();
    b.sync(0).unwrap();
    let friends = b.friends();
    let have = (friends.len(), friends.iter().filter(|f| f.blocked).count());
    assert_eq!(have, (n as usize, blocked), "friends and blocks on the second device (of {n}, {blocked} blocked)");
}

#[test]
#[ignore = "gate (cheap): see the module's doc"]
fn friends_complete_2000() {
    friends_complete(2_000);
}

#[test]
#[ignore = "gate (cheap): see the module's doc"]
fn friends_complete_6000() {
    friends_complete(6_000);
}

/// Real accounts among the friends: each written to (a session and a contact), one blocked, groups with them.
const REAL: usize = 8;

/// An account of `n` friends on the wire: `REAL` real accounts it wrote to (one blocked, the others in its groups),
/// the rest friends in its storage only, every 100th of them blocked; `n / 500` groups (at least one, at most 200).
/// Then a new device links (a child), and after a restart answers a Yo of a real friend (a child).
fn big_account(n: u64) -> Value {
    let started = Instant::now();
    let hub = hub();
    let transport: Arc<dyn Transport> = http(&hub.url);
    let mut reals: Vec<Client> =
        (0..REAL).map(|i| register(transport.clone(), &format!("GATEPAL{n}X{i}"), None, &hub.zk)).collect();
    for r in &mut reals {
        r.maintenance().unwrap();
    }
    let name = format!("BIGACCOUNT{n}");
    let mut a = register(transport.clone(), &name, None, &hub.zk);
    let ghosts = n.saturating_sub(REAL as u64);
    for i in 0..ghosts {
        a.set_friend(&ghost(i), None, None).unwrap();
    }
    let (mut a, ghost_blocks) = block_every_100th(a, transport.clone(), &hub.zk, ghosts);
    for r in &reals {
        a.send(r.user_id(), Demo::Text("hi".into())).unwrap();
    }
    a.maintenance().unwrap();
    let members: Vec<String> = reals.iter().map(|r| r.user_id().to_owned()).collect();
    let groups = (n / 500).clamp(1, 200) as usize;
    let mut group_errors = 0;
    for g in 0..groups {
        let two = vec![members[1 + g % (REAL - 2)].clone(), members[1 + (g + 1) % (REAL - 2)].clone()];
        group_errors += a.create_group(&format!("group {g}"), &two).is_err() as usize;
    }
    a.set_blocked(&members[REAL - 1], true).unwrap();
    // Written, or still due (too large for the hub: kept due, never written).
    let storage = match a.write_storage() {
        Err(e) => Some(e.to_string()),
        Ok(()) if a.saved().state.storage_dirty => Some("not written (still due)".to_owned()),
        Ok(()) => None,
    };
    let friends = a.friends();
    let expected = json!({
        "friends": friends.len(),
        "blocked": friends.iter().filter(|f| f.blocked).count(),
        "groups": a.groups().len(),
    });
    let fixture_ms = started.elapsed().as_millis() as u64;
    eprintln!("gate {n}: fixture in {fixture_ms} ms ({ghost_blocks} ghost blocks, {groups} groups): {expected}");

    let scratch = Scratch::new(&format!("big{n}"));
    let device = scratch.0.join("device");
    let vars = |extra: &[(&'static str, String)]| {
        let mut all = vec![
            ("OY_GATE_HUB", hub.url.clone()),
            ("OY_GATE_ZK", oyip::b64(&hub.zk)),
            ("OY_GATE_SECRET", hex(&a.account_secret())),
            ("OY_GATE_NAME", name.clone()),
            ("OY_GATE_DIR", device.display().to_string()),
        ];
        all.extend(extra.iter().cloned());
        all
    };
    let limit = Duration::from_secs(env_or("OY_GATE_CHILD_S", 300));
    let link = child("link", &vars(&[]), limit);
    // A real friend writes to the account: the new device starts again and answers.
    let ask = format!("gate ask {n}");
    let asker = &mut reals[0];
    minutes_later(asker, 2);
    asker.send(a.user_id(), Demo::Text(ask.clone())).unwrap();
    let answer = if link.is_ok() {
        child("answer", &vars(&[("OY_GATE_ASK", ask.clone())]), limit)
    } else {
        Err("no link".into())
    };
    let wanted = format!("re: {ask}");
    let answered = answer.is_ok()
        && (0..20).any(|_| {
            let got = asker.sync(1).unwrap_or_default();
            asker.acknowledge_only(|_| true);
            got.iter().any(text_is(&wanted))
        });
    json!({
        "n": n,
        "fixture_ms": fixture_ms,
        "storage_error": storage,
        "group_errors": group_errors,
        "expected": expected,
        "link": link.unwrap_or_else(|e| json!({ "error": e })),
        "answer": answer.unwrap_or_else(|e| json!({ "error": e })),
        "answer_arrived": answered,
    })
}

/// What fails of `r` against the account of 10 (`base`).
fn failures(base: &Value, r: &Value) -> Vec<String> {
    let mut bad = Vec::new();
    let n = r["n"].as_u64().unwrap();
    let mut check = |ok: bool, what: String| {
        if !ok {
            bad.push(format!("{n}: {what}"));
        }
    };
    let link_ms = env_or("OY_GATE_LINK_MS", 5_000);
    let answer_ms = env_or("OY_GATE_ANSWER_MS", 3_000);
    let slack = env_or("OY_GATE_REQUEST_SLACK", 5);
    let factor = env_or("OY_GATE_RSS_PERCENT", 110);
    check(r["group_errors"] == 0, format!("{} groups not made", r["group_errors"]));
    check(r["storage_error"].is_null(), format!("storage not written: {}", r["storage_error"]));
    let (link, answer) = (&r["link"], &r["answer"]);
    check(link["error"].is_null(), format!("link: {}", link["error"]));
    check(answer["error"].is_null(), format!("answer: {}", answer["error"]));
    check(r["answer_arrived"] == true, "the answer did not arrive".into());
    for what in ["friends", "blocked", "groups"] {
        check(
            link[what] == r["expected"][what],
            format!("{what} on the new device {} of {}", link[what], r["expected"][what]),
        );
    }
    let num = |v: &Value| v.as_u64().unwrap_or(u64::MAX);
    check(num(&link["ready_ms"]) <= link_ms, format!("linked and ready in {} ms (≤ {link_ms})", link["ready_ms"]));
    check(
        num(&answer["answer_ms"]) <= answer_ms,
        format!("first answer in {} ms (≤ {answer_ms})", answer["answer_ms"]),
    );
    check(
        num(&link["requests"]) <= num(&base["link"]["requests"]).saturating_add(slack),
        format!(
            "link sent {} requests, the account of 10 {} (top {})",
            link["requests"], base["link"]["requests"], link["top"]
        ),
    );
    check(
        num(&answer["requests"]) <= num(&base["answer"]["requests"]).saturating_add(slack),
        format!("start sent {} requests, the account of 10 {}", answer["requests"], base["answer"]["requests"]),
    );
    for (role, v) in [("link", link), ("answer", answer)] {
        let (peak, of_10) = (num(&v["rss_peak_kib"]), num(&base[role]["rss_peak_kib"]));
        check(
            peak.saturating_mul(100) <= of_10.saturating_mul(factor),
            format!("{role} peak memory {peak} KiB, the account of 10 {of_10} KiB (≤ {factor} %)"),
        );
    }
    bad
}

/// The account of 10 first (the base), then each size; every result as a line to `OY_GATE_OUT` if set.
fn big_gate(sizes: &[u64]) {
    let sizes: Vec<u64> = match std::env::var("OY_GATE_SIZES") {
        Ok(list) => list.split(',').map(|s| s.trim().parse().expect("OY_GATE_SIZES: numbers")).collect(),
        Err(_) => sizes.to_vec(),
    };
    let results: Vec<Value> = sizes.iter().map(|&n| big_account(n)).collect();
    let mut lines = String::new();
    for r in &results {
        println!("GATE-RESULT {r}");
        lines.push_str(&format!("{r}\n"));
    }
    if let Ok(path) = std::env::var("OY_GATE_OUT") {
        let old = std::fs::read_to_string(&path).unwrap_or_default();
        std::fs::write(&path, old + &lines).unwrap();
    }
    let bad: Vec<String> = results[1..].iter().flat_map(|r| failures(&results[0], r)).collect();
    let base_bad = failures(&results[0], &results[0]);
    assert!(base_bad.is_empty() && bad.is_empty(), "gate red:\n{}", [base_bad, bad].concat().join("\n"));
}

#[test]
#[ignore = "gate (heavy, local): see the module's doc"]
fn big_account_10k() {
    big_gate(&[10, 10_000]);
}

#[test]
#[ignore = "gate (heavy, local): see the module's doc"]
fn big_account_100k() {
    big_gate(&[10, 100_000]);
}
