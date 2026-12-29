//! Real releases in one group whose messages go encrypted once (spec 3.4): each keeps its state in a database of its own
//! and is run by its own build, another one opening the same file when it changes. By hand: `MEMBERS=1.0.3=path,RC1=path,…,new=path`, each `group_member.rs` built in that
//! release. Those of `ONCE` read such messages; the others get a delivery of their own.

mod one_node;

use one_node::{Folder, OneNode};
use oy_hub::config::AppConfig;
use serde_json::{json, Value};
use std::collections::BTreeMap;

const ONCE: [&str; 4] = ["RC3", "RC4", "RC5", "new"];
const DAY: u64 = 24 * 3_600_000;

struct Member {
    release: String,
    user: String,
    /// Its state as text, to look at; given to it only where the test changed it, else it opens its database.
    saved: Value,
    changed: bool,
    shown: BTreeMap<String, usize>,
    /// Requests to several at once, to one: since the last look.
    went: (u64, u64),
    dropped: Vec<String>,
}

struct Mixed {
    node: OneNode,
    folder: Folder,
    bins: BTreeMap<String, String>,
    group: String,
    ahead: u64,
    all: Vec<Member>,
}

impl Mixed {
    fn new(name: &str, releases: &[&str]) -> Mixed {
        let bins = std::env::var("MEMBERS").expect("MEMBERS");
        let bins = bins.split(',').map(|one| one.split_once('=').unwrap()).map(|(r, bin)| (r.into(), bin.into()));
        let node = one_node::serve(AppConfig { add_devices: true, ..AppConfig::for_tests("demo") });
        let (folder, bins) = (Folder::new("mixed"), bins.collect());
        let mut mixed = Mixed { node, folder, bins, group: String::new(), ahead: 0, all: Vec::new() };
        for (n, release) in releases.iter().enumerate() {
            mixed.all.push(Member {
                release: (*release).into(),
                user: String::new(),
                saved: Value::Null,
                changed: false,
                shown: BTreeMap::new(),
                went: (0, 0),
                dropped: Vec::new(),
            });
            mixed.does_as(n, &format!("{name}{n}"), json!([]));
        }
        let others: Vec<String> = mixed.all[1..].iter().map(|m| m.user.clone()).collect();
        mixed.does(0, json!([["group", name, others]]));
        mixed.settle(2);
        let id = mixed.group.clone();
        (1..releases.len()).for_each(|n| mixed.does(n, json!([["accept", id]])));
        mixed.settle(2);
        // Everyone wrote twice: everyone knows who reads what, and has each key.
        for round in 0..2 {
            (0..releases.len()).for_each(|n| mixed.says(n, &format!("hello {n} {round}")));
            mixed.settle(2);
        }
        for member in &mut mixed.all {
            assert_eq!(member.shown.len(), 2 * (releases.len() - 1), "{}: {:?}", member.release, member.shown);
            member.shown.clear();
            member.went = (0, 0);
        }
        mixed
    }

    fn does(&mut self, n: usize, steps: Value) {
        self.does_as(n, "", steps);
    }

    fn does_as(&mut self, n: usize, name: &str, steps: Value) {
        let file = self.folder.0.join("state.json");
        let member = &mut self.all[n];
        let build = usize::from(ONCE.contains(&member.release.as_str()));
        let db = self.folder.0.join(format!("{n}.sqlite"));
        let saved = std::mem::take(&mut member.changed).then(|| {
            // Made anew from it: the database of before and what is beside it go.
            for end in ["", "-wal", "-shm"] {
                let _ = std::fs::remove_file(self.folder.0.join(format!("{n}.sqlite{end}")));
            }
            member.saved.take()
        });
        let given = json!({
            "url": self.node.url, "zk": self.node.zk, "app": format!("demo/cli/{build}"), "ahead": self.ahead,
            "name": name, "steps": steps, "saved": saved, "db": db,
        });
        std::fs::write(&file, serde_json::to_vec(&given).unwrap()).unwrap();
        let ran = std::process::Command::new(&self.bins[&member.release]).env("STATE", &file).output().unwrap();
        assert!(ran.status.success(), "{}: {}", member.release, String::from_utf8_lossy(&ran.stdout));
        let mut out: Value = serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        assert!(out["saved"].is_object(), "{} did nothing", member.release);
        member.saved = out["saved"].take();
        member.user = out["user"].as_str().unwrap().into();
        for text in out["shown"].as_array().unwrap() {
            *member.shown.entry(text.as_str().unwrap().into()).or_default() += 1;
        }
        member.went.0 += out["went"][0].as_u64().unwrap();
        member.went.1 += out["went"][1].as_u64().unwrap();
        member.dropped.extend(serde_json::from_value::<Vec<String>>(out["dropped"].take()).unwrap());
        if let Some(id) = out["group"].as_str().filter(|id| !id.is_empty()) {
            self.group = id.into();
        }
    }

    fn says(&mut self, n: usize, text: &str) {
        let id = self.group.clone();
        self.does(n, json!([["say", id, text]]));
    }

    fn round(&mut self, n: usize) {
        self.does(n, json!([["round", ""]]));
    }

    fn settle(&mut self, times: usize) {
        for _ in 0..times {
            self.ahead += 3_600_001;
            (0..self.all.len()).for_each(|n| self.round(n));
        }
    }

    /// The sender keys of others are gone at `n`, whatever its release: what comes encrypted once waits there.
    fn lose_keys(&mut self, n: usize) {
        let records = self.all[n].saved["records"].as_object_mut().unwrap();
        let before = records.len();
        records.retain(|name, _| !name.starts_with("g/"));
        assert!(records.len() < before, "{} had no key", self.all[n].release);
        self.all[n].changed = true;
    }

    /// Whether something waits at `n` for its key.
    fn waits(&self, n: usize) -> bool {
        self.all[n].saved["state"]["waiting"].as_array().is_some_and(|w| !w.is_empty())
    }

    #[track_caller]
    fn once_at_each(&self, from: usize, texts: &[&str], how: &str) {
        for (n, member) in self.all.iter().enumerate().filter(|(n, _)| *n != from) {
            let at = format!("{how}: at {n} ({}), {:?}", member.release, member.dropped);
            for text in texts {
                assert_eq!(member.shown.get(*text), Some(&1), "{text}, {at}");
            }
            assert!(member.shown.values().all(|times| *times == 1), "{:?}, {at}", member.shown);
            assert!(!self.waits(n), "{at}: still waiting");
        }
    }
}

/// Everyone in one group, 1.0.3 to this build: each writes, and everyone shows it once. Then each that reads them loses
/// the others' keys, everyone writes, and it gets every message again, whichever release asks and whichever answers.
#[test]
#[ignore = "needs MEMBERS"]
fn every_release_in_one_group_gets_each_message_once() {
    let releases = ["new", "1.0.3", "RC1", "RC2", "RC3", "RC4", "RC5", "new"];
    let mut m = Mixed::new("ALL", &releases);
    for from in 0..releases.len() {
        let text = format!("from {from}");
        // Without the receipts of the rounds before.
        m.all[from].went = (0, 0);
        m.says(from, &text);
        let went = m.all[from].went;
        // Itself and those that do not read them aside.
        let expect = if ONCE.contains(&releases[from]) { (1, 3) } else { (0, 7) };
        assert_eq!(went, expect, "{}", releases[from]);
        m.settle(2);
        m.once_at_each(from, &[&text], releases[from]);
    }
    for loses in (0..releases.len()).filter(|n| ONCE.contains(&releases[*n])) {
        m.lose_keys(loses);
        let texts: Vec<String> = (0..releases.len()).map(|from| format!("{loses} asks {from}")).collect();
        for (from, text) in texts.iter().enumerate().filter(|(from, _)| *from != loses) {
            m.says(from, text);
        }
        m.round(loses);
        assert!(m.waits(loses), "{} at {loses}: nothing waits", releases[loses]);
        m.settle(4);
        for (from, text) in texts.iter().enumerate().filter(|(from, _)| *from != loses) {
            m.once_at_each(from, &[text], &format!("{} asks {}", releases[loses], releases[from]));
        }
    }
}

/// One of two changes its release, forward or back, after the message came without its key and before it is asked for,
/// asked, or answered; and back again after. It is shown once, and the next goes on as ever.
#[test]
#[ignore = "needs MEMBERS"]
fn a_change_of_release_in_between_loses_and_doubles_nothing() {
    for (n, old) in ["RC3", "RC4", "RC5"].into_iter().enumerate() {
        for (k, (from, to)) in [(old, "new"), ("new", old)].into_iter().enumerate() {
            let mut m = Mixed::new(&format!("SWAP{n}{k}X"), &[from, from, "new", "1.0.3"]);
            let mut step = 0;
            for who in [0, 1] {
                for when in 0..4 {
                    for (one, next) in [(from, to), (to, from)] {
                        step += 1;
                        let how = format!("{one} to {next}, {}, at {when}", ["the writer", "the reader"][who]);
                        assert_eq!(m.all[who].release, one);
                        let text = format!("text {step}");
                        m.lose_keys(1);
                        let swaps = |m: &mut Mixed, now: usize| {
                            if now == when {
                                m.all[who].release = next.into();
                            }
                        };
                        m.says(0, &text);
                        swaps(&mut m, 0);
                        m.round(1);
                        assert!(m.waits(1) || m.all[1].shown.contains_key(&text), "{how}: nothing waits");
                        swaps(&mut m, 1);
                        m.ahead += 61_000;
                        m.round(1);
                        swaps(&mut m, 2);
                        m.round(0);
                        swaps(&mut m, 3);
                        m.round(1);
                        // A day, for an answer the change made of no use.
                        m.settle(2);
                        m.ahead += DAY;
                        m.settle(3);
                        m.once_at_each(0, &[&text], &how);
                        let after = format!("after {step}");
                        m.says(0, &after);
                        m.settle(2);
                        m.once_at_each(0, &[&after], &how);
                    }
                }
            }
        }
    }
}

/// A phone on 1.0.3 is updated to this build, with a Yo waiting for it at the hub and its friends' in the group; one of
/// this build with a message that waits for its key goes back to RC5 and comes again. Nobody loses the group, their
/// name in it or a Yo, and each goes on writing.
#[test]
#[ignore = "needs MEMBERS"]
fn a_state_of_before_is_read_and_one_of_now_goes_back() {
    let mut m = Mixed::new("STATES", &["RC5", "1.0.3", "new", "RC2"]);
    let known = |m: &Mixed, n: usize| {
        let state = &m.all[n].saved["state"];
        let group = &state["groups"][&m.group];
        let friends: Vec<String> = state["contacts"].as_object().unwrap().keys().cloned().collect();
        (
            group["name"].clone(),
            group["members"].clone(),
            group["left"].clone(),
            friends,
            state["account_secret"].clone(),
        )
    };
    let says_and_all_have = |m: &mut Mixed, what: &str| {
        for from in 0..m.all.len() {
            let text = format!("{what} by {from}");
            m.says(from, &text);
            m.settle(3);
            m.once_at_each(from, &[&text], what);
        }
    };
    let before = known(&m, 1);
    m.says(0, "waits at the hub");
    m.all[1].release = "new".into();
    m.settle(3);
    m.once_at_each(0, &["waits at the hub"], "1.0.3 to new");
    assert_eq!(known(&m, 1), before, "1.0.3 to new");
    says_and_all_have(&mut m, "updated");

    let before = known(&m, 2);
    for (n, release) in ["RC5", "new", "RC5", "new"].into_iter().enumerate() {
        let text = format!("waits {n}");
        m.lose_keys(2);
        m.says(0, &text);
        m.round(2);
        assert!(m.waits(2), "{text}");
        m.all[2].release = release.into();
        m.settle(4);
        m.ahead += DAY;
        m.settle(3);
        m.once_at_each(0, &[&text], &format!("to {release}"));
        assert_eq!(known(&m, 2), before, "to {release}");
        says_and_all_have(&mut m, &format!("on {release} {n}"));
    }
}
