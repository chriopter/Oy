//! A group's messages encrypted once (spec 3.4) from client to client over a real hub, the node of a mesh: which go so
//! and which over the sessions, and that each device shows each once, whatever the hub answers, whoever comes or goes
//! and wherever a process ends. `oy_client` itself fails when a place in a chain would leave with other content
//! (`left_once`), in every test there is.

mod mesh_harness;
mod one_node;

use mesh_harness::{register, Client, Inside};
use one_node::{Folder, OneNode};
use oy_client::demo::Demo;
use oy_client::receipts::Receipts;
use oy_client::statedb::{DbStore, Loaded, StateDb};
use oy_client::vault::{Migrated, VaultScope};
use oy_client::{AppContent, Event, Memory, Message, Push, Response, Saved, Transport};
use oy_hub::config::AppConfig;
use oyip::net::api::{self, GivenBack, GroupSent};
use oyip::seal::control;
use oyip::seal::vault::DoorSecret;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const KEY: [u8; 32] = [42; 32];

struct World {
    url: String,
    zk: Vec<u8>,
    /// From how many other accounts on at once; none: as apps do.
    least: Option<usize>,
    _node: Option<OneNode>,
}

/// One of small groups: to however few at once.
fn world() -> World {
    World { least: Some(1), ..as_apps() }
}

/// Where the line lies among a few.
fn from_four() -> World {
    World { least: Some(4), ..as_apps() }
}

fn as_apps() -> World {
    let app = AppConfig { add_devices: true, ..AppConfig::for_tests(mesh_harness::APP) };
    let node = one_node::serve(app);
    World { url: node.url.clone(), zk: node.zk.clone(), least: None, _node: Some(node) }
}

/// As an app asks: directly, like all it discovers.
fn takes_them(url: &str) -> bool {
    Client::hub_group_send(&mesh_harness::Line::new(url, 0)).unwrap()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// What becomes of a request.
enum Fate {
    /// Never seen by the hub.
    Says(u16, Vec<u8>),
    /// The hub does it, and this is the answer; none: lost.
    Done(Option<u16>),
}

fn inside(url: &str, build: u64) -> Arc<Inside> {
    Inside::with_app(url, 0, &format!("{}/cli/{build}", mesh_harness::APP))
}

type Hook = Box<dyn FnMut(&str) -> Option<Fate> + Send>;

/// How many requests are left before the one, whether once it is answered, and the state found then.
type End = (usize, bool, Option<Saved<Demo>>);

struct Wire {
    /// The node it reaches, and the app's build.
    inner: Mutex<Arc<Inside>>,
    build: u64,
    asked: Mutex<Vec<String>>,
    hook: Mutex<Option<Hook>>,
    store: Arc<Memory<Demo>>,
    /// The state as saved when the request of this number (from 0) came, and once it was answered.
    ends: Mutex<Option<End>>,
}

impl Wire {
    fn new(w: &World, build: u64) -> Arc<Wire> {
        Arc::new(Wire {
            inner: Mutex::new(inside(&w.url, build)),
            build,
            asked: Default::default(),
            hook: Default::default(),
            store: Default::default(),
            ends: Default::default(),
        })
    }

    /// From now on through another node.
    fn moves(&self, url: &str) {
        *self.inner.lock().unwrap() = inside(url, self.build);
    }

    fn hook(&self, hook: impl FnMut(&str) -> Option<Fate> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    /// To several accounts at once: `fate` for the next `times`.
    fn once_gets(&self, times: usize, fate: impl Fn() -> Fate + Send + 'static) {
        let mut left = times;
        self.hook(move |asked| {
            let hit = asked.ends_with(api::GROUP_SEND) && left > 0;
            hit.then(|| {
                left -= 1;
                fate()
            })
        });
    }

    /// Messages to several accounts, and deliveries to one, since the last look.
    fn went(&self) -> (usize, usize) {
        let asked = std::mem::take(&mut *self.asked.lock().unwrap());
        let once = asked.iter().filter(|a| a.ends_with(api::GROUP_SEND)).count();
        let alone = |a: &&String| a.starts_with(&format!("POST {}/", api::INBOX)) && !a.ends_with(api::INBOX_ACK);
        (once, asked.iter().filter(alone).count())
    }

    fn ending(&self, after: bool) {
        let mut ends = self.ends.lock().unwrap();
        if let Some((left, at, saved @ None)) = ends.as_mut() {
            if *left == 0 && *at == after {
                *saved = self.store.last();
            }
            // Counted once per request.
            if after && *left > 0 {
                *left -= 1;
            }
        }
    }
}

impl Transport for Wire {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let asked = format!("{method} {path}");
        self.asked.lock().unwrap().push(asked.clone());
        if path == api::GROUP_SEND {
            // Saved as it stands before the first byte leaves: a process that ends now never uses that place again.
            let saved = self.store.last().expect("saved").state;
            assert!(!saved.sent_once.is_empty(), "a message on its way that no restart would find");
        }
        self.ending(false);
        let inner = self.inner.lock().unwrap().clone();
        let fate = self.hook.lock().unwrap().as_mut().and_then(|hook| hook(&asked));
        let answer = match fate {
            Some(Fate::Says(status, body)) => Ok(Response { status, body }),
            Some(Fate::Done(told)) => {
                inner.request(method, path, headers, body)?;
                match told {
                    Some(status) => Ok(Response { status, body: Vec::new() }),
                    None => Err("its answer lost".into()),
                }
            }
            None => inner.request(method, path, headers, body),
        };
        self.ending(true);
        answer
    }

    fn authenticated(&self) -> bool {
        true
    }
}

struct Phone {
    client: Client,
    wire: Arc<Wire>,
    shown: BTreeMap<String, usize>,
}

impl Phone {
    /// A new account, or the next device of `of`.
    fn new(w: &World, name: &str, of: Option<&Phone>) -> Phone {
        let wire = Wire::new(w, 1);
        let mut client = register(wire.clone(), name, of.map(|p| p.client.account_secret()), &w.zk);
        client.persist_to(wire.store.clone(), KEY).unwrap();
        client.set_group_send(takes_them(&w.url)).unwrap();
        w.least.iter().for_each(|least| client.set_least_at_once_for_tests(*least));
        Phone { client, wire, shown: BTreeMap::new() }
    }

    fn restart(&mut self, w: &World, saved: &Saved<Demo>) {
        self.client = Client::restore(self.wire.clone(), saved).unwrap();
        self.client.set_zk_params(&w.zk).unwrap();
        w.least.iter().for_each(|least| self.client.set_least_at_once_for_tests(*least));
        self.client.persist_to(self.wire.store.clone(), KEY).unwrap();
    }

    /// Another build of the app on the same phone.
    fn build(&mut self, w: &World, build: u64) {
        let saved = self.client.saved();
        self.wire = Wire::new(w, build);
        self.restart(w, &saved);
    }

    fn clock(&mut self, ahead: &Arc<AtomicU64>) {
        let ahead = ahead.clone();
        self.client.set_clock(Arc::new(move || oy_client::wall_ms() + ahead.load(Relaxed)));
    }

    /// A release before opens the state, and saves it without what it does not know; one that reads the sessions on
    /// demand `leaves` the keys beside them.
    fn goes_back(&mut self, w: &World, ahead: &Arc<AtomicU64>, leaves: bool) {
        self.build(w, 0);
        let mut saved = self.client.saved();
        one_node::left_by_a_release_before(&mut saved, leaves);
        self.restart(w, &saved);
        self.clock(ahead);
        self.client.say_no_reads_for_tests();
    }

    fn comes_back(&mut self, w: &World, ahead: &Arc<AtomicU64>, leaves: bool) {
        self.goes_back(w, ahead, leaves);
        self.build(w, 1);
        self.clock(ahead);
    }

    fn take(&mut self, events: Vec<Event<Demo>>) {
        self.client.acknowledge_only(|_| true);
        for event in events {
            match event {
                Event::GroupMessage { content: Demo::Text(text), .. } => *self.shown.entry(text).or_default() += 1,
                Event::GroupMessage { content: Demo::Media(media), .. } => {
                    *self.shown.entry(format!("photo {:?}", media.id)).or_default() += 1;
                }
                _ => {}
            }
        }
    }

    fn say(&mut self, group: &str, text: &str) {
        let events = self.client.send_group(group, Demo::Text(text.into())).unwrap_or_default();
        self.take(events);
    }

    /// A photo to the group; as what it is counted.
    fn shows(&mut self, group: &str) -> String {
        let (fetches, _) = self.client.open_group(group).unwrap();
        let (media, sealed) = oy_client::media::seal(b"a dog", 1, 1).unwrap();
        self.client.upload(&media, fetches).unwrap().send(&sealed).unwrap();
        let name = format!("photo {:?}", media.id);
        let events = self.client.send_group(group, Demo::Media(media)).unwrap();
        self.take(events);
        name
    }

    fn round(&mut self) {
        let events = self.client.sync(0).unwrap_or_default();
        self.take(events);
        _ = self.client.after_sync();
        let events = self.client.maintenance().unwrap_or_default();
        self.take(events);
    }
}

fn settle(phones: &mut [Phone]) {
    for _ in 0..4 {
        for phone in &mut *phones {
            phone.client.pass_time_for_tests(3_600_001);
            phone.round();
        }
    }
}

/// `accounts` in one group, each with `devices`; everyone wrote to it once, so everyone knows who reads what.
fn group(w: &World, name: &str, accounts: usize, devices: usize) -> (Vec<Phone>, String) {
    let (mut phones, id) = silent_group(w, name, accounts, devices);
    for (i, phone) in phones.iter_mut().enumerate() {
        phone.say(&id, &format!("hello {i}"));
    }
    settle(&mut phones);
    for phone in &mut phones {
        phone.shown.clear();
        phone.wire.went();
    }
    (phones, id)
}

fn silent_group(w: &World, name: &str, accounts: usize, devices: usize) -> (Vec<Phone>, String) {
    let mut phones: Vec<Phone> = (0..accounts).map(|i| Phone::new(w, &format!("{name}{i}"), None)).collect();
    let ids: Vec<String> = phones[1..].iter().map(|p| p.client.user_id().to_owned()).collect();
    let id = phones[0].client.create_group(name, &ids).unwrap().0;
    settle(&mut phones);
    for phone in &mut phones[1..] {
        phone.client.accept_group(&id).unwrap();
    }
    for i in 0..accounts * (devices - 1) {
        let next = Phone::new(w, &format!("{name}{}", i % accounts), Some(&phones[i % accounts]));
        phones.push(next);
    }
    settle(&mut phones);
    (phones, id)
}

/// Every phone that `gets` it shows each of `texts` once, and nobody anything twice.
#[track_caller]
fn all_have(phones: &mut [Phone], from: usize, gets: impl Fn(usize) -> bool, texts: &[&str]) {
    settle(phones);
    let sender = phones[from].client.user_id().to_owned();
    for (i, phone) in phones.iter().enumerate().filter(|(_, p)| p.client.user_id() != sender) {
        let says = phone.client.drop_reasons();
        for text in texts {
            let times = phone.shown.get(*text).copied().unwrap_or(0);
            assert_eq!(times, gets(i) as usize, "{text} at {i}: {:?} {says:?}", phone.shown);
        }
        assert!(phone.shown.values().all(|n| *n == 1), "at {i}: {:?}", phone.shown);
        assert_eq!(phone.client.saved().state.waiting.len(), 0, "at {i}");
    }
    assert_eq!(phones[from].client.waiting(), 0, "{:?}", phones[from].client.outbox_view());
}

/// The first brings the key, each to its account; then one request for all of them. A group from before moves so by
/// itself: nobody does anything, nothing goes for the keys alone.
#[test]
fn from_the_second_on_one_request_reaches_everyone() {
    let w = world();
    let (mut phones, id) = group(&w, "ONCE", 4, 1);
    phones[0].say(&id, "one");
    assert_eq!(phones[0].wire.went(), (0, 3));
    for text in ["two", "three"] {
        phones[0].say(&id, text);
        assert_eq!(phones[0].wire.went(), (1, 0), "{text}");
    }
    all_have(&mut phones, 0, |_| true, &["one", "two", "three"]);
    // Each has a chain of its own.
    phones[1].wire.went();
    phones[1].say(&id, "four");
    phones[1].say(&id, "five");
    assert_eq!(phones[1].wire.went(), (1, 3));
    all_have(&mut phones, 1, |_| true, &["four", "five"]);
}

/// Only one ever writes, the others' receipts say that they read them: the first message says it of the writer, the
/// second brings the key, the third is one request.
#[test]
fn who_only_reads_is_reached_so_too() {
    let w = world();
    let (mut phones, id) = silent_group(&w, "READ", 4, 1);
    phones[0].wire.went();
    for (text, went) in [("one", (0, 3)), ("two", (0, 3)), ("three", (1, 0)), ("four", (1, 0))] {
        phones[0].say(&id, text);
        assert_eq!(phones[0].wire.went(), went, "{text}");
        all_have(&mut phones, 0, |_| true, &[text]);
        phones[0].wire.went();
    }
}

/// The same with receipts as rare as they get, a message a day: once each reader's session owed one, on the tenth day.
#[test]
fn rare_receipts_only_take_longer() {
    let w = world();
    let (mut phones, id) = silent_group(&w, "RARE", 4, 1);
    let rare = Receipts::Rare { after: Receipts::AFTER_MAX };
    phones.iter_mut().for_each(|phone| phone.client.set_receipts(rare, rare).unwrap());
    phones[0].wire.went();
    let mut day = 0;
    loop {
        day += 1;
        let text = format!("day {day}");
        phones[0].say(&id, &text);
        let went = phones[0].wire.went();
        phones.iter_mut().for_each(|phone| phone.client.pass_receipt_time_for_tests(86_400_000));
        all_have(&mut phones, 0, |_| true, &[&text]);
        phones[0].wire.went();
        if went == (1, 0) {
            break;
        }
        assert!(day < 11, "never at once");
    }
}

/// One whose app never says that it reads them, and one nothing is ever heard of: each gets its own delivery for good,
/// without a key in it, and all others are reached at once all the same.
#[test]
fn who_never_says_it_costs_only_their_own_delivery() {
    let w = world();
    for silent in [false, true] {
        let (mut phones, id) = silent_group(&w, if silent { "SILENT" } else { "OLDAPP" }, 4, 1);
        match silent {
            true => phones[3].wire.hook(|asked| {
                let theirs = asked.starts_with("POST /v1/inbox/") && !asked.ends_with(api::INBOX_ACK);
                theirs.then(|| Fate::Says(503, Vec::new()))
            }),
            false => {
                phones[3].build(&w, 0);
                phones[3].client.say_no_reads_for_tests();
                phones[3].say(&id, "hello");
            }
        }
        settle(&mut phones);
        phones[0].wire.went();
        for n in 0..6 {
            let text = n.to_string();
            phones[0].say(&id, &text);
            assert_eq!(phones[0].wire.went(), if n < 2 { (0, 3) } else { (1, 1) }, "{n}, silent: {silent}");
            all_have(&mut phones, 0, |_| true, &[&text]);
            phones[0].wire.went();
            let state = phones[0].client.saved().state;
            let sent = state.contacts.get(phones[3].client.user_id()).unwrap().sent.iter().last().unwrap().clone();
            assert_eq!(control::sender_key_in(&sent).is_some(), n == 1, "{n}, silent: {silent}");
        }
    }
}

/// A phone goes back to a release before with messages waiting that release cannot read, and comes back: each is shown
/// once, whether the writer wrote meanwhile (over the session then) or not. With the keys from before, if that release
/// left them, they are read from the hub, whatever else was written; else they are asked for.
#[test]
fn a_phone_that_goes_back_and_comes_again_loses_nothing() {
    let w = world();
    for (name, waits, wrote, leaves) in
        [("BACKW", 15, true, false), ("BACKS", 15, false, false), ("BACKL", 15, true, true), ("BACKM", 95, false, true)]
    {
        let (mut phones, id) = group(&w, name, 3, 1);
        let ahead = ahead(&mut phones);
        phones[0].say(&id, "key");
        if leaves {
            phones[1].round();
        }
        let mut texts: Vec<String> = (0..waits).map(|n| format!("waits {n}")).collect();
        texts.iter().for_each(|text| phones[0].say(&id, text));
        assert_eq!(phones[0].wire.went().0, texts.len());
        phones[1].goes_back(&w, &ahead, leaves);
        phones[1].round();
        assert_eq!(phones[1].shown.len(), 1, "the key's message: {:?}", phones[1].shown);
        if wrote {
            phones[0].say(&id, "meanwhile");
            texts.push("meanwhile".into());
            phones[0].round();
            phones[1].round();
            assert_eq!(phones[1].shown.len(), 1 + texts.len(), "{:?}", phones[1].shown);
        }
        if leaves {
            // More than the writer keeps to send again.
            let to = phones[1].client.user_id().to_owned();
            for n in 0..100 {
                phones[0].client.send(&to, Demo::Text(format!("alone {n}"))).unwrap();
            }
        }
        phones[1].comes_back(&w, &ahead, leaves);
        hours(&mut phones, &ahead, 4);
        all_have(&mut phones, 0, |_| true, &texts.iter().map(String::as_str).collect::<Vec<_>>());
    }
}

/// From now on all clocks go ahead together.
fn ahead(phones: &mut [Phone]) -> Arc<AtomicU64> {
    let ahead = Arc::new(AtomicU64::new(0));
    phones.iter_mut().for_each(|phone| phone.clock(&ahead));
    ahead
}

fn hours(phones: &mut [Phone], ahead: &AtomicU64, hours: usize) {
    for _ in 0..hours {
        ahead.fetch_add(3_600_001, Relaxed);
        settle(phones);
    }
}

/// As the hub is asked where nothing is switched on: nothing of it, and as many requests.
#[test]
fn switched_off_nothing_changes() {
    let w = world();
    let (mut phones, id) = group(&w, "OFF", 3, 1);
    phones[0].client.set_group_send(false).unwrap();
    for text in ["one", "two", "three"] {
        phones[0].say(&id, text);
        assert_eq!(phones[0].wire.went(), (0, 2), "{text}");
    }
    assert!(phones[0].client.saved().state.own_chains.is_empty());
    // On in operation, and off with one on its way.
    phones[0].client.set_group_send(true).unwrap();
    phones[0].say(&id, "four");
    phones[0].wire.once_gets(1, || Fate::Done(None));
    phones[0].say(&id, "five");
    assert_eq!(phones[0].wire.went(), (1, 2));
    phones[0].client.set_group_send(false).unwrap();
    phones[0].say(&id, "six");
    all_have(&mut phones, 0, |_| true, &["one", "two", "three", "four", "five", "six"]);
    let went = phones[0].wire.went();
    assert_eq!(went.0, 0, "{went:?}");
}

/// A group made and used with a release before, whose people update one after the other, in some order, while it is used
/// and changed: nobody does anything for it, no update sends or shows anything or changes the group, no message costs
/// more requests than before, each is shown once, and in the end one request reaches everyone, with a photo too.
#[test]
fn an_existing_group_moves_over_by_itself() {
    let w = from_four();
    for (n, order) in [[0, 1, 2, 3, 4, 5], [5, 2, 0, 4, 1, 3]].into_iter().enumerate() {
        let (mut phones, id) = silent_group(&w, &format!("MOVES{n}X"), 6, 1);
        let ahead = ahead(&mut phones);
        phones.iter_mut().for_each(|phone| phone.goes_back(&w, &ahead, false));
        let mut members = 6;
        // One after the other says something, or shows it.
        let used = |phones: &mut [Phone], members: usize, at: &str| {
            for from in 0..phones.len() {
                phones[from].wire.went();
                let what = match from % 3 {
                    0 => phones[from].shows(&id),
                    _ => {
                        let text = format!("{at} by {from}");
                        phones[from].say(&id, &text);
                        text
                    }
                };
                let (once, alone) = phones[from].wire.went();
                assert!(once + alone < members, "{what}: {once} and {alone} for {members}");
                all_have(phones, from, |_| true, &[&what]);
            }
        };
        used(&mut phones, members, "before");
        for (step, who) in order.into_iter().enumerate() {
            let view =
                |p: &Phone| p.client.groups().into_iter().map(|g| (g.id, g.revision, g.name)).collect::<Vec<_>>();
            settle(&mut phones);
            let (before, shown) = (view(&phones[who]), phones[who].shown.clone());
            phones[who].comes_back(&w, &ahead, false);
            phones[who].client.set_group_send(takes_them(&w.url)).unwrap();
            phones[who].round();
            assert_eq!(phones[who].wire.went(), (0, 0), "an update sends nothing");
            assert_eq!((view(&phones[who]), &phones[who].shown), (before, &shown), "nor shows any");
            let events = match step {
                1 => phones[who].client.rename_group(&id, "NAMED").unwrap(),
                2 => {
                    let mut next = Phone::new(&w, &format!("MOVES{n}NEXT"), None);
                    next.clock(&ahead);
                    next.goes_back(&w, &ahead, false);
                    let user = next.client.user_id().to_owned();
                    phones.push(next);
                    members += 1;
                    phones[who].client.add_to_group(&id, &[user]).unwrap()
                }
                _ => Vec::new(),
            };
            phones[who].take(events);
            settle(&mut phones);
            if step == 2 {
                phones[6].client.accept_group(&id).unwrap();
                settle(&mut phones);
            }
            used(&mut phones, members, &format!("step {step}"));
        }
        // The one added still has the release before: all others at once, that one alone.
        used(&mut phones, members, "nearly");
        phones[0].say(&id, "but one");
        phones[0].wire.went();
        phones[0].say(&id, "but one again");
        assert_eq!(phones[0].wire.went(), (1, 1));
        phones[6].comes_back(&w, &ahead, false);
        phones[6].client.set_group_send(takes_them(&w.url)).unwrap();
        used(&mut phones, members, "all");
        used(&mut phones, members, "all again");
        for phone in &mut phones {
            phone.wire.went();
            phone.say(&id, "at once");
            assert_eq!(phone.wire.went(), (1, 0));
            phone.shows(&id);
            assert_eq!(phone.wire.went(), (1, 0), "a photo");
            let groups = phone.client.groups();
            assert_eq!((groups.len(), &groups[0].id, groups[0].name.as_str()), (1, &id, "NAMED"));
        }
    }
}

/// As apps do: in a group of 19 each gets a delivery of its own as ever, and no key goes; from 20 on one request
/// reaches everyone.
#[test]
fn from_twenty_members_on_one_request_reaches_everyone() {
    let w = as_apps();
    for (name, members, first, next) in [("NINETEEN", 19, (0, 18), (0, 18)), ("TWENTY", 20, (0, 19), (1, 0))] {
        let (mut phones, id) = group(&w, name, members, 1);
        for (text, went) in [("one", first), ("two", next), ("three", next)] {
            phones[0].say(&id, text);
            assert_eq!(phones[0].wire.went(), went, "{members} members: {text}");
        }
        assert_eq!(phones[0].client.saved().state.own_chains.is_empty(), members < 20);
        all_have(&mut phones, 0, |_| true, &["one", "two", "three"]);
    }
}

/// Which form goes by how many accounts can read it, not by their devices: over the line (here four) at once, below it
/// as ever and without a key in it. Over that line and back, no place in the chain is used twice, and whoever had the key and is
/// out reads nothing once there are enough again.
#[test]
fn the_form_goes_by_how_many_accounts_read_it() {
    let w = from_four();
    let (mut phones, id) = group(&w, "TWODEV", 4, 2);
    for text in ["one", "two", "three"] {
        phones[0].say(&id, text);
        assert_eq!(phones[0].wire.went(), (0, 3), "three accounts, six devices: {text}");
    }
    assert!(phones[0].client.saved().state.own_chains.is_empty());

    let (mut phones, id) = group(&w, "LINE", 4, 1);
    let chain = |p: &Phone| p.client.saved().state.own_chains.get(&id).map(|chain| (chain.since, chain.used));
    // What went, and whether a key was in it.
    let says = |phones: &mut Vec<Phone>, text: &str| {
        phones[0].wire.went();
        phones[0].say(&id, text);
        let went = phones[0].wire.went();
        let state = phones[0].client.saved().state;
        let sent = state.contacts.get(phones[1].client.user_id()).unwrap().sent.iter().last().unwrap().clone();
        all_have(phones, 0, |_| true, &[text]);
        (went, control::sender_key_in(&sent).is_some())
    };
    let comes = |phones: &mut Vec<Phone>, name: &str| {
        let next = Phone::new(&w, name, None);
        let user = next.client.user_id().to_owned();
        let events = phones[0].client.add_to_group(&id, &[user]).unwrap();
        phones[0].take(events);
        phones.push(next);
        settle(phones);
        phones.last_mut().unwrap().client.accept_group(&id).unwrap();
        settle(phones);
        phones.last_mut().unwrap().say(&id, &format!("{name} is here"));
        settle(phones);
    };
    assert_eq!(says(&mut phones, "three read it"), ((0, 3), false));
    assert_eq!(chain(&phones[0]), None);
    comes(&mut phones, "LINE4");
    assert_eq!(says(&mut phones, "the fourth"), ((0, 4), true));
    assert_eq!(says(&mut phones, "at once"), ((1, 0), false));
    let first = chain(&phones[0]).unwrap();
    // One steps back to a build that does not read it, and says so.
    phones[4].build(&w, 0);
    phones[4].client.say_no_reads_for_tests();
    phones[4].say(&id, "back");
    settle(&mut phones);
    assert_eq!(says(&mut phones, "three again"), ((0, 4), false));
    assert_eq!(chain(&phones[0]), Some(first), "kept, and not used");
    let mut saved = phones[4].client.saved();
    saved.state.epoch = None;
    phones[4].wire = Wire::new(&w, 1);
    phones[4].restart(&w, &saved);
    phones[4].say(&id, "forward");
    settle(&mut phones);
    assert_eq!(says(&mut phones, "its key again"), ((0, 4), true));
    assert_eq!(says(&mut phones, "at once again"), ((1, 0), false));
    assert_eq!(chain(&phones[0]), Some((first.0, first.1 + 1)), "the same goes on");
    // One who has the key is out: below the line it stays as it is, over it there is a new one.
    let user = phones[4].client.user_id().to_owned();
    let events = phones[0].client.remove_from_group(&id, &[user]).unwrap();
    phones[0].take(events);
    settle(&mut phones);
    let mut out = [phones.pop().unwrap()];
    assert_eq!(says(&mut phones, "without them"), ((0, 3), false));
    let key = phones[0].client.saved().state.own_chains[&id].record.clone();
    comes(&mut phones, "LINE5");
    assert_eq!(says(&mut phones, "a new key"), ((0, 4), true));
    assert_ne!(phones[0].client.saved().state.own_chains[&id].record, key);
    assert_eq!(chain(&phones[0]).unwrap().1, 0, "from its first place");
    assert_eq!(says(&mut phones, "at once with it"), ((1, 0), false));
    settle(&mut out);
    assert!(["without them", "a new key", "at once with it"].iter().all(|text| !out[0].shown.contains_key(*text)));
}

/// This account's key waits for a member who was told it twice today: what goes to several at once does not wait behind it.
#[test]
fn a_key_that_waits_holds_nothing_back() {
    let w = world();
    let (mut phones, id) = group(&w, "WORD", 4, 1);
    phones[0].say(&id, "one");
    all_have(&mut phones, 0, |_| true, &["one"]);
    let user = phones[1].client.user_id().to_owned();
    let mut saved = phones[0].client.saved();
    let state = &mut saved.state;
    let contact = state.contacts.get_mut(&user).unwrap();
    contact.profile_key = None;
    contact.words_unanswered = vec![oy_client::wall_ms(); 2];
    let word = Demo::from_control(control::Control::ProfileKey(state.profile_key.unwrap()));
    let word = Message { sent_at_ms: oy_client::wall_ms(), group: None, content: word }.encode().unwrap();
    let plain = oyip::encode(&oyip::seal::envelope::Plain { to: None, content: word.into() });
    let (queued_at, seq) = (oy_client::wall_ms(), state.next_seq + 1);
    state.next_seq = seq;
    let word = oy_client::state::Outgoing { queued_at, seq, user, plain, ..Default::default() };
    state.outbox.push_back(word);
    phones[0].restart(&w, &saved);
    phones[0].wire.went();
    for text in ["two", "three"] {
        phones[0].say(&id, text);
        assert_eq!(phones[0].wire.went(), (1, 0), "{text}");
        let left: Vec<u64> = phones[0].client.saved().state.outbox.iter().map(|o| o.seq).collect();
        assert_eq!(left, [seq], "the key alone waits");
    }
}

/// Accounts of two devices: one request for all of them.
#[test]
fn every_device_of_an_account_gets_it() {
    let w = world();
    let (mut phones, id) = group(&w, "TWO", 3, 2);
    phones[0].say(&id, "one");
    phones[0].wire.went();
    phones[0].say(&id, "two");
    assert_eq!(phones[0].wire.went().0, 1);
    all_have(&mut phones, 0, |_| true, &["one", "two"]);
}

fn given_back(accounts: &[String], reason: u8) -> Fate {
    let user = |id: &String| -> oyip::UserId {
        let bytes: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&id[2 * i..2 * i + 2], 16).unwrap()).collect();
        bytes.try_into().unwrap()
    };
    let back = accounts.iter().map(|id| GivenBack { user: user(id), reason, devices: Vec::new() }).collect();
    Fate::Says(202, oyip::encode(&GroupSent { back }))
}

/// "Later" is ordinary: the same goes again, to nobody alone, with no other place in the chain and nothing to see; what
/// comes after it waits for it.
#[test]
fn later_is_the_same_again() {
    let w = world();
    let (mut phones, id) = group(&w, "LATER", 3, 1);
    phones[0].say(&id, "key");
    type Case = (&'static str, usize, fn() -> Fate);
    let cases: [Case; 5] = [
        ("three times no", 3, || Fate::Says(503, Vec::new())),
        ("stored, and no", 1, || Fate::Done(Some(503))),
        ("stored, and nothing", 1, || Fate::Done(None)),
        ("the address's limit", 1, || Fate::Says(429, b"ip 20".to_vec())),
        ("a recipient's limit", 1, || Fate::Says(429, b"pair 20".to_vec())),
    ];
    for (what, times, fate) in cases {
        phones[0].wire.went();
        let used = |p: &Phone| p.client.saved().state.own_chains[&id].used;
        let before = used(&phones[0]);
        phones[0].wire.once_gets(times, fate);
        let (one, two) = (format!("{what} 1"), format!("{what} 2"));
        phones[0].say(&id, &one);
        assert_eq!(phones[0].wire.went(), (1, 0), "{what}");
        let kept = phones[0].client.saved().state.sent_once.clone();
        assert_eq!(kept.len(), 1, "{what}");
        if what.contains("limit") {
            phones[0].round();
            assert_eq!(phones[0].wire.went(), (0, 0), "{what}: asked in the pause");
            phones[0].client.pass_time_for_tests(41_000);
        }
        while phones[0].client.waiting() > 0 {
            assert_eq!(phones[0].client.saved().state.sent_once, kept, "{what}");
            _ = phones[0].client.maintenance();
            let went = phones[0].wire.went();
            assert!(went.0 > 0 && went.1 == 0, "{what}: {went:?}");
        }
        phones[0].say(&id, &two);
        assert_eq!((phones[0].wire.went(), used(&phones[0])), ((1, 0), before + 2), "{what}");
        all_have(&mut phones, 0, |_| true, &[&one, &two]);
        assert!(!phones[0].client.outbox_view().iter().any(|_| true), "{what}");
    }
}

/// Whatever keeps it from an account sends it there alone, in the same step, with what it said.
#[test]
fn what_cannot_go_at_once_goes_alone() {
    let w = world();
    let (mut phones, id) = group(&w, "ALONE", 3, 1);
    let ids: Vec<String> = phones[1..].iter().map(|p| p.client.user_id().to_owned()).collect();
    let says = |status: u16| move || Fate::Says(status, Vec::new());
    for reason in [api::BACK_FULL, api::BACK_UNKNOWN, api::BACK_LATER, 9] {
        let text = format!("back {reason}");
        phones[0].say(&id, &format!("key {reason}"));
        phones[0].wire.went();
        let ids = ids.clone();
        phones[0].wire.once_gets(1, move || given_back(&ids, reason));
        phones[0].say(&id, &text);
        assert_eq!((phones[0].wire.went(), phones[0].client.waiting()), ((1, 2), 0), "{text}");
        all_have(&mut phones, 0, |_| true, &[&text]);
        // One does not hold up the others: at once again with the next.
        phones[0].wire.went();
        phones[0].say(&id, &format!("after {text}"));
        assert_eq!(phones[0].wire.went(), (1, 0), "{text}");
    }
    for status in [400, 413, 403, 404] {
        phones[0].client.set_group_send(true).unwrap();
        let text = format!("no {status}");
        phones[0].say(&id, &format!("key {status}"));
        phones[0].wire.went();
        phones[0].wire.once_gets(1, says(status));
        phones[0].say(&id, &text);
        assert_eq!((phones[0].wire.went(), phones[0].client.waiting()), ((1, 2), 0), "{text}");
        all_have(&mut phones, 0, |_| true, &[&text]);
        assert_eq!(phones[0].client.saved().state.group_send, status != 404);
    }
    // An answer nobody can read: whoever has it shows it once.
    phones[0].client.set_group_send(true).unwrap();
    phones[0].say(&id, "key");
    phones[0].wire.once_gets(1, || Fate::Done(Some(202)));
    phones[0].say(&id, "unread");
    all_have(&mut phones, 0, |_| true, &["unread"]);
}

/// A device the sender does not know of: that account alone is written to again, and it reads all of it.
#[test]
fn a_new_device_of_a_member_gets_it_too() {
    let w = world();
    let (mut phones, id) = group(&w, "NEW", 3, 1);
    phones[0].say(&id, "one");
    let second = Phone::new(&w, "NEW1", Some(&phones[1]));
    phones.push(second);
    phones[0].wire.went();
    phones[0].say(&id, "two");
    assert_eq!(phones[0].wire.went(), (1, 1), "to the one account");
    settle(&mut phones);
    assert_eq!([1, 2, 3].map(|i| phones[i].shown.get("two").copied()), [Some(1); 3], "{:?}", phones[3].shown);
    // Once the new one said that it reads them, one request again.
    phones[1..].iter_mut().enumerate().for_each(|(i, phone)| phone.say(&id, &format!("back {i}")));
    settle(&mut phones);
    phones[0].say(&id, "three");
    phones[0].wire.went();
    phones[0].say(&id, "four");
    assert_eq!(phones[0].wire.went(), (1, 0));
    all_have(&mut phones, 0, |_| true, &["three", "four"]);
}

/// An app whose accounts have a vault, as the live ones.
fn with_vaults() -> World {
    let app =
        AppConfig { add_devices: true, vault: true, vault_enforce: true, ..AppConfig::for_tests(mesh_harness::APP) };
    let node = one_node::serve(app);
    World { url: node.url.clone(), zk: node.zk.clone(), least: Some(1), _node: Some(node) }
}

impl Phone {
    fn scoped(&mut self) {
        self.client.set_vault_scope(VaultScope::new("test.example", mesh_harness::APP).unwrap());
    }

    /// A new account with a vault, and what opens that from the keychain.
    fn with_vault(w: &World, name: &str) -> (Phone, [u8; 32]) {
        let mut phone = Phone::new(w, name, None);
        phone.scoped();
        let Migrated::Made { keychain } = phone.client.migrate_to_vault(None).unwrap() else { panic!("not made") };
        phone.client.set_vault_enforced(true).unwrap();
        phone.client.keychain_door_saved().unwrap();
        (phone, keychain)
    }

    /// A device just signed in through the account's vault; nothing read yet.
    fn signs_in(w: &World, keychain: &[u8; 32]) -> Phone {
        let wire = Wire::new(w, 1);
        let scope = VaultScope::new("test.example", mesh_harness::APP).unwrap();
        let door = DoorSecret::keychain(keychain);
        let opened = Client::open_door(wire.as_ref(), &scope, &door).unwrap();
        let store = wire.store.clone();
        let mut client =
            Client::register_through_door(wire.clone(), store, KEY, opened, &door, None, Push::none()).unwrap();
        client.set_zk_params(&w.zk).unwrap();
        client.set_group_send(takes_them(&w.url)).unwrap();
        w.least.iter().for_each(|least| client.set_least_at_once_for_tests(*least));
        let mut phone = Phone { client, wire, shown: BTreeMap::new() };
        phone.scoped();
        phone
    }

    fn starts_again(&mut self, w: &World) {
        let saved = self.wire.store.last().unwrap();
        self.restart(w, &saved);
        self.scoped();
    }

    /// Whether `user` is known here without their key; none: not at all.
    fn lacks_key(&self, user: &str) -> Option<bool> {
        self.client.saved().state.contacts.get(user).map(|c| c.account_key == [0; 32])
    }
}

/// How the hub fails who asks for somebody's key.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fails {
    Never,
    /// It asks for a pause.
    Later,
    /// It has an error of its own.
    Error,
    /// The answer does not arrive.
    Lost,
}

impl Fails {
    fn begins(self, phone: &Phone) {
        phone.wire.hook(move |asked| {
            asked.contains(api::LOOKUP).then_some(())?;
            match self {
                Fails::Never => None,
                Fails::Later => Some(Fate::Says(429, b"device 60".to_vec())),
                Fails::Error => Some(Fate::Says(500, Vec::new())),
                Fails::Lost => Some(Fate::Done(None)),
            }
        });
    }

    fn ends(phone: &Phone) {
        phone.wire.hook(|_| None);
    }
}

/// Ann makes a group with Ben and Cleo, who are no friends and never wrote to each other alone. `wrote`: all of them
/// wrote to it before. What opens Cleo's vault comes with it.
fn ben_and_cleo(w: &World, name: &str, wrote: bool) -> (Vec<Phone>, String, [u8; 32]) {
    let (mut phones, mut doors): (Vec<_>, Vec<_>) = (0..3).map(|i| Phone::with_vault(w, &format!("{name}{i}"))).unzip();
    let ids: Vec<String> = phones[1..].iter().map(|p| p.client.user_id().to_owned()).collect();
    let id = phones[0].client.create_group(name, &ids).unwrap().0;
    settle(&mut phones);
    phones[1..].iter_mut().for_each(|p| drop(p.client.accept_group(&id).unwrap()));
    settle(&mut phones);
    if wrote {
        for (i, phone) in phones.iter_mut().enumerate() {
            phone.say(&id, &format!("hello {i}"));
        }
        settle(&mut phones);
        phones.iter_mut().for_each(|p| p.shown.clear());
    }
    phones[2].client.write_storage().unwrap();
    (phones, id, doors.remove(2))
}

/// Cleo signs in on a new device: what Ben, no friend of theirs, writes to their group shows there once, a photo too,
/// whenever the hub fails to say who Ben is, over a restart, and whichever way Ben's app sends it.
#[test]
fn a_members_first_yos_reach_a_device_just_signed_in() {
    let w = with_vaults();
    let mut n = 0;
    let mut unknown = 0;
    for fails in [Fails::Never, Fails::Later, Fails::Error, Fails::Lost] {
        for (wrote, before, read_first) in
            [(false, true, false), (true, true, false), (true, false, false), (true, false, true), (true, true, true)]
        {
            n += 1;
            let case =
                format!("{fails:?}, wrote {wrote}, Ben's app a release before {before}, read first {read_first}");
            let (mut phones, id, door) = ben_and_cleo(&w, &format!("SIGNSIN{n}X"), wrote);
            let ben = phones[1].client.user_id().to_owned();
            if before {
                phones[1].goes_back(&w, &Arc::new(AtomicU64::new(0)), false);
                phones[1].scoped();
            }
            let mut cleo = Phone::signs_in(&w, &door);
            if read_first {
                // Only the inbox and the storage: nothing is sent from here yet.
                let events = cleo.client.sync(0).unwrap();
                cleo.take(events);
            }
            fails.begins(&cleo);
            let mut texts = Vec::new();
            for text in ["one", "two", "three"] {
                phones[1].say(&id, text);
                texts.push(text.to_owned());
                if text == "two" {
                    texts.push(phones[1].shows(&id));
                }
                unknown += (cleo.lacks_key(&ben) == Some(true)) as usize;
                cleo.round();
                phones[1].round();
            }
            cleo.starts_again(&w);
            cleo.round();
            phones[1].say(&id, "four");
            texts.push("four".into());
            cleo.round();
            Fails::ends(&cleo);
            phones.push(cleo);
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            all_have(&mut phones, 1, |_| true, &texts);
            let cleo = &phones[3].client;
            assert_eq!((cleo.dropped(), cleo.deferred()), (0, 0), "{case}: {:?}", cleo.drop_reasons());
        }
    }
    assert!(unknown > 0, "Ben was never known without a key");
}

/// Dan comes into the group while Cleo's new device is away, and writes to it at once.
#[test]
fn the_yos_of_a_member_added_meanwhile_reach_a_device_just_signed_in() {
    let w = with_vaults();
    for (n, fails) in [Fails::Never, Fails::Later, Fails::Error, Fails::Lost].into_iter().enumerate() {
        for before in [false, true] {
            let name = format!("ADDED{n}{}X", before as u8);
            let (mut phones, id, door) = ben_and_cleo(&w, &name, true);
            let mut cleo = Phone::signs_in(&w, &door);
            let events = cleo.client.sync(0).unwrap();
            cleo.take(events);
            let (mut dan, _) = Phone::with_vault(&w, &format!("{name}DAN"));
            phones[0].client.add_to_group(&id, &[dan.client.user_id().to_owned()]).unwrap();
            phones[0].round();
            dan.round();
            dan.client.accept_group(&id).unwrap();
            if before {
                dan.goes_back(&w, &Arc::new(AtomicU64::new(0)), false);
                dan.scoped();
            }
            fails.begins(&cleo);
            let mut texts = vec!["one".to_owned()];
            dan.say(&id, "one");
            texts.push(dan.shows(&id));
            cleo.round();
            dan.round();
            dan.say(&id, "two");
            texts.push("two".into());
            cleo.starts_again(&w);
            cleo.round();
            Fails::ends(&cleo);
            phones.push(cleo);
            phones.push(dan);
            let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
            all_have(&mut phones, 4, |_| true, &texts);
            let cleo = &phones[3].client;
            assert_eq!((cleo.dropped(), cleo.deferred()), (0, 0), "{fails:?} {before}: {:?}", cleo.drop_reasons());
        }
    }
}

/// A phone put back to its state of before it had Ben's key (a backup of it): Ben's app counts on what this device said
/// since. What Ben writes shows all the same, once, a photo too, whatever the hub says first when asked who Ben is.
#[test]
fn a_members_yos_reach_a_device_put_back_to_before_their_key() {
    let w = with_vaults();
    for (n, fails) in [Fails::Never, Fails::Later, Fails::Error, Fails::Lost].into_iter().enumerate() {
        let (mut phones, id, door) = ben_and_cleo(&w, &format!("PUTBACK{n}X"), true);
        let ben = phones[1].client.user_id().to_owned();
        let mut cleo = Phone::signs_in(&w, &door);
        let events = cleo.client.sync(0).unwrap();
        cleo.take(events);
        let early = cleo.wire.store.last().unwrap();
        assert_eq!(cleo.lacks_key(&ben), Some(true), "a member without their key");
        phones.push(cleo);
        for i in [1, 3, 1, 3] {
            phones[i].say(&id, &format!("before {i}"));
            settle(&mut phones);
        }
        phones.iter_mut().for_each(|p| p.shown.clear());
        phones[1].wire.went();
        phones[1].say(&id, "one");
        assert_eq!(phones[1].wire.went().0, 1, "to all at once");
        phones[3].restart(&w, &early);
        phones[3].scoped();
        fails.begins(&phones[3]);
        phones[3].round();
        assert_eq!(phones[3].client.dropped(), 0, "{fails:?}: {:?}", phones[3].client.drop_reasons());
        phones[1].say(&id, "two");
        let photo = phones[1].shows(&id);
        phones[3].round();
        phones[3].starts_again(&w);
        phones[3].round();
        Fails::ends(&phones[3]);
        // The pause is over: the hub's, or that after no answer.
        ahead(&mut phones).fetch_add(120_000, Relaxed);
        settle(&mut phones);
        phones[1].say(&id, "three");
        all_have(&mut phones, 1, |_| true, &["one", "two", &photo, "three"]);
        let cleo = &phones[3].client;
        // Only answers over the sessions of before did not open, and were asked for again.
        assert!(
            cleo.drop_reasons().iter().all(|why| ["session: ", "who a member is: "].iter().any(|w| why.starts_with(w))),
            "{:?}",
            cleo.drop_reasons()
        );
        assert_eq!(cleo.deferred(), 0);
    }
}

/// A phone put back to a build that does not read them: the hub keeps from it what it cannot, and it gets that again
/// over its session, once the hub told the writer or it wrote itself, whichever is first.
#[test]
fn an_older_build_loses_nothing() {
    let w = world();
    for writes in [false, true] {
        let (mut phones, id) = group(&w, if writes { "OLDERW" } else { "OLDER" }, 3, 1);
        phones[0].say(&id, "one");
        phones[0].say(&id, "two");
        // Not fetched yet.
        phones[1].build(&w, 0);
        phones[1].client.say_no_reads_for_tests();
        phones[1].round();
        if writes {
            phones[1].say(&id, "back");
            phones[0].round();
        }
        phones[0].wire.went();
        phones[0].say(&id, "three");
        let went = phones[0].wire.went();
        assert!(went.0 == 1 && went.1 >= 1, "{went:?}");
        all_have(&mut phones, 0, |_| true, &["one", "two", "three"]);
    }
}

/// One lost the keys: what is written then waits for it. The writer leaves, or is taken out, before it is asked: every
/// Yo of before is there all the same, once, sealed. Nothing written after comes, and the two need not be friends.
#[test]
fn a_yo_whose_key_is_missing_outlives_its_writers_leaving() {
    let w = world();
    for (name, taken_out) in [("LEAVES", false), ("TAKEN", true)] {
        let (mut phones, id) = group(&w, name, 4, 1);
        phones[0].say(&id, "one");
        settle(&mut phones);
        let mut saved = phones[1].client.saved();
        let before = saved.records.len();
        saved.records.retain(|name, _| !name.starts_with("g/"));
        assert!(saved.records.len() < before);
        phones[1].restart(&w, &saved);
        phones[0].wire.went();
        phones[0].say(&id, "two");
        phones[0].say(&id, "three");
        assert_eq!(phones[0].wire.went(), (2, 0));
        // The others have read them: who learns of the leaving before it reads the inbox shows nothing of it, as ever.
        phones[2].round();
        phones[3].round();
        let writer = phones[0].client.user_id().to_owned();
        match taken_out {
            true => drop(phones[2].client.remove_from_group(&id, &[writer]).unwrap()),
            false => drop(phones[0].client.leave_group(&id).unwrap()),
        }
        phones[0].round();
        phones[1].round();
        assert_eq!(phones[1].client.saved().state.waiting.len(), 2, "{name}: asked for only after");
        settle(&mut phones);
        all_have(&mut phones, 0, |_| true, &["one", "two", "three"]);
        phones[0].say(&id, "after");
        settle(&mut phones);
        assert!(phones[1..].iter().all(|p| !p.shown.contains_key("after")), "{name}");
    }
}

/// Whoever is out of it, or blocked, has no key to what is written next; whoever comes has none to what was before.
#[test]
fn a_change_of_members_changes_the_key() {
    let w = world();
    let (mut phones, id) = group(&w, "OUT", 5, 1);
    let ids: Vec<String> = phones.iter().map(|p| p.client.user_id().to_owned()).collect();
    let keys: Vec<_> = phones.iter().map(|p| p.client.device_key()).collect();
    let chain = |p: &Phone| p.client.saved().state.own_chains[&id].since;
    let has = |p: &Phone, of: usize| p.client.saved().state.chains_given[&id].0.contains_key(&keys[of]);
    phones[0].say(&id, "one");
    phones[0].say(&id, "two");
    all_have(&mut phones, 0, |_| true, &["one", "two"]);
    let first = chain(&phones[0]);
    assert!((1..5).all(|of| has(&phones[0], of)));

    phones[4].client.leave_group(&id).unwrap();
    settle(&mut phones);
    phones[0].wire.went();
    phones[0].say(&id, "three");
    assert_eq!(phones[0].wire.went(), (0, 3), "with a new key");
    phones[0].say(&id, "four");
    assert_eq!(phones[0].wire.went(), (1, 0));
    let second = chain(&phones[0]);
    assert!(second > first && !has(&phones[0], 4));
    all_have(&mut phones, 0, |i| i != 4, &["three", "four"]);

    phones[0].client.set_blocked(&ids[3], true).unwrap();
    phones[0].say(&id, "five");
    phones[0].say(&id, "six");
    assert!(chain(&phones[0]) > second && !has(&phones[0], 3));
    settle(&mut phones);
    assert!((1..3).all(|i| phones[i].shown["six"] == 1) && !phones[3].shown.contains_key("five"));

    let mut late = Phone::new(&w, "OUT5", None);
    let late_id = late.client.user_id().to_owned();
    phones[0].client.add_to_group(&id, &[late_id]).unwrap();
    late.round();
    late.client.accept_group(&id).unwrap();
    late.say(&id, "hello");
    phones.push(late);
    settle(&mut phones);
    phones[0].say(&id, "seven");
    phones[0].say(&id, "eight");
    settle(&mut phones);
    assert_eq!(phones[5].shown, [("seven".to_owned(), 1), ("eight".to_owned(), 1)].into());
}

/// The process ends at any request of a send, before the hub has it or after: what a restart finds goes on, each shows
/// it once, and no place in the chain leaves with something else (`left_once`).
#[test]
fn a_process_that_ends_anywhere_loses_and_doubles_nothing() {
    let w = world();
    let (mut phones, id) = group(&w, "ENDS", 3, 1);
    let mut ended = 0;
    // With a new key on its way, and encrypted once.
    for (with_key, at, after) in
        [true, false].into_iter().flat_map(|k| (0..4).flat_map(move |at| [false, true].map(|after| (k, at, after))))
    {
        phones[0].say(&id, &format!("before {with_key} {at} {after}"));
        settle(&mut phones);
        if with_key {
            let mut saved = phones[0].client.saved();
            saved.state.own_chains.clear();
            saved.state.chains_given.clear();
            phones[0].restart(&w, &saved);
        }
        let text = format!("{with_key} {at} {after}");
        *phones[0].wire.ends.lock().unwrap() = Some((at, after, None));
        phones[0].say(&id, &text);
        let saved = phones[0].wire.ends.lock().unwrap().take().unwrap().2;
        // To all at once it is one request.
        assert!(with_key || at > 0 || saved.is_some());
        let Some(saved) = saved else {
            all_have(&mut phones, 0, |_| true, &[&text]);
            continue;
        };
        ended += 1;
        let written = !saved.state.outbox.is_empty() || after;
        phones[0].restart(&w, &saved);
        let next = format!("after {text}");
        phones[0].say(&id, &next);
        all_have(&mut phones, 0, |_| true, &[&next]);
        assert!(!written || (1..3).all(|i| phones[i].shown.contains_key(&text)), "{text} lost");
        phones[0].wire.went();
        phones[0].say(&id, &format!("last {text}"));
        assert_eq!(phones[0].wire.went(), (1, 0), "{text}");
    }
    assert!(ended >= 5, "{ended}");
}

/// An app and its extension on one file, both sending at once: one of them reads the state again, and neither uses a
/// place the other did (`left_once`).
#[test]
fn two_processes_on_one_state_share_its_chain() {
    let w = world();
    let (mut phones, id) = group(&w, "BOTH", 3, 1);
    phones[0].say(&id, "key");
    phones[0].wire.went();
    phones[0].say(&id, "once");
    assert_eq!(phones[0].wire.went(), (1, 0));
    let dir = Folder::new("both");
    let path = dir.0.join("state.sqlite");
    let db = Arc::new(StateDb::open_fresh(&path, KEY, Arc::new(|_| {})).unwrap());
    phones[0].client.persist_to(Arc::new(DbStore::new(db, None, None)), KEY).unwrap();
    let open = || open_beside(&path, &w);
    let again = AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for who in ["app", "extension"] {
            let (open, id, again) = (&open, &id, &again);
            scope.spawn(move || again.fetch_add(says_each(who, id, open), Relaxed));
        }
    });
    assert!(again.into_inner() > 0, "never at once");
    let mut client = open();
    for _ in 0..3 {
        client.pass_time_for_tests(61_000);
        client.sync(0).unwrap();
        client.after_sync().unwrap();
    }
    assert_eq!(client.waiting(), 0);
    phones[0].client = client;
    let texts: Vec<String> =
        ["app", "extension"].iter().flat_map(|w| (0..EACH).map(move |n| format!("{w} {n}"))).collect();
    all_have(&mut phones, 0, |_| true, &texts.iter().map(String::as_str).collect::<Vec<_>>());
}

/// The same with two processes, as an app and its extension are: this program started twice more. Each says what left it.
#[test]
fn two_real_processes_on_one_state_share_its_chain() {
    let w = world();
    let (mut phones, id) = group(&w, "PROC", 3, 1);
    phones[0].say(&id, "key");
    phones[0].say(&id, "once");
    let dir = Folder::new("both");
    let path = dir.0.join("state.sqlite");
    let db = Arc::new(StateDb::open_fresh(&path, KEY, Arc::new(|_| {})).unwrap());
    phones[0].client.persist_to(Arc::new(DbStore::new(db, None, None)), KEY).unwrap();
    let start = |who: &str| {
        let mut run = std::process::Command::new(std::env::current_exe().unwrap());
        run.args(["one_of_two_processes", "--exact", "--ignored", "--nocapture"]);
        run.env("STATE", &path).env("HUB", &w.url).env("ZK", hex(&w.zk)).env("GROUP", &id).env("WHO", who);
        run.stdout(std::process::Stdio::piped()).spawn().unwrap()
    };
    let both = ["app", "extension"].map(start);
    let mut places: BTreeMap<String, String> = BTreeMap::new();
    let (mut again, mut lines) = (0, 0);
    for one in both {
        let out = one.wait_with_output().unwrap();
        assert!(out.status.success());
        for line in String::from_utf8(out.stdout).unwrap().lines() {
            if let Some((place, message)) = line.strip_prefix("LEFT ").and_then(|line| line.split_once(' ')) {
                lines += 1;
                let first = places.entry(place.into()).or_insert_with(|| message.into());
                assert_eq!(first, message, "a place twice: {place}");
            }
            again += line.strip_prefix("AGAIN ").map_or(0, |n| n.parse::<usize>().unwrap());
        }
    }
    assert!(again > 0, "never at once");
    assert!(lines >= 2 * EACH, "{lines}");
    phones[0].client = open_beside(&path, &w);
    let texts: Vec<String> =
        ["app", "extension"].iter().flat_map(|w| (0..EACH).map(move |n| format!("{w} {n}"))).collect();
    all_have(&mut phones, 0, |_| true, &texts.iter().map(String::as_str).collect::<Vec<_>>());
}

#[test]
#[ignore = "a process of `two_real_processes_on_one_state_share_its_chain`"]
fn one_of_two_processes() {
    if std::env::var_os("STATE").is_none() {
        return;
    }
    let var = |name: &str| std::env::var(name).unwrap();
    // Both begin at once.
    let there = |who: &str| std::path::PathBuf::from(format!("{}.{who}", var("STATE")));
    std::fs::write(there(&var("WHO")), []).unwrap();
    while !["app", "extension"].iter().all(|who| there(who).exists()) {
        std::thread::sleep(Duration::from_millis(1));
    }
    let w = World { url: var("HUB"), zk: unhex(&var("ZK")), least: Some(1), _node: None };
    let again = says_each(&var("WHO"), &var("GROUP"), || open_beside(var("STATE").as_ref(), &w));
    println!("AGAIN {again}");
    for ((name, chain, place), message) in oy_client::places_left() {
        println!("LEFT {}/{chain}/{place} {}", hex(&name), hex(&message));
    }
}

/// How many each of two says at once.
const EACH: usize = 12;

/// The state in this file, opened beside whoever has it open.
fn open_beside(path: &std::path::Path, w: &World) -> Client {
    let db = Arc::new(StateDb::open_fresh(path, KEY, Arc::new(|_| {})).unwrap());
    let Loaded::Newer { word, state, records } = db.load::<Demo>(None, &KEY).unwrap() else { panic!("a state") };
    let (mut client, _) = Client::from_snapshot(inside(&w.url, 1), *state, records, false).unwrap();
    client.set_zk_params(&w.zk).unwrap();
    w.least.iter().for_each(|least| client.set_least_at_once_for_tests(*least));
    client.keep_in(Arc::new(DbStore::new(db, Some(word), None)), KEY);
    client
}

/// Says its texts one after the other, the state read again whenever another wrote it; how often that was.
fn says_each(who: &str, group: &str, open: impl Fn() -> Client) -> usize {
    let (mut client, mut again) = (open(), 0);
    for n in 0..EACH {
        let text = format!("{who} {n}");
        while !wrote(&client, &text) {
            if client.send_group(group, Demo::Text(text.clone())).is_err() {
                again += 1;
                client = open();
            }
        }
    }
    again
}

/// Whether a text is among what this state sent.
fn wrote(client: &Client, text: &str) -> bool {
    let state = client.saved().state;
    let is = |m: &Vec<u8>| Message::<Demo>::decode(m).is_ok_and(|m| m.content == Demo::Text(text.into()));
    let wrote = state.contacts.iter().any(|(_, contact)| contact.sent.iter().any(is));
    wrote
}

/// The hub's folder is gone once a test is over, once it panicked, and when the hub never came to serve.
#[test]
fn a_hub_of_a_test_leaves_nothing_behind() {
    let app = || AppConfig::for_tests(mesh_harness::APP);
    for (what, starts, ends) in [("green", true, true), ("a panic", true, false), ("no start", false, false)] {
        let (tx, rx) = std::sync::mpsc::channel();
        let test = std::thread::spawn(move || {
            let before = move |dir: &std::path::Path| {
                tx.send((dir.to_owned(), dir.join("data").is_dir())).unwrap();
                assert!(starts, "meant: it does not start");
            };
            let node = one_node::serve_after(app(), before);
            assert!(takes_them(&node.url));
            assert!(ends, "meant: the test panics");
        });
        assert_eq!(test.join().is_ok(), ends, "{what}");
        let (dir, had_data) = rx.recv().unwrap();
        assert!(had_data && !dir.exists(), "{what}: {}", dir.display());
    }
}

/// Three real nodes: the sender and who reads move from one to another, a node is killed under a message, one goes back
/// to the release before (nobody is reached at once then) and comes again. `OY_BIN` this build's `oy`, `OY_OLD_BIN` the
/// release's before.
#[test]
#[ignore = "real nodes: OY_BIN and OY_OLD_BIN"]
fn a_mesh_that_changes_loses_and_doubles_nothing() {
    const ON: &str = "[apps.demo.group_send]\ncli = 1";
    let old = std::path::PathBuf::from(std::env::var_os("OY_OLD_BIN").expect("OY_OLD_BIN"));
    let huge = 4_000_000_000u64;
    let limits = format!(
        "accounts_per_ip_per_day = 100000\nexpensive_per_ip_hour = {huge}\nanonymous_per_ip_minute = {huge}\n\
         signed_per_device_minute = {huge}\nrequests_per_pair = 1000000\nrequest_recipients_per_sender = 1000000"
    );
    let mut mesh = mesh_harness::Mesh::start(&mesh_harness::binary(), 3, ON, &limits, false);
    let urls = mesh.urls();
    let takes = |mesh: &mesh_harness::Mesh, on: bool| {
        let end = Instant::now() + Duration::from_secs(120);
        let say = |n: &mesh_harness::Node| n.features().is_some_and(|f| (f["group_send"] == true) == on);
        while !mesh.nodes.iter().all(say) {
            assert!(Instant::now() < end, "never {on} at every node");
            std::thread::sleep(Duration::from_millis(200));
        }
    };
    takes(&mesh, true);
    let w = World { url: urls[0].clone(), zk: mesh.zk.clone(), least: Some(1), _node: None };
    let (mut phones, id) = group(&w, "MESH", 4, 1);
    let mut sent = Vec::new();
    let mut say = |phones: &mut [Phone], text: &str| {
        phones[0].wire.went();
        phones[0].say(&id, text);
        sent.push(text.to_owned());
        phones[0].wire.went()
    };
    // A copy at the node somebody fetches at follows on its own.
    let everywhere = |phones: &mut [Phone], text: &str| {
        let end = Instant::now() + Duration::from_secs(60);
        while !phones[1..].iter().all(|p| p.shown.contains_key(text)) {
            assert!(Instant::now() < end, "{text}: {:?}", phones.iter().map(|p| &p.shown).collect::<Vec<_>>());
            for phone in &mut *phones {
                phone.client.pass_time_for_tests(3_600_001);
                phone.round();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    say(&mut phones, "key");
    assert_eq!(say(&mut phones, "one node"), (1, 0));
    for (i, phone) in phones.iter().enumerate() {
        phone.wire.moves(&urls[(i + 1) % 3]);
    }
    assert_eq!(say(&mut phones, "moved"), (1, 0));
    everywhere(&mut phones, "moved");
    assert_eq!(say(&mut phones, "not fetched yet"), (1, 0));
    for (i, phone) in phones.iter().enumerate() {
        phone.wire.moves(&urls[(i + 2) % 3]);
    }
    everywhere(&mut phones, "not fetched yet");
    // The one it is at dies with it; then another.
    let at = 2;
    mesh.nodes[at].kill();
    say(&mut phones, "its node is dead");
    phones.iter().for_each(|phone| phone.wire.moves(&urls[0]));
    say(&mut phones, "through another");
    mesh.nodes[at].begin();
    mesh.nodes[at].ready();
    everywhere(&mut phones, "its node is dead");
    everywhere(&mut phones, "through another");
    takes(&mesh, true);
    // One of the release before: no node takes them any more.
    say(&mut phones, "before the old one");
    mesh.nodes[1].stop();
    let new = std::mem::replace(&mut mesh.nodes[1].bin, old);
    mesh.nodes[1].configure("", &limits);
    mesh.nodes[1].begin();
    mesh.nodes[1].ready();
    say(&mut phones, "beside the old one");
    phones[1].wire.moves(&urls[1]);
    phones[2].wire.moves(&urls[1]);
    everywhere(&mut phones, "beside the old one");
    let there = || mesh.nodes[0].features().is_some_and(|f| f["group_send"] == true);
    let end = Instant::now() + Duration::from_secs(120);
    while there() {
        assert!(Instant::now() < end, "it still takes them");
        std::thread::sleep(Duration::from_millis(200));
    }
    say(&mut phones, "after it is off");
    assert_eq!(say(&mut phones, "off").0, 0);
    everywhere(&mut phones, "off");
    mesh.nodes[1].stop();
    mesh.nodes[1].bin = new;
    mesh.nodes[1].configure(ON, &limits);
    mesh.nodes[1].begin();
    mesh.nodes[1].ready();
    takes(&mesh, true);
    phones[0].client.set_group_send(takes_them(&urls[0])).unwrap();
    say(&mut phones, "key again");
    everywhere(&mut phones, "key again");
    assert_eq!(say(&mut phones, "on again"), (1, 0));
    everywhere(&mut phones, "on again");
    let texts: Vec<&str> = sent.iter().map(String::as_str).collect();
    all_have(&mut phones, 0, |_| true, &texts);
}
