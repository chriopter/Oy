//! What goes to someone whose key is here goes sealed or waits, never identified (spec 4.1, issue YoAgain/yo#70): with
//! the sender certificate out of date, refused by the hub for a while, or this device's clock wrong.
//!
//! `OY_SEALED_BIN=path/to/oy`, with `--test-threads=1`: against that hub (an older release) instead of this build's.
//! `cargo test --release -p oy-tests --test sealed -- --ignored --nocapture`: what a certificate out of date costs a Yo.

mod mesh_harness;

use mesh_harness::{register, Client, Mesh};
use oy_client::demo::Demo;
use oy_client::shared::{self, Locked, Target};
use oy_client::{wall_ms, Error, Event, Memory, OutboxReason, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::net::api;
use oyip::seal::storage::Field;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const MINUTE: i64 = 60_000;
const HOUR: i64 = 60 * MINUTE;
const DAY: i64 = 24 * HOUR;

struct World {
    url: String,
    zk: Vec<u8>,
    _mesh: Option<Mesh>,
}

fn world() -> World {
    if let Some(bin) = std::env::var_os("OY_SEALED_BIN") {
        // A month goes by in seconds here, not for its rates by the minute.
        let limits = format!("signed_per_device_minute = {}", u32::MAX);
        let mesh = Mesh::start(std::path::Path::new(&bin), 1, "", &limits, false);
        return World { url: mesh.urls()[0].clone(), zk: mesh.zk.clone(), _mesh: Some(mesh) };
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let app = AppConfig { add_devices: true, ..AppConfig::for_tests(mesh_harness::APP) };
            let zk = app.zk_params.clone();
            let config = Config { apps: vec![app], ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk)).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).expect("the app's zk params");
    World { url, zk: zkgroup::serialize(&secret.get_public_params()), _mesh: None }
}

type Ends = Box<dyn FnMut() + Send>;
type Instead = Box<dyn FnMut(&str) -> Option<Result<Response, String>> + Send>;

/// A client's line: what it asked for, how each delivery went, and what the hub answers instead of itself.
struct Watch {
    inner: Arc<dyn Transport>,
    asked: Mutex<Vec<String>>,
    /// Per delivery taken to the hub: to whom, whether signed (its sender named).
    delivered: Mutex<Vec<(String, bool)>>,
    instead: Mutex<Option<Instead>>,
    /// Run at a delivery, whose answer never comes; whether the hub gets it.
    ends: Mutex<Option<(bool, Ends)>>,
    /// The hub is one of before, which takes no notice of `api::HEADER_RETIRED`.
    before: AtomicBool,
    /// Every delivery shows this access key, as one its recipient had before; and the hub's answers to them.
    shows: Mutex<Option<String>>,
    answers: Mutex<Vec<(u16, Vec<u8>)>>,
    /// What the hub answered to each word shown with a key of before (`Yo-Retired`).
    words: Mutex<Vec<u16>>,
}

impl Watch {
    fn new(w: &World, rtt_ms: u64) -> Arc<Watch> {
        let inner = mesh_harness::Inside::new(&w.url, rtt_ms);
        Arc::new(Watch {
            inner,
            asked: Default::default(),
            delivered: Default::default(),
            instead: Default::default(),
            ends: Default::default(),
            before: Default::default(),
            shows: Default::default(),
            answers: Default::default(),
            words: Default::default(),
        })
    }

    fn hub_of_before(&self) {
        self.before.store(true, Ordering::Relaxed);
    }

    fn answer(&self, path: &'static str, answer: Result<(u16, &'static str), &'static str>) {
        *self.instead.lock().unwrap() = Some(Box::new(move |asked| {
            asked.starts_with(path).then(|| match answer {
                Ok((status, body)) => Ok(Response { status, body: body.as_bytes().to_vec() }),
                Err(why) => Err(why.into()),
            })
        }));
    }

    /// The hub gets no deliveries, only what else is asked of it.
    fn no_deliveries(&self) {
        *self.instead.lock().unwrap() = Some(Box::new(|asked| {
            (asked.starts_with("/v1/inbox/") && asked != api::INBOX_ACK).then(|| Err("the line went down".into()))
        }));
    }

    fn hub_itself(&self) {
        *self.instead.lock().unwrap() = None;
    }

    /// How often a certificate was asked for since the last call.
    fn certificates(&self) -> usize {
        std::mem::take(&mut *self.asked.lock().unwrap()).iter().filter(|p| *p == api::CERTIFICATE).count()
    }

    /// The deliveries to `user` since the last call (all are forgotten): whether each was signed.
    fn to(&self, user: &str) -> Vec<bool> {
        let all = std::mem::take(&mut *self.delivered.lock().unwrap());
        all.into_iter().filter(|(to, _)| to == user).map(|(_, signed)| signed).collect()
    }
}

impl Transport for Watch {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.asked.lock().unwrap().push(path.to_owned());
        let mut headers = headers.to_vec();
        headers.retain(|(name, _)| name != api::HEADER_RETIRED || !self.before.load(Ordering::Relaxed));
        let delivery = method == "POST" && path.starts_with("/v1/inbox/") && path != api::INBOX_ACK;
        let shows = self.shows.lock().unwrap().clone().filter(|_| delivery);
        if let Some(key) = &shows {
            headers.retain(|(name, _)| {
                ![api::HEADER_ACCESS, api::HEADER_GROUP_SEND, api::HEADER_RETIRED].contains(&&name[..])
            });
            headers.push((api::HEADER_ACCESS.into(), key.clone()));
            headers.push((api::HEADER_RETIRED.into(), api::RETIRED_WORD.into()));
        }
        let headers = &headers[..];
        let instead = self.instead.lock().unwrap().as_mut().and_then(|f| f(path));
        if let Some(instead) = instead {
            return instead;
        }
        if method == "POST" && path.starts_with("/v1/inbox/") && path != api::INBOX_ACK {
            let signed = headers.iter().any(|(name, _)| name == oyip::net::request::HEADER_DEVICE);
            for copy in &oyip::decode::<api::Copies>(body).unwrap().copies {
                assert_eq!(copy.envelope.as_slice()[0] == oyip::VERSION, signed, "identified is signed");
            }
            let to = oyip::unb64(&path["/v1/inbox/".len()..]).unwrap();
            self.delivered.lock().unwrap().push((to.iter().map(|b| format!("{b:02x}")).collect(), signed));
            if let Some((hub_gets_it, at)) = self.ends.lock().unwrap().as_mut() {
                at();
                if *hub_gets_it {
                    self.inner.request(method, path, headers, body)?;
                }
                return Err("the app ended".into());
            }
        }
        let answer = self.inner.request(method, path, headers, body);
        if headers.iter().any(|(name, _)| name == api::HEADER_RETIRED) {
            self.words.lock().unwrap().push(answer.as_ref().map_or(0, |r| r.status));
        }
        if let (Some(_), Ok(answer)) = (&shows, &answer) {
            self.answers.lock().unwrap().push((answer.status, answer.body.clone()));
        }
        answer
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// A device's clock, moved by tests.
#[derive(Clone, Default)]
struct Moved(Arc<AtomicI64>);

impl Moved {
    fn on(&self, c: &mut Client) {
        let by = self.0.clone();
        c.set_clock(Arc::new(move || wall_ms().saturating_add_signed(by.load(Ordering::Relaxed))));
    }

    /// `ms` pass, for the clock and for what waits in memory.
    fn pass(&self, c: &mut Client, ms: i64) {
        self.0.fetch_add(ms, Ordering::Relaxed);
        c.pass_time_for_tests(ms as u64);
    }
}

fn text(t: &str) -> Demo {
    Demo::Text(t.into())
}

/// Reads until nothing more comes: the texts, one to one or a group's.
fn texts(c: &mut Client) -> Vec<String> {
    let mut texts = Vec::new();
    for _ in 0..3 {
        for event in c.sync(0).unwrap() {
            if let Event::Message { content: Demo::Text(t), .. } | Event::GroupMessage { content: Demo::Text(t), .. } =
                event
            {
                texts.push(t);
            }
        }
        c.acknowledge_only(|_| true);
    }
    texts
}

/// A new account that `a` and it are friends with each other: each holds the other's key.
fn befriend(w: &World, a: &mut Client, name: &str) -> Client {
    let mut b = register(Watch::new(w, 0), name, None, &w.zk);
    a.send(name, text("hello")).unwrap();
    assert_eq!(texts(&mut b), ["hello"]);
    b.send(a.user_id(), text("hello back")).unwrap();
    assert_eq!(texts(a), ["hello back"]);
    texts(&mut b);
    b
}

struct Pair {
    a: Client,
    line: Arc<Watch>,
    clock: Moved,
    b: Client,
    b_id: String,
    _world: World,
}

/// Two friends, A's certificate just fetched; what A asked for until now is forgotten.
fn pair(name: &str) -> Pair {
    let world = world();
    let line = Watch::new(&world, 0);
    let mut a = register(line.clone(), &format!("{name}AAA"), None, &world.zk);
    let clock = Moved::default();
    clock.on(&mut a);
    let b = befriend(&world, &mut a, &format!("{name}BBB"));
    let b_id = b.user_id().to_owned();
    a.send(&b_id, text("sealed")).unwrap();
    assert_eq!(line.to(&b_id).last(), Some(&false), "friends: sealed with a certificate in date");
    let mut pair = Pair { a, line, clock, b, b_id, _world: world };
    assert_eq!(texts(&mut pair.b), ["sealed"]);
    texts(&mut pair.a);
    pair.line.to("");
    pair.line.certificates();
    pair
}

/// A client behind a lock, as the apps and the CLI have it: what travels goes without the lock.
struct Shared(Mutex<Client>);

impl Locked for Shared {
    type Error = Error;
    type Content = Demo;
    fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, Error> {
        Ok(step(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner)))
    }
}

/// The first Yo after days away: a certificate first, then the Yo, sealed, in one go; also as the apps send it, the
/// client not held meanwhile.
#[test]
fn a_yo_with_the_certificate_out_of_date_goes_sealed_in_the_same_go() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("OUTDATED");
    clock.pass(&mut a, 2 * DAY);
    a.send(&b_id, text("one")).unwrap();
    assert_eq!((a.waiting(), line.certificates(), line.to(&b_id)), (0, 1, vec![false]));
    a.set_sender_certificate_for_tests(None);
    let shared = Shared(Mutex::new(a));
    shared::send(&shared, &Target::User(b_id.clone()), text("two")).unwrap();
    let a = shared.0.into_inner().unwrap();
    assert_eq!((a.waiting(), line.certificates(), line.to(&b_id)), (0, 1, vec![false]));
    assert_eq!(texts(&mut b), ["one", "two"]);
    assert_eq!((a.dropped(), b.dropped()), (0, 0), "{:?} {:?}", a.drop_reasons(), b.drop_reasons());
}

/// No certificate to be had: the Yo is taken, waits and says why, whatever the hub answers, asked for once a minute at
/// most; then it goes, once, sealed.
#[test]
fn without_a_certificate_a_yo_waits_and_goes_once_later() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("REFUSED");
    let answers = [
        (Ok((503, "")), OutboxReason::Offline),
        (Ok((500, "")), OutboxReason::Offline),
        (Ok((429, "device 90")), OutboxReason::RateLimited),
        (Ok((429, "ip 90")), OutboxReason::RateLimited),
        (Ok((200, "no certificate")), OutboxReason::Offline),
        (Err("offline"), OutboxReason::Offline),
    ];
    for (i, (answer, why)) in answers.into_iter().enumerate() {
        a.set_sender_certificate_for_tests(None);
        line.answer(api::CERTIFICATE, answer);
        a.send(&b_id, text(&format!("{i}"))).expect("taken: it waits, it did not fail");
        let view = a.outbox_view();
        assert_eq!((view.len(), view[0].reason, view[0].sealed), (1, why, true), "{answer:?}: {view:?}");
        assert!(a.waiting_unheld() == 1 && !a.request_held(&b_id), "{answer:?}: told as waiting");
        for _ in 0..4 {
            let _ = a.sync(0);
        }
        let asked = line.certificates();
        assert!(asked == 1 || answer.is_err() && asked <= 10, "{answer:?}: {asked} times");
        assert_eq!((line.to(&b_id), a.waiting(), texts(&mut b)), (vec![], 1, vec![]), "{answer:?}");
        line.hub_itself();
        clock.pass(&mut a, 2 * MINUTE);
        a.sync(0).unwrap();
        // Five minutes on this account's key again too: B showed nothing with it yet.
        assert_eq!((line.certificates(), a.waiting()), (1, 0), "{answer:?}");
        assert_eq!(line.to(&b_id), vec![false; if i == 2 { 2 } else { 1 }], "{answer:?}");
        assert_eq!(texts(&mut b), [format!("{i}")]);
        texts(&mut a);
        line.to("");
        line.certificates();
    }
    assert_eq!((a.dropped(), b.dropped()), (0, 0), "{:?} {:?}", a.drop_reasons(), b.drop_reasons());
}

/// The app ends between the certificate and the Yo, or before the hub's answer to the Yo came: the certificate is
/// saved, and the Yo arrives once.
#[test]
fn a_crash_between_the_certificate_and_the_yo_sends_it_once() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("CRASHED");
    for hub_took_it in [false, true] {
        clock.pass(&mut a, 2 * DAY);
        let store = Arc::new(Memory::default());
        a.persist_to(store.clone(), [7; 32]).unwrap();
        let saved = Arc::new(Mutex::new(None));
        let (at_the_yo, disk) = (saved.clone(), store.clone());
        let at = move || *at_the_yo.lock().unwrap() = disk.last();
        *line.ends.lock().unwrap() = Some((hub_took_it, Box::new(at)));
        a.send(&b_id, text("once")).unwrap();
        let state = saved.lock().unwrap().take().expect("saved before the Yo left");
        *line.ends.lock().unwrap() = None;
        assert_eq!(line.certificates(), 1);
        a = Client::restore(line.clone(), &state).unwrap();
        clock.on(&mut a);
        a.sync(0).unwrap();
        assert_eq!((a.waiting(), line.certificates()), (0, 0), "the certificate was saved");
        assert!(line.to(&b_id).iter().all(|signed| !signed));
        assert_eq!(texts(&mut b), ["once"]);
        texts(&mut a);
        line.to("");
        line.certificates();
    }
}

/// Many Yos for several friends waiting: one certificate for all of them, each once and in order. Also sent all at once
/// by an app's threads.
#[test]
fn many_waiting_yos_take_one_certificate() {
    let w = world();
    let line = Watch::new(&w, 0);
    let mut a = register(line.clone(), "MANYFROM", None, &w.zk);
    let clock = Moved::default();
    clock.on(&mut a);
    let mut friends: Vec<Client> = (0..5).map(|i| befriend(&w, &mut a, &format!("MANYFRIEND{i}"))).collect();
    let ids: Vec<String> = friends.iter().map(|f| f.user_id().to_owned()).collect();
    texts(&mut a);
    line.certificates();
    clock.pass(&mut a, 2 * DAY);
    line.answer(api::CERTIFICATE, Ok((503, "")));
    for n in 0..4 {
        for id in &ids {
            a.send(id, text(&format!("{n}"))).unwrap();
        }
    }
    assert_eq!((a.waiting(), line.certificates()), (20, 1));
    line.hub_itself();
    clock.pass(&mut a, 2 * MINUTE);
    line.to("");
    a.sync(0).unwrap();
    assert_eq!((a.waiting(), line.certificates()), (0, 1));
    assert!(line.delivered.lock().unwrap().iter().all(|(_, signed)| !signed));
    for friend in &mut friends {
        assert_eq!(texts(friend), ["0", "1", "2", "3"]);
    }

    texts(&mut a);
    line.certificates();
    clock.pass(&mut a, 2 * DAY);
    let shared = Shared(Mutex::new(a));
    std::thread::scope(|scope| {
        for id in ids.iter().chain(&ids) {
            let shared = &shared;
            scope.spawn(move || shared::send(shared, &Target::User(id.clone()), text("at once")).unwrap());
        }
    });
    assert_eq!((shared.step(|a| a.waiting()).unwrap(), line.certificates()), (0, 1));
    for friend in &mut friends {
        assert_eq!(texts(friend), ["at once", "at once"]);
    }
}

/// A device off for long: in parts, a sync hands out one full answer at a time, in order, each once, the first long
/// before the last; without, all of them only at the end, as before.
#[test]
fn a_long_inbox_is_handed_out_in_parts() {
    const MANY: usize = 250;
    for parts in [false, true] {
        let Pair { mut a, mut b, b_id, _world, .. } = pair(if parts { "PARTS" } else { "WHOLE" });
        for n in 0..MANY {
            a.send(&b_id, text(&format!("{n}"))).unwrap();
        }
        b.receive_in_parts(parts);
        let (mut got, mut calls) = (Vec::new(), Vec::new());
        loop {
            // The app opens with `maintenance`, its listener goes on.
            let events = if calls.is_empty() { b.maintenance().unwrap() } else { b.sync(0).unwrap() };
            calls.push(events.len());
            got.extend(events.into_iter().filter_map(|event| match event {
                Event::Message { content: Demo::Text(t), .. } => Some(t),
                _ => None,
            }));
            if !b.inbox_more() {
                break;
            }
        }
        // A node of a mesh answers in two halves, each a full answer: what it holds itself, then the rest.
        let each = if _world._mesh.is_some() { vec![200, 50] } else { vec![100, 100, 50] };
        assert_eq!(calls, if parts { each } else { vec![MANY] });
        assert_eq!(got, (0..MANY).map(|n| n.to_string()).collect::<Vec<_>>());
        assert!(texts(&mut b).is_empty() && !b.inbox_more(), "each once");
    }
}

/// A clock days off, ahead or behind, or set forth and back: a certificate counts from when it came, so none looks out
/// of date for ever and none is asked for again and again. A hub that never takes the signing time: the Yo waits.
#[test]
fn a_wrong_clock_neither_waits_for_ever_nor_asks_for_ever() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("CLOCKS");
    for off in [3 * DAY, -3 * DAY, 400 * DAY, 0] {
        clock.0.store(off, Ordering::Relaxed);
        a.set_clock_skew(off);
        for n in 0..5 {
            a.send(&b_id, text(&format!("{off} {n}"))).unwrap();
            assert_eq!(a.waiting(), 0, "{off}: {:?}", a.outbox_view());
        }
        let asked = line.certificates();
        // Signed once more by the hub's time where that is new.
        assert!((1..=2).contains(&asked), "{off}: {asked}");
        assert_eq!(line.to(&b_id), [false; 5], "{off}");
        assert_eq!(texts(&mut b).len(), 5, "{off}: {:?}", b.drop_reasons());
        texts(&mut a);
        line.certificates();
    }
    a.set_sender_certificate_for_tests(None);
    line.answer(api::CERTIFICATE, Ok((401, "clock 1000")));
    a.send(&b_id, text("late")).unwrap();
    for _ in 0..4 {
        let _ = a.sync(0);
    }
    let asked = line.certificates();
    assert!((1..=2).contains(&asked) && a.waiting() == 1 && line.to(&b_id).is_empty(), "{asked}");
    line.hub_itself();
    clock.pass(&mut a, 2 * MINUTE);
    let _ = a.sync(0);
    a.sync(0).unwrap();
    assert_eq!((a.waiting(), texts(&mut b)), (0, vec!["late".to_owned()]));
}

/// The receiver's clock off instead: a certificate is checked at the time the hub took the Yo, not by this device's
/// clock, so a sealed Yo is shown however wrong that is.
#[test]
fn a_receivers_wrong_clock_drops_nothing_sealed() {
    let Pair { mut a, line, mut b, b_id, _world, .. } = pair("THEIRCLOCK");
    let theirs = Moved::default();
    theirs.on(&mut b);
    for off in [3 * DAY, -3 * DAY, 400 * DAY, -400 * DAY, 0] {
        theirs.0.store(off, Ordering::Relaxed);
        b.set_clock_skew(off);
        a.send(&b_id, text(&format!("{off}"))).unwrap();
        assert_eq!(line.to(&b_id), [false], "{off}");
        assert_eq!(texts(&mut b), [format!("{off}")], "{off}: {:?}", b.drop_reasons());
        texts(&mut a);
        line.to("");
    }
    assert_eq!((a.dropped(), b.dropped()), (0, 0), "{:?} {:?}", a.drop_reasons(), b.drop_reasons());
}

/// A Yo taken without a network while the certificate was good, the network back days later: sealed with a new one.
#[test]
fn a_certificate_that_runs_out_in_the_outbox_is_replaced_first() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("WAITED");
    line.answer("/", Err("offline"));
    a.send(&b_id, text("one")).unwrap();
    a.send(&b_id, text("two")).unwrap();
    assert_eq!(a.waiting(), 2);
    clock.pass(&mut a, 2 * DAY);
    let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
    clock.on(&mut a);
    line.hub_itself();
    line.to("");
    line.certificates();
    a.sync(0).unwrap();
    assert_eq!((a.waiting(), line.certificates(), line.to(&b_id)), (0, 1, vec![false, false]));
    assert_eq!(texts(&mut b), ["one", "two"]);
}

/// Everything to a friend, not only Yos (a receipt here), and a group's Yo to a member whose key is not here but whose
/// endorsement is: it waits as well. A request to a stranger needs no certificate and goes signed, as before.
#[test]
fn what_is_not_a_yo_waits_too_and_a_request_does_not() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("OTHERS");
    let id = a.create_group("OTHERS", std::slice::from_ref(&b_id)).unwrap().0;
    texts(&mut b);
    b.accept_group(&id).unwrap();
    texts(&mut a);
    a.send_group(&id, text("group")).unwrap();
    texts(&mut b);
    texts(&mut a);
    let stranger = register(Watch::new(&w, 0), "OTHERSNEW", None, &w.zk);
    clock.pass(&mut a, 24 * HOUR - 5 * MINUTE);
    b.send(a.user_id(), text("a receipt for this")).unwrap();
    line.to("");
    line.certificates();
    line.answer(api::CERTIFICATE, Ok((503, "")));
    a.sync(0).unwrap();
    a.after_sync().unwrap();
    assert!(a.waiting() > 0, "the receipt waits");
    a.send("OTHERSNEW", text("a request")).unwrap();
    let view = a.outbox_view();
    assert!(view.iter().all(|e| e.user == b_id), "{view:?}");
    assert_eq!(line.to(stranger.user_id()).last(), Some(&true), "a request names its sender");

    // B's key gone here: the group's endorsement stands for it.
    let mut saved = a.saved();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&b_id).unwrap());
    contact.profile_key = None;
    saved.state.contacts.insert(b_id.clone(), contact);
    let mut a = Client::restore(line.clone(), &saved).unwrap();
    a.set_zk_params(&w.zk).unwrap();
    clock.on(&mut a);
    a.send_group(&id, text("endorsed")).unwrap();
    assert!(a.waiting() > 0 && line.to(&b_id).is_empty(), "never signed instead");
    line.hub_itself();
    clock.pass(&mut a, 2 * MINUTE);
    a.sync(0).unwrap();
    let to_b = line.to(&b_id);
    assert!(a.waiting() == 0 && !to_b.is_empty() && to_b.iter().all(|signed| !signed), "{to_b:?}");
    assert!(texts(&mut b).contains(&"endorsed".to_owned()));
}

/// `c` holds a key of `user` that is not theirs any more, as if the word of the new one never came.
fn with_an_old_key(c: &Client, line: Arc<Watch>, clock: &Moved, user: &str) -> Client {
    let mut saved = c.saved();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(user).unwrap());
    contact.profile_key = Some([9; 32]);
    saved.state.contacts.insert(user.to_owned(), contact);
    let stored = Field { value: Some(oyip::b64(&[9; 32])), at: wall_ms() };
    saved.state.insert_key_for_tests(user, stored);
    let mut c = Client::restore(line, &saved).unwrap();
    clock.on(&mut c);
    c
}

/// A client's lines looked up at the hub since the last call: a signed lookup of a friend names the two as well.
fn lookups(line: &Watch) -> usize {
    std::mem::take(&mut *line.asked.lock().unwrap()).iter().filter(|p| *p == api::LOOKUP).count()
}

/// How many messages the outbox keeps, told to the person or not.
fn kept(c: &Client) -> usize {
    c.saved().state.outbox.len()
}

/// How many texts the person wrote wait: not the word of this account's key that goes ahead of them.
fn unsent(c: &Client) -> usize {
    c.unsent_for_tests()
}

/// A friend blocks someone else: their key is new, and the word of it waits in the inbox. The Yo sent with the old one
/// is refused, the inbox read, and it goes sealed in the same go.
#[test]
fn a_yo_after_a_friend_blocked_someone_goes_sealed_in_the_same_go() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("ROTATED");
    let rude = befriend(&w, &mut b, "ROTATEDRUDE");
    b.set_blocked(rude.user_id(), true).unwrap();
    lookups(&line);
    a.send(&b_id, text("one")).unwrap();
    assert_eq!((a.waiting(), line.to(&b_id), lookups(&line)), (0, vec![false, false], 0), "refused, then taken");
    assert_eq!(texts(&mut b), ["one"]);
}

/// Blocked by a friend: the Yo waits and is never signed instead. Unblocked within the day, their
/// key comes by itself and it goes sealed, once.
#[test]
fn a_yo_to_a_friend_who_blocked_waits_and_goes_after_the_unblock() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("BLOCKED");
    b.set_blocked(a.user_id(), true).unwrap();
    lookups(&line);
    a.send(&b_id, text("one")).expect("taken: it waits");
    clock.pass(&mut a, 23 * HOUR);
    for _ in 0..3 {
        a.sync(0).unwrap();
    }
    assert_eq!(kept(&a), 1);
    let tried = line.to(&b_id);
    assert!(!tried.contains(&true) && lookups(&line) == 0, "neither signed nor looked up: {tried:?}");
    assert!(tried.len() <= 4, "tried again seldom: {}", tried.len());
    b.set_blocked(a.user_id(), false).unwrap();
    b.sync(0).unwrap();
    a.sync(0).unwrap();
    a.sync(0).unwrap();
    let sent = line.to(&b_id);
    assert!(a.waiting() == 0 && !sent.is_empty() && !sent.contains(&true), "{sent:?} {:?}", a.outbox_view());
    assert_eq!(texts(&mut b), ["one"]);
}

/// The key goes with the unblock itself, not with whatever this device does next (a listener's long poll may take 25 s
/// more): the friend's next Yo is there at once. Without a network the unblock holds all the same, and the key goes later.
#[test]
fn the_key_goes_out_with_the_unblock() {
    for offline in [false, true] {
        let Pair { mut a, line, b, b_id, _world: w, .. } = pair(&format!("UNBLOCKED{}", offline as u8));
        let b_line = Watch::new(&w, 0);
        let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
        b.set_blocked(a.user_id(), true).unwrap();
        a.send(&b_id, text("one")).unwrap();
        assert_eq!(kept(&a), 1, "it waits for their key");
        if offline {
            b_line.no_deliveries();
        }
        b_line.to("");
        b.set_blocked(a.user_id(), false).unwrap();
        if offline {
            b_line.hub_itself();
            assert_eq!(b.waiting(), 1, "the key waits");
            b.sync(0).unwrap();
        }
        assert_eq!(b_line.to(a.user_id()), [false], "the key, once and sealed (offline: {offline})");
        a.sync(0).unwrap();
        a.sync(0).unwrap();
        assert_eq!((a.waiting(), texts(&mut b)), (0, vec!["one".to_owned()]));
        assert!(!line.to(&b_id).contains(&true), "never signed");
    }
}

/// The word of the key at an unblock is refused, so the inbox is read there and then: what came with it is saved when the
/// unblock returns, and may be acknowledged.
#[test]
fn what_an_unblock_reads_is_saved_with_it() {
    let Pair { mut a, line, b_id, _world: w, .. } = pair("UNBLOCKREAD");
    let mut c = befriend(&w, &mut a, "UNBLOCKREADC");
    rounds(2, &mut [&mut a, &mut c]);
    let store = Arc::new(Memory::default());
    a.persist_to(store.clone(), [7; 32]).unwrap();
    a.set_blocked(&b_id, true).unwrap();
    rounds(2, &mut [&mut a, &mut c]);
    c.send(a.user_id(), text("meanwhile")).unwrap();
    let mut refusals = 1;
    *line.instead.lock().unwrap() = Some(Box::new(move |asked| {
        let refused = refusals > 0 && asked.starts_with("/v1/inbox/") && asked != api::INBOX_ACK;
        refusals -= refused as u32;
        refused.then(|| Ok(Response { status: 403, body: vec![] }))
    }));
    a.set_blocked(&b_id, false).unwrap();
    line.hub_itself();
    assert!(a.ack_begin().is_some(), "read, and to be acknowledged");
    let mut a = Client::restore(line, &store.last().unwrap()).unwrap();
    let saved = a.saved_for_app().unwrap();
    let came = |e: &Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "meanwhile");
    assert_eq!(saved.iter().filter(|e| came(e)).count(), 1, "{saved:?}");
}

/// A friend's new key that never comes: over a restart it waits a day, without a network longer; then it ends. Only the person's tap sends it as a request, that one alone; the friend answers with the key.
#[test]
fn a_friends_key_that_never_comes_ends_and_only_a_tap_signs() {
    let Pair { a, line, clock, mut b, b_id, _world } = pair("NEVER");
    line.hub_of_before();
    let mut a = with_an_old_key(&a, line.clone(), &clock, &b_id);
    a.send(&b_id, text("one")).unwrap();
    let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
    clock.on(&mut a);
    line.answer("/", Err("offline"));
    clock.pass(&mut a, 25 * HOUR);
    let _ = a.sync(0);
    assert_eq!(unsent(&a), 1, "the inbox was not read: the key may be there");
    line.hub_itself();
    a.sync(0).unwrap();
    assert!(unsent(&a) == 0 && !line.to(&b_id).contains(&true), "never signed by itself");

    a.send(&b_id, text("again")).unwrap();
    assert!(unsent(&a) == 1 && !line.to(&b_id).contains(&true), "it waits as well");
    a.send_as_request(&b_id).unwrap();
    let sent = line.to(&b_id);
    assert!(unsent(&a) == 0 && !sent.is_empty() && !sent.contains(&false), "tapped: a request, {sent:?}");
    a.send(&b_id, text("later")).unwrap();
    assert!(unsent(&a) == 1 && !line.to(&b_id).contains(&true), "what is written after the tap waits again");
    assert_eq!(texts(&mut b), ["again"]);
    a.sync(0).unwrap();
    a.sync(0).unwrap();
    let sent = line.to(&b_id);
    assert!(a.waiting() == 0 && !sent.is_empty() && !sent.contains(&true), "the friend sent the key back: {sent:?}");
    assert_eq!(texts(&mut b), ["later"]);
}

/// A build of before threw a friend's new key away when a node that had not heard of it refused it, in the storage too,
/// and the friend does not know (seen with 1.0.3 in the gate, chaos seed 62). The Yo waits, never signed: anything of
/// the friend's brings the key and it goes, once; without a word of theirs it ends after a day, untold.
#[test]
fn a_key_a_build_of_before_threw_away_comes_with_the_friends_next_yo() {
    for heard in [true, false] {
        let Pair { a, line, clock, mut b, b_id, _world } = pair(&format!("THROWN{}", heard as u8));
        let mut saved = a.saved();
        let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&b_id).unwrap());
        contact.profile_key = None;
        saved.state.contacts.insert(b_id.clone(), contact);
        saved.state.insert_key_for_tests(&b_id, Field { value: None, at: wall_ms() });
        let mut a = Client::restore(line.clone(), &saved).unwrap();
        clock.on(&mut a);
        a.send(&b_id, text("one")).unwrap();
        a.sync(0).unwrap();
        assert_eq!((kept(&a), line.to(&b_id)), (1, vec![false]), "asked for once, sealed: it waits");
        if heard {
            b.send(a.user_id(), text("hi")).unwrap();
            assert_eq!(texts(&mut a), ["hi"]);
            a.sync(0).unwrap();
            assert_eq!((kept(&a), line.to(&b_id).contains(&true)), (0, false), "{:?}", a.outbox_view());
            assert_eq!(texts(&mut b), ["one"]);
        } else {
            clock.pass(&mut a, 25 * HOUR);
            let ended = a.sync(0).unwrap();
            let told = |e: &Event<Demo>| matches!(e, Event::NotSent { user, .. } if *user == b_id);
            assert_eq!((ended.iter().filter(|e| told(e)).count(), unsent(&a)), (0, 0), "{ended:?}");
            assert!(!line.to(&b_id).contains(&true), "never signed");
        }
    }
}

/// Both hold an old key of the other: neither's new one can come sealed. Both wait, and one tap of either mends both.
#[test]
fn two_friends_with_old_keys_of_each_other_are_mended_by_one_tap() {
    let Pair { a, line, clock, b, b_id, _world: w } = pair("MUTUAL");
    let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
    let mut a = with_an_old_key(&a, line.clone(), &clock, &b_id);
    let mut b = with_an_old_key(&b, b_line.clone(), &Moved::default(), &a_id);
    a.send(&b_id, text("from a")).unwrap();
    b.send(&a_id, text("from b")).unwrap();
    for _ in 0..3 {
        a.sync(0).unwrap();
        b.sync(0).unwrap();
    }
    assert_eq!((kept(&a) > 0, kept(&b) > 0), (true, true));
    assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true));
    a.send_as_request(&b_id).unwrap();
    let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
    for _ in 0..3 {
        to_b.extend(texts(&mut b));
        to_a.extend(texts(&mut a));
    }
    assert_eq!((to_a, to_b), (vec!["from b".to_owned()], vec!["from a".to_owned()]));
    assert_eq!((a.waiting(), b.waiting()), (0, 0));
    assert!(b_line.to(&a_id).iter().all(|signed| !signed), "only the one who tapped was named");
}

/// A friend whose new key the hub had not heard of yet: its next try comes after seconds, the client is up for it (its
/// long poll ends then, and an app that sleeps is told when), and the Yo goes once, sealed.
#[test]
fn a_yo_refused_too_early_goes_after_seconds() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("EARLY");
    *line.instead.lock().unwrap() = Some(Box::new(|asked: &str| {
        let delivery = asked.starts_with("/v1/inbox/") && asked != api::INBOX_ACK;
        let poll = asked.starts_with("/v1/inbox?") && !asked.contains("wait=0");
        delivery.then(|| Ok(Response { status: 403, body: vec![] })).or(poll.then(|| Err("ends".into())))
    }));
    let waits = |line: &Watch| -> Vec<u64> {
        let asked = std::mem::take(&mut *line.asked.lock().unwrap());
        let wait = |p: &String| p.split_once("wait=").map(|(_, w)| w.split('&').next().unwrap().parse().unwrap());
        asked.iter().filter_map(wait).filter(|s| *s > 0).collect()
    };
    assert_eq!(a.deferred_due(), None, "nothing waits");
    a.send(&b_id, text("one")).unwrap();
    assert_eq!(unsent(&a), 1);
    assert!(a.deferred_due().is_some_and(|ms| (1..=3000).contains(&ms)), "{:?}", a.deferred_due());
    waits(&line);
    let _ = a.sync(25);
    assert!(matches!(waits(&line)[..], [1..=3]), "the poll ends for it");
    // Refused again, the poll made ready before the answer came: as the apps and the CLI ask.
    clock.pass(&mut a, 3000);
    let shared = Shared(Mutex::new(a));
    let (wait, deliveries) = shared::sync_begin(&shared, 25).unwrap();
    shared::deliver(&shared, deliveries.expect("tried again")).unwrap();
    let _ = wait.send();
    let waited = waits(&line);
    assert!(matches!(waited[..], [6..=8]), "up for the try after this one as well: {waited:?}");
    let mut a = shared.0.into_inner().unwrap();
    assert!(a.deferred_due().is_some_and(|ms| (4000..=8000).contains(&ms)), "{:?}", a.deferred_due());
    line.hub_itself();
    line.to("");
    clock.pass(&mut a, 8000);
    a.sync(0).unwrap();
    assert_eq!((kept(&a), line.to(&b_id).contains(&true), a.deferred_due()), (0, false, None));
    assert_eq!((texts(&mut b), texts(&mut b)), (vec!["one".to_owned()], vec![]), "once");
}

/// Blocked, a client with Yos waiting asks the hub only a few times more than once a minute, then once an hour, never
/// signed; and nobody is woken for the hourly ones.
#[test]
fn who_is_blocked_asks_seldom() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("SELDOM");
    b.set_blocked(a.user_id(), true).unwrap();
    for i in 0..5 {
        a.send(&b_id, text(&format!("{i}"))).unwrap();
    }
    let first = line.to(&b_id);
    let mut asked = [0; 3];
    for (part, (steps, ms)) in [(60, 1000), (108, 5000), (23 * 60, MINUTE)].into_iter().enumerate() {
        for _ in 0..steps {
            clock.pass(&mut a, ms);
            a.sync(0).unwrap();
            let sent = line.to(&b_id);
            assert!(!sent.contains(&true), "never signed");
            asked[part] += sent.len();
        }
    }
    println!("blocked, asked: at the Yos {}, then in the 1st minute, to ten minutes, to a day {asked:?}", first.len());
    assert_eq!(a.deferred_due(), None, "nobody is woken once an hour");
    assert!(unsent(&a) > 0 && texts(&mut b).is_empty() && !first.contains(&true));
    // Each try is one Yo, and at most this account's word with each key of theirs of before.
    assert!(asked[0] <= 6 && asked[1] <= 18 && asked[2] <= 48, "{asked:?}");
}

/// An app asks its inbox again as soon as the last ask ended: a Yo that waits for a friend's key makes that a few asks
/// more than without one, not a loop; also while no delivery gets to the hub, so that a try due stays due.
#[test]
fn a_yo_that_waits_never_makes_the_poll_spin() {
    for (name, offline) in [("SPINNO", false), ("SPINOFF", true)] {
        let Pair { mut a, line, clock, mut b, b_id, _world } = pair(name);
        b.set_blocked(a.user_id(), true).unwrap();
        a.send(&b_id, text("one")).unwrap();
        *line.instead.lock().unwrap() = Some(Box::new(move |asked: &str| {
            let delivery = asked.starts_with("/v1/inbox/") && asked != api::INBOX_ACK;
            let poll = asked.starts_with("/v1/inbox?") && !asked.contains("wait=0");
            // An empty inbox, at once: the clock is moved by as long as was asked.
            (offline && delivery).then(|| Err("down".into())).or(poll.then(|| Err("ends".into())))
        }));
        let (mut passed, mut waits) = (0, Vec::new());
        while passed < 20 * 60 {
            line.asked.lock().unwrap().clear();
            let _ = a.sync(25);
            let asked = std::mem::take(&mut *line.asked.lock().unwrap());
            let wait = |p: &String| p.split_once("wait=").map(|(_, w)| w.split('&').next().unwrap().parse().unwrap());
            let wait: i64 = asked.iter().filter_map(wait).max().unwrap_or(25);
            assert!(wait > 0, "never without a pause");
            clock.pass(&mut a, wait * 1000);
            passed += wait;
            waits.push(wait);
        }
        println!("{name}: {} asks in 20 min, 48 without a Yo: {waits:?}", waits.len());
        assert!(waits.len() <= 48 + 12, "{name}: {waits:?}");
        assert!(waits[waits.len() - 20..].iter().all(|s| *s == 25), "{name}: from ten minutes on as ever, {waits:?}");
    }
}

/// Both hold an old key of the other, and the hub knows neither: the person takes the friend off the list and adds them
/// again. That sends this account's key as to a new contact, one request, over a restart too; the friend answers with
/// theirs, and all goes sealed from then on. Also where the old key was not known to be refused before.
#[test]
fn taking_a_friend_off_and_adding_them_again_mends_old_keys() {
    for refused_before in [true, false] {
        let Pair { a, line, clock, b, b_id, _world: w } = pair(&format!("AGAIN{}", refused_before as u8));
        let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
        line.hub_of_before();
        b_line.hub_of_before();
        let mut a = with_an_old_key(&a, line.clone(), &clock, &b_id);
        let mut b = with_an_old_key(&b, b_line.clone(), &Moved::default(), &a_id);
        if refused_before {
            a.send(&b_id, text("before")).unwrap();
            rounds(2, &mut [&mut a, &mut b]);
            assert_eq!(unsent(&a), 1);
        }
        assert!(!line.to(&b_id).contains(&true), "never signed by itself");
        a.remove_friend(&b_id).unwrap();
        let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
        clock.on(&mut a);
        clock.pass(&mut a, 1000);
        a.set_friend(&b_id, None, None).unwrap();
        let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
        clock.on(&mut a);
        rounds(2, &mut [&mut a]);
        let sent = line.to(&b_id);
        assert_eq!(sent.iter().filter(|signed| **signed).count(), 1, "one request: {sent:?}");
        rounds(3, &mut [&mut b, &mut a]);
        let own = |c: &Client| c.saved().state.profile_key;
        assert_eq!((key_of(&a, &b_id), key_of(&b, &a_id)), (own(&b), own(&a)), "each has the other's");
        line.to("");
        a.send(&b_id, text("from a")).unwrap();
        b.send(&a_id, text("from b")).unwrap();
        assert_eq!((texts(&mut a), texts(&mut b)), (vec!["from b".to_owned()], vec!["from a".to_owned()]));
        assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "sealed from then on");
    }
}

/// Blocked, and the one who blocked added again: they see nothing of it, now or later, and nothing goes signed by itself
/// beside that one word: what the person writes does, as to any new contact who has not answered.
#[test]
fn who_is_blocked_and_adds_again_reaches_nobody() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("AGAINOUT");
    let rude = register(Watch::new(&w, 0), "AGAINOUTRUDE", None, &w.zk);
    b.set_blocked(a.user_id(), true).unwrap();
    a.send(&b_id, text("before")).unwrap();
    a.remove_friend(&b_id).unwrap();
    a.set_friend(&b_id, None, None).unwrap();
    line.to("");
    let mut seen = Vec::new();
    let mut hour = |a: &mut Client, b: &mut Client| {
        for _ in 0..60 {
            clock.pass(a, MINUTE);
            a.sync(0).unwrap();
            seen.extend(b.sync(0).unwrap());
        }
        line.to(&b_id).into_iter().filter(|signed| *signed).count()
    };
    assert_eq!(hour(&mut a, &mut b), 1, "this account's key, once");
    a.set_blocked(rude.user_id(), true).unwrap();
    assert_eq!(hour(&mut a, &mut b), 0, "a new key of this account's does not go signed by itself");
    a.send(&b_id, text("after")).unwrap();
    assert!((1..=2).contains(&hour(&mut a, &mut b)), "the person wrote: a request, the key ahead of it");
    for n in 0..12 {
        a.send(&b_id, text(&n.to_string())).unwrap();
    }
    assert_eq!(hour(&mut a, &mut b), 0, "the first alone: what follows waits for their key, sealed");
    assert!(seen.is_empty(), "who blocked sees nothing: {seen:?}");
    assert_eq!(b.waiting(), 0, "nor is anything answered");
}

/// What the app, the command line and a script can tell of what waits for `user`, and of the whole outbox.
fn seen(c: &Client, user: &str, command: &str) -> String {
    let theirs: Vec<_> = c.outbox_view().into_iter().filter(|e| e.user == user).map(|e| (e.count, e.reason)).collect();
    format!(
        "{theirs:?}, held {}, waiting {}, unheld {}, {:?}, dropped {} {:?}",
        c.request_held(user),
        c.waiting(),
        c.waiting_unheld(),
        c.command(command),
        c.dropped(),
        c.drop_reasons(),
    )
}

/// Blocking says nothing to the blocked one (Yo's core/SPEC.md 3.3): whatever they do, they see what they see of a friend
/// whose phone is only off. Also without a network, after a restart, days later, and where the storage alone tells that a
/// key was refused.
#[test]
fn a_block_looks_like_a_phone_that_is_off() {
    let steps = |name: &str, blocked: bool, forgotten: bool| -> Vec<String> {
        let Pair { mut a, line, clock, mut b, b_id, _world } = pair(name);
        if blocked {
            b.set_blocked(a.user_id(), true).unwrap();
            b.maintenance().unwrap();
        }
        if blocked && forgotten {
            let mut saved = a.saved();
            let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&b_id).unwrap());
            contact.profile_key = None;
            saved.state.contacts.insert(b_id.clone(), contact);
            saved.state.insert_key_for_tests(&b_id, Field { value: None, at: wall_ms() });
            a = Client::restore(line.clone(), &saved).unwrap();
            clock.on(&mut a);
        }
        let mut all = Vec::new();
        let mut n = 0;
        let mut send = |a: &mut Client, all: &mut Vec<String>, when: &str| {
            n += 1;
            let command = format!("{n}");
            let sent = a.for_command(Some(&command), |a| a.send(&b_id, text(&command)));
            let told = sent.map(|e| e.len()).map_err(|e| e.to_string());
            all.push(format!("{when}: {told:?} {}", seen(a, &b_id, &command)));
            command
        };
        let turn = |a: &mut Client| -> usize {
            let mut ended = 0;
            for _ in 0..3 {
                let events = a.sync(0).unwrap_or_default();
                let _ = a.after_sync();
                ended += events.iter().filter(|e| matches!(e, Event::NotSent { .. })).count();
                a.acknowledge_only(|_| true);
            }
            ended
        };
        let first = send(&mut a, &mut all, "online");
        for i in 0..14 {
            send(&mut a, &mut all, &format!("quickly {i}"));
        }
        all.push(format!("read: ended {}, {}", turn(&mut a), seen(&a, &b_id, &first)));
        // No network: it says so, for them as for anyone.
        line.answer("/", Err("offline"));
        let offline = send(&mut a, &mut all, "offline");
        a = Client::restore(line.clone(), &a.saved()).unwrap();
        clock.on(&mut a);
        all.push(format!("started offline: {}", seen(&a, &b_id, &offline)));
        send(&mut a, &mut all, "offline still");
        line.hub_itself();
        all.push(format!("network: ended {}, {}", turn(&mut a), seen(&a, &b_id, &offline)));
        // The hub down, then the address past its limit.
        for (status, body) in [(503, ""), (429, "ip")] {
            line.answer("/v1/inbox/", Ok((status, body)));
            let waits = send(&mut a, &mut all, &format!("{status}"));
            line.hub_itself();
            clock.pass(&mut a, 2 * MINUTE);
            all.push(format!("after {status}: ended {}, {}", turn(&mut a), seen(&a, &b_id, &waits)));
        }
        for hours in [1, 22, 2, 1, 24, 31 * 24] {
            clock.pass(&mut a, hours * HOUR);
            all.push(format!("{hours} h on: ended {}, {}", turn(&mut a), seen(&a, &b_id, &first)));
            send(&mut a, &mut all, &format!("{hours} h on"));
        }
        assert!(!line.to(&b_id).contains(&true), "never signed");
        assert_eq!(texts(&mut b).is_empty(), blocked);
        all
    };
    let off = steps("LOOKSOFF", false, false);
    assert!(off.iter().any(|s| s.contains("Offline")), "offline is told: {off:#?}");
    for (name, forgotten) in [("LOOKSBLOCKED", false), ("LOOKSFORGOT", true)] {
        let blocked = steps(name, true, forgotten);
        for (blocked, off) in blocked.iter().zip(&off) {
            assert_eq!(blocked, off, "{name}");
        }
        assert_eq!(blocked.len(), off.len());
    }
}

/// A certificate not to be had is told the same of a friend whose key is awaited as of any other: the hub was not asked.
#[test]
fn without_a_certificate_a_block_looks_like_any_friend() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("UNTOLDCERT");
    let c_id = befriend(&w, &mut a, "UNTOLDCERTC").user_id().to_owned();
    a.sync(0).unwrap();
    b.set_blocked(a.user_id(), true).unwrap();
    a.send(&b_id, text("before")).unwrap();
    for (answer, why) in [
        (Ok((503, "")), OutboxReason::Offline),
        (Ok((429, "device 90")), OutboxReason::RateLimited),
        (Err("offline"), OutboxReason::Offline),
    ] {
        a.set_sender_certificate_for_tests(None);
        line.answer(api::CERTIFICATE, answer);
        for user in [&c_id, &b_id] {
            a.send(user, text("one")).unwrap();
        }
        let look = |a: &Client, user: &str| {
            let view = a.outbox_view().into_iter().filter(|e| e.user == *user);
            (view.map(|e| (e.reason, e.count, e.retry_at_ms.is_some())).collect::<Vec<_>>(), a.request_held(user))
        };
        assert_eq!(look(&a, &c_id).0[0].0, why, "{answer:?}");
        assert_eq!(look(&a, &b_id), look(&a, &c_id), "{answer:?}");
        line.hub_itself();
        clock.pass(&mut a, 2 * MINUTE);
        a.sync(0).unwrap();
        assert!(a.outbox_view().is_empty() && a.waiting() == 0, "{:?}", a.outbox_view());
    }
}

/// What waits for a friend's key waits a day: after 23 hours their key comes and all goes at once, in order, each once;
/// after 25 it is gone, untold.
#[test]
fn what_waits_for_a_key_waits_a_day() {
    for comes in [true, false] {
        let Pair { mut a, line, clock, mut b, b_id, _world } = pair(&format!("ONEDAY{}", comes as u8));
        b.set_blocked(a.user_id(), true).unwrap();
        let all: Vec<String> = (0..20).map(|n| n.to_string()).collect();
        for n in &all {
            a.send(&b_id, text(n)).unwrap();
        }
        let mut events = Vec::new();
        let mut hours = |a: &mut Client, n: i64| {
            for _ in 0..n {
                clock.pass(a, HOUR);
                events.extend(a.sync(0).unwrap());
            }
            line.to(&b_id)
        };
        let went = hours(&mut a, if comes { 22 } else { 23 });
        println!("in a day, asked: {}", went.len());
        assert!(!went.contains(&true) && went.len() <= 20 + 2 * 24, "{went:?}");
        assert!(unsent(&a) == 20 && a.waiting() == 0 && a.outbox_view().is_empty());
        if comes {
            b.set_blocked(a.user_id(), false).unwrap();
            assert!(!hours(&mut a, 1).contains(&true), "never signed");
            a.sync(0).unwrap();
            assert_eq!((kept(&a), texts(&mut b)), (0, all));
        } else {
            hours(&mut a, 2);
            assert_eq!((kept(&a), texts(&mut b).len()), (0, 0), "gone");
        }
        assert!(!events.iter().any(|e| matches!(e, Event::NotSent { .. })), "untold");
        assert_eq!(a.dropped(), 0);
    }
}

/// Who is blocked and writes on fills no more than any outbox holds for one recipient: the oldest go, untold.
#[test]
fn what_waits_for_a_key_has_an_end_nobody_sees() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("UNTOLDMANY");
    let empty = serde_json::to_vec(&a.saved()).unwrap().len();
    // Their clock is fast: by it all this was written before the block, so what comes is what the outbox kept.
    b.set_clock_skew(240_000);
    b.set_blocked(a.user_id(), true).unwrap();
    for n in 0..1_050 {
        clock.pass(&mut a, 1000);
        // As many ids are known as messages wait: only the first has one.
        a.for_command((n == 0).then_some("0"), |a| a.send(&b_id, text(&n.to_string()))).unwrap();
        assert!(a.outbox_view().is_empty() && a.waiting() == 0 && !a.request_held(&b_id), "{n}");
    }
    let full = serde_json::to_vec(&a.saved()).unwrap().len();
    println!("state as JSON: {empty} bytes, with {} waiting {full}", kept(&a));
    assert!(kept(&a) <= 1_001 && a.dropped() == 0, "{} {:?}", kept(&a), a.drop_reasons());
    assert_eq!(a.command("0"), Some(oy_client::once::Became::Taken), "the oldest, gone");
    assert!(!a.sync(0).unwrap().iter().any(|e| matches!(e, Event::NotSent { .. })));
    assert!(!line.to(&b_id).contains(&true));
    b.set_blocked(a.user_id(), false).unwrap();
    for _ in 0..4 {
        a.sync(0).unwrap();
    }
    let came = texts(&mut b);
    assert_eq!((kept(&a), came.last().map(String::as_str)), (0, Some("1049")));
    assert_eq!(came.iter().collect::<std::collections::BTreeSet<_>>().len(), came.len(), "each once");
    assert!(came.len() >= 999, "{}", came.len());
}

/// A friend whose key is awaited may have blocked: what waits for it looks like what the hub took, to the app, the
/// person and a caller's id, while it waits, with each try, and at its end. Only `outbox_diagnosis` has it.
#[test]
fn a_yo_waiting_for_a_friends_key_is_told_nowhere() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("UNTOLD");
    b.set_blocked(a.user_id(), true).unwrap();
    let dropped = (a.dropped(), a.drop_reasons().to_vec());
    a.for_command(Some("id"), |a| a.send(&b_id, text("one"))).expect("taken");
    assert_eq!(a.command("id"), Some(oy_client::once::Became::Taken));
    let nothing = |a: &Client| {
        assert!(a.outbox_view().is_empty() && !a.request_held(&b_id), "{:?}", a.outbox_view());
        assert_eq!((a.waiting(), a.waiting_unheld()), (0, 0));
        assert_eq!((a.dropped(), a.drop_reasons().to_vec()), dropped);
    };
    let diagnosis = a.outbox_diagnosis();
    assert_eq!((diagnosis.len(), diagnosis[0].reason, diagnosis[0].sealed), (1, OutboxReason::TheirKey, true));
    for _ in 0..60 {
        nothing(&a);
        clock.pass(&mut a, 6 * HOUR + MINUTE);
        let events = a.sync(0).unwrap();
        assert!(events.is_empty(), "{events:?}");
    }
    nothing(&a);
    assert!(kept(&a) == 0 && a.outbox_diagnosis().is_empty(), "it ended");
    let mut a = Client::restore(line, &a.saved()).unwrap();
    clock.on(&mut a);
    let events = a.sync(0).unwrap();
    assert!(events.is_empty(), "{events:?}");
}

/// Without a network a Yo to a friend whose key is awaited says so, as to any friend; with it back, both look taken. Each
/// Yo asks the hub once, so it takes as long as any; one that looked taken stays so when the network goes again.
#[test]
fn a_yo_waiting_for_a_friends_key_says_offline_like_any_other() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("UNTOLDOFF");
    let c = befriend(&w, &mut a, "UNTOLDOFFC");
    let c_id = c.user_id().to_owned();
    a.sync(0).unwrap();
    b.set_blocked(a.user_id(), true).unwrap();
    a.send(&b_id, text("one")).unwrap();
    assert!(a.outbox_view().is_empty());
    line.to("");
    a.send(&b_id, text("two")).unwrap();
    // The Yo once, and this account's key with one of theirs of before.
    assert_eq!((a.outbox_view().len(), line.to(&b_id)), (0, vec![false; 2]), "asked, sealed");
    let look = |a: &Client, user: &str| {
        let view = a.outbox_view();
        let entry = view.iter().find(|e| e.user == user).map(|e| (e.reason, e.count));
        (entry, a.request_held(user))
    };
    line.answer("/", Err("offline"));
    for user in [&b_id, &c_id] {
        let _ = a.for_command(Some(user), |a| a.send(user, text("three")));
        assert_eq!(a.command(user), Some(oy_client::once::Became::Waits));
    }
    clock.pass(&mut a, MINUTE);
    let _ = a.sync(0);
    assert_eq!(look(&a, &b_id), (Some((OutboxReason::Offline, 1)), false));
    assert_eq!(look(&a, &b_id), look(&a, &c_id));
    assert_eq!((a.waiting(), a.waiting_unheld()), (2, 2));
    line.hub_itself();
    clock.pass(&mut a, MINUTE);
    a.sync(0).unwrap();
    assert_eq!((look(&a, &b_id), look(&a, &c_id), a.waiting()), ((None, false), (None, false), 0));
    for user in [&b_id, &c_id] {
        assert_eq!(a.command(user), Some(oy_client::once::Became::Taken));
    }
    line.answer("/", Err("offline"));
    clock.pass(&mut a, MINUTE);
    let _ = a.sync(0);
    assert_eq!((look(&a, &b_id).0, a.waiting()), (None, 0), "as if taken: it does not come back");
}

/// What a build of before kept to tell of a Yo that waited for a key is told no more; what this one tells stays.
#[test]
fn a_yo_not_sent_by_a_build_of_before_is_told_no_more() {
    let Pair { a, line, b_id, _world, .. } = pair("UNTOLDSAVED");
    for ruled in [false, true] {
        let mut saved = a.saved();
        let not_sent = |n| Event::NotSent { user: b_id.clone(), group: None, sent_at_ms: n, content: text("one") };
        (saved.state.events, saved.state.handed) = (vec![not_sent(1)], vec![not_sent(2)]);
        saved.state.not_sent_ruled = ruled;
        let mut a = Client::restore(line.clone(), &saved).unwrap();
        let told = a.sync(0).unwrap().iter().filter(|e| matches!(e, Event::NotSent { .. })).count();
        assert_eq!(told, if ruled { 2 } else { 0 });
    }
}

/// Taken off and added again, who blocked looks like a friend whose phone is off: with many Yos, past the hub's limit for
/// requests, with requests from strangers off there, without a network, and for days after.
#[test]
fn who_blocked_and_is_added_again_looks_like_a_phone_that_is_off() {
    for closed in [false, true] {
        let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair(&format!("ALIKE{}", closed as u8));
        let c = befriend(&w, &mut a, &format!("ALIKE{}C", closed as u8));
        let c_id = c.user_id().to_owned();
        a.sync(0).unwrap();
        if closed {
            b.set_requests_open(false).unwrap();
        }
        b.set_blocked(a.user_id(), true).unwrap();
        a.send(&b_id, text("before")).unwrap();
        for user in [&b_id, &c_id] {
            a.remove_friend(user).unwrap();
            a.set_friend(user, None, None).unwrap();
        }
        a.sync(0).unwrap();
        let dropped = a.dropped();
        let look = |a: &Client, user: &str, n: usize| {
            let view = a.outbox_view().into_iter().find(|e| e.user == user).map(|e| (e.reason, e.count));
            (view, a.request_held(user), a.command(&format!("{user}{n}")))
        };
        let both = |a: &mut Client, n: usize| {
            let went = [&b_id, &c_id].map(|user| {
                let sent = a.for_command(Some(&format!("{user}{n}")), |a| a.send(user, text(&n.to_string())));
                (sent.is_ok(), look(a, user, n))
            });
            assert_eq!(went[0], went[1], "Yo {n}, requests closed: {closed}");
            went[0].clone()
        };
        for n in 0..15 {
            assert_eq!(both(&mut a, n), (true, (None, false, Some(oy_client::once::Became::Taken))));
        }
        line.answer("/", Err("offline"));
        let off = both(&mut a, 15);
        assert_eq!(off.1 .2, Some(oy_client::once::Became::Waits), "{off:?}");
        line.hub_itself();
        for _ in 0..50 {
            clock.pass(&mut a, HOUR);
            let events = a.sync(0).unwrap();
            assert!(!events.iter().any(|e| matches!(e, Event::NotSent { .. })), "{events:?}");
            assert_eq!(look(&a, &b_id, 15), look(&a, &c_id, 15));
            assert_eq!((a.waiting(), a.waiting_unheld(), a.dropped()), (0, 0, dropped));
        }
        assert!(texts(&mut b).is_empty());
    }
}

/// All that `b` and `b2` have been handed, texts and photos.
fn came(clients: &mut [&mut Client]) -> Vec<Vec<String>> {
    let mut all = vec![Vec::new(); clients.len()];
    for _ in 0..3 {
        for (c, all) in clients.iter_mut().zip(&mut all) {
            for event in c.sync(0).unwrap().into_iter().chain(c.maintenance().unwrap()) {
                match event {
                    Event::Message { content: Demo::Text(t), .. } => all.push(t),
                    Event::Message { content: Demo::Media(_), .. } => all.push("photo".into()),
                    _ => {}
                }
            }
        }
    }
    all
}

/// Who blocks never sees what was written meanwhile, not after the block is taken back either (as with Signal), on none
/// of their devices, whichever of them blocked: a Yo, a photo. What was written before the block and after it comes, once.
/// The one blocked is told nothing. So with each block; and the times of blocks are forgotten after a while.
#[test]
fn what_was_written_while_blocked_never_comes() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("MEANWHILE");
    let a_id = a.user_id().to_owned();
    let mut b2 = register(Watch::new(&w, 0), "MEANWHILE2", Some(b.account_secret()), &w.zk);
    rounds(3, &mut [&mut b, &mut b2, &mut a]);
    a.acknowledge_only(|_| true);
    // The hub's time no test can move: these phones' clocks go slow instead, by less than the hub refuses.
    let ago = |c: &mut Client, seconds: i64| c.set_clock_skew(-1000 * seconds);
    let photo = |n: u8| {
        Demo::Media(oyip::seal::media::Media {
            id: [n; 16],
            key: [2; 32],
            sha256: [3; 32],
            size: 9,
            width: 1,
            height: 2,
        })
    };
    for round in 0..3u8 {
        // Written before the block, and not gone yet.
        line.no_deliveries();
        ago(&mut a, 280);
        let _ = a.send(&b_id, text(&format!("before {round}")));
        // One device blocks, the other takes it back, then the same one both.
        ago(&mut b, 240);
        b.set_blocked(&a_id, true).unwrap();
        ago(&mut b, 0);
        b.write_storage().unwrap();
        ago(&mut a, 120);
        rounds(2, &mut [&mut b, &mut b2]);
        line.hub_itself();
        for n in 0..3 {
            a.send(&b_id, text(&format!("meanwhile {round} {n}"))).unwrap();
        }
        a.send(&b_id, photo(round)).unwrap();
        a.sync(0).unwrap();
        assert!(came(&mut [&mut b, &mut b2]).iter().all(Vec::is_empty));
        let back = if round == 1 { &mut b } else { &mut b2 };
        back.set_blocked(&a_id, false).unwrap();
        back.write_storage().unwrap();
        rounds(2, &mut [&mut b, &mut b2]);
        ago(&mut a, 0);
        a.sync(0).unwrap();
        a.send(&b_id, text(&format!("after {round}"))).unwrap();
        a.sync(0).unwrap();
        assert_eq!((kept(&a), a.waiting(), a.dropped()), (0, 0, 0), "{round}: all went");
        let want = vec![format!("before {round}"), format!("after {round}")];
        assert_eq!(came(&mut [&mut b, &mut b2]), [want.clone(), want], "{round}");
        let events = a.sync(0).unwrap();
        assert!(!events.iter().any(|e| matches!(e, Event::NotSent { .. })), "{events:?}");
    }
    let spans = |c: &Client| c.block_spans_for_tests(&a_id);
    assert_eq!((spans(&b), spans(&b2)), (3, 3));
    for c in [&mut b, &mut b2] {
        let later = Moved::default();
        later.on(c);
        later.pass(c, 31 * DAY);
        c.maintenance().unwrap();
        let _ = c.write_storage();
    }
    assert_eq!((spans(&b), spans(&b2)), (0, 0), "forgotten");
}

/// A sender's clock half a minute slow loses nothing of what they write after the block.
#[test]
fn what_is_written_after_a_block_comes_also_with_a_slow_clock() {
    let Pair { mut a, mut b, b_id, _world, .. } = pair("SLOWCLOCK");
    let a_id = a.user_id().to_owned();
    b.set_clock_skew(-240_000);
    b.set_blocked(&a_id, true).unwrap();
    b.set_clock_skew(0);
    b.set_blocked(&a_id, false).unwrap();
    a.set_clock_skew(-30_000);
    a.sync(0).unwrap();
    a.send(&b_id, text("after")).unwrap();
    a.sync(0).unwrap();
    assert_eq!(texts(&mut b), ["after"]);
}

/// The hub told a phone the time while its clock was wrong; the clock is right since, or the hub was wrong. A block taken
/// back then does not last on: what is written after it comes, once.
#[test]
fn what_is_written_after_a_block_comes_also_if_the_hub_told_another_time() {
    for wrong in [-600_000, 600_000] {
        let Pair { mut a, mut b, b_id, _world, .. } = pair(&format!("TOLDTIME{}", u8::from(wrong > 0)));
        let a_id = a.user_id().to_owned();
        b.set_blocked(&a_id, true).unwrap();
        b.set_clock_skew(wrong);
        b.sync(0).unwrap();
        assert!((b.hub_offset_for_tests() + wrong).abs() < 60_000, "told");
        b.set_clock_skew(0);
        b.set_blocked(&a_id, false).unwrap();
        a.sync(0).unwrap();
        a.send(&b_id, text("after")).unwrap();
        a.sync(0).unwrap();
        assert_eq!(texts(&mut b), ["after"], "{wrong}");
        assert!(texts(&mut b).is_empty(), "{wrong}");
    }
}

/// A phone whose clock is an hour fast takes a block back before the hub told it so. The end of the block is put right with
/// the clock: what is written after it comes, once, on each device of the account, also what comes only an hour later.
#[test]
fn what_is_written_after_a_block_comes_also_if_the_clock_was_fast() {
    for fast_at_the_block in [false, true] {
        let Pair { mut a, mut b, b_id, _world: w, .. } = pair(&format!("FAST{}", u8::from(fast_at_the_block)));
        let a_id = a.user_id().to_owned();
        let mut b2 = register(Watch::new(&w, 0), "FASTOTHER", Some(b.account_secret()), &w.zk);
        rounds(3, &mut [&mut b, &mut b2, &mut a]);
        // Started anew, it knows nothing of the time until the hub refuses something signed.
        let fast = |b: &Client| {
            let mut b = Client::restore(Watch::new(&w, 0), &b.saved()).unwrap();
            b.set_zk_params(&w.zk).unwrap();
            b.set_clock_skew(3_600_000);
            assert_eq!(b.hub_offset_for_tests(), 0, "not told yet");
            b
        };
        if fast_at_the_block {
            b = fast(&b);
        }
        b.set_blocked(&a_id, true).unwrap();
        if !fast_at_the_block {
            rounds(2, &mut [&mut b, &mut b2]);
            b = fast(&b);
        }
        b.set_blocked(&a_id, false).unwrap();
        b.write_storage().unwrap();
        rounds(2, &mut [&mut b2]);
        a.sync(0).unwrap();
        a.send(&b_id, text("after")).unwrap();
        a.sync(0).unwrap();
        assert_eq!(came(&mut [&mut b, &mut b2]), [["after"], ["after"]], "{fast_at_the_block}");
        rounds(2, &mut [&mut b, &mut b2]);
        assert!((b.hub_offset_for_tests() + 3_600_000).abs() < 60_000, "told");
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        for c in [&b, &b2] {
            let ends = c.block_ends_for_tests(&a_id);
            assert!(!ends.is_empty() && ends.iter().all(|to| (1..=now + 1000).contains(to)), "{ends:?} {now}");
        }
    }
}

/// The same pair with a group in common: each one's Yo goes under its endorsement, with the key in it, and both are
/// mended by themselves.
#[test]
fn two_friends_with_old_keys_of_each_other_are_mended_by_a_group() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("MENDED");
    let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
    let id = a.create_group("MENDED", std::slice::from_ref(&b_id)).unwrap().0;
    b.sync(0).unwrap();
    b.accept_group(&id).unwrap();
    for _ in 0..2 {
        b.sync(0).unwrap();
        b.after_sync().unwrap();
        a.sync(0).unwrap();
        a.after_sync().unwrap();
    }
    let mut a = with_an_old_key(&a, line.clone(), &clock, &b_id);
    let mut b = with_an_old_key(&b, b_line.clone(), &Moved::default(), &a_id);
    a.set_zk_params(&w.zk).unwrap();
    b.set_zk_params(&w.zk).unwrap();
    line.to("");
    a.send(&b_id, text("from a")).unwrap();
    a.sync(0).unwrap();
    assert_eq!(texts(&mut b), ["from a"]);
    b.send(&a_id, text("from b")).unwrap();
    assert_eq!(texts(&mut a), ["from b"]);
    assert_eq!((kept(&a), kept(&b)), (0, 0));
    assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "never signed");
}

/// The key of theirs `c` uses for `user`.
fn key_of(c: &Client, user: &str) -> Option<[u8; 32]> {
    c.saved().state.contacts.get(user).and_then(|c| c.profile_key)
}

/// Whether `c` was given `key` by `user`: used, or kept beside until the hub takes it.
fn knows(c: &Client, user: &str, key: Option<[u8; 32]>) -> bool {
    let state = c.saved().state;
    let contact = state.contacts.get(user).unwrap();
    contact.profile_key == key || contact.keys_aside.iter().any(|k| Some(k.key) == key)
}

/// Reads and does what an app does after it, `rounds` times each.
fn rounds(rounds: usize, clients: &mut [&mut Client]) {
    for _ in 0..rounds {
        for c in clients.iter_mut() {
            c.sync(0).unwrap();
            c.maintenance().unwrap();
        }
    }
}

/// Two friends each block someone at the same time, their lines down in the middle of it: each has the other's new key
/// before the hub refuses the old one, so neither is locked out, and nothing is ever signed.
#[test]
fn two_friends_who_block_at_the_same_time_are_not_locked_out() {
    let Pair { mut a, line, b, b_id, _world: w, .. } = pair("ATONCE");
    let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
    let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
    let rude = register(Watch::new(&w, 0), "ATONCERUDE", None, &w.zk);
    for (c, line) in [(&mut a, &line), (&mut b, &b_line)] {
        c.maintenance().unwrap();
        line.no_deliveries();
        c.set_blocked(rude.user_id(), true).unwrap();
    }
    line.hub_itself();
    b_line.hub_itself();
    line.to("");
    b_line.to("");
    rounds(3, &mut [&mut a, &mut b]);
    a.send(&b_id, text("from a")).unwrap();
    b.send(&a_id, text("from b")).unwrap();
    rounds(1, &mut [&mut a, &mut b]);
    assert_eq!((kept(&a), kept(&b)), (0, 0));
    assert_eq!((key_of(&a, &b_id), key_of(&b, &a_id)), (b.saved().state.profile_key, a.saved().state.profile_key));
    assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "never signed");
}

/// The friends have the new key before the hub refuses the old one: a Yo in between goes with the old one, sealed, and
/// the next with the new one.
#[test]
fn a_yo_while_a_friend_is_giving_out_a_new_key_goes_sealed() {
    let Pair { mut a, line, b, b_id, _world: w, .. } = pair("BETWEEN");
    let b_line = Watch::new(&w, 0);
    let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
    let rude = register(Watch::new(&w, 0), "BETWEENRUDE", None, &w.zk);
    b_line.answer(api::ACCESS_KEY, Err("the line went down"));
    b.set_blocked(rude.user_id(), true).unwrap();
    a.sync(0).unwrap();
    assert_eq!(key_of(&a, &b_id), b.saved().state.profile_key, "told before the hub");
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false, false]), "the new key refused, the old one taken");
    b_line.hub_itself();
    assert_eq!(texts(&mut b), ["one"]);
    b.maintenance().unwrap();
    a.send(&b_id, text("two")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false, false]), "the old key refused, the new one taken");
    a.send(&b_id, text("three")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]));
    assert_eq!(texts(&mut b), ["two", "three"]);
}

/// The hub took the old key while the new one was not told it yet: from seconds later on the new one goes first, so the
/// next Yo needs one delivery, not two. A new key the hub never hears of costs a delivery now and then, not with each Yo.
#[test]
fn the_new_key_goes_first_once_the_hub_may_know_it() {
    for told in [true, false] {
        let Pair { mut a, line, clock, b, b_id, _world: w } = pair(&format!("FIRST{}", told as u8));
        let b_line = Watch::new(&w, 0);
        let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
        let rude = register(Watch::new(&w, 0), &format!("FIRSTRUDE{}", told as u8), None, &w.zk);
        b_line.answer(api::ACCESS_KEY, Err("the line went down"));
        b.set_blocked(rude.user_id(), true).unwrap();
        a.sync(0).unwrap();
        line.to("");
        a.send(&b_id, text("0")).unwrap();
        assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false, false]), "the new key refused, the old one taken");
        if told {
            b_line.hub_itself();
            // Reads the inbox, too.
            let came = |e: &Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "0");
            assert_eq!(b.maintenance().unwrap().iter().filter(|e| came(e)).count(), 1);
            clock.pass(&mut a, 4000);
            a.send(&b_id, text("1")).unwrap();
            assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]), "the new one at once");
            assert_eq!(key_of(&a, &b_id), b.saved().state.profile_key);
            assert_eq!(texts(&mut b), ["1"]);
            continue;
        }
        let mut sent = 0;
        for i in 1..=60 {
            clock.pass(&mut a, 1000);
            a.send(&b_id, text(&i.to_string())).unwrap();
            let went = line.to(&b_id);
            assert!(kept(&a) == 0 && !went.contains(&true), "{went:?}");
            sent += went.len();
        }
        assert!((61..=64).contains(&sent), "{sent} for 60 Yos");
        assert_eq!(texts(&mut b).len(), 61, "each once");
    }
}

/// A friend's other device, not up to date, names their old key after the new one is here: the new one stays.
#[test]
fn a_late_word_of_a_friends_old_key_changes_nothing() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("LATE");
    let a_id = a.user_id().to_owned();
    let mut other = register(Watch::new(&w, 0), "LATEBBB", Some(b.account_secret()), &w.zk);
    rounds(2, &mut [&mut b, &mut other, &mut a]);
    let rude = register(Watch::new(&w, 0), "LATERUDE", None, &w.zk);
    b.set_blocked(rude.user_id(), true).unwrap();
    a.sync(0).unwrap();
    let new = b.saved().state.profile_key;
    assert_eq!(key_of(&a, &b_id), new);
    let mut saved = other.saved();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&a_id).unwrap());
    contact.key_due = true;
    saved.state.contacts.insert(a_id.clone(), contact);
    let mut other = Client::restore(Watch::new(&w, 0), &saved).unwrap();
    other.send(&a_id, text("with the old key")).unwrap();
    assert_eq!(texts(&mut a), ["with the old key"]);
    assert_eq!(key_of(&a, &b_id), new, "still the new one");
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]), "taken at once");
}

/// Two devices of a friend each block someone before either knows of the other's new key, and one more time right after:
/// both devices of the account that writes to them end with the last key.
#[test]
fn new_keys_from_two_devices_at_once_end_with_the_last_one_everywhere() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("TWICE");
    let mut a2 = register(Watch::new(&w, 0), "TWICEAAA", Some(a.account_secret()), &w.zk);
    let mut b2 = register(Watch::new(&w, 0), "TWICEBBB", Some(b.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut a2, &mut b, &mut b2]);
    let rude: Vec<Client> =
        (0..3).map(|i| register(Watch::new(&w, 0), &format!("TWICERUDE{i}"), None, &w.zk)).collect();
    b.set_blocked(rude[0].user_id(), true).unwrap();
    b2.set_blocked(rude[1].user_id(), true).unwrap();
    b.set_blocked(rude[2].user_id(), true).unwrap();
    rounds(4, &mut [&mut a, &mut b2, &mut a2, &mut b]);
    let last = b.saved().state.profile_key;
    assert_eq!(b2.saved().state.profile_key, last, "one account, one key");
    assert_eq!((key_of(&a, &b_id), key_of(&a2, &b_id)), (last, last));
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    a2.send(&b_id, text("two")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]), "taken at once");
}

/// A friend with two devices, one of which changes something for a third person, wrote it to the storage and told nobody.
struct Left {
    a: Client,
    line: Arc<Watch>,
    b: Client,
    b_line: Arc<Watch>,
    b_id: String,
    began: Client,
    third: Client,
    third_line: Arc<Watch>,
    before: Option<[u8; 32]>,
    new: Option<[u8; 32]>,
    world: World,
}

/// `known`: the third person is a friend of the device that stays, else of the other one alone.
fn left(name: &str, known: bool) -> Left {
    let Pair { mut a, line, mut b, b_id, _world: world, .. } = pair(name);
    let began_line = Watch::new(&world, 0);
    let mut began = register(began_line.clone(), &format!("{name}BBB"), Some(b.account_secret()), &world.zk);
    rounds(2, &mut [&mut a, &mut b, &mut began]);
    let third = befriend(&world, if known { &mut b } else { &mut began }, &format!("{name}THIRD"));
    let (b_line, third_line) = (Watch::new(&world, 0), Watch::new(&world, 0));
    let on = |line: &Arc<Watch>, c: &Client| {
        let mut c = Client::restore(line.clone(), &c.saved()).unwrap();
        c.set_zk_params(&world.zk).unwrap();
        c
    };
    let (mut b, mut third) = (on(&b_line, &b), on(&third_line, &third));
    rounds(2, &mut [&mut a, &mut b, &mut began, &mut third]);
    texts(&mut b);
    let before = b.saved().state.profile_key;
    assert_eq!(key_of(&third, &b_id), before);
    began_line.no_deliveries();
    let _ = began.set_blocked(third.user_id(), true);
    let state = began.saved().state;
    let new = state.profile_key;
    assert!(new != before && !state.access_key_told, "begun, and nobody told");
    Left { a, line, b, b_line, b_id, began, third, third_line, before, new, world }
}

impl Left {
    /// All of it done: the friend at once, the third person not any more.
    fn is_finished(&mut self) {
        let state = self.b.saved().state;
        assert_eq!((state.profile_key, state.access_key_told), (self.new, true), "{:?}", self.b.drop_reasons());
        assert_eq!(key_of(&self.a, &self.b_id), self.new);
        self.line.to("");
        self.a.send(&self.b_id, text("one")).unwrap();
        assert_eq!((kept(&self.a), self.line.to(&self.b_id)), (0, vec![false]), "taken at once");
        // As a client that says nothing of having been told late.
        self.third_line.hub_of_before();
        let _ = self.third.send(&self.b_id, text("still"));
        assert_eq!(kept(&self.third), 1, "not taken from the third");
        assert_eq!(texts(&mut self.b), ["one"]);
    }
}

/// A device began something and left; the account's other device takes it out and reads of it only then. Nobody else is
/// there to finish it: it does so at once.
#[test]
fn what_a_device_began_and_left_is_finished_by_the_one_that_stays() {
    for (name, known) in [("LEFT", false), ("LEFTKNOWN", true)] {
        let mut l = left(name, known);
        assert!(l.b.remove_device_by_key(&l.began.device_key()).unwrap());
        assert_eq!(l.b.saved().state.profile_key, l.before, "not read yet");
        l.b.read_storage_for_tests().unwrap();
        rounds(2, &mut [&mut l.b, &mut l.a]);
        l.is_finished();
    }
}

/// Two devices stay, both know what the one that left began, and both finish it, one while the other is in the middle:
/// it is the same either way, and done twice changes nothing.
#[test]
fn what_a_device_began_and_left_may_be_finished_by_two() {
    let mut l = left("BOTH", false);
    let c_line = Watch::new(&l.world, 0);
    let mut c = register(c_line.clone(), "BOTHBBB", Some(l.b.account_secret()), &l.world.zk);
    rounds(2, &mut [&mut l.b, &mut c]);
    for one in [&l.b, &c] {
        let state = one.saved().state;
        assert_eq!((state.profile_key, state.access_key_told), (l.new, false), "known, left to who began it");
    }
    l.b_line.no_deliveries();
    c_line.no_deliveries();
    assert!(l.b.remove_device_by_key(&l.began.device_key()).unwrap());
    let _ = l.b.maintenance();
    assert!(!c.remove_device_by_key(&l.began.device_key()).unwrap(), "out already");
    let _ = c.maintenance();
    let tells = |line: &Watch| line.asked.lock().unwrap().iter().filter(|p| *p == api::ACCESS_KEY).count();
    let told = (tells(&l.b_line), tells(&c_line));
    c_line.hub_itself();
    rounds(1, &mut [&mut c]);
    l.b_line.hub_itself();
    rounds(2, &mut [&mut l.b, &mut c, &mut l.a]);
    assert!(tells(&l.b_line) > told.0 && tells(&c_line) > told.1, "both told the hub");
    let state = c.saved().state;
    assert_eq!((state.profile_key, state.access_key_told), (l.new, true));
    l.is_finished();
}

/// An account with two devices, on lines of their own.
struct Two {
    one: Client,
    one_line: Arc<Watch>,
    one_clock: Moved,
    two: Client,
    two_line: Arc<Watch>,
    id: String,
    world: World,
}

fn two(name: &str) -> Two {
    let world = world();
    let (one_line, two_line, one_clock) = (Watch::new(&world, 0), Watch::new(&world, 0), Moved::default());
    let mut one = register(one_line.clone(), name, None, &world.zk);
    one_clock.on(&mut one);
    one.maintenance().unwrap();
    let mut two = register(two_line.clone(), name, Some(one.account_secret()), &world.zk);
    rounds(2, &mut [&mut one, &mut two]);
    let id = one.user_id().to_owned();
    Two { one, one_line, one_clock, two, two_line, id, world }
}

/// What came of the friend's message, and after how many minutes: looked for as long as `minutes`.
fn comes(of: &mut Client, clock: &Moved, friend: &mut Client, minutes: usize) -> Option<usize> {
    let friends = Moved::default();
    friends.on(friend);
    for minute in 0..=minutes {
        if texts(of).contains(&"one".to_owned()) {
            return Some(minute);
        }
        let _ = of.maintenance();
        let _ = friend.sync(0);
        let _ = friend.maintenance();
        clock.pass(of, MINUTE);
        friends.pass(friend, MINUTE);
    }
    None
}

/// The account's second device added a friend, who has not written yet, and is out. What it gave the friend the hub never
/// heard of, as the next came at once (`unheard`), or did hear of. The friend's first message comes all the same.
#[test]
fn a_friend_the_device_that_left_added_is_heard() {
    added_and_left("ADDEDHEARD", false);
}

#[test]
fn a_friend_the_device_that_left_added_is_heard_also_with_a_key_the_hub_never_heard_of() {
    added_and_left("ADDED", true);
}

fn added_and_left(name: &str, unheard: bool) {
    {
        let Two { mut one, one_line, one_clock, mut two, two_line, id, world: w } = two(name);
        let friend_line = Watch::new(&w, 0);
        let mut friend = register(friend_line.clone(), &format!("{name}FRIEND"), None, &w.zk);
        let friend_id = friend.user_id().to_owned();
        let others: Vec<Client> =
            (0..2).map(|i| register(Watch::new(&w, 0), &format!("{name}OTHER{i}"), None, &w.zk)).collect();
        if unheard {
            for line in [&one_line, &two_line] {
                line.answer(api::ACCESS_KEY, Err("the line went down"));
            }
        }
        one.set_blocked(others[0].user_id(), true).unwrap();
        rounds(2, &mut [&mut one, &mut two]);
        two.accept(&friend_id).unwrap();
        two.write_storage().unwrap();
        friend.sync(0).unwrap();
        let given = key_of(&friend, &id);
        assert!(given.is_some() && given == one.saved().state.profile_key);
        assert_eq!(one.saved().state.access_key_told, !unheard);
        one.read_storage_for_tests().unwrap();
        assert!(one.remove_device_by_key(&two.device_key()).unwrap());
        one_line.hub_itself();
        one.set_blocked(others[1].user_id(), true).unwrap();
        rounds(2, &mut [&mut one]);
        let state = one.saved().state;
        assert!(state.access_key_told && state.profile_key != given);
        let contact = state.contacts.get(&friend_id).unwrap();
        assert!(contact.accepted && contact.profile_key.is_none(), "nobody has it: they never wrote");
        assert!(state.lists.key(&friend_id).is_none_or(|k| k.value.is_none()), "nor the storage");
        one_line.to("");
        friend_line.to("");
        let _ = friend.send(&id, text("one"));
        let came = comes(&mut one, &one_clock, &mut friend, 30);
        assert!(came.is_some_and(|m| m <= 3), "{name}: {came:?}");
    }
}

/// The account's second device tells the hub of a key of before, right after the first one made a new one, told the hub and
/// gave it to a new friend, who never had another. `ends`: and hears nothing more from then on.
fn told_late(name: &str, ends: bool) {
    let Two { mut one, one_clock, mut two, two_line, id, world: w, .. } = two(name);
    let others: Vec<Client> =
        (0..2).map(|i| register(Watch::new(&w, 0), &format!("{name}OTHER{i}"), None, &w.zk)).collect();
    one.set_blocked(others[0].user_id(), true).unwrap();
    rounds(1, &mut [&mut one]);
    let before = one.saved().state.profile_key;
    let (one, friend) = (Arc::new(Mutex::new(one)), Arc::new(Mutex::new(None)));
    let (first, new_friend, whom) = (one.clone(), friend.clone(), others[1].user_id().to_owned());
    let (hub, called) = (World { url: w.url.clone(), zk: w.zk.clone(), _mesh: None }, format!("{name}FRIEND"));
    *two_line.instead.lock().unwrap() = Some(Box::new(move |asked| {
        let mut friend = new_friend.lock().unwrap();
        if friend.is_some() {
            return ends.then(|| Err("the app ended".into()));
        }
        if asked == api::ACCESS_KEY {
            let mut one = first.lock().unwrap();
            one.set_blocked(&whom, true).unwrap();
            rounds(1, &mut [&mut one]);
            assert!(one.saved().state.access_key_told, "told before the other one's");
            *friend = Some(befriend(&hub, &mut one, &called));
        }
        None
    }));
    // No further than the call that tells it.
    for turn in 0..6 {
        if friend.lock().unwrap().is_some() {
            break;
        }
        let _ = if turn % 2 == 0 { two.maintenance().map(drop) } else { two.sync(0).map(drop) };
    }
    let mut friend = friend.lock().unwrap().take().expect("the second device told the hub of the key of before");
    let mut one = one.lock().unwrap();
    let new = one.saved().state.profile_key;
    assert!(new != before && key_of(&friend, &id) == new && !knows(&friend, &id, before));
    texts(&mut one);
    if !ends {
        let state = two.saved().state;
        assert_eq!((state.profile_key, state.access_key_told), (new, true), "{:?}", two.drop_reasons());
        let line = Watch::new(&w, 0);
        let mut friend = Client::restore(line.clone(), &friend.saved()).unwrap();
        friend.send(&id, text("one")).unwrap();
        assert_eq!((kept(&friend), line.to(&id)), (0, vec![false]), "the new one taken at once");
        return;
    }
    let _ = friend.send(&id, text("one"));
    assert_eq!(kept(&friend), 1, "the hub has the key of before");
    let came = comes(&mut one, &one_clock, &mut friend, 30);
    assert!(came.is_some_and(|m| m <= 3), "{name}: {came:?}");
}

/// The second device reads that there is a new one and tells the hub of that.
#[test]
fn a_key_of_before_told_late_does_not_stay() {
    told_late("TOLDLATE", false);
}

/// The second device is off right after: the friend's word that the new key is refused has the first one tell it again.
#[test]
fn a_key_of_before_told_late_by_a_device_now_off_does_not_stay() {
    told_late("TOLDOFF", true);
}

/// A friend asks for the key and has it back, and in the same minute the account's other device makes a new one, whose word
/// the friend misses too: asked again, it is another key, so the minute does not hold it back.
#[test]
fn a_friend_who_missed_two_keys_in_a_minute_has_the_second_too() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("TWICE");
    let mut b2 = register(Watch::new(&w, 0), "TWICEBBB", Some(b.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut b, &mut b2]);
    for (who, name) in ["TWICERUDE0", "TWICERUDE1"].into_iter().enumerate() {
        let before = a.saved();
        let rude = register(Watch::new(&w, 0), name, None, &w.zk);
        [&mut b, &mut b2][who].set_blocked(rude.user_id(), true).unwrap();
        rounds(2, &mut [&mut b2, &mut b]);
        assert_eq!(b.saved().state.profile_key, b2.saved().state.profile_key);
        assert!(b.saved().state.access_key_told || b2.saved().state.access_key_told);
        // What came is gone, as if the friend's phone had never opened.
        line.no_deliveries();
        a.sync(0).unwrap();
        let _ = a.after_sync();
        line.hub_itself();
        a = Client::restore(line.clone(), &before).unwrap();
        clock.on(&mut a);
        a.set_zk_params(&w.zk).unwrap();
        line.to("");
        a.send(&b_id, text("one")).unwrap();
        // Only the first device is on.
        let mut came = Vec::new();
        for _ in 0..4 {
            came.extend(texts(&mut b));
            rounds(1, &mut [&mut a]);
        }
        assert_eq!((came, kept(&a)), (vec!["one".to_owned()], 0), "{name}");
        assert!(!line.to(&b_id).contains(&true));
    }
}

/// A device with a key of before the hub never heard of tells the hub of the present one, and the line breaks after its
/// first request about them. The account's other device had told the present one already: that one stays.
#[test]
fn a_key_of_before_never_takes_the_place_of_the_present_one() {
    let Two { mut one, one_line, mut two, two_line, id, world: w, .. } = two("BACK");
    let friend_line = Watch::new(&w, 0);
    let friend = befriend(&w, &mut one, "BACKFRIEND");
    let mut friend = Client::restore(friend_line.clone(), &friend.saved()).unwrap();
    friend.set_zk_params(&w.zk).unwrap();
    // Out with the second new key, and given the first.
    let mut out = befriend(&w, &mut one, "BACKOUT");
    rounds(2, &mut [&mut one, &mut two, &mut friend, &mut out]);
    for line in [&one_line, &two_line] {
        line.answer(api::ACCESS_KEY, Err("the line went down"));
    }
    for n in 0..2 {
        let first = one.saved().state.profile_key;
        let rude = register(Watch::new(&w, 0), &format!("BACKRUDE{n}"), None, &w.zk);
        one.set_blocked([rude.user_id(), out.user_id()][n], true).unwrap();
        rounds(2, &mut [&mut one, &mut two, &mut friend, &mut out]);
        assert!(n == 0 || knows(&out, &id, first) && !knows(&out, &id, one.saved().state.profile_key));
    }
    let new = one.saved().state.profile_key;
    assert_eq!(two.saved().state.profile_key, new);
    assert!(knows(&friend, &id, new) && !one.saved().state.access_keys_untold.is_empty());
    two_line.hub_itself();
    let clock = Moved::default();
    clock.on(&mut two);
    clock.pass(&mut two, 3 * MINUTE);
    two.maintenance().unwrap();
    assert!(two.saved().state.access_key_told && !one.saved().state.access_key_told);
    let mut left = 1;
    *one_line.instead.lock().unwrap() = Some(Box::new(move |asked| {
        let about = asked.starts_with(api::ACCESS_KEY);
        let gone = about && left == 0;
        left -= (about && left > 0) as u32;
        gone.then(|| Err("the line went down".into()))
    }));
    let _ = one.maintenance();
    let _ = out.send(&id, text("out"));
    assert_eq!(kept(&out), 1, "no contact again");
    friend.send(&id, text("one")).unwrap();
    assert_eq!(kept(&friend), 0, "taken with the present key");
    one_line.hub_itself();
    assert_eq!(texts(&mut one), ["one"]);
    one.maintenance().unwrap();
    let state = one.saved().state;
    assert!(state.access_key_told && state.access_keys_untold.is_empty());
    friend.send(&id, text("two")).unwrap();
    assert_eq!(kept(&friend), 0);
    assert_eq!(texts(&mut one), ["two"]);
}

/// Who holds a key the hub heard of only as one of before, and is out since it began. The word of their own key does get
/// to the hub with it, which takes it: no device of the account keeps anything of it, answers or shows anything, neither
/// the one that put them out nor the other one, whether that read of it before or not.
#[test]
fn who_is_out_since_a_key_of_before_stays_out() {
    for (name, two_first, two_knows) in
        [("OUTONE", false, false), ("OUTKNOWS", true, true), ("OUTNEWS", true, false), ("OUTNEWKEY", true, false)]
    {
        let Two { mut one, one_line, mut two, two_line, id, world: w, .. } = two(name);
        let rude = register(Watch::new(&w, 0), &format!("{name}RUDE"), None, &w.zk);
        let out = befriend(&w, &mut one, &format!("{name}OUT"));
        let out_line = Watch::new(&w, 0);
        let mut out = Client::restore(out_line.clone(), &out.saved()).unwrap();
        out.set_zk_params(&w.zk).unwrap();
        let clock = Moved::default();
        clock.on(&mut out);
        let out_id = out.user_id().to_owned();
        rounds(3, &mut [&mut one, &mut two, &mut out]);
        for line in [&one_line, &two_line] {
            line.answer(api::ACCESS_KEY, Err("the line went down"));
        }
        one.set_blocked(rude.user_id(), true).unwrap();
        rounds(2, &mut [&mut one, &mut two, &mut out]);
        let given = one.saved().state.profile_key;
        assert!(knows(&out, &id, given));
        texts(&mut out);
        // What they said until now is read.
        rounds(2, &mut [&mut one, &mut two]);
        one.set_blocked(&out_id, true).unwrap();
        one_line.hub_itself();
        two_line.hub_itself();
        rounds(2, &mut [&mut one]);
        let state = one.saved().state;
        assert!(state.access_key_told && state.access_keys_untold.is_empty() && state.profile_key != given);
        if two_knows {
            two.read_storage_for_tests().unwrap();
        }
        if name == "OUTNEWKEY" {
            let mut saved = two.saved();
            (saved.state.profile_key, saved.state.profile_key_gen) = (state.profile_key, state.profile_key_gen);
            (saved.state.profile_key_taken, saved.state.access_key_told) = (true, true);
            two = Client::restore(two_line.clone(), &saved).unwrap();
            two.set_zk_params(&w.zk).unwrap();
        }
        let is_out = |c: &Client| c.saved().state.contacts.get(&out_id).is_some_and(|c| c.blocked);
        assert_eq!((is_out(&one), is_out(&two)), (true, two_knows), "{name}");
        one_line.to("");
        two_line.to("");
        // Nobody else looks meanwhile: their word leaves, and the hub takes it.
        let _ = out.send(&id, text("one"));
        for _ in 0..12 {
            let _ = out.maintenance();
            clock.pass(&mut out, MINUTE);
        }
        assert!(out_line.words.lock().unwrap().contains(&202), "{name}: the word is at the hub");
        let mut shown = Vec::new();
        let mut why = Vec::new();
        let last_word = |c: &Client| c.saved().state.contacts.get(&out_id).map_or(0, |c| c.key_at);
        let heard = [last_word(&one), last_word(&two)];
        for _ in 0..4 {
            let mut both = [&mut one, &mut two];
            if two_first {
                both.reverse();
            }
            for c in both {
                shown.extend(texts(c));
                let _ = c.maintenance();
            }
            let _ = out.sync(0);
            let _ = out.maintenance();
        }
        for (which, c, line) in [("one", &one, &one_line), ("two", &two, &two_line)] {
            assert_eq!(line.to(&out_id), Vec::<bool>::new(), "{name}: {which} answers nothing");
            assert!(c.saved().state.events.is_empty() && kept(c) == 0, "{name}: {which}");
            assert!(!knows(&out, &id, c.saved().state.profile_key), "{name}: no newer key");
            why.push(last_word(c));
        }
        let read = if two_knows { 2 } else { 1 };
        assert_eq!(why[..read], heard[..read], "{name}: who knows they are out keeps nothing of the word");
        assert!(
            !knows(&out, &id, state.profile_key) && !shown.contains(&"one".to_owned()) && unsent(&out) == 1,
            "{name}: {shown:?}"
        );
    }
}

/// A friend who holds the key before and the next one, and missed the third: their word goes with the next step after
/// their message was refused, not minutes later. While nobody is there to answer it goes only now and then: the hub takes
/// so many a day.
#[test]
fn a_friend_with_two_keys_of_before_asks_at_once() {
    for (name, there) in [("TWOTHERE", true), ("TWOAWAY", false)] {
        let Two { mut one, one_line, one_clock, mut two, two_line, id, world: w } = two(name);
        let friend = befriend(&w, &mut one, &format!("{name}FRIEND"));
        let mut friend = Client::restore(Watch::new(&w, 0), &friend.saved()).unwrap();
        friend.set_zk_params(&w.zk).unwrap();
        rounds(3, &mut [&mut one, &mut two, &mut friend]);
        for line in [&one_line, &two_line] {
            line.answer(api::ACCESS_KEY, Err("the line went down"));
        }
        let rude = |n: usize| register(Watch::new(&w, 0), &format!("{name}RUDE{n}"), None, &w.zk);
        one.set_blocked(rude(0).user_id(), true).unwrap();
        rounds(2, &mut [&mut one, &mut two, &mut friend]);
        assert!(knows(&friend, &id, one.saved().state.profile_key));
        texts(&mut friend);
        let before = friend.saved();
        one.set_blocked(rude(1).user_id(), true).unwrap();
        one_line.hub_itself();
        two_line.hub_itself();
        rounds(2, &mut [&mut one, &mut two]);
        // The third is read and lost, as if the phone had ended there.
        let lost = Watch::new(&w, 0);
        lost.no_deliveries();
        let mut gone = Client::restore(lost, &before).unwrap();
        gone.set_zk_params(&w.zk).unwrap();
        gone.sync(0).unwrap();
        let _ = gone.after_sync();
        let line = Watch::new(&w, 0);
        let mut friend = Client::restore(line.clone(), &before).unwrap();
        friend.set_zk_params(&w.zk).unwrap();
        assert!(!knows(&friend, &id, one.saved().state.profile_key), "missed");
        let clock = Moved::default();
        clock.on(&mut friend);
        let _ = friend.send(&id, text("one"));
        let _ = friend.maintenance();
        let words = || line.words.lock().unwrap().iter().filter(|status| **status == 202).count();
        assert_eq!(words(), 1, "{name}: at once");
        if there {
            // Not within the minute of the last one that went to them.
            one_clock.pass(&mut one, 2 * MINUTE);
            assert!(texts(&mut one).is_empty());
            let _ = one.maintenance();
            friend.sync(0).unwrap();
            let _ = friend.maintenance();
            assert_eq!((texts(&mut one), unsent(&friend)), (vec!["one".to_owned()], 0));
            continue;
        }
        for _ in 0..24 * 60 {
            let _ = friend.sync(0);
            let _ = friend.maintenance();
            clock.pass(&mut friend, MINUTE);
        }
        let all = line.words.lock().unwrap().len();
        assert!(all < 8, "{name}: {all}");
    }
}

/// A friend whose key is awaited and who is away: however often the person writes, and with the app started anew each time,
/// they are asked for it twice a day and no more. Back again, they have all of the last day, each once; what waited longer
/// ended untold.
#[test]
fn a_friend_who_is_away_is_asked_twice_a_day() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("ASKED");
    let rude = register(Watch::new(&w, 0), "ASKEDRUDE", None, &w.zk);
    let before = a.saved();
    b.set_blocked(rude.user_id(), true).unwrap();
    rounds(1, &mut [&mut b]);
    // The new key is read and lost, as if the phone had ended there.
    line.no_deliveries();
    a.sync(0).unwrap();
    let _ = a.after_sync();
    line.hub_itself();
    let mut a = Client::restore(line.clone(), &before).unwrap();
    clock.on(&mut a);
    let words = || line.words.lock().unwrap().iter().filter(|status| **status == 202).count();
    for hour in 0..48 {
        let told = a.send(&b_id, text(&format!("at {hour:02}"))).unwrap();
        let told = told.into_iter().chain(a.sync(0).unwrap()).chain(a.maintenance().unwrap());
        assert!(!told.into_iter().any(|event| matches!(event, Event::NotSent { .. })), "untold");
        clock.pass(&mut a, HOUR);
        a = Client::restore(line.clone(), &a.saved()).unwrap();
        clock.on(&mut a);
        assert!(words() <= 2 * (hour / 24 + 1), "hour {hour}: {}", words());
    }
    assert!(words() >= 3, "{}", words());
    let mut got = texts(&mut b);
    for _ in 0..3 {
        rounds(1, &mut [&mut a]);
        got.extend(texts(&mut b));
        b.maintenance().unwrap();
    }
    assert!(unsent(&a) == 0 && got.len() >= 20, "{} {got:?}", unsent(&a));
    let sent: Vec<String> = (0..48).map(|hour| format!("at {hour:02}")).collect();
    assert!((23..=26).contains(&got.len()), "{got:?}");
    assert_eq!(got, sent[48 - got.len()..], "the last day's, each once, in order");
}

/// The hub knows a friend's new key a moment later than the person, and takes no word with the one before today: only that
/// word waits. The Yo tries the new key again within minutes.
#[test]
fn a_word_that_waits_holds_nothing_else() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("BEHIND");
    let rude = register(Watch::new(&w, 0), "BEHINDRUDE", None, &w.zk);
    b.set_blocked(rude.user_id(), true).unwrap();
    rounds(2, &mut [&mut b, &mut a]);
    assert!(knows(&a, &b_id, b.saved().state.profile_key));
    let posts = Arc::new(Mutex::new(0));
    let of = posts.clone();
    *line.instead.lock().unwrap() = Some(Box::new(move |asked| {
        (asked.starts_with("/v1/inbox/") && asked != api::INBOX_ACK).then(|| {
            let mut posts = of.lock().unwrap();
            *posts += 1;
            // The Yo and the word with the new key, then the word with the one before.
            let (status, body) = if *posts <= 2 { (403, "") } else { (429, "recipient 3600") };
            Ok(Response { status, body: body.as_bytes().to_vec() })
        })
    }));
    a.send(&b_id, text("one")).unwrap();
    let _ = a.maintenance();
    assert!(*posts.lock().unwrap() == 3 && texts(&mut b).is_empty(), "{}", posts.lock().unwrap());
    line.hub_itself();
    clock.pass(&mut a, 2 * MINUTE);
    a.sync(0).unwrap();
    let _ = a.maintenance();
    assert_eq!((texts(&mut b), unsent(&a)), (vec!["one".to_owned()], 0));
}

/// Twenty friends who all missed the new key and are back at the same time, each with something to say.
#[test]
fn twenty_friends_back_at_once_all_come_through() {
    let w = world();
    let mut b = register(Watch::new(&w, 0), "CROWD", None, &w.zk);
    let clock = Moved::default();
    clock.on(&mut b);
    let befores: Vec<_> = (0..20).map(|i| befriend(&w, &mut b, &format!("CROWDFRIEND{i}"))).collect();
    let befores: Vec<_> = befores
        .into_iter()
        .map(|mut friend| {
            rounds(2, &mut [&mut b, &mut friend]);
            friend.saved()
        })
        .collect();
    let rude = register(Watch::new(&w, 0), "CROWDRUDE", None, &w.zk);
    b.set_blocked(rude.user_id(), true).unwrap();
    rounds(2, &mut [&mut b]);
    let mut lines = Vec::new();
    let mut friends: Vec<Client> = befores
        .iter()
        .map(|before| {
            // The new key is read and lost, as if the phone had ended there.
            let lost = Watch::new(&w, 0);
            lost.no_deliveries();
            let mut gone = Client::restore(lost, before).unwrap();
            gone.set_zk_params(&w.zk).unwrap();
            gone.sync(0).unwrap();
            let _ = gone.after_sync();
            let line = Watch::new(&w, 0);
            lines.push(line.clone());
            let mut friend = Client::restore(line, before).unwrap();
            friend.set_zk_params(&w.zk).unwrap();
            clock.on(&mut friend);
            friend
        })
        .collect();
    for (i, friend) in friends.iter_mut().enumerate() {
        friend.send(b.user_id(), text(&format!("from {i:02}"))).unwrap();
        let _ = friend.maintenance();
    }
    let answered = |status| lines.iter().flat_map(|l| l.words.lock().unwrap().clone()).filter(|s| *s == status).count();
    let (taken, held) = (answered(202), answered(429));
    let (mut got, mut minutes) = (Vec::new(), Vec::new());
    for minute in 0..=10 {
        got.extend(texts(&mut b));
        minutes.push((minute, got.len()));
        let _ = b.maintenance();
        for friend in &mut friends {
            let _ = friend.sync(0);
            let _ = friend.maintenance();
        }
        got.extend(texts(&mut b));
        clock.pass(&mut b, MINUTE);
        friends.iter_mut().for_each(|f| f.pass_time_for_tests(MINUTE as u64));
    }
    println!("CROWD at once: {taken} words taken, {held} held; came by minute {minutes:?}");
    got.sort();
    assert_eq!(got, (0..20).map(|i| format!("from {i:02}")).collect::<Vec<_>>(), "each once");
    assert!(held == 0 && minutes[2].1 == 20, "{held} held, {minutes:?}");
}

/// The account's second device says yes to someone and is gone before the storage has it. The one that stays knows of no
/// yes, so the other person was given nothing either: what they write comes as before, a request.
#[test]
fn a_yes_the_account_does_not_know_was_not_given() {
    yes_and_gone("YES", false);
}

/// The same where the device that said it has the key from the other one, and neither told the hub of it yet.
#[test]
fn a_yes_the_account_does_not_know_was_not_given_with_a_key_just_taken() {
    yes_and_gone("YESTAKEN", true);
}

fn yes_and_gone(name: &str, taken: bool) {
    let Two { mut one, one_line, one_clock, mut two, two_line, id, world: w } = two(name);
    let friend_line = Watch::new(&w, 0);
    let mut friend = register(friend_line.clone(), &format!("{name}FRIEND"), None, &w.zk);
    friend.send(&id, text("may I")).unwrap();
    rounds(2, &mut [&mut one, &mut two]);
    if taken {
        let rude = register(Watch::new(&w, 0), &format!("{name}RUDE"), None, &w.zk);
        one_line.answer(api::ACCESS_KEY, Err("the line went down"));
        two_line.answer(api::ACCESS_KEY, Err("the line went down"));
        one.set_blocked(rude.user_id(), true).unwrap();
        rounds(2, &mut [&mut one, &mut two]);
        assert_eq!(two.saved().state.profile_key, one.saved().state.profile_key);
    }
    assert_eq!(two.saved().state.access_key_told, !taken);
    two_line.answer("/v1/storage", Err("the line went down"));
    let _ = two.accept(friend.user_id());
    let _ = two.maintenance();
    friend.sync(0).unwrap();
    one_line.hub_itself();
    assert!(one.remove_device_by_key(&two.device_key()).unwrap());
    let other = register(Watch::new(&w, 0), &format!("{name}OTHER"), None, &w.zk);
    one.set_blocked(other.user_id(), true).unwrap();
    rounds(2, &mut [&mut one]);
    let _ = friend.send(&id, text("one"));
    let came = comes(&mut one, &one_clock, &mut friend, 30);
    assert!(came.is_some_and(|m| m <= 3), "{came:?}");
}

/// The account's other device began something, told the storage, and is switched off, not out. The one that is on
/// finishes it soon.
#[test]
fn what_a_device_began_that_is_off_is_finished_soon() {
    let mut l = left("OFF", false);
    let clock = Moved::default();
    clock.on(&mut l.b);
    l.b.read_storage_for_tests().unwrap();
    let mut after = None;
    for minute in 0..=30 {
        rounds(1, &mut [&mut l.b, &mut l.a]);
        if l.b.saved().state.access_key_told {
            after = Some(minute);
            break;
        }
        clock.pass(&mut l.b, MINUTE);
    }
    assert!(after.is_some_and(|m| m <= 2), "{after:?}");
    let _ = l.a.send(&l.b_id, text("one"));
    let came = comes(&mut l.b, &clock, &mut l.a, 30);
    assert!(came.is_some_and(|m| m <= 3), "{came:?}");
    l.third_line.hub_of_before();
    let _ = l.third.send(&l.b_id, text("still"));
    assert_eq!(kept(&l.third), 1, "not taken from the third");
}

/// The same, and the friend wrote before the hub was told: refused then, it comes by itself minutes later.
#[test]
fn what_was_written_before_it_was_finished_comes_too() {
    let mut l = left("OFFWROTE", false);
    let clock = Moved::default();
    clock.on(&mut l.b);
    l.b.read_storage_for_tests().unwrap();
    rounds(1, &mut [&mut l.b, &mut l.a]);
    assert!(!l.b.saved().state.access_key_told, "not finished yet");
    rounds(3, &mut [&mut l.a]);
    // Given to the friend, who has no other.
    let mut saved = l.a.saved();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&l.b_id).unwrap());
    contact.profile_key = l.new;
    contact.keys_aside.clear();
    saved.state.contacts.insert(l.b_id.clone(), contact);
    let stored = Field { value: l.new.map(|key| oyip::b64(&key)), at: wall_ms() };
    saved.state.insert_key_for_tests(&l.b_id, stored);
    let mut a = Client::restore(l.line.clone(), &saved).unwrap();
    a.set_zk_params(&l.world.zk).unwrap();
    let _ = a.send(&l.b_id, text("one"));
    assert_eq!(unsent(&a), 1, "refused");
    let came = comes(&mut l.b, &clock, &mut a, 30);
    assert!(l.b.saved().state.access_key_told && came.is_some_and(|m| m <= 4), "{came:?}");
}

/// One device missed a friend's new key, its sibling has it: refused, it takes the sibling's from the storage and does
/// not wipe it there.
#[test]
fn a_device_that_missed_a_friends_new_key_has_it_from_its_sibling() {
    let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair("MISSED");
    let mut a2 = register(Watch::new(&w, 0), "MISSEDAAA", Some(a.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut a2, &mut b]);
    let rude = register(Watch::new(&w, 0), "MISSEDRUDE", None, &w.zk);
    b.set_blocked(rude.user_id(), true).unwrap();
    let new = b.saved().state.profile_key;
    let before = a.saved();
    // What came for the first device is gone, as if it had never opened.
    line.no_deliveries();
    a.sync(0).unwrap();
    let _ = a.after_sync();
    line.hub_itself();
    let mut a = Client::restore(line.clone(), &before).unwrap();
    clock.on(&mut a);
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    rounds(2, &mut [&mut a2, &mut a]);
    assert_eq!((key_of(&a, &b_id), key_of(&a2, &b_id)), (new, new));
    let sent = line.to(&b_id);
    assert!(kept(&a) == 0 && !sent.contains(&true), "{sent:?}");
    assert!(texts(&mut b).contains(&"one".to_owned()));
}

/// The word of a new key that got lost on the friend's phone, who writes nothing: it goes again by itself until that
/// phone is heard of, and no more then.
#[test]
fn a_new_key_goes_again_until_the_friends_phone_is_heard_of() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("AGAIN");
    line.hub_of_before();
    let a_id = a.user_id().to_owned();
    let rude = register(Watch::new(&w, 0), "AGAINRUDE", None, &w.zk);
    b.set_blocked(rude.user_id(), true).unwrap();
    let before = a.saved();
    line.no_deliveries();
    a.sync(0).unwrap();
    let _ = a.after_sync();
    line.hub_itself();
    let mut a = Client::restore(line.clone(), &before).unwrap();
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    rounds(2, &mut [&mut b, &mut a]);
    assert_eq!(unsent(&a), 1, "not here yet");
    // B's app starts again, its own clock on from now.
    let (b_line, clock) = (Watch::new(&w, 0), Moved::default());
    let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
    clock.on(&mut b);
    clock.pass(&mut b, 2 * HOUR);
    rounds(2, &mut [&mut b, &mut a]);
    let sent = line.to(&b_id);
    assert!(kept(&a) == 0 && !sent.contains(&true), "{sent:?}");
    // What shows the key counts from a minute after the hub took it alone: as if that were long ago.
    let mut saved = b.saved();
    saved.state.access_key_told_ms -= 10 * MINUTE as u64;
    let mut b = Client::restore(b_line.clone(), &saved).unwrap();
    clock.on(&mut b);
    a.send(&b_id, text("two")).unwrap();
    rounds(1, &mut [&mut b]);
    b_line.to("");
    clock.pass(&mut b, 40 * DAY);
    b.maintenance().unwrap();
    assert!(b_line.to(&a_id).is_empty(), "heard of: not again");
}

/// Friends whose keys both changed: each holds an old key of the other (seen in the gate, chaos seed 71). The word of each
/// one's key goes all the same, shown with the key of before, so both are mended by themselves: each Yo comes once, nothing
/// is ever signed.
#[test]
fn friends_whose_keys_both_changed_find_each_other() {
    for (name, each_other) in [("APART", false), ("EACH", true)] {
        let Pair { mut a, line, b, b_id, _world: w, .. } = pair(name);
        let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
        let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
        let third = register(Watch::new(&w, 0), &format!("{name}THIRD"), None, &w.zk);
        let whom = if each_other { a_id.clone() } else { third.user_id().to_owned() };
        a.set_blocked(&b_id, true).unwrap();
        b.set_blocked(&whom, true).unwrap();
        if !each_other {
            b.send(&a_id, text("early")).unwrap();
            rounds(3, &mut [&mut b]);
            assert_eq!(texts(&mut a), Vec::<String>::new());
            let reasons: Vec<_> = b.outbox_diagnosis().iter().map(|o| o.reason).collect();
            assert!(!reasons.is_empty() && reasons.iter().all(|r| *r == OutboxReason::TheirKey), "{reasons:?}");
        }
        rounds(2, &mut [&mut a, &mut b]);
        a.set_blocked(&b_id, false).unwrap();
        if each_other {
            b.set_blocked(&whom, false).unwrap();
        }
        a.send(&b_id, text("from a")).unwrap();
        b.send(&a_id, text("from b")).unwrap();
        let (mut to_a, mut to_b) = (Vec::new(), Vec::new());
        for _ in 0..3 {
            to_b.extend(texts(&mut b));
            b.maintenance().unwrap();
            to_a.extend(texts(&mut a));
            a.maintenance().unwrap();
        }
        let all: &[&str] = if each_other { &["from b"] } else { &["early", "from b"] };
        assert_eq!((to_a, to_b), (all.iter().map(|t| t.to_string()).collect(), vec!["from a".to_owned()]), "{name}");
        let own = |c: &Client| c.saved().state.profile_key;
        assert_eq!((key_of(&a, &b_id), key_of(&b, &a_id)), (own(&b), own(&a)), "{name}");
        assert_eq!((kept(&a), kept(&b)), (0, 0), "{name}");
        assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "{name}: never signed");
    }
}

/// What a friend sends that shows a key A had before (spec 3.3, earlier keys): the hub takes it for A, and A takes
/// nothing of it, tells nobody and answers nothing. The next one with the right key comes as ever.
fn nothing_comes_with_a_key_of_before(name: &str, sends: impl FnOnce(&mut Client, &str)) {
    let Pair { mut a, line, b, b_id, _world: w, .. } = pair(name);
    let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
    let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
    b.set_zk_params(&w.zk).unwrap();
    let (group, _) = b.create_group("BEFORE", std::slice::from_ref(&a_id)).unwrap();
    rounds(2, &mut [&mut a, &mut b]);
    assert!(a.saved().state.groups.contains_key(&group));
    let before = a.access_key_for_tests().unwrap();
    let third = register(Watch::new(&w, 0), &format!("{name}THIRD"), None, &w.zk);
    a.set_blocked(third.user_id(), true).unwrap();
    rounds(2, &mut [&mut a, &mut b]);
    texts(&mut a);
    line.to("");
    let kept_before = a.saved().state.contacts.get(&b_id);
    *b_line.shows.lock().unwrap() = Some(before);
    sends(&mut b, &group);
    let answers = std::mem::take(&mut *b_line.answers.lock().unwrap());
    assert!(!answers.is_empty() && answers.iter().all(|(status, _)| *status == 202), "{name}: it came: {answers:?}");
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(a.sync(0).unwrap());
        a.acknowledge_only(|_| true);
        a.maintenance().unwrap();
    }
    assert!(events.is_empty(), "{name}: {events:?}");
    assert_eq!((line.to(&b_id), kept(&a)), (vec![], 0), "{name}: nothing answered");
    assert_eq!(a.saved().state.contacts.get(&b_id), kept_before, "{name}: nothing kept");
    *b_line.shows.lock().unwrap() = None;
    b.send(&a_id, text("with the right key")).unwrap();
    assert_eq!(texts(&mut a), ["with the right key"], "{name}");
}

#[test]
fn a_yo_with_a_key_of_before_is_dropped() {
    nothing_comes_with_a_key_of_before("OLDYO", |b, _| {
        let a = b.saved().state.contacts.iter().find(|(_, c)| c.accepted).map(|(user, _)| user.to_owned()).unwrap();
        b.send(&a, text("a Yo")).unwrap();
    });
}

#[test]
fn a_photo_with_a_key_of_before_is_dropped() {
    nothing_comes_with_a_key_of_before("OLDPHOTO", |b, _| {
        let a = b.saved().state.contacts.iter().find(|(_, c)| c.accepted).map(|(user, _)| user.to_owned()).unwrap();
        let photo = oy_client::Media { id: [1; 16], key: [2; 32], sha256: [3; 32], size: 10, width: 1, height: 1 };
        b.send(&a, Demo::Media(photo)).unwrap();
    });
}

#[test]
fn a_group_yo_with_a_key_of_before_is_dropped() {
    nothing_comes_with_a_key_of_before("OLDGROUP", |b, group| drop(b.send_group(group, text("to all")).unwrap()));
}

#[test]
fn a_new_name_with_a_key_of_before_is_dropped() {
    nothing_comes_with_a_key_of_before("OLDNAME", |b, _| {
        let a = b.saved().state.contacts.iter().find(|(_, c)| c.accepted).map(|(user, _)| user.to_owned()).unwrap();
        let name = Demo::Control(oyip::seal::control::Control::Profile { name: "NOT B".into() });
        b.send_as_it_is_for_tests(&a, name).unwrap();
    });
}

/// A sender the account does not accept, with a key of before: of their new key, a Yo and more the phone keeps nothing,
/// sends nothing and says nothing. The hub answers every sender alike.
#[test]
fn a_sender_the_account_does_not_accept_reaches_nothing() {
    let seen = |accepted: bool| {
        let name = if accepted { "FRIEND" } else { "OTHER" };
        let Pair { mut a, line, b, b_id, _world: w, .. } = pair(name);
        let (b_line, a_id) = (Watch::new(&w, 0), a.user_id().to_owned());
        let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
        let before = a.access_key_for_tests().unwrap();
        let third = register(Watch::new(&w, 0), &format!("{name}THIRD"), None, &w.zk);
        a.set_blocked(if accepted { third.user_id() } else { &b_id }, true).unwrap();
        rounds(2, &mut [&mut a]);
        line.to("");
        let kept_before = a.saved().state.contacts.get(&b_id);
        *b_line.shows.lock().unwrap() = Some(before);
        // B has a new key too: its word to A, then Yos.
        b.set_blocked(third.user_id(), true).unwrap();
        for n in 0..40 {
            let _ = b.send(&a_id, text(&format!("{n}")));
        }
        for _ in 0..3 {
            assert!(a.sync(0).unwrap().is_empty(), "{name}: nothing shown");
            a.maintenance().unwrap();
        }
        if accepted {
            assert_eq!(key_of(&a, &b_id), b.saved().state.profile_key, "a friend's new key is taken");
        } else {
            assert_eq!((line.to(&b_id), kept(&a)), (vec![], 0), "nothing goes to them");
            assert_eq!(a.saved().state.contacts.get(&b_id), kept_before, "nothing of theirs is kept");
        }
        let answers = std::mem::take(&mut *b_line.answers.lock().unwrap());
        answers
    };
    let (friend, other) = (seen(true), seen(false));
    assert_eq!(other.iter().filter(|(status, _)| *status == 202).count(), 32, "{other:?}");
    assert!(other.iter().any(|(status, _)| *status == 429), "{other:?}");
    assert_eq!(other, friend);
}

/// Released apps (`OY_OLD_CLIENTS`: their CLIs, by `:`) on this hub, which says of itself nothing new to them: what shows
/// a key of theirs of before is refused as with every hub until now and never handed out; also after an app that knew
/// it was put back to theirs. Yos between them come as ever.
#[test]
#[ignore = "needs OY_OLD_CLIENTS, the CLIs of released apps"]
fn released_apps_get_nothing_with_a_key_of_before() {
    let dir = std::env::temp_dir().join(format!("oy-old-clients-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db_path = dir.join("oy.db");
    let config = Config { db_path: db_path.to_str().unwrap().into(), ..Config::for_tests() };
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&config.apps[0].zk_params).unwrap();
    let zk = oyip::b64(&zkgroup::serialize(&secret.get_public_params()));
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(format!("http://{}", listener.local_addr().unwrap())).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let url = rx.recv().unwrap();
    let ohttp = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let root = libsignal_protocol::PrivateKey::deserialize(&oyip::seal::envelope::TEST_TRUST_ROOT).unwrap();
    let trust = oyip::b64(root.public_key().unwrap().public_key_bytes());
    let line = mesh_harness::Inside::new(&url, 0);
    for (n, bin) in std::env::var("OY_OLD_CLIENTS").expect("OY_OLD_CLIENTS").split(':').enumerate() {
        let yo = |who: &str, args: &[&str]| {
            let done = std::process::Command::new(bin)
                .args(args)
                .env_clear()
                .envs([("YO_HUB", &url[..]), ("YO_TRUST_ROOTS", &trust), ("YO_ZK_PARAMS", &zk), ("YO_JSON", "1")])
                .envs([("YO_OHTTP_KEYS", &oyip::b64(&ohttp)[..]), ("HOME", dir.to_str().unwrap()), ("NO_COLOR", "1")])
                .env("YO_STATE", dir.join(format!("{who}{n}")))
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&done.stdout).into_owned();
            assert!(done.status.success(), "{bin} {args:?}: {out} {}", String::from_utf8_lossy(&done.stderr));
            out
        };
        let (leo, kim) = (format!("LEOOLDCLIENT{n}"), format!("KIMOLDCLIENT{n}"));
        yo("leo", &["signup", &leo, "--human"]);
        yo("kim", &["signup", &kim, "--human"]);
        yo("kim", &["friends", "add", &leo]);
        yo("leo", &["friends", "add", &kim]);
        let db = rusqlite::Connection::open(&db_path).unwrap();
        db.busy_timeout(Duration::from_secs(5)).unwrap();
        let (user, account_key, device, number, key): (Vec<u8>, Vec<u8>, Vec<u8>, u8, Vec<u8>) = db
            .query_row(
                "SELECT a.id, a.account_key, d.id, d.number, d.device_key FROM account a
                 JOIN account_device d ON d.user_id = a.id JOIN account_name m ON m.user_id = a.id
                 WHERE m.spelling = ?1 COLLATE NOCASE",
                [&leo],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
            )
            .unwrap();
        // Until its app told the hub a key, an account takes every delivery.
        let told = || -> bool {
            let sql = "SELECT EXISTS(SELECT 1 FROM account_contact_key WHERE user_id = ?1)";
            db.query_row(sql, [&user], |r| r.get(0)).unwrap()
        };
        let (at_once, began) = (told(), Instant::now());
        while !told() && began.elapsed() < Duration::from_secs(100) {
            yo("kim", &["sync"]);
            yo("leo", &["sync"]);
            std::thread::sleep(Duration::from_secs(2));
        }
        assert!(told(), "{bin}: its key is at the hub");
        eprintln!("{bin}: heard of its key at once: {at_once}, after {:?}", began.elapsed());
        let (before, never) = ([n as u8 + 1; 16], [99; 16]);
        db.execute(
            "INSERT INTO account_retired_key (user_id, n, key, at) VALUES (?1, 1, ?2, ?3)",
            rusqlite::params![user, api::access_check(&before), wall_ms() as i64],
        )
        .unwrap();
        let hash = oyip::net::devices::hash(&account_key.try_into().unwrap(), &[key.try_into().unwrap()]);
        let app: String = db.query_row("SELECT app FROM account WHERE id = ?1", [&user], |r| r.get(0)).unwrap();
        let word = |shows: [u8; 16]| {
            let envelope = vec![oyip::seal::envelope::SEALED; 1024].into();
            let headers = [
                (api::HEADER_DEVICES, oyip::b64(&hash)),
                (api::HEADER_COPIES, "1".to_owned()),
                (api::HEADER_APP, app.clone()),
                (api::HEADER_ACCESS, oyip::b64(&shows)),
                (api::HEADER_RETIRED, api::RETIRED_WORD.to_owned()),
            ];
            let headers = headers.map(|(name, value)| (name.to_owned(), value));
            let body = oyip::encode(&api::Copies { copies: vec![api::CopyFor { device: number, envelope }] });
            let answer = line.request("POST", &api::deliver_path(&user.clone().try_into().unwrap()), &headers, &body);
            answer.map(|a| (a.status, a.body)).unwrap()
        };
        let marked = || -> i64 {
            let sql = "SELECT count(*) FROM message WHERE device_id = ?1 AND substr(envelope, 1, 1) = x'5e'";
            db.query_row(sql, [&device], |r| r.get(0)).unwrap()
        };
        let takes = || -> i64 {
            let sql = "SELECT count(*) FROM device_takes_earlier WHERE device_id = ?1";
            db.query_row(sql, [&device], |r| r.get(0)).unwrap()
        };
        assert_eq!((word(before), marked(), takes()), (word(never), 0, 0), "{bin}");
        assert_eq!(word(before).0, 403, "{bin}");
        // The account's app knew it, one waits, and then it is this release again.
        db.execute("INSERT INTO device_takes_earlier VALUES (?1)", [&device]).unwrap();
        assert_eq!((word(before).0, marked()), (202, 1), "{bin}");
        yo("kim", &[&leo]);
        let heard = yo("leo", &["sync"]);
        std::thread::sleep(Duration::from_millis(500));
        eprintln!("{bin}: heard {heard:?}, marked left {}, takes {}", marked(), takes());
        let from: Vec<u8> = db
            .query_row("SELECT user_id FROM account_name WHERE spelling = ?1 COLLATE NOCASE", [&kim], |r| r.get(0))
            .unwrap();
        let from: String = from.iter().map(|b| format!("{b:02x}")).collect();
        let yos = heard.matches(&format!("\"from\":\"{from}\"")).count();
        assert_eq!((yos, heard.matches("\"from\":").count()), (1, 1), "{bin}: Kim's Yo and nothing else: {heard}");
        assert_eq!((marked(), takes(), word(before)), (0, 0, word(never)), "{bin}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// With a hub of before (0.9.2), which refuses every key of before, friends whose keys both changed: nothing is signed by
/// itself; each Yo ends untold, and one request brings both together.
#[test]
fn with_a_hub_of_before_friends_whose_keys_both_changed_need_a_tap() {
    for (name, each_other) in [("APART", false), ("EACH", true)] {
        let Pair { mut a, line, clock, b, b_id, _world: w } = pair(&format!("{name}OLD"));
        let (b_line, a_id, b_clock) = (Watch::new(&w, 0), a.user_id().to_owned(), Moved::default());
        line.hub_of_before();
        b_line.hub_of_before();
        let mut b = Client::restore(b_line.clone(), &b.saved()).unwrap();
        b_clock.on(&mut b);
        let third = register(Watch::new(&w, 0), &format!("{name}OLDTHIRD"), None, &w.zk);
        let whom = if each_other { a_id.clone() } else { third.user_id().to_owned() };
        a.set_blocked(&b_id, true).unwrap();
        b.set_blocked(&whom, true).unwrap();
        rounds(2, &mut [&mut a, &mut b]);
        a.set_blocked(&b_id, false).unwrap();
        if each_other {
            b.set_blocked(&whom, false).unwrap();
        }
        a.send(&b_id, text("from a")).unwrap();
        b.send(&a_id, text("from b")).unwrap();
        rounds(3, &mut [&mut a, &mut b]);
        clock.pass(&mut a, 15 * DAY);
        b_clock.pass(&mut b, 15 * DAY);
        for c in [&mut a, &mut b] {
            let ended = c.sync(0).unwrap().into_iter().filter(|e| matches!(e, Event::NotSent { .. })).count();
            assert_eq!((ended, unsent(c)), (0, 0), "{name}: ended, untold");
        }
        assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "{name}: never signed");
        a.send(&b_id, text("again")).unwrap();
        a.send_as_request(&b_id).unwrap();
        assert_eq!(texts(&mut b), ["again"], "{name}");
        rounds(2, &mut [&mut a, &mut b]);
        let own = |c: &Client| c.saved().state.profile_key;
        assert_eq!((key_of(&a, &b_id), key_of(&b, &a_id)), (own(&b), own(&a)), "{name}");
        line.to("");
        b.send(&a_id, text("from b")).unwrap();
        a.send(&b_id, text("sealed")).unwrap();
        assert_eq!((texts(&mut a), texts(&mut b)), (vec!["from b".to_owned()], vec!["sealed".to_owned()]), "{name}");
        assert!(!line.to(&b_id).contains(&true) && !b_line.to(&a_id).contains(&true), "{name}: sealed again");
    }
}

/// A device linked later knows the friend only from the storage: the key goes out from there at once, sealed, and what the
/// friend wrote meanwhile comes without a word to them first.
#[test]
fn a_friend_known_from_the_storage_gets_the_key() {
    let Pair { mut a, mut b, b_id, _world: w, .. } = pair("STORED");
    a.set_blocked(&b_id, true).unwrap();
    a.write_storage().unwrap();
    let line2 = Watch::new(&w, 0);
    let mut a2 = register(line2.clone(), "STOREDAAA", Some(a.account_secret()), &w.zk);
    rounds(3, &mut [&mut a2, &mut a]);
    assert!(a2.saved().state.contacts.get(&b_id).is_some_and(|c| c.blocked && !c.accepted), "known as blocked only");
    b.send(a.user_id(), text("while blocked")).unwrap();
    rounds(2, &mut [&mut b]);
    assert!(kept(&b) > 0);
    // The other device is off.
    a2.set_blocked(&b_id, false).unwrap();
    rounds(2, &mut [&mut b]);
    assert_eq!((kept(&b), key_of(&b, a.user_id())), (0, a2.saved().state.profile_key));
    assert_eq!(texts(&mut a2), ["while blocked"]);
    assert!(!line2.to(&b_id).contains(&true), "never signed");
}

/// Two friends who link a second device each at about the same time, nobody blocked: from every device a Yo to the other
/// goes sealed, comes on both of theirs, and the keys stay as they were.
#[test]
fn two_friends_who_both_link_a_device_write_sealed_from_each() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("BOTHLINK");
    let a_id = a.user_id().to_owned();
    rounds(2, &mut [&mut a, &mut b]);
    let keys = (a.saved().state.profile_key, b.saved().state.profile_key);
    line.to("");
    let (a2_line, b2_line) = (Watch::new(&w, 0), Watch::new(&w, 0));
    let mut a2 = register(a2_line.clone(), "BOTHLINKAAA", Some(a.account_secret()), &w.zk);
    let mut b2 = register(b2_line.clone(), "BOTHLINKBBB", Some(b.account_secret()), &w.zk);
    a2.send(&b_id, text("from a2")).unwrap();
    b2.send(&a_id, text("from b2")).unwrap();
    a.send(&b_id, text("from a")).unwrap();
    b.send(&a_id, text("from b")).unwrap();
    let mut got: Vec<Vec<String>> = vec![vec![]; 4];
    for _ in 0..4 {
        for (c, got) in [&mut a, &mut a2, &mut b, &mut b2].into_iter().zip(&mut got) {
            got.extend(texts(c));
        }
    }
    got.iter_mut().for_each(|g| g.sort());
    assert_eq!((&got[0], &got[1]), (&vec!["from b".to_owned(), "from b2".into()], &got[0]));
    assert_eq!((&got[2], &got[3]), (&vec!["from a".to_owned(), "from a2".into()], &got[2]));
    assert_eq!([&a, &a2, &b, &b2].map(kept), [0; 4]);
    assert!(![line.to(&b_id), a2_line.to(&b_id), b2_line.to(&a_id)].concat().contains(&true), "never signed");
    assert_eq!((a2.saved().state.profile_key, b2.saved().state.profile_key), keys);
}

/// A friend known from the storage whose key is not here yet: a receipt is let go, and "could not be read" waits and goes
/// sealed once their key is here, so their session heals.
#[test]
fn an_answer_to_a_friend_waits_for_their_key() {
    let Pair { a, line, clock, mut b, b_id, _world } = pair("ANSWERS");
    let mut saved = a.saved();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&b_id).unwrap());
    (contact.profile_key, contact.written_to, contact.receipt_due) = (None, false, true);
    let device = contact.devices[0].key;
    contact.decryption_errors.push(oy_client::state::DecryptionError { device, content: vec![1; 40] });
    saved.state.contacts.insert(b_id.clone(), contact);
    saved.state.insert_key_for_tests(&b_id, Field { value: None, at: 0 });
    let mut a = Client::restore(line.clone(), &saved).unwrap();
    clock.on(&mut a);
    line.to("");
    a.sync(0).unwrap();
    a.after_sync().unwrap();
    a.sync(0).unwrap();
    assert_eq!((line.to(&b_id), kept(&a)), (vec![], 1), "the error waits, the receipt goes no more");
    // Their next word brings the key.
    b.send(a.user_id(), text("hi")).unwrap();
    assert_eq!(texts(&mut a), ["hi"]);
    a.after_sync().unwrap();
    a.sync(0).unwrap();
    let sent = line.to(&b_id);
    assert!(kept(&a) == 0 && !sent.is_empty() && !sent.contains(&true), "{sent:?}");
}

/// An app of before the walk (1.0.3) makes a key and is updated before the hub was told. The storage still says of the
/// rotation before it that a new build began it; the updated app knows the key is its own and goes on at once, not after
/// the ten minutes another device would wait (seen in the gate, chaos seed 72: a Yo 556 s late).
#[test]
fn a_key_an_app_of_before_made_is_finished_at_once_after_its_update() {
    let Pair { mut a, line, mut b, b_id, _world: w, .. } = pair("UPDATED");
    let mut b2 = register(Watch::new(&w, 0), "UPDATEDBBB", Some(b.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut b, &mut b2]);
    let rude = register(Watch::new(&w, 0), "UPDATEDRUDE", None, &w.zk);
    b2.set_blocked(rude.user_id(), true).unwrap();
    rounds(3, &mut [&mut b2, &mut a, &mut b]);
    // As 1.0.3 leaves its state: the key made, owed to every contact, none of what the walk notes.
    let mut saved = b.saved();
    let (key, generation) = ([7; 32], saved.state.profile_key_gen + 1);
    (saved.state.profile_key, saved.state.profile_key_gen) = (Some(key), generation);
    (saved.state.key_walk, saved.state.key_walk_gen, saved.state.profile_key_taken) = (None, 0, false);
    (saved.state.access_key_told, saved.state.storage_dirty) = (false, true);
    let at = wall_ms();
    saved.state.storage.profile_key.set(Some(oyip::b64(&key)), at);
    saved.state.storage.profile_key_gen.set(generation, at);
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(a.user_id()).unwrap());
    contact.key_due = true;
    saved.state.contacts.insert(a.user_id().to_owned(), contact);
    let b_line = Watch::new(&w, 0);
    let mut b = Client::restore(b_line.clone(), &saved).unwrap();
    rounds(2, &mut [&mut b, &mut a, &mut b2]);
    assert_eq!((key_of(&a, &b_id), b2.saved().state.profile_key), (Some(key), Some(key)));
    line.to("");
    a.send(&b_id, text("one")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]), "the hub knows the key: taken at once");
    assert!(texts(&mut b).contains(&"one".to_owned()));
    assert!(!b_line.to(a.user_id()).contains(&true), "never signed");
    // Given out by one device: its sibling has nothing to finish.
    rounds(2, &mut [&mut b, &mut b2]);
    let clock = Moved::default();
    clock.on(&mut b2);
    clock.pass(&mut b2, 11 * MINUTE);
    rounds(2, &mut [&mut b2, &mut a]);
    assert_ne!(b2.saved().state.key_walk_gen, generation, "not given out a second time");
}

/// What A sends to `user` in 30 days, its app open all the time: signed, sealed.
fn a_month(a: &mut Client, line: &Watch, clock: &Moved, user: &str) -> (usize, usize) {
    line.to("");
    for step in 0..120 + 30 * 24 {
        clock.pass(a, if step < 120 { MINUTE } else { HOUR });
        let _ = a.sync(0);
        let _ = a.maintenance();
        a.acknowledge_only(|_| true);
    }
    let sent = line.to(user);
    let signed = sent.iter().filter(|signed| **signed).count();
    (signed, sent.len() - signed)
}

/// Two devices of A, whose key the second made; the first writes to C, a stranger.
fn written_by_the_first(w: &World, name: &str, new_key: bool) -> (Client, Client, Client, Arc<Watch>, Arc<Watch>) {
    let (line, line2) = (Watch::new(w, 0), Watch::new(w, 0));
    let mut a = register(line.clone(), name, None, &w.zk);
    let mut a2 = register(line2.clone(), name, Some(a.account_secret()), &w.zk);
    a2.maintenance().unwrap();
    rounds(1, &mut [&mut a, &mut a2]);
    if new_key {
        // Made for a block the first device does not know of yet.
        let rude = register(Watch::new(w, 0), &format!("{name}RUDE"), None, &w.zk);
        a2.set_blocked(rude.user_id(), true).unwrap();
    }
    let mut c = register(Watch::new(w, 0), &format!("{name}C"), None, &w.zk);
    line2.certificates();
    a.send(&format!("{name}C"), text("yo")).unwrap();
    assert_eq!(texts(&mut c), ["yo"]);
    a.write_storage().unwrap();
    (a, a2, c, line, line2)
}

/// Another device of the account wrote to a stranger: this one, whose key it is, asks the hub nothing of them and sends
/// them nothing signed, whatever they did meanwhile. Once they said yes they have its key, sealed.
#[test]
fn who_another_device_wrote_to_gets_nothing_signed_from_here() {
    for (name, yes, block) in [("STRANGER", false, false), ("YESMEANWHILE", true, false), ("NOTHANKS", false, true)] {
        let w = world();
        let (mut a, mut a2, mut c, _, line2) = written_by_the_first(&w, name, false);
        let (a_id, c_id) = (a.user_id().to_owned(), c.user_id().to_owned());
        a2.sync(0).unwrap();
        // After its inbox was read, before it reads the storage.
        if yes {
            c.accept(&a_id).unwrap();
            c.maintenance().unwrap();
        }
        c.set_blocked(&a_id, block).unwrap();
        a2.after_sync().unwrap();
        a2.maintenance().unwrap();
        assert!(a2.contacts().iter().any(|contact| contact.user == c_id), "{name}: known from the storage");
        assert!(!line2.to(&c_id).contains(&true), "{name}: signed");
        let asked = std::mem::take(&mut *line2.asked.lock().unwrap());
        assert!(yes || !asked.iter().any(|path| path == api::LOOKUP), "{name}: asked of the hub");
        if block {
            continue;
        }
        c.send(&a_id, text("back")).unwrap();
        assert_eq!((texts(&mut a), texts(&mut a2)), (vec!["back".to_owned()], vec!["back".to_owned()]), "{name}");
        rounds(2, &mut [&mut a2, &mut a, &mut c]);
        a2.send(&c_id, text("from the second")).unwrap();
        c.send(&a_id, text("sealed")).unwrap();
        assert_eq!((texts(&mut c), texts(&mut a2)), (vec!["from the second".to_owned()], vec!["sealed".to_owned()]));
        assert!(!line2.to(&c_id).contains(&true) && a2.waiting() == 0 && c.waiting() == 0, "{name}");
        assert_eq!(key_of(&c, &a_id), a2.saved().state.profile_key, "{name}");
    }
}

/// The stranger said yes on one device, and the first the second device of the account hears of them is a sealed receipt
/// of their other one: it knows their devices then, not their key. Nothing goes signed, a new key made here neither.
#[test]
fn a_friend_known_by_a_receipt_only_gets_nothing_signed() {
    let w = world();
    let (line, line2, c_line) = (Watch::new(&w, 0), Watch::new(&w, 0), Watch::new(&w, 0));
    let mut a = register(line, "RECEIPT", None, &w.zk);
    let mut a2 = register(line2.clone(), "RECEIPT", Some(a.account_secret()), &w.zk);
    a2.maintenance().unwrap();
    rounds(1, &mut [&mut a, &mut a2]);
    let mut c = register(c_line.clone(), "RECEIPTC", None, &w.zk);
    let mut c2 = register(Watch::new(&w, 0), "RECEIPTC", Some(c.account_secret()), &w.zk);
    c.maintenance().unwrap();
    rounds(2, &mut [&mut c2, &mut c]);
    let rude = register(Watch::new(&w, 0), "RECEIPTRUDE", None, &w.zk);
    let (a_id, c_id) = (a.user_id().to_owned(), c.user_id().to_owned());
    a.send("RECEIPTC", text("yo")).unwrap();
    a.write_storage().unwrap();
    assert_eq!((texts(&mut c), texts(&mut c2)), (vec!["yo".to_owned()], vec!["yo".to_owned()]));
    rounds(1, &mut [&mut a2]);
    // What the first of C's devices says to A does not arrive yet; its own other one hears of the yes.
    let to_a = api::deliver_path(&std::array::from_fn(|i| u8::from_str_radix(&a_id[2 * i..2 * i + 2], 16).unwrap()));
    *c_line.instead.lock().unwrap() =
        Some(Box::new(move |asked| (asked == to_a).then(|| Err("the line went down".into()))));
    let _ = c.accept(&a_id);
    c.write_storage().unwrap();
    rounds(1, &mut [&mut c2]);
    line2.to("");
    rounds(2, &mut [&mut a2]);
    let known = a2.saved().state.contacts.get(&c_id).unwrap();
    assert!(!known.devices.is_empty() && known.profile_key.is_none(), "known by the receipt");
    assert!(!line2.to(&c_id).contains(&true), "signed to a friend");
    a2.set_blocked(rude.user_id(), true).unwrap();
    assert!(!line2.to(&c_id).contains(&true), "a new key signed to a friend");
    // Theirs is refused with the key of before, so both would wait: the device that wrote to them gives them the new one,
    // and this one's goes sealed.
    c_line.hub_itself();
    rounds(3, &mut [&mut a, &mut c, &mut a2]);
    let sent = line2.to(&c_id);
    assert!(!sent.is_empty() && !sent.contains(&true), "{sent:?}");
    c.send(&a_id, text("back")).unwrap();
    assert_eq!((texts(&mut a2), c.waiting()), (vec!["back".to_owned()], 0));
    assert_eq!(key_of(&c, &a_id), a2.saved().state.profile_key);
}

/// Whom the person writes to or says yes to from here gets the key first, though nothing of their devices is known yet:
/// the hub's limit held the lookup, or the yes came before any word of theirs.
#[test]
fn who_is_tapped_here_gets_the_key_before_their_devices_are_known() {
    let w = world();
    let line = Watch::new(&w, 0);
    let mut a = register(line.clone(), "TAPPED", None, &w.zk);
    let clock = Moved::default();
    clock.on(&mut a);
    a.maintenance().unwrap();
    let (mut c, mut d) =
        (register(Watch::new(&w, 0), "TAPPEDC", None, &w.zk), register(Watch::new(&w, 0), "TAPPEDD", None, &w.zk));
    let (c_id, d_id) = (c.user_id().to_owned(), d.user_id().to_owned());
    line.answer(api::LOOKUP, Ok((429, "device 60")));
    a.send(&c_id, text("one")).unwrap();
    assert_eq!(kept(&a), 2, "the key, then the Yo");
    line.hub_itself();
    clock.pass(&mut a, 2 * MINUTE);
    a.sync(0).unwrap();
    assert_eq!((kept(&a), line.to(&c_id), texts(&mut c)), (0, vec![true, true], vec!["one".to_owned()]));
    // Said yes to before any word of theirs was read (a group's member, say): what waits there for the key goes.
    a.accept(&d_id).unwrap();
    assert_eq!((kept(&a), line.to(&d_id)), (0, vec![true]));
    d.sync(0).unwrap();
    assert!(key_of(&d, a.user_id()).is_some() && key_of(&d, a.user_id()) == a.saved().state.profile_key);
    // Taken off the list: not written to from here any more.
    a.remove_friend(&d_id).unwrap();
    assert!(!a.saved().state.contacts.get(&d_id).unwrap().written_to);
    // Known to the second device from the storage only: a yes there is the person's as well.
    let (_a, mut a2, c, _, line2) = written_by_the_first(&w, "TAPPEDTWO", false);
    rounds(2, &mut [&mut a2]);
    let c_id = c.user_id().to_owned();
    assert_eq!(line2.to(&c_id), Vec::<bool>::new());
    a2.accept(&c_id).unwrap();
    assert_eq!(line2.to(&c_id), [true]);
}

/// A state of a build that did not note whom this device wrote to: what it sent them says so, looked at once. The key
/// still goes to a stranger who has not answered, however it comes to be due: a block here or on another device, an
/// unblock, or still due from before.
#[test]
fn a_stranger_written_to_by_a_build_of_before_gets_the_key() {
    for case in ["OWNBLOCK", "OTHERBLOCK", "UNBLOCK", "DUE"] {
        let w = world();
        let line = Watch::new(&w, 0);
        let mut c = register(Watch::new(&w, 0), &format!("{case}C"), None, &w.zk);
        let rude = register(Watch::new(&w, 0), &format!("{case}RUDE"), None, &w.zk);
        let c_id = c.user_id().to_owned();
        let mut a = register(line.clone(), case, None, &w.zk);
        a.send(&c_id, text("yo")).unwrap();
        if case == "UNBLOCK" {
            a.set_blocked(&c_id, true).unwrap();
        }
        let mut saved = a.saved();
        let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&c_id).unwrap());
        (contact.written_to, contact.key_unheard, contact.key_due) = (false, Vec::new(), case == "DUE");
        saved.state.contacts.insert(c_id.clone(), contact);
        saved.state.written_noted = false;
        let mut a = Client::restore(line.clone(), &saved).unwrap();
        a.set_zk_params(&w.zk).unwrap();
        let a_id = a.user_id().to_owned();
        line.to("");
        match case {
            "OWNBLOCK" => a.set_blocked(rude.user_id(), true).unwrap(),
            "OTHERBLOCK" => {
                let mut a2 = register(Watch::new(&w, 0), case, Some(a.account_secret()), &w.zk);
                rounds(1, &mut [&mut a2]);
                a2.set_blocked(rude.user_id(), true).unwrap();
                rounds(2, &mut [&mut a2, &mut a]);
                assert_eq!(a.saved().state.profile_key, a2.saved().state.profile_key);
            }
            "UNBLOCK" => {
                a.set_blocked(&c_id, false).unwrap();
                rounds(1, &mut [&mut a]);
            }
            _ => rounds(1, &mut [&mut a]),
        }
        assert_eq!(line.to(&c_id), [true], "{case}: the key, once");
        assert_eq!(texts(&mut c), ["yo"], "{case}");
        assert_eq!(key_of(&c, &a_id), a.saved().state.profile_key, "{case}");
        c.send(&a_id, text("back")).unwrap();
        assert_eq!((texts(&mut a), c.waiting()), (vec!["back".to_owned()], 0), "{case}");
    }
}

/// Added from here by the person, who another device of the account had wrote to and taken off the list, or the probe
/// service: a contact here already, and not written to from here. The key goes.
#[test]
fn adding_who_is_a_contact_already_gives_them_the_key() {
    let w = world();
    let (mut a, mut a2, c, _, line2) = written_by_the_first(&w, "ADDED", false);
    let c_id = c.user_id().to_owned();
    rounds(1, &mut [&mut a2]);
    a.remove_friend(&c_id).unwrap();
    rounds(1, &mut [&mut a, &mut a2]);
    assert!(a2.saved().state.contacts.get(&c_id).unwrap().accepted, "a contact here still");
    assert_eq!(line2.to(&c_id), Vec::<bool>::new());
    a2.set_friend(&c_id, Some("CEE".into()), None).unwrap();
    rounds(1, &mut [&mut a2]);
    assert_eq!(line2.to(&c_id), [true]);

    let ping = register(Watch::new(&w, 0), "PING", None, &w.zk);
    let ping_id = ping.user_id().to_owned();
    drop(a2.round_trip_probe_begin("PING", 1).unwrap());
    assert_eq!(line2.to(&ping_id), [true, true], "the key, then the probe");
    rounds(1, &mut [&mut a2]);
    line2.to("");
    a2.set_friend(&ping_id, None, None).unwrap();
    rounds(1, &mut [&mut a2]);
    assert_eq!(line2.to(&ping_id), [true]);
}

/// Every way the person says yes to someone from here gives them the key, once, though they are a stranger, no contact
/// yet, or one from another device's storage only: what they answer goes sealed.
#[test]
fn every_yes_from_here_gives_the_key() {
    for case in ["SEND", "ECHO", "ACCEPT", "ADD", "ADDRESTART", "ADDLATER", "SENDBEGIN", "NEWDEVICE", "UNBLOCK"] {
        let w = world();
        let line = Watch::new(&w, 0);
        let (mut a, mut c) = if ["SENDBEGIN", "NEWDEVICE", "UNBLOCK"].contains(&case) {
            // Another device of the account wrote to them.
            let (first, mut a, mut c, _, _) = written_by_the_first(&w, case, false);
            rounds(2, &mut [&mut a]);
            if case == "NEWDEVICE" {
                // One no device knows, added by a new one that has not read the storage yet.
                a = register(line.clone(), case, Some(first.account_secret()), &w.zk);
                c = register(Watch::new(&w, 0), "NEWDEVICED", None, &w.zk);
            }
            (a, c)
        } else {
            let mut a = register(line.clone(), case, None, &w.zk);
            rounds(1, &mut [&mut a]);
            (a, register(Watch::new(&w, 0), &format!("{case}C"), None, &w.zk))
        };
        let again = |a: Client| {
            let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
            a.set_zk_params(&w.zk).unwrap();
            a
        };
        a = again(a);
        let c_id = c.user_id().to_owned();
        assert!(!a.saved().state.contacts.get(&c_id).is_some_and(|c| c.written_to), "{case}: not from here");
        line.to("");
        match case {
            "SEND" => drop(a.send(&c_id, text("yo")).unwrap()),
            "ECHO" => drop(a.echo_ping(&c_id).unwrap()),
            "SENDBEGIN" => {
                a.open_chat(&c_id).unwrap();
                let going = a.send_begin(&c_id, text("yo")).unwrap();
                let answers = going.send();
                a.send_end(&going, answers);
            }
            "ACCEPT" => drop(a.accept(&c_id).unwrap()),
            "UNBLOCK" => {
                a.set_blocked(&c_id, true).unwrap();
                a.set_blocked(&c_id, false).unwrap();
            }
            "ADDLATER" => {
                a.open_chat(&c_id).unwrap();
                a.set_friend(&c_id, None, None).unwrap();
            }
            _ => {
                a.set_friend(&c_id, None, None).unwrap();
                if case == "ADDRESTART" {
                    a = again(a);
                }
                a.open_chat(&c_id).unwrap();
            }
        }
        rounds(2, &mut [&mut a]);
        let wrote = ["SEND", "SENDBEGIN", "ECHO"].contains(&case) as usize;
        assert_eq!(line.to(&c_id), vec![true; 1 + wrote], "{case}: the key, once, and what was written");
        c.sync(0).unwrap();
        assert_eq!(key_of(&c, a.user_id()), a.saved().state.profile_key, "{case}");
    }
}

/// Taken off the list by another device while the key still waited here, and added again here: it goes.
#[test]
fn adding_who_another_device_removed_gives_them_the_key() {
    let w = world();
    let (line, line2) = (Watch::new(&w, 0), Watch::new(&w, 0));
    let mut a = register(line.clone(), "READDED", None, &w.zk);
    let mut a2 = register(line2, "READDED", Some(a.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut a2]);
    let mut c = register(Watch::new(&w, 0), "READDEDC", None, &w.zk);
    let c_id = c.user_id().to_owned();
    let to_c = api::deliver_path(&std::array::from_fn(|i| u8::from_str_radix(&c_id[2 * i..2 * i + 2], 16).unwrap()));
    *line.instead.lock().unwrap() = Some(Box::new(move |asked| {
        (asked == to_c).then(|| Ok(Response { status: 429, body: b"recipient 60".to_vec() }))
    }));
    a.send(&c_id, text("yo")).unwrap();
    a.write_storage().unwrap();
    rounds(1, &mut [&mut a2]);
    a2.remove_friend(&c_id).unwrap();
    // Written, then told: the word of it goes with the next.
    rounds(2, &mut [&mut a2]);
    rounds(2, &mut [&mut a]);
    assert!(!a.friends().iter().any(|f| f.user == c_id), "off the list here too");
    line.hub_itself();
    line.to("");
    a.pass_time_for_tests(2 * HOUR as u64);
    a.set_friend(&c_id, None, None).unwrap();
    rounds(2, &mut [&mut a]);
    assert_eq!(line.to(&c_id), [true]);
    assert_eq!(texts(&mut c), Vec::<String>::new());
    assert_eq!(key_of(&c, a.user_id()), a.saved().state.profile_key);
}

/// The key the first device showed a stranger was no longer the account's: the new one comes from it, as it wrote to
/// them, so their answer is not refused.
#[test]
fn a_stranger_shown_the_key_before_gets_the_new_one_from_who_wrote() {
    let w = world();
    let (mut a, mut a2, mut c, line, line2) = written_by_the_first(&w, "SHOWNOLD", true);
    let (a_id, c_id) = (a.user_id().to_owned(), c.user_id().to_owned());
    rounds(2, &mut [&mut a, &mut a2]);
    assert!(!line2.to(&c_id).contains(&true), "the second signs nothing");
    let sent = line.to(&c_id).len();
    c.send(&a_id, text("back")).unwrap();
    assert_eq!((texts(&mut a), texts(&mut a2), c.waiting()), (vec!["back".to_owned()], vec!["back".to_owned()], 0));
    rounds(2, &mut [&mut a, &mut a2]);
    assert_eq!(key_of(&c, &a_id), a.saved().state.profile_key);
    assert!(sent <= 3, "the Yo and the key, before and new: {sent}");
}

/// This account's key goes again to who was not heard of: a few times a month, sealed, and never again to who took no
/// request. So whatever is wrong at the other end, and with the clock two days off.
#[test]
fn nobody_is_flooded_with_a_key() {
    let month = |name: &str, wrong: i64| {
        let mut most = Vec::new();
        // A stranger who takes no requests.
        let Pair { mut a, line, clock, _world: w, .. } = pair(&format!("{name}S"));
        clock.pass(&mut a, 0);
        clock.0.fetch_add(wrong, Ordering::Relaxed);
        let mut closed = register(Watch::new(&w, 0), &format!("{name}CLOSED"), None, &w.zk);
        closed.set_requests_open(false).unwrap();
        a.send(closed.user_id(), text("one")).unwrap();
        assert_eq!(line.to(closed.user_id()), [true, true], "{name}: the key and the Yo, refused");
        most.push(("stranger", a_month(&mut a, &line, &clock, closed.user_id()), (0, 0)));

        // A stranger who takes requests and never answers.
        let mute = register(Watch::new(&w, 0), &format!("{name}MUTE"), None, &w.zk);
        a.send(mute.user_id(), text("one")).unwrap();
        most.push(("no answer", a_month(&mut a, &line, &clock, mute.user_id()), (0, 0)));

        // A friend offline for the month, a new key to tell them.
        let Pair { mut a, line, clock, b: _b, b_id, _world: w } = pair(&format!("{name}O"));
        clock.0.fetch_add(wrong, Ordering::Relaxed);
        let rude = register(Watch::new(&w, 0), &format!("{name}RUDE"), None, &w.zk);
        a.set_blocked(rude.user_id(), true).unwrap();
        most.push(("offline", a_month(&mut a, &line, &clock, &b_id), (0, 5)));

        // A friend whose account is gone.
        let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair(&format!("{name}G"));
        clock.0.fetch_add(wrong, Ordering::Relaxed);
        b.delete_account().unwrap();
        let rude = register(Watch::new(&w, 0), &format!("{name}RUDE"), None, &w.zk);
        a.set_blocked(rude.user_id(), true).unwrap();
        most.push(("gone", a_month(&mut a, &line, &clock, &b_id), (0, 1)));

        // A friend who blocked this account, a Yo and a new key waiting for them.
        let Pair { mut a, line, clock, mut b, b_id, _world: w } = pair(&format!("{name}B"));
        clock.0.fetch_add(wrong, Ordering::Relaxed);
        b.set_blocked(a.user_id(), true).unwrap();
        a.send(&b_id, text("one")).unwrap();
        let rude = register(Watch::new(&w, 0), &format!("{name}RUDE"), None, &w.zk);
        a.set_blocked(rude.user_id(), true).unwrap();
        most.push(("blocked by them", a_month(&mut a, &line, &clock, &b_id), (0, 53)));
        println!("{name}: {most:?}");
        for (who, (signed, sealed), (may_sign, may_seal)) in most {
            assert!(signed <= may_sign && sealed <= may_seal, "{name}, {who}: {signed} signed, {sealed} sealed");
        }
    };
    std::thread::scope(|threads| {
        for (name, wrong) in [("RIGHT", 0), ("AHEAD", 2 * DAY), ("BEHIND", -2 * DAY)] {
            threads.spawn(move || month(name, wrong));
        }
    });
}

/// However long the line is down, one word of this account's key waits for each contact.
#[test]
fn one_word_of_the_key_waits_for_each() {
    let Pair { mut a, line, clock, b: _b, b_id, _world: w } = pair("ONEWORD");
    let rude = register(Watch::new(&w, 0), "ONEWORDRUDE", None, &w.zk);
    a.set_blocked(rude.user_id(), true).unwrap();
    line.no_deliveries();
    for _ in 0..30 {
        clock.pass(&mut a, 2 * HOUR);
        let _ = a.sync(0);
        let _ = a.maintenance();
    }
    let state = a.saved().state;
    let waiting = state.outbox.iter().filter(|item| item.user == b_id).count();
    assert!(waiting <= 1, "{waiting} wait");
}

/// Two in one group who are no friends, B with C's key of before: refused, B asks nobody about C (a signed lookup right
/// after names the two), and goes on under the group's endorsement. Leaving without one: C is not told, not signed.
#[test]
fn a_group_members_refused_key_names_nobody() {
    for older_app in [false, true] {
        let name = if older_app { "PARTOLD" } else { "PARTNEW" };
        let Pair { mut a, b, b_id, _world: w, .. } = pair(name);
        let mut c = befriend(&w, &mut a, &format!("{name}CCC"));
        let c_id = c.user_id().to_owned();
        let line = Watch::new(&w, 0);
        let mut b = Client::restore(line.clone(), &b.saved()).unwrap();
        b.set_zk_params(&w.zk).unwrap();
        let id = a.create_group(name, &[b_id.clone(), c_id.clone()]).unwrap().0;
        for x in [&mut b, &mut c] {
            x.sync(0).unwrap();
            x.accept_group(&id).unwrap();
        }
        rounds(3, &mut [&mut a, &mut b, &mut c]);
        let clock = Moved::default();
        let mut b = with_an_old_key(&b, line.clone(), &clock, &c_id);
        b.set_zk_params(&w.zk).unwrap();
        line.to("");
        lookups(&line);
        b.send_group(&id, text("one")).unwrap();
        let sent = line.to(&c_id);
        assert_eq!((lookups(&line), sent.contains(&true)), (0, false), "{sent:?}");
        rounds(1, &mut [&mut b]);
        assert!(texts(&mut c).contains(&"one".to_owned()));

        // The endorsements gone, the key held wrong again; or an app from before opened the state in between.
        let mut b = with_an_old_key(&b, line.clone(), &clock, &c_id);
        b.set_zk_params(&w.zk).unwrap();
        let mut saved = b.saved();
        saved.state.groups.get_mut(&id).unwrap().endorsements.clear();
        let mut b = Client::restore(line.clone(), &saved).unwrap();
        b.set_zk_params(&w.zk).unwrap();
        clock.on(&mut b);
        if older_app {
            line.no_deliveries();
        }
        line.to("");
        lookups(&line);
        b.leave_group(&id).unwrap();
        if older_app {
            let mut saved = b.saved();
            for item in saved.state.outbox.iter_mut() {
                item.parting = None;
            }
            let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&c_id).unwrap());
            contact.profile_key = None;
            saved.state.contacts.insert(c_id.clone(), contact);
            assert!(saved.state.outbox.iter().any(|item| item.user == c_id), "the notice waits");
            line.hub_itself();
            b = Client::restore(line.clone(), &saved).unwrap();
            b.set_zk_params(&w.zk).unwrap();
            clock.on(&mut b);
        }
        lookups(&line);
        rounds(2, &mut [&mut b]);
        let sent = line.to(&c_id);
        assert_eq!((lookups(&line), sent.contains(&true)), (0, false), "{name}: leaving names nobody: {sent:?}");
        assert!(!b.saved().state.outbox.iter().any(|item| item.user == c_id), "{name}: not told, not waiting");
    }
}

/// Invited and not joined yet, C is not told that B left (nothing stands for it to go sealed). C adds B back, or takes out
/// who is gone, with that list out of date: the hub is asked before it counts as done, and offline it is no success.
#[test]
fn a_change_that_looks_done_is_asked_of_the_hub_first() {
    let Pair { mut a, mut b, b_id, _world: w, .. } = pair("BACKIN");
    let line = Watch::new(&w, 0);
    let mut c = register(line.clone(), "BACKINCCC", None, &w.zk);
    let c_id = c.user_id().to_owned();
    let id = a.create_group("BACKIN", &[b_id.clone(), c_id.clone()]).unwrap().0;
    b.sync(0).unwrap();
    b.accept_group(&id).unwrap();
    rounds(2, &mut [&mut a, &mut b, &mut c]);
    b.leave_group(&id).unwrap();
    rounds(1, &mut [&mut c]);
    let has = |x: &Client| x.groups().iter().find(|g| g.id == id).unwrap().members.contains(&b_id);
    assert!(has(&c), "not told");
    line.answer("/v1/group", Err("offline"));
    assert!(c.add_to_group(&id, std::slice::from_ref(&b_id)).is_err(), "no success that did not happen");
    line.hub_itself();
    c.add_to_group(&id, std::slice::from_ref(&b_id)).unwrap();
    rounds(2, &mut [&mut a, &mut b]);
    assert!(has(&a) && has(&b), "in it again");
}

/// A device just linked writes to someone before it could read whom the account blocked: they do not get the account's
/// key from it, and the key of before the block does not come back from the vault.
#[test]
fn a_device_just_linked_gives_no_key_to_who_is_blocked() {
    let Pair { mut a, mut b, b_id, _world: w, .. } = pair("LINKED");
    let a_id = a.user_id().to_owned();
    a.set_blocked(&b_id, true).unwrap();
    a.maintenance().unwrap();
    let new = a.saved().state.profile_key.unwrap();
    let line = Watch::new(&w, 0);
    line.answer("/v1/storage", Err("offline"));
    let a2 = register(line.clone(), "LINKEDAAA", Some(a.account_secret()), &w.zk);
    // As a link hands it over.
    let mut saved = a2.saved();
    (saved.state.profile_key, saved.state.profile_key_gen) = (Some(new), a.saved().state.profile_key_gen);
    let mut a2 = Client::restore(line.clone(), &saved).unwrap();
    let _ = a2.send(&b_id, text("from the new phone"));
    line.hub_itself();
    rounds(3, &mut [&mut a, &mut a2, &mut b]);
    let contact = b.saved().state.contacts.get(&a_id).unwrap();
    let held = contact.profile_key.into_iter().chain(contact.keys_aside.iter().map(|k| k.key));
    assert!(!held.into_iter().any(|key| key == new), "blocked: not given the key");
}

/// A new key waits for a fellow member who is no friend, and the group is left first: it does not go to them signed, that
/// would name the two.
#[test]
fn a_key_for_who_was_only_a_fellow_member_does_not_go_signed() {
    // A friend too, said yes to on another device: neither.
    for friend in [false, true] {
        let Pair { mut a, b, b_id, _world: w, .. } = pair(&format!("EXFELLOW{}", friend as u8));
        let mut c = befriend(&w, &mut a, "EXFELLOWC");
        let c_id = c.user_id().to_owned();
        let line = Watch::new(&w, 0);
        let mut b = Client::restore(line.clone(), &b.saved()).unwrap();
        b.set_zk_params(&w.zk).unwrap();
        let id = a.create_group("EXFELLOW", &[b_id.clone(), c_id.clone()]).unwrap().0;
        for x in [&mut b, &mut c] {
            x.sync(0).unwrap();
            x.accept_group(&id).unwrap();
        }
        rounds(3, &mut [&mut a, &mut b, &mut c]);
        let mut saved = b.saved();
        let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&c_id).unwrap());
        assert!(!contact.accepted);
        contact.profile_key = None;
        contact.accepted = friend;
        saved.state.contacts.insert(c_id.clone(), contact);
        let mut b = Client::restore(line.clone(), &saved).unwrap();
        b.set_zk_params(&w.zk).unwrap();
        let rude = register(Watch::new(&w, 0), "EXFELLOWRUDE", None, &w.zk);
        line.no_deliveries();
        b.set_blocked(rude.user_id(), true).unwrap();
        assert!(b.saved().state.outbox.iter().any(|item| item.user == c_id), "the key waits");
        b.leave_group(&id).unwrap();
        line.hub_itself();
        line.to("");
        rounds(3, &mut [&mut b]);
        let sent = line.to(&c_id);
        assert!(!sent.contains(&true), "{sent:?}");
        assert!(!b.saved().state.outbox.iter().any(|item| item.user == c_id), "not waiting for ever");
    }
}

/// A photo that ended undelivered can be sent again: it is not taken for one that went.
#[test]
fn a_photo_not_delivered_can_be_sent_again() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("PHOTO");
    let photo = || {
        Demo::Media(oyip::seal::media::Media {
            id: [1; 16],
            key: [2; 32],
            sha256: [3; 32],
            size: 9,
            width: 1,
            height: 2,
        })
    };
    b.set_blocked(a.user_id(), true).unwrap();
    a.send(&b_id, photo()).unwrap();
    a.send(&b_id, photo()).unwrap();
    assert_eq!(kept(&a), 1, "sent twice by mistake: once");
    clock.pass(&mut a, 15 * DAY);
    let ended = a.sync(0).unwrap().into_iter().filter(|e| matches!(e, Event::NotSent { .. })).count();
    assert_eq!((ended, kept(&a)), (0, 0));
    b.set_blocked(a.user_id(), false).unwrap();
    texts(&mut b);
    line.to("");
    a.send(&b_id, photo()).unwrap();
    a.send_as_request(&b_id).unwrap();
    a.sync(0).unwrap();
    assert!(!line.to(&b_id).is_empty() && kept(&a) == 0);
    let came = b.sync(0).unwrap().into_iter().filter(|e| matches!(e, Event::Message { content: Demo::Media(_), .. }));
    assert_eq!(came.count(), 1);
}

/// Who writes identified (an app from before, or a tap) gets the key back each time, not once an hour.
#[test]
fn a_key_lost_twice_within_the_hour_comes_back_twice() {
    let Pair { a, line, clock, mut b, b_id, _world: w } = pair("BACK");
    let b_clock = Moved::default();
    b_clock.on(&mut b);
    let mut a = a;
    for said in ["one", "two"] {
        a = with_an_old_key(&a, line.clone(), &clock, &b_id);
        a.set_zk_params(&w.zk).unwrap();
        a.send(&b_id, text(said)).unwrap();
        a.send_as_request(&b_id).unwrap();
        assert_eq!(texts(&mut b), [said]);
        a.sync(0).unwrap();
        assert_eq!(key_of(&a, &b_id), b.saved().state.profile_key, "{said}");
        b_clock.pass(&mut b, 2 * MINUTE);
    }
}

/// Renewed with whatever asks the hub anyway once 3 hours old: the app's start and fetches, and a push's wake (a
/// guest), whose answer it never holds up. Not before, and not twice.
#[test]
fn a_certificate_is_renewed_early_beside_other_requests() {
    let Pair { mut a, line, clock, mut b, b_id, _world } = pair("RENEWED");
    clock.pass(&mut a, 2 * HOUR);
    a.maintenance().unwrap();
    let round = |a: &mut Client| {
        let (wait, deliveries) = a.sync_begin_shared(0).unwrap();
        if let Some(deliveries) = deliveries {
            let answers = deliveries.send();
            a.send_end(&deliveries, answers);
        }
        let answer = wait.send();
        a.sync_end(&wait, answer).unwrap()
    };
    round(&mut a);
    assert_eq!(line.certificates(), 0, "2 hours old: kept");
    clock.pass(&mut a, 2 * HOUR);
    for _ in 0..3 {
        round(&mut a);
    }
    assert_eq!(line.certificates(), 1, "4 hours old: with the first fetch of the apps, once");
    clock.pass(&mut a, 4 * HOUR);
    a.maintenance().unwrap();
    assert_eq!(line.certificates(), 1, "at the app's start");

    // A push wakes the notification service: another process on the same state.
    clock.pass(&mut a, 4 * HOUR);
    let before = a.sender_certificate_for_tests();
    b.send(a.user_id(), text("push")).unwrap();
    let mut guest = Client::restore_guest(line.clone(), &a.saved()).unwrap();
    clock.on(&mut guest);
    assert_eq!(guest.sync(0).unwrap().len(), 1);
    assert_eq!(line.certificates(), 1);
    assert_ne!(guest.sender_certificate_for_tests(), before);
    a.reload(&guest.saved()).unwrap();
    assert_ne!(a.sender_certificate_for_tests(), before, "saved for the app");

    // One that does not come holds no push up.
    clock.pass(&mut guest, 4 * HOUR);
    b.send(a.user_id(), text("push again")).unwrap();
    *line.instead.lock().unwrap() = None;
    let slow = Arc::new(Slow(line.clone()));
    let mut guest = Client::restore_guest(slow, &guest.saved()).unwrap();
    clock.on(&mut guest);
    let began = Instant::now();
    assert_eq!(guest.sync(0).unwrap().len(), 1);
    assert!(began.elapsed() < Duration::from_secs(3), "{:?}", began.elapsed());
    a.send(&b_id, text("after")).unwrap();
    assert!(texts(&mut b).contains(&"after".to_owned()));
}

/// A line whose certificate takes 5 seconds.
struct Slow(Arc<Watch>);

impl Transport for Slow {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == api::CERTIFICATE {
            std::thread::sleep(Duration::from_secs(5));
        }
        self.0.request(method, path, headers, body)
    }
}

/// How long a Yo takes at 80 ms a request, with a certificate in date and without: the median of 20 each.
/// Measured with Oy 0.9.2: 82 ms and 163 ms, one more round trip.
#[test]
#[ignore = "measures"]
fn what_a_certificate_out_of_date_costs() {
    let w = world();
    let line = Watch::new(&w, 80);
    let mut a = register(line.clone(), "COSTFROM", None, &w.zk);
    let b = befriend(&w, &mut a, "COSTTO");
    texts(&mut a);
    let shared = Shared(Mutex::new(a));
    for (with, what) in [(true, "in date"), (false, "out of date")] {
        let mut took: Vec<u128> = (0..20)
            .map(|_| {
                if !with {
                    shared.step(|a| a.set_sender_certificate_for_tests(None)).unwrap();
                }
                let began = Instant::now();
                shared::send(&shared, &Target::User(b.user_id().to_owned()), text("timed")).unwrap();
                let took = began.elapsed().as_micros();
                assert_eq!(shared.step(|a| a.waiting()).unwrap(), 0);
                took
            })
            .collect();
        took.sort_unstable();
        println!("YO certificate {what}: median {} us, {}..{} us", took[10], took[0], took[19]);
    }
    println!("asked {} times", line.certificates());
}

/// How a contact stands with a client: verified, matching the code, held.
fn checked(c: &Client, user: &str) -> (bool, bool, bool) {
    let contact = c.contact_info(user).expect("a contact");
    (contact.verified, contact.code, contact.unconfirmed)
}

fn warned(c: &mut Client) -> usize {
    let events = c.sync(0).unwrap();
    c.acknowledge_only(|_| true);
    events.iter().filter(|e| matches!(e, Event::IdentityChanged { .. })).count()
}

/// A friend by their code (spec 2.3): the mark fits the key the hub names, or the code is not theirs. It says less than
/// a verification, never replaces one, and makes no contact.
#[test]
fn a_scanned_code_says_whether_the_hub_names_the_same_key() {
    let Pair { mut a, mut b, b_id, _world: w, .. } = pair("CODE");
    let found = a.whois_begin(&b_id).unwrap().ask().unwrap();
    assert!(found.code_matches(&b.code_mark()));
    assert!(!found.code_matches(&a.code_mark()) && !found.code_matches("") && !found.code_matches("other"));
    a.match_code(&b_id, &found.account_key).unwrap();
    assert_eq!(checked(&a, &b_id), (false, true, false));
    a.set_verified(&b_id, true).unwrap();
    a.match_code(&b_id, &found.account_key).unwrap();
    assert_eq!(checked(&a, &b_id), (true, false, false), "not lowered");
    a.set_verified(&b_id, false).unwrap();
    assert_eq!(checked(&a, &b_id), (false, false, false), "cleared: neither");
    let stranger = register(Watch::new(&w, 0), "CODESTRANGER", None, &w.zk);
    assert!(a.match_code(stranger.user_id(), &[1; 32]).is_err(), "no contact by a code alone");
    a.send(&b_id, text("goes")).unwrap();
    assert_eq!(texts(&mut b), ["goes"]);
}

/// What was checked on one device holds on the others, one there already and one new, and so does clearing it.
#[test]
fn a_checked_key_reaches_the_other_devices() {
    let Pair { mut a, mut b, b_id, _world: w, .. } = pair("BOUND");
    let mut a2 = register(Watch::new(&w, 0), "BOUNDAAA", Some(a.account_secret()), &w.zk);
    rounds(2, &mut [&mut a, &mut a2, &mut b]);
    let key = a.whois_begin(&b_id).unwrap().ask().unwrap().account_key;
    a.match_code(&b_id, &key).unwrap();
    rounds(2, &mut [&mut a, &mut a2]);
    assert_eq!(checked(&a2, &b_id), (false, true, false));
    a2.set_verified(&b_id, true).unwrap();
    rounds(2, &mut [&mut a2, &mut a]);
    assert_eq!(checked(&a, &b_id), (true, false, false));
    let mut a3 = register(Watch::new(&w, 0), "BOUNDAAA", Some(a.account_secret()), &w.zk);
    rounds(1, &mut [&mut a3]);
    assert_eq!(checked(&a3, &b_id), (true, false, false), "a new device, before it asked the hub for them");
    a3.send(&b_id, text("from the new one")).unwrap();
    assert_eq!(texts(&mut b), ["from the new one"]);
    a.set_verified(&b_id, false).unwrap();
    rounds(2, &mut [&mut a, &mut a2]);
    // The newest is not told yet by one that asked for its devices a moment ago: it reads the storage by itself.
    a3.read_storage_for_tests().unwrap();
    for c in [&a2, &a3] {
        assert_eq!(checked(c, &b_id), (false, false, false));
    }
}

/// The hub names one device another key than the one checked elsewhere: held and told there, once, on a device that
/// has a key pinned as on one new to the contact. Confirmed on one, the others go on for that key.
#[test]
fn another_key_than_the_one_checked_elsewhere_is_held() {
    for by_code in [false, true] {
        let name = if by_code { "OTHERCODE" } else { "OTHERKEY" };
        let Pair { a, line, mut b, b_id, _world: w, .. } = pair(name);
        let full = format!("{name}AAA");
        let mut a2 = register(Watch::new(&w, 0), &full, Some(a.account_secret()), &w.zk);
        // The first device was told another key, and the person checked that one.
        let mut saved = a.saved();
        saved.state.contacts.get_mut(&b_id).unwrap().account_key = [9; 32];
        let mut a = Client::restore(line.clone(), &saved).unwrap();
        a2.send(&b_id, text("before")).unwrap();
        rounds(2, &mut [&mut a2, &mut b]);
        if by_code {
            a.match_code(&b_id, &[9; 32]).unwrap();
        } else {
            a.set_verified(&b_id, true).unwrap();
        }
        a.read_storage_for_tests().unwrap();
        a.maintenance().unwrap();
        a2.read_storage_for_tests().unwrap();
        assert_eq!((checked(&a2, &b_id), warned(&mut a2)), ((false, false, true), 1), "{name}: held and told");
        a2.read_storage_for_tests().unwrap();
        assert_eq!(warned(&mut a2), 0, "{name}: told once");
        texts(&mut b);
        let _ = a2.send(&b_id, text("held"));
        assert!(texts(&mut b).is_empty(), "{name}: nothing goes");
        // One new to them: the checked key first, so the hub is a change.
        let mut a3 = register(Watch::new(&w, 0), &full, Some(a2.account_secret()), &w.zk);
        rounds(1, &mut [&mut a3]);
        let _ = a3.send(&b_id, text("held too"));
        assert!(texts(&mut b).is_empty(), "{name}: nor from a new device");
        assert_eq!(checked(&a3, &b_id), (false, false, true));
        a2.confirm_identity(&b_id).unwrap();
        rounds(2, &mut [&mut a2]);
        a3.read_storage_for_tests().unwrap();
        assert_eq!((checked(&a2, &b_id), checked(&a3, &b_id)), ((false, false, false), (false, false, false)));
        a3.send(&b_id, text("on")).unwrap();
        rounds(2, &mut [&mut a3]);
        let got = texts(&mut b);
        assert!(got.contains(&"on".to_owned()), "{name}: {got:?} {:?} {:?}", a3.outbox_view(), b.drop_reasons());
    }
}

/// Contacts verified by a build of before go into the storage once.
#[test]
fn a_contact_verified_before_reaches_the_other_devices() {
    let Pair { a, line, b_id, _world: w, .. } = pair("EARLIER");
    let mut saved = a.saved();
    saved.state.contacts.get_mut(&b_id).unwrap().verified = true;
    saved.state.bindings_stored = false;
    saved.state.storage_fetched = false;
    let mut a = Client::restore(line, &saved).unwrap();
    rounds(2, &mut [&mut a]);
    let mut a2 = register(Watch::new(&w, 0), "EARLIERAAA", Some(a.account_secret()), &w.zk);
    rounds(1, &mut [&mut a2]);
    assert_eq!(checked(&a2, &b_id), (true, false, false));
}

/// A friend signs in on new phones one after the other: the Yo of each comes with the push it came with, none waits for a
/// minute to pass. A fourth within the minute is kept, says when to try again, and comes by itself then.
#[test]
fn a_yo_from_a_friends_newest_phone_waits_for_no_minute() {
    let Pair { a, mut b, _world: w, .. } = pair("NEWPHONES");
    let clock = Moved::default();
    clock.on(&mut b);
    let mut phones = vec![];
    for n in 1..=4 {
        let mut phone = register(Watch::new(&w, 0), "NEWPHONESAAA", Some(a.account_secret()), &w.zk);
        rounds(1, &mut [&mut phone]);
        phone.send(b.user_id(), text(&format!("from phone {n}"))).unwrap();
        phones.push(phone);
        let got = texts(&mut b);
        if n < 4 {
            assert_eq!(got, [format!("from phone {n}")], "{:?}", b.drop_reasons());
            assert_eq!(b.deferred_due(), None);
        } else {
            assert!(got.is_empty() && b.deferred() == 1, "{got:?}");
        }
    }
    let due = b.deferred_due().expect("a time for it");
    assert!((1000..=60_000).contains(&due), "{due}");
    clock.pass(&mut b, due as i64);
    assert_eq!(texts(&mut b), ["from phone 4"], "{:?}", b.drop_reasons());
    assert_eq!((b.deferred(), b.deferred_due(), b.dropped()), (0, None, 0));
}

/// `texts` of a client whose hub may refuse something meanwhile: then it reads on, as a listener does.
fn texts_so_far(c: &mut Client) -> Vec<String> {
    let mut texts = Vec::new();
    for _ in 0..3 {
        for event in c.sync(0).unwrap_or_default() {
            if let Event::Message { content: Demo::Text(t), .. } = event {
                texts.push(t);
            }
        }
    }
    texts
}

/// The hub cannot say for 25 s whose device a Yo here is from, and the account, which has no vault, removes that device 40 s
/// after it came: by then the hub was asked again and the Yo is shown. Only the question that was answered counts for the day.
#[test]
fn a_yo_the_hub_could_not_say_whose_it_is_does_not_wait_out_the_minute() {
    for refused in [Ok((503, "")), Err("no connection")] {
        let name = if refused.is_ok() { "NOANSWER" } else { "NOLINE" };
        let Pair { mut a, b, _world: w, .. } = pair(name);
        let line = Watch::new(&w, 0);
        let mut b = Client::restore(line.clone(), &b.saved()).unwrap();
        let clock = Moved::default();
        clock.on(&mut b);
        let mut phone = register(Watch::new(&w, 0), &format!("{name}AAA"), Some(a.account_secret()), &w.zk);
        rounds(1, &mut [&mut phone, &mut a]);
        phone.send(b.user_id(), text("from the new phone")).unwrap();
        line.answer(api::LOOKUP, refused);
        line.asked.lock().unwrap().clear();
        let (mut at, mut got) = (0, vec![]);
        while at < 40_000 {
            if at >= 25_000 {
                line.hub_itself();
            }
            got.extend(texts_so_far(&mut b));
            let due = b.deferred_due().unwrap_or(5000).min(5000);
            clock.pass(&mut b, due as i64);
            at += due;
        }
        let asked = line.asked.lock().unwrap().iter().filter(|p| *p == api::LOOKUP).count();
        a.remove_device(phone.device_number()).unwrap();
        for _ in 0..3 {
            clock.pass(&mut b, 60_000);
            got.extend(texts_so_far(&mut b));
        }
        assert_eq!(got, ["from the new phone"], "{:?}", b.drop_reasons());
        assert!((4..=7).contains(&asked), "{asked}");
        assert_eq!(b.saved().state.recovery_lookups.1, 1);
        assert_eq!((b.deferred(), b.deferred_due(), b.dropped()), (0, None, 0));
        assert!(b.saved().state.roster_asked.keys().all(|asked| !asked.contains("unanswered")));
    }
}

/// A Yo that does not open (the reader's state went back) from a phone the reader has to ask after: the hub cannot say for
/// 25 s whose it is. It waits meanwhile, also where another friend's new phone was asked after just before, and holds up
/// nobody else; once the hub answers, the phone is told and sends it again.
#[test]
fn a_yo_that_does_not_open_waits_until_the_hub_can_say_whose_it_is() {
    for (n, (refused, other)) in
        [(Ok((503, "")), false), (Err("no connection"), false), (Ok((503, "")), true)].into_iter().enumerate()
    {
        let name = format!("UNOPEN{n}");
        let Pair { mut a, mut b, _world: w, .. } = pair(&name);
        let mut c = befriend(&w, &mut b, &format!("{name}CCC"));
        let mut d = befriend(&w, &mut b, &format!("{name}DDD"));
        let early = b.saved();
        let mut phone = register(Watch::new(&w, 0), &format!("{name}AAA"), Some(a.account_secret()), &w.zk);
        rounds(1, &mut [&mut phone, &mut a]);
        phone.send(b.user_id(), text("first")).unwrap();
        assert_eq!(texts(&mut b), ["first"]);
        b.send(a.user_id(), text("answer")).unwrap();
        assert_eq!(texts(&mut phone), ["answer"]);
        texts(&mut b);

        let line = Watch::new(&w, 0);
        let mut b = Client::restore(line.clone(), &early).unwrap();
        let clock = Moved::default();
        clock.on(&mut b);
        let mut second = register(Watch::new(&w, 0), &format!("{name}CCC"), Some(c.account_secret()), &w.zk);
        rounds(1, &mut [&mut second, &mut c]);
        if other {
            second.send(b.user_id(), text("of another new phone")).unwrap();
        }
        phone.send(b.user_id(), text("does not open")).unwrap();
        d.send(b.user_id(), text("of a phone known")).unwrap();
        line.answer(api::LOOKUP, refused);
        let (mut at, mut got) = (0, vec![]);
        while at < 60_000 {
            if at >= 25_000 {
                line.hub_itself();
            }
            got.extend(texts_so_far(&mut b));
            if (3000..25_000).contains(&at) {
                assert_eq!(got, ["of a phone known"], "{n}, at {at} ms: {:?}", b.drop_reasons());
            }
            texts(&mut phone);
            let due = b.deferred_due().unwrap_or(5000).min(5000);
            clock.pass(&mut b, due as i64);
            at += due;
        }
        got.sort();
        let wanted = ["does not open", "of a phone known", "of another new phone"];
        assert_eq!(got, wanted[..2 + usize::from(other)], "{:?}", b.drop_reasons());
        assert_eq!((b.deferred(), b.deferred_due()), (0, None));
    }
}

/// A hub that gives nobody an answer for a minute, and many who read, each with Yos of three friends' new phones waiting:
/// each asks after one friend once at a time and ever less often, also started again in between, and not all at the same
/// moment. Then all of them come.
#[test]
fn a_hub_without_answers_is_not_run_over() {
    const READERS: usize = 24;
    let w = world();
    let mut friends: Vec<Client> =
        (0..3).map(|n| register(Watch::new(&w, 0), &format!("CROWDFRIEND{n}"), None, &w.zk)).collect();
    let mut readers = vec![];
    for n in 0..READERS {
        let line = Watch::new(&w, 0);
        let mut reader = register(line.clone(), &format!("CROWDREADER{n}"), None, &w.zk);
        for friend in &mut friends {
            reader.send(friend.user_id(), text("hello")).unwrap();
            texts(friend);
            friend.send(reader.user_id(), text("hello back")).unwrap();
            texts(&mut reader);
            texts(friend);
        }
        readers.push((line, reader));
    }
    let mut phones: Vec<Client> = vec![];
    for (n, friend) in friends.iter_mut().enumerate() {
        rounds(1, &mut [friend]);
        let mut phone = register(Watch::new(&w, 0), &format!("CROWDFRIEND{n}"), Some(friend.account_secret()), &w.zk);
        rounds(2, &mut [&mut phone]);
        for (_, reader) in &readers {
            phone.send(reader.user_id(), text(&format!("new {n}"))).unwrap();
        }
        phones.push(phone);
    }
    // How many asked in each second of the outage.
    let mut seconds = vec![0; 60];
    for (line, reader) in &mut readers {
        line.answer(api::LOOKUP, Ok((503, "")));
        let clock = Moved::default();
        clock.on(reader);
        let mut mine = 0;
        for (at, second) in seconds.iter_mut().enumerate() {
            line.asked.lock().unwrap().clear();
            assert_eq!(texts_so_far(reader), Vec::<String>::new());
            let asked = line.asked.lock().unwrap().iter().filter(|p| *p == api::LOOKUP).count();
            assert!(asked <= friends.len(), "{asked} in one second");
            (*second, mine) = (*second + asked, mine + asked);
            if at % 7 == 3 {
                *reader = Client::restore(line.clone(), &reader.saved()).unwrap();
                clock.on(reader);
            }
            clock.pass(reader, 1000);
        }
        // Of each friend's: at once, then after 2, 5, 10 and 20 s.
        assert!((3 * 4..=3 * 6).contains(&mine), "{mine} in a minute");
        assert_eq!((reader.saved().state.recovery_lookups.1, reader.dropped()), (0, 0), "{:?}", reader.drop_reasons());
        line.hub_itself();
        let mut got = vec![];
        for _ in 0..61 {
            got.extend(texts_so_far(reader));
            clock.pass(reader, 1000);
        }
        got.sort();
        assert_eq!(got, ["new 0", "new 1", "new 2"], "{:?}", reader.drop_reasons());
    }
    println!("lookups in each second of the outage, {READERS} readers with 3 new phones each: {seconds:?}");
}
