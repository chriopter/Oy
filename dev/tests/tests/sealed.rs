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
use std::sync::atomic::{AtomicI64, Ordering};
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
        let mesh = Mesh::start(std::path::Path::new(&bin), 1, "", "", false);
        return World { url: mesh.urls()[0].clone(), zk: mesh.zk.clone(), _mesh: Some(mesh) };
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let app = AppConfig::for_tests(mesh_harness::APP);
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
        })
    }

    fn answer(&self, path: &'static str, answer: Result<(u16, &'static str), &'static str>) {
        *self.instead.lock().unwrap() = Some(Box::new(move |asked| {
            asked.starts_with(path).then(|| match answer {
                Ok((status, body)) => Ok(Response { status, body: body.as_bytes().to_vec() }),
                Err(why) => Err(why.into()),
            })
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
        self.inner.request(method, path, headers, body)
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
        assert_eq!((line.certificates(), a.waiting(), line.to(&b_id)), (1, 0, vec![false]), "{answer:?}");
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
    assert_eq!((line.to(&b_id), lookups(&line)), (vec![false], 0), "refused once, then neither signed nor looked up");
    b.set_blocked(a.user_id(), false).unwrap();
    b.sync(0).unwrap();
    a.sync(0).unwrap();
    a.sync(0).unwrap();
    let sent = line.to(&b_id);
    assert!(a.waiting() == 0 && !sent.is_empty() && !sent.contains(&true), "{sent:?} {:?}", a.outbox_view());
    assert_eq!(texts(&mut b), ["one"]);
}

/// A friend's new key that never comes: over a restart it waits a day, without a network longer; then it ends. Only the person's tap sends it as a request, that one alone; the friend answers with the key.
#[test]
fn a_friends_key_that_never_comes_ends_and_only_a_tap_signs() {
    let Pair { a, line, clock, mut b, b_id, _world } = pair("NEVER");
    let mut a = with_an_old_key(&a, line.clone(), &clock, &b_id);
    a.send(&b_id, text("one")).unwrap();
    let mut a = Client::restore(line.clone(), &a.saved()).unwrap();
    clock.on(&mut a);
    line.answer("/", Err("offline"));
    clock.pass(&mut a, 30 * HOUR);
    let _ = a.sync(0);
    assert_eq!(kept(&a), 1, "the inbox was not read: the key may be there");
    line.hub_itself();
    a.sync(0).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![false]), "never signed by itself");

    a.send(&b_id, text("again")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (1, vec![]), "it waits as well");
    a.send_as_request(&b_id).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (0, vec![true]), "tapped: a request");
    a.send(&b_id, text("later")).unwrap();
    assert_eq!((kept(&a), line.to(&b_id)), (1, vec![]), "what is written after the tap waits again");
    assert_eq!(texts(&mut b), ["again"]);
    a.sync(0).unwrap();
    a.sync(0).unwrap();
    let sent = line.to(&b_id);
    assert!(a.waiting() == 0 && !sent.is_empty() && !sent.contains(&true), "the friend sent the key back: {sent:?}");
    assert_eq!(texts(&mut b), ["later"]);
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
    assert_eq!((line.to(&b_id), b_line.to(&a_id)), (vec![false], vec![false]));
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
