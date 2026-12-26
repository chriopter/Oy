//! A client behind a lock (`oy_client::shared`), as the apps have it: what a sync asks of the hub is asked without the
//! lock, and it ends as the same sync of a client nobody shares, whatever fails and whoever writes in between.

mod mesh_harness;
mod one_node;

use mesh_harness::{register, Client, Inside};
use oy_client::demo::Demo;
use oy_client::shared::{self, Locked};
use oy_client::{Error, Event, Memory, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::net::api;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::ThreadId;

struct World {
    url: String,
    zk: Vec<u8>,
    _node: Option<one_node::OneNode>,
}

fn world() -> World {
    world_with(false)
}

fn world_with(vault: bool) -> World {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let app =
                AppConfig { add_devices: true, vault, vault_enforce: vault, ..AppConfig::for_tests(mesh_harness::APP) };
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
    World { url, zk: zkgroup::serialize(&secret.get_public_params()), _node: None }
}

/// `world` whose hub is the node of a mesh: it takes messages to several accounts.
fn world_in_mesh() -> World {
    let app = AppConfig { add_devices: true, ..AppConfig::for_tests(mesh_harness::APP) };
    let node = one_node::serve(app);
    World { url: node.url.clone(), zk: node.zk.clone(), _node: Some(node) }
}

/// Runs once the hub answered, without the lock: what others do meanwhile.
type Meanwhile = Box<dyn FnMut(&str, &str) + Send>;

type Hook = Box<dyn FnMut(&str, &str) -> Option<Result<Response, String>> + Send>;

/// What a client asked: under its lock or not, and what. `hook` answers instead of the hub.
struct Wire {
    inner: Arc<Inside>,
    holder: Mutex<Option<ThreadId>>,
    asked: Mutex<Vec<(bool, String)>>,
    hook: Mutex<Option<Hook>>,
    meanwhile: Mutex<Option<Meanwhile>>,
    /// Asked by another thread while the lock is held: neither the turn's time nor its end hold for that.
    strays: Mutex<Vec<String>>,
    /// The inbox's answers.
    inbox: Mutex<Vec<Vec<u8>>>,
    /// The hub takes the next request that begins so ("PUT /v1/vault"), and its answer is lost.
    lost: Mutex<Option<&'static str>>,
}

impl Wire {
    fn new(w: &World) -> Arc<Wire> {
        let inner = Inside::new(&w.url, 0);
        Arc::new(Wire {
            inner,
            holder: Default::default(),
            asked: Default::default(),
            hook: Default::default(),
            meanwhile: Default::default(),
            strays: Default::default(),
            inbox: Default::default(),
            lost: Default::default(),
        })
    }

    fn hook(&self, hook: impl FnMut(&str, &str) -> Option<Result<Response, String>> + Send + 'static) {
        *self.hook.lock().unwrap() = Some(Box::new(hook));
    }

    fn meanwhile(&self, does: impl FnMut(&str, &str) + Send + 'static) {
        *self.meanwhile.lock().unwrap() = Some(Box::new(does));
    }

    fn itself(&self) {
        *self.meanwhile.lock().unwrap() = None;
        *self.hook.lock().unwrap() = None;
    }

    fn take(&self) -> Vec<(bool, String)> {
        std::mem::take(&mut *self.asked.lock().unwrap())
    }
}

/// Whether a request changes something at the hub under the state's lock, as only these may.
fn writes(request: &str) -> bool {
    let closes = request.starts_with("POST /v1/blobs/") && !request.ends_with("=0") && !request.ends_with("/0");
    request.starts_with("PUT ") || request.starts_with("DELETE ") || closes
}

impl Transport for Wire {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let holder = *self.holder.lock().unwrap();
        let locked = holder == Some(std::thread::current().id());
        if holder.is_some() && !locked {
            self.strays.lock().unwrap().push(format!("{method} {path}"));
        }
        self.asked.lock().unwrap().push((locked, format!("{method} {path}")));
        let instead = self.hook.lock().unwrap().as_mut().and_then(|hook| hook(method, path));
        let answer = match instead {
            Some(answer) => answer,
            None => {
                let answer = self.inner.request(method, path, headers, body);
                if let (true, Ok(answer)) = (method == "GET" && path.starts_with("/v1/inbox"), &answer) {
                    self.inbox.lock().unwrap().push(answer.body.clone());
                }
                let asked = format!("{method} {path}");
                match self.lost.lock().unwrap().take_if(|lost| asked.starts_with(*lost)) {
                    Some(_) => Err("its answer lost".into()),
                    None => answer,
                }
            }
        };
        if !locked {
            // Out of its place while it runs: it may ask itself.
            let does = self.meanwhile.lock().unwrap().take();
            if let Some(mut does) = does {
                does(method, path);
                self.meanwhile.lock().unwrap().get_or_insert(does);
            }
        }
        answer
    }

    fn authenticated(&self) -> bool {
        true
    }
}

/// The client behind its lock, saved to `store`.
struct Held {
    client: Mutex<Client>,
    wire: Arc<Wire>,
    store: Arc<Memory<Demo>>,
    /// Whether it may ask while it holds the lock.
    front: AtomicBool,
    /// How many of the next steps get no turn.
    refused: AtomicUsize,
    /// How many steps go before those.
    until_refused: AtomicUsize,
}

impl Drop for Held {
    /// However a test's steps ended, none is under way any more.
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let left = self.client.get_mut().unwrap_or_else(PoisonError::into_inner).under_way();
            assert!(left.is_empty(), "left behind: {left:?}");
        }
    }
}

impl Held {
    fn new(mut client: Client, wire: &Arc<Wire>) -> Held {
        let store = Arc::new(Memory::default());
        client.persist_to(store.clone(), [42; 32]).unwrap();
        wire.take();
        Held {
            client: Mutex::new(client),
            wire: wire.clone(),
            store,
            front: AtomicBool::new(true),
            refused: AtomicUsize::new(0),
            until_refused: AtomicUsize::new(0),
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Client) -> T) -> T {
        self.step(f).unwrap()
    }

    /// The rule: under the lock nothing is asked that only asks, and no hold makes more than one request.
    fn check(&self, what: &str) {
        let wrong: Vec<String> =
            self.wire.take().into_iter().filter(|(l, r)| *l && !writes(r)).map(|(_, r)| r).collect();
        assert!(wrong.is_empty(), "{what}: asked under the lock: {wrong:?}");
    }

    /// What is in memory is what a restart finds.
    fn saved(&self, what: &str) {
        let (now, saved) = (self.with(|c| c.saved()), self.store.last().unwrap());
        let json = |s: &oy_client::Saved<Demo>| serde_json::to_value(&s.state).unwrap();
        let (now, saved) = (json(&now), json(&saved));
        let once = ["sent_once", "own_chains", "chains_given", "waiting"];
        for part in ["outbox", "contacts", "groups", "events", "handed", "identities"].into_iter().chain(once) {
            assert_eq!(saved[part], now[part], "{what}: {part} only in memory");
        }
    }
}

impl Locked for Held {
    type Error = Error;
    type Content = Demo;
    fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, Error> {
        if self.refused.load(SeqCst) > 0 && self.until_refused.try_update(SeqCst, SeqCst, |n| n.checked_sub(1)).is_err()
        {
            self.refused.fetch_sub(1, SeqCst);
            return Err(Error::Save("no turn".into()));
        }
        let mut client = self.client.lock().unwrap_or_else(PoisonError::into_inner);
        *self.wire.holder.lock().unwrap() = Some(std::thread::current().id());
        let made = step(&mut client);
        *self.wire.holder.lock().unwrap() = None;
        let strays = std::mem::take(&mut *self.wire.strays.lock().unwrap());
        assert!(strays.is_empty(), "asked under the lock by a thread that has no turn: {strays:?}");
        Ok(made)
    }

    fn front(&self) -> bool {
        self.front.load(SeqCst)
    }

    fn in_memory(&self, change: impl FnOnce(&mut Client)) {
        change(&mut self.client.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn forget(&self, deliveries: &oy_client::Deliveries) {
        self.client.lock().unwrap_or_else(PoisonError::into_inner).forget_deliveries(deliveries);
    }
}

/// One look at the inbox as the apps make it.
fn sync(held: &Held) -> (Vec<Event<Demo>>, Result<(), Error>) {
    let (wait, deliveries) = match shared::sync_begin(held, 0) {
        Ok(begun) => begun,
        Err(error) => return (Vec::new(), Err(error)),
    };
    let mut events = deliveries.map_or(Vec::new(), |d| shared::deliver(held, d).unwrap_or_default());
    match shared::sync_end(held, &wait, wait.send(), false, false) {
        Ok(came) => {
            events.extend(came);
            (events, Ok(()))
        }
        Err(error) => (events, Err(error)),
    }
}

fn text(t: impl ToString) -> Demo {
    Demo::Text(t.to_string())
}

fn texts(events: &[Event<Demo>]) -> Vec<String> {
    let text = |event: &Event<Demo>| match event {
        Event::Message { content: Demo::Text(t), .. } | Event::GroupMessage { content: Demo::Text(t), .. } => {
            Some(t.clone())
        }
        _ => None,
    };
    events.iter().filter_map(text).collect()
}

/// Reads until nothing more comes.
fn drain(c: &mut Client) -> Vec<String> {
    let mut all = Vec::new();
    for _ in 0..4 {
        all.extend(texts(&c.maintenance().unwrap()));
        c.acknowledge_only(|_| true);
    }
    all
}

/// The client of `saved`, as after a restart.
fn again(w: &World, wire: &Arc<Wire>, saved: &oy_client::Saved<Demo>) -> Client {
    let mut client = Client::restore(wire.clone(), saved).unwrap();
    client.set_zk_params(&w.zk).unwrap();
    client
}

/// A and B, friends of each other; all of it settled.
fn friends(w: &World, name: &str) -> (Held, Client) {
    let wire = Wire::new(w);
    let mut a = register(wire.clone(), &format!("{name}AAA"), None, &w.zk);
    let mut b = register(Inside::new(&w.url, 0), &format!("{name}BBB"), None, &w.zk);
    befriend(&mut a, &mut b);
    (Held::new(a, &wire), b)
}

fn befriend(a: &mut Client, b: &mut Client) {
    a.send(b.user_id(), text("hello")).unwrap();
    assert_eq!(drain(b), ["hello"]);
    b.send(a.user_id(), text("hello back")).unwrap();
    assert_eq!(drain(a), ["hello back"]);
    drain(b);
    drain(a);
}

/// An inbox of several pages: each page asked for once, in order, none of it twice, and the hub told between them.
#[test]
fn a_full_inbox_is_asked_for_a_page_at_a_time() {
    const WAITING: usize = 430;
    let w = world();
    let (a, mut b) = friends(&w, "PAGES");
    let to = a.with(|c| c.user_id().to_owned());
    (0..WAITING).for_each(|i| drop(b.send(&to, text(i)).unwrap()));
    a.wire.take();
    a.wire.inbox.lock().unwrap().clear();
    let mut all = Vec::new();
    for _ in 0..4 {
        let (events, ended) = sync(&a);
        ended.unwrap();
        all.extend(texts(&events));
        if all.len() == WAITING {
            break;
        }
    }
    assert_eq!(all, (0..WAITING).map(|i| i.to_string()).collect::<Vec<_>>());
    let mut answers = std::mem::take(&mut *a.wire.inbox.lock().unwrap());
    answers.retain(|answer| answer.len() > 1000);
    let pages = answers.len();
    answers.sort();
    answers.dedup();
    assert_eq!(answers.len(), pages, "a page asked for twice");
    a.check("a full inbox");
}

/// The phone's clock is off beyond repair: every signed request comes back so. Asked twice (signed anew once), then
/// told; no write goes again and again.
#[test]
fn a_clock_off_for_good_is_told_at_once() {
    let w = world();
    let (a, _) = friends(&w, "CLOCK");
    let clock = || Some(Ok(Response { status: 401, body: oyip::net::request::clock_body(1_000_000) }));
    a.wire.hook(move |_, path| if path.starts_with("/v1/inbox") { clock() } else { None });
    let (_, ended) = sync(&a);
    let asked = a.wire.take();
    assert_eq!(ended, Err(Error::Clock), "{asked:?}");
    assert!(asked.len() <= 4, "{} requests: {asked:?}", asked.len());
}

/// A delivery the hub does not take time after time ends some time, and goes with a later step: whom it is for does not
/// count as one it is on its way to for good.
#[test]
fn a_delivery_refused_time_after_time_goes_later() {
    let w = world();
    let (a, _b) = friends(&w, "OVER");
    let mut d = register(Inside::new(&w.url, 0), "OVERDDD", None, &w.zk);
    let to = api::deliver_path(&user_bytes_of(d.user_id()));
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    // Signed, for D does not know A: told another time each time, it is signed anew.
    let mut posts = 0;
    a.wire.hook(move |_, path| {
        (path == to).then(|| {
            posts += 1;
            assert!(posts < 60, "posted without end");
            let told = now + posts % 2 * 3_600_000;
            Ok(Response { status: 401, body: oyip::net::request::clock_body(told) })
        })
    });
    let user = d.user_id().to_owned();
    _ = shared::send(&a, &shared::Target::User(user), text("to D"));
    let asked = a.wire.take().len();
    a.wire.itself();
    a.with(|c| assert!(c.waiting() > 0, "{asked} requests"));
    _ = sync(&a);
    _ = shared::after_sync(&a);
    let left: Vec<_> = a.with(|c| c.outbox_view().into_iter().map(|e| e.reason).collect());
    assert!(left.is_empty(), "after {asked} requests: {left:?}");
    let events = d.sync(0).unwrap();
    assert!(format!("{events:?}").contains("to D"), "{events:?}");
}

fn user_bytes_of(user: &str) -> [u8; 16] {
    let bytes: Vec<u8> = (0..16).map(|i| u8::from_str_radix(&user[2 * i..2 * i + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

/// Deliveries that are let go, however: whom they were for counts as nobody's any more, and theirs goes with a later step.
#[test]
fn deliveries_let_go_leave_nobody_on_their_way() {
    let w = world();
    let (a, mut b) = friends(&w, "GONE");
    let friend = b.user_id().to_owned();
    let gone = a.with(|c| c.send_begin(&friend, text("to B"))).unwrap();
    assert!(!gone.is_empty());
    drop(gone);
    assert_eq!(a.with(|c| c.under_way()), Vec::<String>::new());
    _ = sync(&a);
    _ = shared::after_sync(&a);
    assert_eq!(drain(&mut b), ["to B"]);
}

/// The hub asks for a pause and the step's end finds no turn, or cannot be saved: the pause holds all the same.
#[test]
fn a_pause_holds_though_the_step_could_not_end() {
    let w = world();
    for (n, before) in [0usize, 1, 2, 3].into_iter().enumerate() {
        let (a, _b, mut more, group) = asks_due(&w, &format!("KEPT{n}"));
        a.wire.hook(|_, path| (path == api::LOOKUP).then(|| Ok(Response { status: 429, body: b"device 60".to_vec() })));
        a.wire.take();
        a.until_refused.store(before, SeqCst);
        a.refused.store(1, SeqCst);
        _ = sync(&a);
        a.refused.store(0, SeqCst);
        let first = a.wire.take().iter().filter(|(_, r)| r.ends_with(api::LOOKUP)).count();
        for step in 0..3 {
            _ = sync(&a);
            _ = shared::after_sync(&*a);
            let lookups = a.wire.take().iter().filter(|(_, r)| r.ends_with(api::LOOKUP)).count();
            // The step before the turn was lost may not have asked yet.
            let most = if step == 0 && first == 0 { more.len() } else { 0 };
            assert!(lookups <= most, "no turn after {before} steps, {first} asked, step {step}: {lookups} again");
        }
        a.wire.itself();
        for _ in 0..3 {
            a.with(|c| c.pass_time_for_tests(61_000));
            _ = sync(&a);
            _ = shared::after_sync(&*a);
        }
        reaches_all(&a, &group, &mut more);
    }
}

/// The same for a delivery's pause.
#[test]
fn a_delivery_s_pause_holds_though_the_step_could_not_end() {
    let w = world();
    let (a, mut b) = friends(&w, "WAY");
    let friend = b.user_id().to_owned();
    let to = api::deliver_path(&user_bytes_of(&friend));
    let path = to.clone();
    a.wire.hook(move |_, asked| (asked == path).then(|| Ok(Response { status: 429, body: b"ip 60".to_vec() })));
    let sent = a.with(|c| c.send_begin(&friend, text("to B"))).unwrap();
    a.wire.take();
    a.refused.store(1, SeqCst);
    _ = shared::deliver(&a, sent);
    a.refused.store(0, SeqCst);
    let times = |a: &Held| a.wire.take().iter().filter(|(_, r)| r.ends_with(&to)).count();
    assert_eq!(times(&a), 1);
    _ = sync(&a);
    _ = shared::after_sync(&a);
    assert_eq!(times(&a), 0, "posted again before its time");
    a.wire.itself();
    a.with(|c| c.pass_time_for_tests(80_000));
    _ = sync(&a);
    _ = shared::after_sync(&a);
    assert_eq!(drain(&mut b), ["to B"]);
}

/// The same for what is written: refused for its time twice, it goes no third time.
#[test]
fn a_clock_off_for_good_writes_no_more_than_twice() {
    let w = world();
    let (a, mut b) = friends(&w, "WCLOCK");
    let clock = || Some(Ok(Response { status: 401, body: oyip::net::request::clock_body(1_000_000) }));
    sync(&a).1.unwrap();
    b.send(&a.with(|c| c.user_id().to_owned()), text("one")).unwrap();
    a.with(|c| c.set_friend(b.user_id(), Some("B".into()), None)).unwrap();
    a.wire.take();
    a.wire.hook(move |method, path| if method == "PUT" && path.starts_with("/v1/") { clock() } else { None });
    assert_eq!(texts(&sync(&a).0), ["one"]);
    _ = shared::after_sync(&a);
    let asked = a.wire.take();
    let mut puts: std::collections::BTreeMap<&str, usize> = Default::default();
    for (_, request) in asked.iter().filter(|(_, r)| r.starts_with("PUT ")) {
        *puts.entry(request).or_default() += 1;
    }
    assert!(!puts.is_empty(), "{asked:?}");
    // At the sync's beginning, and after it: each signed anew once.
    assert!(puts.values().all(|n| *n <= 4), "{puts:?}");
}

/// Whatever a sync leaves in memory is saved: what it queued, whose name it learned.
#[test]
fn what_a_sync_leaves_is_saved() {
    let w = world();
    let (a, mut b) = friends(&w, "SAVED");
    let me = a.with(|c| c.user_id().to_owned());
    for round in 0..3 {
        b.send(&me, text(round)).unwrap();
        assert_eq!(texts(&sync(&a).0), [round.to_string()]);
        a.saved("a message");
        shared::after_sync(&a).unwrap();
        a.saved("the work after it");
    }
}

/// The name of a group's member, learned as they write, is saved with it.
#[test]
fn a_name_a_sync_learns_is_saved() {
    let w = world();
    let (a, mut b) = friends(&w, "NAMED");
    let me = a.with(|c| c.user_id().to_owned());
    // A group with somebody A knows nothing of, who writes there.
    let mut d = register(Inside::new(&w.url, 0), "NAMEDDDD", None, &w.zk);
    befriend(&mut b, &mut d);
    let (group, _) = b.create_group("G", &[me, d.user_id().to_owned()]).unwrap();
    drain(&mut b);
    drain(&mut d);
    d.accept_group(&group).unwrap();
    d.send_group(&group, text("from D")).unwrap();
    let mut came = Vec::new();
    for _ in 0..3 {
        let (events, ended) = sync(&a);
        ended.unwrap();
        came.extend(texts(&events));
        a.saved("a group's message");
        shared::after_sync(&a).unwrap();
        a.saved("the work after it");
    }
    assert_eq!(came, ["from D"]);
    a.check("a group");
    // One known already, but not by name.
    let known = d.user_id().to_owned();
    let mut saved = a.with(|c| c.saved());
    saved.state.contacts.get_mut(&known).unwrap().handles.clear();
    let a = Held::new(again(&w, &a.wire, &saved), &a.wire);
    _ = sync(&a);
    a.with(|c| c.acknowledge_only(|_| true));
    _ = shared::after_sync(&a);
    d.send_group(&group, text("again")).unwrap();
    let (events, ended) = sync(&a);
    ended.unwrap();
    assert_eq!(texts(&events), ["again"]);
    let now = a.with(|c| c.saved());
    assert!(!now.state.contacts.get(&known).unwrap().handles.is_empty(), "asked for and learned");
    a.saved("a name learned");
    a.check("a name learned");
}

/// An extension that left something at the hub says so, whatever else it had to ask for.
#[test]
fn an_extension_says_that_more_waits() {
    const WAITING: usize = 130;
    let w = world();
    let (a, mut b) = friends(&w, "MORE");
    let me = a.with(|c| c.user_id().to_owned());
    let mut d = register(Inside::new(&w.url, 0), "MOREDDDD", None, &w.zk);
    befriend(&mut b, &mut d);
    let (group, _) = b.create_group("G", &[me, d.user_id().to_owned()]).unwrap();
    drain(&mut d);
    d.accept_group(&group).unwrap();
    for i in 0..WAITING {
        if i % 2 == 0 { &mut b } else { &mut d }.send_group(&group, text(i)).unwrap();
    }
    let wire = Wire::new(&w);
    let mut guest = Client::restore_guest(wire.clone(), &a.with(|c| c.saved())).unwrap();
    guest.set_zk_params(&w.zk).unwrap();
    let guest = Held::new(guest, &wire);
    let mut came = Vec::new();
    for call in 0..10 {
        let (events, ended) = sync(&guest);
        ended.unwrap();
        came.extend(texts(&events));
        if came.len() == WAITING {
            break;
        }
        assert!(guest.with(|c| c.inbox_more()), "call {call}: {} of {WAITING}, and no more it says", came.len());
    }
    came.sort_by_key(|t| t.parse::<usize>().unwrap());
    assert_eq!(came, (0..WAITING).map(|i| i.to_string()).collect::<Vec<_>>());
    guest.check("an extension");
}

/// What waited goes to everyone, once, though one request of the sync that takes it fails: who was ready and who had
/// to be asked about.
#[test]
fn nothing_that_waits_is_left_on_its_way() {
    let w = world();
    let failing =
        ["", "/v1/prekeys", "/v1/certificate", "/v1/lookup", "/v1/storage", "/v1/groups", "/v1/group", "/v1/vault"];
    let cases = failing.into_iter().flat_map(|path| [(path, false, 1), (path, true, 1), (path, true, usize::MAX)]);
    for (n, (path, due, times)) in cases.enumerate() {
        let (a, mut b) = friends(&w, &format!("WAIT{n}"));
        let me = a.with(|c| c.user_id().to_owned());
        let mut d = register(Inside::new(&w.url, 0), &format!("WAIT{n}DDD"), None, &w.zk);
        befriend(&mut b, &mut d);
        let (group, _) = b.create_group("G", &[me.clone(), d.user_id().to_owned()]).unwrap();
        b.send(&me, text("due")).unwrap();
        a.with(|c| c.sync(0)).unwrap();
        a.with(|c| c.accept_group(&group)).unwrap();
        a.with(|c| c.acknowledge_only(|_| true));
        // A rotation of its prekeys is due, its storage unread, as after a long while away: with the work after a sync.
        let a = match due {
            false => a,
            true => {
                let mut saved = a.with(|c| c.saved());
                saved.state.prekeys.signed_at = 0;
                let a = Held::new(again(&w, &a.wire, &saved), &a.wire);
                b.send(&me, text("more")).unwrap();
                assert_eq!(texts(&sync(&a).0), ["more"]);
                a
            }
        };
        // Away from the network: it waits, for B, who is known, and for D, who is not.
        a.wire.hook(|_, _| Some(Err("offline".into())));
        // Within the hold, so on its thread.
        a.with(|c| c.deliver_here(true));
        _ = a.with(|c| c.send_group(&group, text("to all")));
        let friend = b.user_id().to_owned();
        _ = a.with(|c| c.send(&friend, text("to B")));
        a.with(|c| c.deliver_here(false));
        // What paused for want of the network is due again.
        a.with(|c| c.pass_time_for_tests(61_000));
        let mut left = times;
        a.wire.hook(move |_, asked| {
            let hit = !path.is_empty() && left > 0 && asked.starts_with(path);
            left -= usize::from(hit);
            hit.then(|| Ok(Response { status: 503, body: Vec::new() }))
        });
        a.wire.take();
        for _ in 0..3 {
            _ = sync(&a);
            _ = shared::after_sync(&a);
            if times > 1 {
                a.wire.itself();
            }
            // A minute between them, as what failed may ask for.
            a.with(|c| c.pass_time_for_tests(61_000));
        }
        a.check(&format!("{path:?} failing, due {due}"));
        a.with(|c| c.send(&friend, text("after"))).unwrap();
        drain(&mut d);
        let mut got = drain(&mut b);
        got.sort();
        assert_eq!(got, ["after", "to B", "to all"], "{path:?} failing, due {due}: B");
        a.with(|c| assert_eq!(c.waiting(), 0, "{path:?} failing, due {due}"));
    }
}

/// A group's message encrypted once: its place in the chain is saved before it leaves, and whichever step finds no turn,
/// it goes to everyone once, and the next takes another place (`left_once`).
#[test]
fn what_is_encrypted_once_goes_once_whichever_step_finds_no_turn() {
    let w = world_in_mesh();
    let (a, mut b) = friends(&w, "ONCE");
    let me = a.with(|c| c.user_id().to_owned());
    let mut d = register(Inside::new(&w.url, 0), "ONCEDDD", None, &w.zk);
    befriend(&mut b, &mut d);
    let (group, _) = b.create_group("G", &[me.clone(), d.user_id().to_owned()]).unwrap();
    _ = sync(&a);
    a.with(|c| c.accept_group(&group)).unwrap();
    drain(&mut d);
    d.accept_group(&group).unwrap();
    b.send_group(&group, text("hello")).unwrap();
    d.send_group(&group, text("hello")).unwrap();
    _ = sync(&a);
    _ = shared::after_sync(&a);
    a.with(|c| c.set_least_at_once_for_tests(1));
    a.with(|c| c.set_group_send(true)).unwrap();
    let to = shared::Target::Group(group.clone());
    let went = |a: &Held| {
        let asked: Vec<String> = a.wire.take().into_iter().map(|(_, r)| r).collect();
        let once = asked.iter().filter(|r| r.ends_with(api::GROUP_SEND)).count();
        (once, asked.iter().filter(|r| r.starts_with("POST /v1/inbox/") && !r.ends_with(api::INBOX_ACK)).count())
    };
    shared::send(&a, &to, text("key")).unwrap();
    let (mut at_b, mut at_d) = (drain(&mut b), drain(&mut d));
    for before in 0..8 {
        went(&a);
        a.until_refused.store(before, SeqCst);
        a.refused.store(1, SeqCst);
        let said = shared::send(&a, &to, text(before));
        a.refused.store(0, SeqCst);
        a.until_refused.store(0, SeqCst);
        a.saved(&format!("no turn after {before}"));
        a.check(&format!("no turn after {before}"));
        for _ in 0..3 {
            a.with(|c| c.pass_time_for_tests(61_000));
            _ = sync(&a);
            _ = shared::after_sync(&a);
        }
        a.saved("after it");
        a.with(|c| assert_eq!(c.waiting(), 0, "{before}"));
        (at_b, at_d) = (drain(&mut b), drain(&mut d));
        assert_eq!(at_b, at_d, "{before}");
        assert!(at_b.len() == 1 || at_b.is_empty() && said.is_err(), "{before}: {at_b:?} {said:?}");
        went(&a);
        shared::send(&a, &to, text("next")).unwrap();
        assert_eq!(went(&a), (1, 0), "{before}");
        assert_eq!((drain(&mut b), drain(&mut d)), (vec!["next".to_owned()], vec!["next".to_owned()]), "{before}");
    }
    assert!(!at_b.is_empty() && !at_d.is_empty(), "the last had every turn");
}

/// The word of a group's change goes with a sync while somebody the outbox waits for is still to be asked about: that
/// is not asked under the lock either.
#[test]
fn what_a_sync_queues_asks_nothing_under_the_lock() {
    let w = world();
    let (a, mut b) = friends(&w, "QUEUE");
    let me = a.with(|c| c.user_id().to_owned());
    let mut d = register(Inside::new(&w.url, 0), "QUEUEDDD", None, &w.zk);
    befriend(&mut b, &mut d);
    let (group, _) = b.create_group("G", &[me.clone(), d.user_id().to_owned()]).unwrap();
    b.send(&me, text("due")).unwrap();
    // Until then nobody can be asked about: D is not known.
    a.wire.hook(|_, path| (path == api::LOOKUP).then(|| Ok(Response { status: 503, body: Vec::new() })));
    a.with(|c| c.sync(0)).unwrap();
    a.with(|c| c.accept_group(&group)).unwrap();
    _ = sync(&a);
    b.send(&me, text("now")).unwrap();
    let (wait, _) = shared::sync_begin(&a, 0).unwrap();
    let response = wait.send();
    // While the inbox was waited for: a Yo for D too, whom A has to ask about, and a change to tell B of.
    a.wire.hook(|_, _| Some(Err("offline".into())));
    _ = a.with(|c| c.send_group(&group, text("to all")));
    a.wire.itself();
    let mut saved = a.with(|c| c.saved());
    saved.state.groups.get_mut(&group).unwrap().untold = vec![b.user_id().to_owned()];
    a.with(|c| c.reload(&saved)).unwrap();
    a.with(|c| c.pass_time_for_tests(61_000));
    a.wire.take();
    _ = shared::sync_end(&a, &wait, response, false, false);
    _ = shared::after_sync(&a);
    let asked = a.wire.asked.lock().unwrap().clone();
    assert!(asked.iter().any(|(_, r)| r.ends_with(api::LOOKUP)), "D was asked about: {asked:?}");
    a.check("the word of a change");
}

/// Somebody else saves `friend`'s name with every answer the hub gives without the lock, as an app that sends Yo after
/// Yo on a slow line. `old`: and changes what was asked about each time.
fn crowd(a: &Arc<Held>, friend: &str, old: bool) {
    let (other, friend, mut n) = (Arc::downgrade(a), friend.to_owned(), 0);
    a.wire.meanwhile(move |_, _| {
        // Not while the step holds the client: nobody else could save then.
        let Some(other) = other.upgrade() else { return };
        if let Ok(mut c) = other.client.try_lock() {
            n += 1;
            c.set_friend(&friend, Some(format!("B{n}")), None).unwrap();
            if old {
                c.answers_are_old_for_tests();
            }
        };
    });
}

/// What only asks, asked while the lock was held.
fn held_asks(asked: &[(bool, String)]) -> Vec<&String> {
    asked.iter().filter(|(locked, r)| *locked && !writes(r)).map(|(_, r)| r).collect()
}

/// A with word for MORE others waiting whom it has to ask about, in a group of B's.
fn asks_due(w: &World, name: &str) -> (Arc<Held>, Client, Vec<Client>, String) {
    const MORE: usize = 5;
    let (a, mut b) = friends(w, name);
    let me = a.with(|c| c.user_id().to_owned());
    let mut more: Vec<Client> =
        (0..MORE).map(|n| register(Inside::new(&w.url, 0), &format!("{name}{n}"), None, &w.zk)).collect();
    more.iter_mut().for_each(|d| befriend(&mut b, d));
    let mut members = vec![me.clone()];
    members.extend(more.iter().map(|d| d.user_id().to_owned()));
    let (group, _) = b.create_group("G", &members).unwrap();
    b.send(&me, text("due")).unwrap();
    // Until then nobody can be asked about: only B is known.
    a.wire.hook(|_, path| (path == api::LOOKUP).then(|| Ok(Response { status: 503, body: Vec::new() })));
    a.with(|c| c.sync(0)).unwrap();
    a.with(|c| c.accept_group(&group)).unwrap();
    _ = sync(&a);
    // Who has not accepted a group is shown nothing of it.
    for d in &mut more {
        drain(d);
        d.accept_group(&group).unwrap();
        drain(d);
    }
    assert!(a.with(|c| c.waiting()) >= MORE);
    a.wire.itself();
    a.with(|c| c.pass_time_for_tests(61_000));
    b.send(&me, text("now")).unwrap();
    (Arc::new(a), b, more, group)
}

fn reaches_all(a: &Held, group: &str, more: &mut [Client]) {
    a.with(|c| assert_eq!(c.waiting(), 0));
    shared::send(a, &shared::Target::Group(group.to_owned()), text("to all")).unwrap();
    for d in more {
        let got = drain(d);
        assert_eq!(got.iter().filter(|t| *t == "to all").count(), 1, "{got:?}");
    }
}

/// A in a group with B, and friends of A's who are to come in.
fn grows(w: &World, name: &str) -> (Arc<Held>, Client, Vec<Client>, String) {
    const MORE: usize = 10;
    let wire = Wire::new(w);
    let mut a = register(wire.clone(), &format!("{name}AAA"), None, &w.zk);
    let mut b = register(Inside::new(&w.url, 0), &format!("{name}BBB"), None, &w.zk);
    befriend(&mut a, &mut b);
    let mut more: Vec<Client> =
        (0..MORE).map(|n| register(Inside::new(&w.url, 0), &format!("{name}{n}"), None, &w.zk)).collect();
    more.iter_mut().for_each(|d| befriend(&mut a, d));
    let (group, _) = a.create_group("G", &[b.user_id().to_owned()]).unwrap();
    drain(&mut b);
    (Arc::new(Held::new(a, &wire)), b, more, group)
}

/// The group has all of `more`, by one change, and each of them was told.
fn grown(a: &Held, group: &str, more: &mut [Client]) {
    let known = a.with(|c| c.groups()).into_iter().find(|g| g.id == group).unwrap();
    assert_eq!((known.members.len(), known.revision), (2 + more.len(), 2), "one change");
    a.saved("grown");
    for d in more {
        drain(d);
        assert_eq!(d.groups().iter().filter(|g| g.id == group).count(), 1, "told");
    }
}

/// Several come into a group while others save all the time: each is asked about once and never in a hold, and the
/// change is the one request made in it.
#[test]
fn who_comes_into_a_group_is_asked_about_without_the_lock() {
    let w = world();
    let (a, b, mut more, group) = grows(&w, "COMES");
    let ids: Vec<String> = more.iter().map(|d| d.user_id().to_owned()).collect();
    crowd(&a, b.user_id(), false);
    a.wire.take();
    shared::add_to_group(&*a, &group, &ids).unwrap().unwrap();
    a.wire.itself();
    let asked = a.wire.take();
    let credentials = asked.iter().filter(|(_, r)| r.ends_with(api::GROUP_CREDENTIAL)).count();
    assert_eq!(credentials, ids.len(), "once each: {asked:?}");
    let held = held_asks(&asked);
    assert!(held.len() == 1 && held[0].starts_with("POST /v1/groups/"), "in a hold: {held:?}");
    grown(&a, &group, &mut more);
}

/// The hub made the change and its answer is lost: found out without the lock, and not made twice.
#[test]
fn a_group_that_grew_without_an_answer_grew_once() {
    let w = world();
    let (a, _b, mut more, group) = grows(&w, "LOSES");
    let ids: Vec<String> = more.iter().map(|d| d.user_id().to_owned()).collect();
    *a.wire.lost.lock().unwrap() = Some("POST /v1/groups/");
    shared::add_to_group(&*a, &group, &ids).unwrap().unwrap();
    assert!(a.wire.lost.lock().unwrap().is_none(), "nothing was lost");
    grown(&a, &group, &mut more);
}

/// The safety code opened asks for the friend's key without the lock: with no network the lock is free all the while and
/// there is no code yet; with the hub there it is the friend's.
#[test]
fn the_safety_code_asks_for_the_key_without_the_lock() {
    let w = world();
    let (a, b) = friends(&w, "OPENS");
    let (user, me) = (b.user_id().to_owned(), a.with(|c| c.user_id().to_owned()));
    let a = Arc::new(a);
    // As the storage has a friend.
    a.with(|c| contact(c, &user, |known| (known.account_key, known.devices) = ([0; 32], Vec::new())));
    a.wire.take();
    let free = Arc::new(AtomicUsize::new(0));
    let (seen, held) = (free.clone(), Arc::downgrade(&a));
    a.wire.hook(move |_, path| {
        assert_eq!(path, api::LOOKUP);
        seen.fetch_add(held.upgrade().unwrap().client.try_lock().is_ok() as usize, SeqCst);
        Some(Err("no network".into()))
    });
    assert!(matches!(shared::refresh_contact_identity(&*a, &user), Err(Error::Network(_))));
    a.wire.itself();
    assert_eq!((free.load(SeqCst), a.wire.take().len()), (1, 1), "asked once, the lock free");
    assert!(a.with(|c| c.safety_number(&user)).is_err(), "no code yet");
    shared::refresh_contact_identity(&*a, &user).unwrap();
    a.check("the code opened");
    assert_eq!(a.with(|c| c.safety_number(&user)).unwrap(), b.safety_number(&me).unwrap());
    a.saved("the key");
}

/// What another process does to the state it shares with the client under test, `(user, group)` those asked about.
type Does = fn(&mut Client, &str, &str);

fn edit(c: &mut Client, change: impl FnOnce(&mut oy_client::state::State<Demo>)) {
    let mut saved = c.saved();
    change(&mut saved.state);
    c.reload(&saved).unwrap();
}

fn contact(c: &mut Client, user: &str, change: impl FnOnce(&mut oy_client::state::Contact)) {
    edit(c, |s| change(s.contacts.entry(user.to_owned()).or_default()));
}

const PINNED: [u8; 32] = [9; 32];
/// Somebody on the account's own list from the beginning.
const BLOCKED: &str = "e";

/// This account, whatever is asked.
const OWN: [(&str, Does); 8] = [
    // A message parked meanwhile is tried in the same round: an answer from before may not know its sender.
    ("own: a message parked", |c, _, _| edit(c, |s| s.deferred.push_back(vec![1; 40]))),
    ("own: a new profile key", |c, _, _| {
        edit(c, |s| (s.profile_key, s.profile_key_gen) = (Some(PINNED), s.profile_key_gen + 1));
    }),
    ("own: somebody let in again", |c, _, _| contact(c, &BLOCKED.repeat(32), |c| c.blocked = false)),
    ("own: a storage key of before", |c, _, _| edit(c, |s| s.storage_keys_before.push(PINNED))),
    ("own: another device", |c, _, _| {
        edit(c, |s| s.siblings.push(oy_client::state::Slot { key: PINNED, slot: 7 }));
    }),
    ("own: a device out", |c, _, _| edit(c, |s| s.siblings_retired.push(PINNED))),
    ("own: a vault", |c, _, _| {
        let contents = Default::default();
        edit(c, |s| s.vault = Some(oy_client::vault::Held { key: PINNED, serial: 1, contents, admitting: Vec::new() }));
    }),
    ("own: the storage under a key not here", |c, _, _| edit(c, |s| s.storage_locked = true)),
];

/// D's name is B's by now.
fn name_taken(c: &mut Client, user: &str, _: &str) {
    let name = c.username().unwrap().replace("AAA", "DDD");
    let other = c.contacts().into_iter().map(|c| c.user).find(|u| u != user && !u.starts_with("eee")).unwrap();
    contact(c, &other, |c| c.handles.push(name));
}

/// After these nothing is left to ask: the step, run anew, does not take the answer at all.
const SETTLED: [&str; 6] = [
    "person: blocked",
    "person: blocked, no new key yet",
    "person: gone",
    "person: a session made",
    "named: the same process looked them up",
    "group: newer",
];

/// Whom a question by id names.
const PERSON: [(&str, Does); 14] = [
    ("person: blocked", |c, user, _| c.set_blocked(user, true).unwrap()),
    ("person: blocked, no new key yet", |c, user, _| contact(c, user, |c| c.blocked = !c.blocked)),
    ("person: accepted", |c, user, _| contact(c, user, |c| c.accepted = !c.accepted)),
    ("person: off the list", |c, user, _| {
        c.set_friend(user, Some("D".into()), None).unwrap();
        c.remove_friend(user).unwrap();
    }),
    ("person: on the list", |c, user, _| c.set_friend(user, Some("D".into()), None).unwrap()),
    ("person: another key", |c, user, _| contact(c, user, |c| c.account_key = PINNED)),
    ("person: another device", |c, user, _| {
        contact(c, user, |c| c.devices.push(oy_client::state::Slot { key: PINNED, slot: 9 }));
    }),
    ("person: another roster", |c, user, _| {
        let pin = oy_client::vault::IdentityPin { key: vec![1], serial: 5, devices: vec![PINNED], before: Vec::new() };
        edit(c, |s| _ = s.identities.insert(user.to_owned(), pin));
    }),
    ("person: another profile key", |c, user, _| contact(c, user, |c| c.profile_key = Some(PINNED))),
    ("person: verified", |c, user, _| contact(c, user, |c| c.verified = !c.verified)),
    ("person: gone", |c, user, _| contact(c, user, |c| c.gone = !c.gone)),
    ("person: a bot", |c, user, _| edit(c, |s| _ = s.bots.insert(user.to_owned()))),
    ("person: their name somebody else's", name_taken),
    ("person: a session made", |c, user, _| _ = c.send(user, text("of the other process"))),
];

/// Whom the answer to a question by key names, unknown by that key when it was asked.
const NAMED: [(&str, Does); 8] = [
    ("named: known by another key", |c, user, _| contact(c, user, |c| c.account_key = PINNED)),
    ("named: blocked", |c, user, _| contact(c, user, |c| c.blocked = true)),
    ("named: another roster", PERSON[7].1),
    ("named: the same process looked them up", |c, user, _| {
        c.send(user, text("of the other process")).unwrap();
    }),
    ("named: their name somebody else's", name_taken),
    ("named: a bot", |c, user, _| edit(c, |s| _ = s.bots.insert(user.to_owned()))),
    ("named: another name", |c, user, _| contact(c, user, |c| c.handles.push("Newer".into()))),
    ("named: off the list", |c, user, _| {
        c.set_friend(user, Some("D".into()), None).unwrap();
        c.remove_friend(user).unwrap();
        edit(c, |s| _ = s.contacts.remove(user));
    }),
];

const GROUP: [(&str, Does); 6] = [
    ("group: somebody left", |c, user, group| {
        edit(c, |s| s.groups.get_mut(group).unwrap().members.retain(|m| m != user));
    }),
    ("group: somebody came", |c, _, group| {
        edit(c, |s| s.groups.get_mut(group).unwrap().members.push("f".repeat(32)));
    }),
    ("group: newer", |c, _, group| edit(c, |s| s.groups.get_mut(group).unwrap().revision += 1)),
    ("group: a newer one named", |c, _, group| edit(c, |s| s.groups.get_mut(group).unwrap().named += 7)),
    ("group: this account left", |c, _, group| edit(c, |s| s.groups.get_mut(group).unwrap().left = true)),
    ("group: other endorsements", |c, _, group| {
        edit(c, |s| s.groups.get_mut(group).unwrap().endorsements.clear());
    }),
];

/// How a question comes up, and which request it is.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Ask {
    Person,
    Named,
    Group,
    Credential,
}

/// How often it was asked while another process, once, does `does` as the first answer is on its way.
fn asked_with(w: &World, n: usize, ask: Ask, does: Option<Does>) -> (usize, Vec<String>) {
    let name = format!("FITS{n:03}");
    let (a, mut b) = friends(w, &name);
    let mut d = register(Inside::new(&w.url, 0), &format!("{name}DDD"), None, &w.zk);
    befriend(&mut b, &mut d);
    let (me, user) = (a.with(|c| c.user_id().to_owned()), d.user_id().to_owned());
    let (group, _) = b.create_group("G", &[me.clone(), user.clone()]).unwrap();
    b.send_group(&group, text("hello")).unwrap();
    for _ in 0..2 {
        sync(&a).1.unwrap();
        _ = a.with(|c| c.accept_group(&group));
        _ = shared::after_sync(&a);
    }
    drain(&mut d);
    d.accept_group(&group).unwrap();
    drain(&mut b);
    match ask {
        Ask::Named => d.send_group(&group, text("from D")).map(drop).unwrap(),
        Ask::Group | Ask::Credential => {
            b.rename_group(&group, "H").unwrap();
            b.send_group(&group, text("renamed")).unwrap();
        }
        Ask::Person => {}
    }
    // As after a start: who this account is to the groups is asked too.
    let mut saved = a.with(|c| c.saved());
    let them = saved.state.contacts.get_mut(&user).unwrap();
    match ask {
        Ask::Person => them.devices.clear(),
        Ask::Named => *them = Default::default(),
        _ => {}
    }
    saved.state.contacts.entry(BLOCKED.repeat(32)).or_default().blocked = true;
    if ask == Ask::Named {
        saved.state.identities.remove(&user);
    }
    let a = Arc::new(Held::new(again(w, &a.wire, &saved), &a.wire));
    let is = move |method: &str, path: &str| match ask {
        Ask::Person | Ask::Named => path == api::LOOKUP,
        Ask::Group => method == "POST" && path.starts_with(api::GROUPS),
        Ask::Credential => path.starts_with(api::GROUP_AUTH),
    };
    let (other, url, zk) = (Arc::downgrade(&a), w.url.clone(), w.zk.clone());
    let (them, there, mut does) = (user.clone(), group.clone(), Some(does));
    let done = Arc::new(AtomicBool::new(false));
    let did = done.clone();
    a.wire.meanwhile(move |method, path| {
        if !is(method, path) {
            return;
        }
        let (Some(does), Some(other)) = (does.take(), other.upgrade()) else { return };
        // Another process: its own client of the same state, which this one reads again.
        let mut client = Client::restore(Inside::new(&url, 0), &other.with(|c| c.saved())).unwrap();
        client.set_zk_params(&zk).unwrap();
        match does {
            Some(does) => does(&mut client, &them, &there),
            // Something else: the name of a friend.
            None => {
                let friend = client
                    .contacts()
                    .into_iter()
                    .map(|c| c.user)
                    .find(|u| *u != them && !u.starts_with("eee"))
                    .unwrap();
                client.set_friend(&friend, Some("else".into()), None).unwrap();
            }
        }
        other.with(|c| c.reload(&client.saved())).unwrap();
        did.store(true, SeqCst);
    });
    a.wire.take();
    match ask {
        Ask::Person => _ = shared::send(&*a, &shared::Target::User(user), text("to D")),
        _ => _ = sync(&a),
    }
    assert!(done.load(SeqCst), "{ask:?} was not asked: {:?}", a.wire.take());
    let asked = a.wire.take();
    a.wire.itself();
    let of = |(_, r): &&(bool, String)| r.split_once(' ').is_some_and(|(method, path)| is(method, path));
    (asked.iter().filter(of).count(), drain(&mut d))
}

/// The inbox is asked anew once somebody received meanwhile, who did not save it yet too; not for anything else saved.
#[test]
fn the_inbox_is_read_again_only_once_somebody_received() {
    let w = world();
    for (n, unsaved) in [false, true].into_iter().enumerate() {
        let (a, mut b) = friends(&w, &format!("OTHER{n}"));
        let a = Arc::new(a);
        let saved = a.with(|c| c.saved());
        a.with(|c| c.reload(&saved)).unwrap();
        b.send(&a.with(|c| c.user_id().to_owned()), text("meanwhile")).unwrap();
        let (wait, _) = shared::sync_begin(&*a, 0).unwrap();
        let mut answer = Some(wait.send());
        a.with(|c| c.pass_time_for_tests(61_000));
        let (other, wait) = (Arc::downgrade(&a), Arc::new(wait));
        let friend = b.user_id().to_owned();
        a.wire.meanwhile(move |method, path| {
            if method != "GET" || !path.starts_with(api::INBOX) {
                return;
            }
            let (Some(other), Some(answer)) = (other.upgrade(), answer.take()) else { return };
            match unsaved {
                true => _ = other.with(|c| c.sync_end_unsaved(&wait, answer)).unwrap(),
                false => other.with(|c| c.set_friend(&friend, Some("else".into()), None)).unwrap(),
            }
        });
        a.wire.take();
        _ = shared::maintenance(&*a, false);
        let asked = a.wire.take();
        a.wire.itself();
        // Something received: the inbox is read again. A name saved: not, until the step writes.
        let first = asked.iter().take_while(|(_, r)| !writes(r));
        let times = first.filter(|(_, r)| r.starts_with(&format!("GET {}", api::INBOX))).count();
        assert_eq!(times, 1 + usize::from(unsaved), "{asked:?}");
    }
}

/// Others change the account's storage all the time: a step writes it once, not anew for each change; what they changed
/// goes with a later one.
#[test]
fn a_step_writes_the_storage_once_whoever_changes_it() {
    let w = world();
    // The work after a sync leaves the rest for the next one too, not for a sync that finds something.
    for after in [false, true] {
        let (a, mut b) = friends(&w, &format!("WRITES{after}"));
        let a = Arc::new(a);
        let (other, friend, mut n) = (Arc::downgrade(&a), b.user_id().to_owned(), 0);
        if after {
            // As after a start: the record is read before it is written, after the pages.
            a.with(|c| edit(c, |_| {}));
            b.send(&a.with(|c| c.user_id().to_owned()), text("due")).unwrap();
            sync(&a).1.unwrap();
        }
        a.with(|c| c.set_friend(&friend, Some("first".into()), None)).unwrap();
        a.wire.meanwhile(move |_, path| {
            // What is changed once all is written goes with the change's own step.
            let Some(other) = other.upgrade().filter(|_| !path.ends_with("/ack")) else { return };
            n += 1;
            other.with(|c| c.set_friend(&friend, Some(format!("n{n}")), None)).unwrap();
        });
        a.wire.take();
        if after {
            _ = shared::after_sync(&*a).unwrap();
        } else {
            _ = shared::maintenance(&*a, false).unwrap();
        }
        let asked = a.wire.take();
        a.wire.itself();
        assert_eq!(asked.iter().filter(|(_, r)| r == "PUT /v1/storage/pages").count(), 1, "{after}: {asked:?}");
        assert!(a.with(|c| c.storage_saved_at()).is_none(), "{after}: said to be there: {asked:?}");
        _ = shared::after_sync(&*a).unwrap();
        assert!(
            a.with(|c| c.storage_saved_at()).is_some(),
            "{after}: left behind: {:?} after {asked:?}",
            a.wire.take()
        );
    }
}

/// The table in `line.rs`: an answer is not taken once another process changed, while it was on its way, what it is
/// about; it is when that process changed something else.
#[test]
fn an_answer_is_asked_anew_once_what_it_is_about_changed() {
    let w = world();
    let (mut n, mut wrong) = (0, Vec::new());
    for (ask, about) in [(Ask::Person, &PERSON[..]), (Ask::Named, &NAMED), (Ask::Group, &GROUP), (Ask::Credential, &[])]
    {
        let mut times = |does| {
            n += 1;
            asked_with(&w, n, ask, does)
        };
        let once = times(None).0;
        println!("{ask:?}: {once} with something else saved");
        if once != 1 {
            wrong.push(format!("{ask:?}: asked {once} times though something else was saved"));
        }
        // Let in and called something here, before anything else is known of them.
        if ask == Ask::Named {
            let named = times(Some(|c: &mut Client, user: &str, _: &str| {
                c.set_friend(user, Some("D".into()), None).unwrap();
                c.set_friend(user, Some("Dora".into()), None).unwrap();
            }));
            if named.0 != 1 {
                wrong.push(format!("asked {} times though they were only let in and named", named.0));
            }
        }
        for (what, does) in about.iter().chain(&OWN) {
            let (asked, came) = times(Some(*does));
            println!("{ask:?}, {what}: {asked}, {came:?}");
            let to_d = came.iter().filter(|t| *t == "to D").count();
            let goes = ask == Ask::Person && !["blocked", "gone", "roster"].iter().any(|no| what.contains(no));
            if to_d != usize::from(goes) {
                wrong.push(format!("{ask:?}, {what}: D has {came:?}"));
            }
            if SETTLED.contains(what) != (asked <= once) {
                wrong.push(format!("OLD {ask:?}, {what}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A friend gets another device while others save all the time and this account sends without a pause: the new device has
/// what is sent after so many steps, what it writes is shown, and nothing sent stays behind.
#[test]
fn a_friends_new_device_is_heard_and_written_to_all_the_same() {
    const MOST: usize = 10;
    let w = world();
    let (a, mut b) = friends(&w, "PHONE");
    let (a, friend) = (Arc::new(a), b.user_id().to_owned());
    let me = a.with(|c| c.user_id().to_owned());
    let mut second = register(Inside::new(&w.url, 0), "PHONEBBB", Some(b.account_secret()), &w.zk);
    drain(&mut b);
    drain(&mut second);
    crowd(&a, &friend, true);
    let (mut sent, mut had, mut there, mut wrote) = (0, Vec::new(), Vec::new(), 0);
    let mut came = Vec::new();
    while there.is_empty() || wrote == 0 || came.len() < wrote {
        sent += 1;
        assert!(sent <= MOST, "the new device has {there:?}, {came:?} of its {wrote} came");
        came.extend(texts(&shared::send(&*a, &shared::Target::User(friend.clone()), text(sent)).unwrap()));
        had.extend(drain(&mut b));
        there.extend(drain(&mut second));
        if !there.is_empty() && wrote == 0 {
            second.send(&me, text("from the new one")).unwrap();
            wrote += 1;
        }
        came.extend(texts(&sync(&a).0));
    }
    a.wire.itself();
    a.with(|c| c.pass_time_for_tests(61_000));
    _ = sync(&a);
    _ = shared::after_sync(&*a);
    a.with(|c| assert_eq!(c.waiting(), 0));
    had.extend(drain(&mut b));
    println!("the new device had its first after {sent} sent: {there:?}");
    assert_eq!(had, (1..=sent).map(|n| n.to_string()).collect::<Vec<_>>());
    assert_eq!(came, ["from the new one"]);
}

/// Who was asked after for one answer of the inbox is asked after again for the next one, though it reads the same (empty
/// both times): in between another process of the app (an iPhone's extension) kept what a still newer device sent.
#[test]
fn a_newer_device_s_message_kept_by_another_process_is_asked_after() {
    let w = world();
    let (a, mut b) = friends(&w, "KEPT");
    let me = a.with(|c| c.user_id().to_owned());
    let passed = Arc::new(AtomicU64::new(0));
    let (clock, wall) = (passed.clone(), || std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap().as_millis() as u64);
    a.with(|c| c.set_clock(Arc::new(move || wall() + clock.load(SeqCst))));
    let minute = || {
        passed.fetch_add(61_000, SeqCst);
        a.with(|c| c.pass_time_for_tests(61_000));
    };
    let unanswered =
        |_: &str, path: &str| (path == api::LOOKUP).then(|| Ok(Response { status: 503, body: Vec::new() }));
    let mut second = register(Inside::new(&w.url, 0), "KEPTBBB", Some(b.account_secret()), &w.zk);
    drain(&mut b);
    drain(&mut second);
    second.send(&me, text("one")).unwrap();
    a.wire.hook(unanswered);
    for _ in 0..3 {
        assert!(texts(&sync(&a).0).is_empty());
    }
    assert!(a.with(|c| c.deferred()) > 0);
    let empty = a.wire.inbox.lock().unwrap().last().unwrap().clone();
    a.wire.hook(move |method, path| {
        let sends = method == "POST" && path.starts_with("/v1/inbox/") && path != "/v1/inbox/ack";
        // What it sends itself would tell it of the newest device.
        let unsent = sends.then(|| Ok(Response { status: 503, body: Vec::new() }));
        let empty = || Ok(Response { status: 200, body: empty.clone() });
        unsent.or_else(|| (method == "GET" && path.starts_with("/v1/inbox")).then(empty))
    });
    minute();
    assert_eq!(texts(&sync(&a).0), ["one"]);

    let mut third = register(Inside::new(&w.url, 0), "KEPTBBB", Some(b.account_secret()), &w.zk);
    drain(&mut b);
    drain(&mut third);
    third.send(&me, text("two")).unwrap();
    let wire = Wire::new(&w);
    let mut other = again(&w, &wire, &a.with(|c| c.saved()));
    // Asked for the one before this very minute.
    assert!(!texts(&other.sync(0).unwrap()).contains(&"two".to_owned()));
    assert!(other.deferred() > 0);
    let kept = other.saved();
    a.with(|c| c.reload_snapshot(kept.state, kept.records).unwrap());
    let mut came = Vec::new();
    for _ in 0..4 {
        minute();
        came.extend(texts(&sync(&a).0));
    }
    assert_eq!(came, ["two"], "{:?}", a.with(|c| c.drop_reasons().to_vec()));
}

/// The hub asks for a pause: whatever others save meanwhile, and however the step ends, nobody is asked about again
/// before it is over; then all of it goes on.
#[test]
fn a_pause_the_hub_asks_for_is_kept_whoever_saves_meanwhile() {
    for (n, front) in [true, false].into_iter().enumerate() {
        let w = world();
        let (a, b, mut more, group) = asks_due(&w, &format!("PAUSE{n}"));
        a.front.store(front, SeqCst);
        crowd(&a, b.user_id(), true);
        a.wire.hook(|_, path| (path == api::LOOKUP).then(|| Ok(Response { status: 429, body: b"ip 30".to_vec() })));
        a.wire.take();
        for step in 0..4 {
            _ = sync(&a);
            _ = shared::after_sync(&*a);
            _ = shared::maintenance(&*a, false);
            let asked = a.wire.take();
            let lookups = asked.iter().filter(|(_, r)| r.ends_with(api::LOOKUP)).count();
            // Those asked together with the first one, before its answer was here.
            let most = if step == 0 { more.len() } else { 0 };
            assert!(lookups <= most, "front {front}, step {step}: {lookups} lookups: {asked:?}");
        }
        a.wire.itself();
        a.front.store(true, SeqCst);
        a.with(|c| c.pass_time_for_tests(61_000));
        for _ in 0..3 {
            _ = sync(&a);
            _ = shared::after_sync(&*a);
            a.with(|c| c.pass_time_for_tests(61_000));
        }
        reaches_all(&a, &group, &mut more);
    }
}

/// What a new device of a friend's wrote makes this one look them up, so many times a day: asked anew for others saved
/// meanwhile, it is one more of them.
#[test]
fn a_lookup_asked_anew_is_one_more_of_the_day() {
    const DAY: u32 = 2;
    let w = world();
    let (a, mut b) = friends(&w, "DAY");
    let (a, friend) = (Arc::new(a), b.user_id().to_owned());
    let me = a.with(|c| c.user_id().to_owned());
    let mut second = register(Inside::new(&w.url, 0), "DAYBBB", Some(b.account_secret()), &w.zk);
    drain(&mut b);
    drain(&mut second);
    _ = second.send(&me, text("from the new one"));
    a.with(|c| c.set_recovery_lookups_per_day(DAY));
    crowd(&a, &friend, true);
    a.wire.take();
    let mut came = Vec::new();
    for _ in 0..6 {
        came.extend(texts(&sync(&a).0));
    }
    let asked = a.wire.take();
    let lookups = asked.iter().filter(|(_, r)| r.ends_with(api::LOOKUP)).count();
    println!("{lookups} lookups of {DAY}, came {came:?}");
    assert!((1..=DAY as usize).contains(&lookups), "{lookups}: {asked:?}");
    a.wire.itself();
    // The next day.
    a.with(|c| c.set_recovery_lookups_per_day(10));
    for _ in 0..3 {
        came.extend(texts(&sync(&a).0));
        _ = shared::after_sync(&*a);
        a.with(|c| c.pass_time_for_tests(61_000));
    }
    assert_eq!(came, ["from the new one"]);
}

/// Others save all the time, but nothing about whom is asked: each is asked about once, never in a hold.
#[test]
fn what_others_save_leaves_the_answers_about_somebody_else() {
    let w = world();
    let (a, b, mut more, group) = asks_due(&w, "ABOUT");
    crowd(&a, b.user_id(), false);
    a.wire.take();
    let mut came = Vec::new();
    for _ in 0..3 {
        came.extend(texts(&sync(&a).0));
        _ = shared::after_sync(&*a);
        a.with(|c| c.pass_time_for_tests(61_000));
    }
    let asked = a.wire.take();
    a.wire.itself();
    assert!(held_asks(&asked).is_empty(), "{asked:?}");
    let lookups = asked.iter().filter(|(_, r)| r.ends_with(api::LOOKUP)).count();
    // One for a session with each, and one for each to know their first message by.
    assert!(lookups <= 2 * more.len(), "asked again and again: {asked:?}");
    assert_eq!(came, ["now"]);
    reaches_all(&a, &group, &mut more);
}

/// Yos of groups not known here wait and others save all the time: each group is asked about once, never in a hold, and
/// once more if somebody else got to know one meanwhile, also if that one is forgotten again.
#[test]
fn groups_not_known_yet_are_asked_about_once() {
    const NEW: usize = 3;
    let w = world();
    for (case, learned) in ["", "learned", "in the storage", "came and went"].into_iter().enumerate() {
        let (a, mut b) = friends(&w, &format!("NEWGRP{case}"));
        let a = Arc::new(a);
        let me = a.with(|c| c.user_id().to_owned());
        let mut d = register(Inside::new(&w.url, 0), &format!("NEWGRPD{case}"), None, &w.zk);
        a.with(|c| befriend(c, &mut d));
        let made: Vec<String> = (0..NEW)
            .map(|n| {
                let (group, _) = b.create_group(&format!("G{n}"), std::slice::from_ref(&me)).unwrap();
                b.send_group(&group, text(format!("in {n}"))).unwrap();
                group
            })
            .collect();
        // Another process gets to know the first of them, as from its message: not fetched yet.
        let mut known = b.saved().state.groups.get(&made[0]).unwrap().clone();
        (known.revision, known.accepted) = (0, false);
        let stored = b.saved().state.storage.groups.get(&made[0]).unwrap().clone();
        let mut once = !learned.is_empty();
        let (other, friend, id, mut n) = (Arc::downgrade(&a), d.user_id().to_owned(), made[0].clone(), 0);
        a.wire.meanwhile(move |method, path| {
            let Some(other) = other.upgrade() else { return };
            if let Ok(mut c) = other.client.try_lock() {
                n += 1;
                c.set_friend(&friend, Some(format!("D{n}")), None).unwrap();
                if method == "POST" && path.starts_with(api::GROUPS) && std::mem::take(&mut once) {
                    match learned {
                        "learned" => edit(&mut c, |state| _ = state.groups.insert(id.clone(), known.clone())),
                        "in the storage" => {
                            edit(&mut c, |state| _ = state.storage.groups.insert(id.clone(), stored.clone()));
                        }
                        _ => c.group_came_and_went(&id),
                    }
                }
            };
        });
        a.wire.take();
        let mut came = Vec::new();
        for _ in 0..3 {
            came.extend(texts(&sync(&a).0));
            _ = shared::after_sync(&*a);
        }
        let asked = a.wire.take();
        a.wire.itself();
        assert!(held_asks(&asked).is_empty(), "{asked:?}");
        let mut of = std::collections::BTreeMap::new();
        for (_, r) in asked.iter().filter(|(_, r)| r.starts_with(&format!("POST {}", api::GROUPS))) {
            *of.entry(r.clone()).or_insert(0) += 1;
        }
        // Asked anew, those read after it are too: never an older answer after a newer one.
        let most = 1 + i32::from(!learned.is_empty());
        assert!(of.len() == NEW && of.values().all(|times| *times <= most), "{learned:?}: {asked:?}");
        assert_eq!(of.values().max(), Some(&most), "{learned:?}: {asked:?}");
        for group in &made {
            a.with(|c| c.accept_group(group)).unwrap();
        }
        came.extend(texts(&sync(&a).0));
        came.sort();
        assert_eq!(came, ["in 0", "in 1", "in 2"], "{learned:?}");
    }
}

/// While a group is asked about, somebody comes into it and writes, and another process takes that in: the answer from
/// before is not taken, their Yo is shown and what they changed is known.
#[test]
fn who_came_into_a_group_meanwhile_is_not_lost() {
    let w = world();
    // Their Yo; the word of their change; the word of one that is looked for already.
    for (n, (yo, known)) in [(true, false), (false, false), (false, true)].into_iter().enumerate() {
        let (a, mut b) = friends(&w, &format!("CAME{n}"));
        let a = Arc::new(a);
        let mut d = register(Inside::new(&w.url, 0), &format!("CAMED{n}"), None, &w.zk);
        befriend(&mut b, &mut d);
        let (group, _) = b.create_group("G", &[a.with(|c| c.user_id().to_owned())]).unwrap();
        b.send_group(&group, text("hello")).unwrap();
        for _ in 0..2 {
            sync(&a).1.unwrap();
            _ = a.with(|c| c.accept_group(&group));
            _ = shared::after_sync(&*a);
        }
        b.send_group(&group, text("once more")).unwrap();
        sync(&a).1.unwrap();
        // The next change is looked for already; the inbox is not read again before it is.
        a.with(|c| {
            edit(c, |s| {
                let group = s.groups.get_mut(&group).unwrap();
                group.named = group.revision + 1 + u32::from(known);
            });
        });
        b.rename_group(&group, "H").unwrap();
        let before = a.with(|c| c.saved().state.groups[&group].revision);
        let (other, of) = (Arc::downgrade(&a), group.clone());
        let mut comes = Some((b, d));
        // Looked for in vain, it is asked of the newest at once: then.
        let mut before_it = usize::from(known);
        a.wire.meanwhile(move |method, path| {
            if method != "POST" || !path.starts_with(api::GROUPS) {
                return;
            }
            if before_it > 0 {
                before_it -= 1;
                return;
            }
            let (Some((mut b, mut d)), Some(other)) = (comes.take(), other.upgrade()) else { return };
            let (user, by) = (d.user_id().to_owned(), b.user_id().to_owned());
            b.add_to_group(&of, std::slice::from_ref(&user)).unwrap();
            drain(&mut d);
            d.accept_group(&of).unwrap();
            let revision = d.saved().state.groups[&of].revision;
            other.with(|c| c.names_group(&of, revision, if known { &by } else { &user }, yo.then(|| text("from D"))));
        });
        let shown = shared::after_sync(&*a).unwrap();
        a.wire.itself();
        let state = a.with(|c| c.saved().state);
        let known = &state.groups[&group];
        assert!(known.revision > before + 1, "{n}: at {} of {before} and two more", known.revision);
        assert!(state.group_held.is_empty(), "{n}: held still");
        if yo {
            let shown = [shown.as_slice(), &state.events, &state.handed].concat();
            assert!(texts(&shown).contains(&"from D".into()), "not shown");
        }
    }
}

/// The app is in front and others save all the time: what a Yo waits for is asked in the hold, one by one on the thread
/// that has the turn (`Held::step` sees to that), and all of it arrives.
#[test]
fn others_who_save_all_the_time_hold_nobody_up() {
    let w = world();
    let (a, b, mut more, group) = asks_due(&w, "BUSY");
    crowd(&a, b.user_id(), true);
    a.wire.take();
    let mut came = Vec::new();
    for _ in 0..3 {
        came.extend(texts(&sync(&a).0));
        _ = shared::after_sync(&*a);
        a.with(|c| c.pass_time_for_tests(61_000));
    }
    let asked = a.wire.take();
    a.wire.itself();
    assert!(!held_asks(&asked).is_empty(), "nobody was fast enough: {asked:?}");
    assert_eq!(came, ["now"]);
    reaches_all(&a, &group, &mut more);
}

/// The same on the way to the background: nothing is asked in a hold, a step that gets nowhere ends as not now, and what
/// waits goes once the others are quiet, or the app is in front.
#[test]
fn an_app_in_the_background_asks_nothing_in_a_hold() {
    for front_again in [false, true] {
        let w = world();
        let (a, b, mut more, group) = asks_due(&w, if front_again { "BACKF" } else { "BACKQ" });
        crowd(&a, b.user_id(), true);
        a.front.store(false, SeqCst);
        a.wire.take();
        let mut came = Vec::new();
        for _ in 0..12 {
            came.extend(texts(&sync(&a).0));
            _ = shared::after_sync(&*a);
            a.with(|c| c.pass_time_for_tests(61_000));
        }
        let asked = a.wire.take();
        let held = held_asks(&asked);
        assert!(held.is_empty(), "asked in a hold: {held:?}");
        assert!(a.with(|c| c.waiting()) > 0, "nobody was fast enough");
        match front_again {
            true => a.front.store(true, SeqCst),
            false => a.wire.itself(),
        }
        for _ in 0..3 {
            came.extend(texts(&sync(&a).0));
            _ = shared::after_sync(&*a);
            a.with(|c| c.pass_time_for_tests(61_000));
        }
        a.wire.itself();
        assert_eq!(came, ["now"], "front again: {front_again}");
        reaches_all(&a, &group, &mut more);
    }
}

/// The app leaves the front while it asks in a hold: the next question is not asked there any more.
#[test]
fn a_hold_ends_as_the_app_leaves_the_front() {
    let w = world();
    let (a, b, mut more, group) = asks_due(&w, "LEAVE");
    crowd(&a, b.user_id(), true);
    a.wire.take();
    let app = Arc::downgrade(&a);
    a.wire.hook(move |_, _| {
        let app = app.upgrade()?;
        // The first one asked by the thread that has the lock.
        if *app.wire.holder.lock().unwrap() == Some(std::thread::current().id()) {
            app.front.store(false, SeqCst);
        }
        None
    });
    _ = sync(&a);
    let asked = a.wire.take();
    // What writes is one a hold, as ever.
    let held = held_asks(&asked);
    assert!(held.len() <= 1, "went on in the hold: {held:?}");
    assert!(!a.front(), "nothing was asked in a hold: {asked:?}");
    a.wire.itself();
    a.front.store(true, SeqCst);
    for _ in 0..3 {
        _ = sync(&a);
        _ = shared::after_sync(&*a);
        a.with(|c| c.pass_time_for_tests(61_000));
    }
    reaches_all(&a, &group, &mut more);
}

/// Work no Yo waits for is put off while others save all the time, but not for ever: a group's new member is known
/// after so many steps, and Yos come at once all the while.
#[test]
fn what_is_put_off_is_done_in_the_end() {
    const MOST: usize = 10;
    let w = world();
    let (a, mut b, mut more, group) = asks_due(&w, "LATER");
    for _ in 0..3 {
        _ = sync(&a);
        _ = shared::after_sync(&*a);
        a.with(|c| c.pass_time_for_tests(61_000));
    }
    drain(&mut b);
    let mut late = register(Inside::new(&w.url, 0), "LATERNEW", None, &w.zk);
    befriend(&mut b, &mut late);
    b.add_to_group(&group, &[late.user_id().to_owned()]).unwrap();
    crowd(&a, b.user_id(), true);
    let me = a.with(|c| c.user_id().to_owned());
    let known = |a: &Held| {
        let of = a.with(|c| c.groups()).into_iter().find(|g| g.id == group).unwrap();
        of.members.join(" ")
    };
    let (mut steps, mut early) = (0, 0);
    while !known(&a).contains(late.user_id()) {
        steps += 1;
        assert!(steps <= MOST, "put off for ever");
        a.wire.take();
        b.send(&me, text(steps)).unwrap();
        assert_eq!(texts(&sync(&a).0), [steps.to_string()], "a Yo waits for what can wait");
        early += usize::from(held_asks(&a.wire.take()).is_empty());
    }
    println!("known after {steps} steps, {early} of them without asking in a hold");
    assert!(early >= 1, "asked in a hold at once");
    // An hour without a pause would do it too.
    a.wire.itself();
    _ = sync(&a);
    drain(&mut late);
    late.accept_group(&group).unwrap();
    drain(&mut late);
    more.push(late);
    a.with(|c| c.pass_time_for_tests(61_000));
    _ = sync(&a);
    _ = sync(&a);
    reaches_all(&a, &group, &mut more);
}

/// An extension beside an app that saves all the time: it shows what came with its sender, and asks nothing in a hold.
#[test]
fn an_extension_asks_nothing_in_a_hold() {
    let w = world();
    let (a, mut b, _more, group) = asks_due(&w, "GUEST");
    let wire = Wire::new(&w);
    let mut late = register(Inside::new(&w.url, 0), "GUESTNEW", None, &w.zk);
    befriend(&mut b, &mut late);
    b.add_to_group(&group, &[late.user_id().to_owned()]).unwrap();
    b.send_group(&group, text("in the group")).unwrap();
    let mut guest = Client::restore_guest(wire.clone(), &a.with(|c| c.saved())).unwrap();
    guest.set_zk_params(&w.zk).unwrap();
    guest.read_inbox_for(std::time::Duration::from_secs(15));
    let guest = Arc::new(Held::new(guest, &wire));
    guest.front.store(false, SeqCst);
    crowd(&guest, b.user_id(), true);
    let began = std::time::Instant::now();
    let (events, ended) = sync(&guest);
    ended.unwrap();
    // The group's Yo names a revision it cannot ask for now: it waits in the state, and the app shows it.
    assert_eq!(texts(&events), ["now"]);
    assert!(began.elapsed() < std::time::Duration::from_secs(5), "{:?}", began.elapsed());
    let asked = guest.wire.take();
    assert!(held_asks(&asked).is_empty(), "{asked:?}");
    guest.wire.itself();
    guest.with(|c| c.pass_time_for_tests(61_000));
    assert_eq!(texts(&sync(&guest).0), ["in the group"]);
}

/// Two of an account's devices write the same page of the storage: refused, it is read before it is written again.
#[test]
fn a_page_refused_is_read_before_it_is_written_again() {
    let w = world();
    let (a, b) = friends(&w, "PAGE");
    let secret = a.with(|c| c.account_secret());
    let mut sibling = register(Inside::new(&w.url, 0), "PAGEAAA", Some(secret), &w.zk);
    for _ in 0..3 {
        sibling.maintenance().unwrap();
        a.with(|c| c.maintenance()).unwrap();
    }
    let friend = b.user_id().to_owned();
    // Something came: the work after it is due.
    let mut b = b;
    b.send(&a.with(|c| c.user_id().to_owned()), text("due")).unwrap();
    sync(&a).1.unwrap();
    sibling.set_friend(&friend, Some("the sibling's".into()), None).unwrap();
    sibling.write_storage().unwrap();
    a.with(|c| c.set_friend(&friend, None, Some(3))).unwrap();
    a.wire.take();
    shared::after_sync(&a).unwrap();
    let asked = a.wire.take();
    let puts = asked.iter().filter(|(_, r)| r.starts_with("PUT /v1/storage/pages")).count();
    assert_eq!(puts, 2, "refused, then taken: {asked:?}");
}

/// Two devices, and a new key: the hub is told of it once, and the storage read after that without the lock.
#[test]
fn a_new_key_is_told_once() {
    let w = world();
    let (a, b) = friends(&w, "NEWKEY");
    let secret = a.with(|c| c.account_secret());
    let mut sibling = register(Inside::new(&w.url, 0), "NEWKEYAAA", Some(secret), &w.zk);
    for _ in 0..3 {
        sibling.maintenance().unwrap();
        a.with(|c| c.maintenance()).unwrap();
    }
    for blocked in [true, false, true] {
        a.wire.take();
        shared::set_blocked(&a, b.user_id(), blocked).unwrap();
        for _ in 0..3 {
            sync(&a).1.unwrap();
        }
        let asked = a.wire.take();
        let told = asked.iter().filter(|(_, r)| r.starts_with("PUT /v1/access-key")).count();
        assert_eq!(told, usize::from(blocked), "{asked:?}");
        assert!(asked.iter().all(|(locked, r)| !locked || writes(r)), "asked under the lock: {asked:?}");
    }
}

/// Two devices: whoever blocks waits until the hub has the new key, not for what is read after it; the next step reads it,
/// in a process of its own too.
#[test]
fn a_block_waits_for_the_new_key_only() {
    let w = world();
    for (anew, fails) in [(false, false), (true, false), (false, true)] {
        let name = format!("BLOCKKEY{}{}", u8::from(anew), u8::from(fails));
        let (a, b) = friends(&w, &name);
        let secret = a.with(|c| c.account_secret());
        let mut sibling = register(Inside::new(&w.url, 0), &format!("{name}AAA"), Some(secret), &w.zk);
        for _ in 0..3 {
            sibling.maintenance().unwrap();
            a.with(|c| c.maintenance()).unwrap();
        }
        a.wire.take();
        shared::set_blocked(&a, b.user_id(), true).unwrap();
        let asked = a.wire.take();
        let after = asked.iter().skip_while(|(_, r)| r != "PUT /v1/access-key").skip(1).collect::<Vec<_>>();
        assert!(asked.iter().any(|(_, r)| r == "PUT /v1/access-key") && after.is_empty(), "{asked:?}");
        if fails {
            // Not now: it is due still, and read before anything is received.
            a.wire.hook(|method, path| {
                (method == "GET" && path.starts_with("/v1/storage")).then(|| Err("no network".into()))
            });
            let _ = shared::after_sync(&a);
            a.wire.itself();
            assert!(a.wire.take().iter().any(|(_, r)| r.starts_with("GET /v1/storage")), "tried");
            assert!(a.with(|c| c.saved()).state.access_key_unread.is_some(), "due still");
            sync(&a).1.unwrap();
        } else if anew {
            a.with(|c| {
                let saved = c.saved();
                c.reload(&saved).unwrap();
            });
            shared::maintenance(&a, false).unwrap();
        } else {
            shared::after_sync(&a).unwrap();
        }
        let asked = a.wire.take();
        assert!(asked.iter().any(|(_, r)| r.starts_with("GET /v1/storage/pages")), "{anew}: not read: {asked:?}");
        assert!(!asked.iter().any(|(_, r)| r.contains("access-key")), "{anew}: told again: {asked:?}");
        assert!(a.with(|c| c.saved()).state.access_key_told, "{anew}: {asked:?}");
    }
}

/// What the hub answered to each delivery: a sealed one is taken with the account's key only.
struct Taken(Arc<dyn Transport>, Arc<std::sync::Mutex<Vec<u16>>>);

impl Transport for Taken {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let answer = self.0.request(method, path, headers, body);
        if let (true, Ok(answer)) =
            (method == "POST" && path.starts_with("/v1/inbox/") && !path.ends_with("/ack"), &answer)
        {
            self.1.lock().unwrap().push(answer.status);
        }
        answer
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// A look as the apps make it, and what was shown.
fn look(held: &Held) -> Vec<String> {
    let (events, ended) = sync(held);
    ended.unwrap();
    let mut shown = texts(&events);
    shown.extend(texts(&shared::after_sync(held).unwrap()));
    shown.extend(texts(&shared::maintenance(held, false).unwrap()));
    held.with(|c| c.acknowledge_only(|_| true));
    shown
}

/// Two devices block somebody each, the second one just before any request of the first one's; either is ended after its
/// call, with what it reads after the new key still due, and starts again later. Nothing the two send from the end of
/// that call on is shown anywhere, every friend's message is, once, and it is one key for both devices and the hub.
#[test]
fn two_blocks_at_once_and_a_device_ended_leave_one_key() {
    let (mut wrong, mut due, mut cases) = (Vec::new(), 0, 0);
    for first_ends in [true, false] {
        for at in 0.. {
            let w = world();
            let name = format!("ATONCE{first_ends}{at}");
            let case = format!("first ends {first_ends}, before request {at}");
            let wires = [Wire::new(&w), Wire::new(&w)];
            let mut one = register(wires[0].clone(), &format!("{name}ONE"), None, &w.zk);
            let person = |of: &mut Client, who: &str| {
                let taken = Arc::new(Taken(Inside::new(&w.url, 0), Default::default()));
                let mut person = register(taken.clone(), &format!("{name}{who}"), None, &w.zk);
                befriend(of, &mut person);
                (person, taken)
            };
            let (mut x, x_taken) = person(&mut one, "X");
            let (mut y, y_taken) = person(&mut one, "Y");
            let mut friends = [person(&mut one, "F"), person(&mut one, "G")];
            let mut two = register(wires[1].clone(), &format!("{name}TWO"), Some(one.account_secret()), &w.zk);
            for _ in 0..3 {
                drain(&mut one);
                drain(&mut two);
                for c in [&mut x, &mut y].into_iter().chain(friends.iter_mut().map(|(f, _)| f)) {
                    drain(c);
                }
            }
            let me = one.user_id().to_owned();
            let devices = [Arc::new(Held::new(one, &wires[0])), Arc::new(Held::new(two, &wires[1]))];

            let (second, whom, mut n, fired) =
                (devices[1].clone(), y.user_id().to_owned(), 0, Arc::new(AtomicBool::new(false)));
            let y = Arc::new(Mutex::new(y));
            let (theirs, to, did) = (y.clone(), me.clone(), fired.clone());
            wires[0].hook(move |_, _| {
                if n == at {
                    shared::set_blocked(&*second, &whom, true).unwrap();
                    let _ = theirs.lock().unwrap().send(&to, text("of y"));
                    did.store(true, SeqCst);
                }
                n += 1;
                None
            });
            shared::set_blocked(&*devices[0], x.user_id(), true).unwrap();
            wires[0].itself();
            if !fired.load(SeqCst) {
                break;
            }
            cases += 1;
            let _ = x.send(&me, text("of x"));
            friends[0].0.send(&me, text("at once")).unwrap();

            let [first, second] = devices;
            let (ended, stays, wire) = if first_ends { (first, second, &wires[0]) } else { (second, first, &wires[1]) };
            let saved = ended.store.last().unwrap();
            due += usize::from(saved.state.access_key_unread.is_some());
            drop(ended);

            let mut shown = [Vec::new(), Vec::new()];
            let others = |friends: &mut [(Client, Arc<Taken>); 2], x: &mut Client| {
                for c in friends.iter_mut().map(|(f, _)| f).chain([x, &mut *y.lock().unwrap()]) {
                    drain(c);
                }
            };
            for _ in 0..2 {
                shown[0].extend(look(&stays));
                others(&mut friends, &mut x);
            }
            friends[1].0.send(&me, text("one off")).unwrap();
            let _ = x.send(&me, text("of x"));
            shown[0].extend(look(&stays));

            let ended = Held::new(again(&w, wire, &saved), wire);
            for _ in 0..4 {
                shown[1].extend(look(&ended));
                shown[0].extend(look(&stays));
                others(&mut friends, &mut x);
            }
            // The hub's key: a friend's message goes in the call, the next at the first try (the key was refused while the
            // hub had another device's of before); a blocked one's does not.
            for (n, (friend, taken)) in friends.iter_mut().enumerate() {
                for again in [false, true] {
                    taken.1.lock().unwrap().clear();
                    friend.send(&me, text(format!("end {n} {again}"))).unwrap();
                    let answers = taken.1.lock().unwrap().clone();
                    let went = answers.last().is_some_and(|status| *status < 300) && (answers.len() == 1 || !again);
                    if !went || !friend.saved().state.outbox.is_empty() {
                        wrong.push(format!("{case}: friend {n}, {again}, answered {answers:?}"));
                    }
                }
            }
            for (who, person, taken) in [("x", &mut x, &x_taken), ("y", &mut *y.lock().unwrap(), &y_taken)] {
                taken.1.lock().unwrap().clear();
                let _ = person.send(&me, text(format!("of {who}")));
                let answers = taken.1.lock().unwrap().clone();
                if answers.iter().any(|status| *status < 300) || person.saved().state.outbox.is_empty() {
                    wrong.push(format!("{case}: {who}, blocked, answered {answers:?}"));
                }
            }
            for _ in 0..2 {
                shown[1].extend(look(&ended));
                shown[0].extend(look(&stays));
            }
            for (which, shown) in ["the one that stays", "the one ended"].iter().zip(&mut shown) {
                shown.sort();
                if *shown != ["at once", "end 0 false", "end 0 true", "end 1 false", "end 1 true", "one off"] {
                    wrong.push(format!("{case}: {which} showed {shown:?}"));
                }
            }
            let states = [&stays, &ended].map(|held| held.with(|c| c.saved()).state);
            let keys = states.each_ref().map(|s| (s.profile_key, s.access_key_told, s.access_key_unread.is_some()));
            if keys[0] != keys[1] || (keys[0].1, keys[0].2) != (true, false) {
                wrong.push(format!("{case}: {keys:?}"));
            }
            for state in &states {
                for who in [x.user_id(), y.lock().unwrap().user_id()] {
                    if !state.contacts.get(who).is_some_and(|c| c.blocked) {
                        wrong.push(format!("{case}: not blocked"));
                    }
                }
            }
            for (friend, _) in &friends {
                if friend.saved().state.contacts.get(&me).and_then(|c| c.profile_key) != keys[0].0 {
                    wrong.push(format!("{case}: a friend has another key"));
                }
            }
        }
    }
    println!("{cases} cases, {due} ended with the reading due");
    assert!(cases >= 8 && due >= cases / 2, "{cases} cases, {due} with the reading due");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The hub asks for a pause as the storage is read after a new key: the look ends, and nothing of it is asked again in it,
/// behind a lock or not.
#[test]
fn a_pause_as_the_storage_is_read_after_a_new_key_is_kept() {
    let mut wrong = Vec::new();
    for (n, (shared, refused)) in
        [(true, "/v1/storage/pages"), (true, "/v1/storage"), (false, "/v1/storage/pages"), (false, "/v1/storage")]
            .into_iter()
            .enumerate()
    {
        let w = world();
        let (a, b) = friends(&w, &format!("PAUSE{n}"));
        let secret = a.with(|c| c.account_secret());
        let mut sibling = register(Inside::new(&w.url, 0), &format!("PAUSE{n}AAA"), Some(secret), &w.zk);
        for _ in 0..3 {
            sibling.maintenance().unwrap();
            a.with(|c| c.maintenance()).unwrap();
        }
        shared::set_blocked(&a, b.user_id(), true).unwrap();
        a.wire.hook(move |method, path| {
            let this = path == refused || refused.ends_with("pages") && path.starts_with(refused);
            (method == "GET" && this).then(|| Ok(Response { status: 429, body: b"device 60".to_vec() }))
        });
        a.wire.take();
        let ended = if shared { shared::sync_begin(&a, 0).map(drop) } else { a.with(|c| c.sync_begin(0).map(drop)) };
        let asked: Vec<String> = a.wire.take().into_iter().map(|(_, r)| r).collect();
        let reads = |of: &str| asked.iter().filter(|r| r.starts_with(of)).count();
        let (all, pages) = (reads("GET /v1/storage"), reads("GET /v1/storage/pages"));
        if ended.is_ok() || pages != 1 || all != 1 + usize::from(!refused.ends_with("pages")) {
            wrong.push(format!("shared {shared}, {refused}: {ended:?}, {asked:?}"));
        }
        a.wire.itself();
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A hub of before the pages does not take them: known for the step, and the record goes up.
#[test]
fn a_hub_without_pages_gets_the_record() {
    let w = world();
    let (a, b) = friends(&w, "NOPAGES");
    a.wire
        .hook(|_, path| path.starts_with("/v1/storage/pages").then(|| Ok(Response { status: 404, body: Vec::new() })));
    a.with(|c| c.set_friend(b.user_id(), Some("named".into()), None)).unwrap();
    a.wire.take();
    shared::write_storage(&a).unwrap();
    let asked = a.wire.take();
    let puts = |to: &str| asked.iter().filter(|(_, r)| r == to).count();
    assert_eq!((puts("PUT /v1/storage/pages"), puts("PUT /v1/storage")), (1, 1), "{asked:?}");
}

/// A device that is not in the vault yet offers its mailbox once in a step, whatever the step asks after it.
#[test]
fn a_mailbox_is_offered_once() {
    let w = world_with(true);
    let ready = |mut client: Client| {
        client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
        client.set_vault_enforced(true).unwrap();
        client
    };
    let mut first = ready(register(Inside::new(&w.url, 0), "OFFER", None, &w.zk));
    let wire = Wire::new(&w);
    let second = ready(register(wire.clone(), "OFFER", Some(first.account_secret()), &w.zk));
    first.sync(0).unwrap();
    first.migrate_to_vault(None).unwrap();
    let a = Held::new(second, &wire);
    assert_eq!(shared::keychain_door(&a, &[]).unwrap_err(), Error::Protocol("no vault"));
    let asked = a.wire.take();
    let offers = asked.iter().filter(|(_, r)| r == "PUT /v1/vault/mailbox").count();
    assert_eq!(offers, 1, "{asked:?}");
    assert!(asked.iter().all(|(locked, r)| !locked || writes(r)), "asked under the lock: {asked:?}");
}

/// What the hub did not take is asked of it once in a step, whatever else the step asks after it, and nothing under the
/// lock for it. The next step tries again.
#[test]
fn what_the_hub_does_not_take_is_asked_once() {
    let mut wrong = Vec::new();
    for refused in ["PUT /v1/storage/pages", "PUT /v1/storage", "PUT /v1/access-key", "PUT /v1/prekeys"] {
        for answer in [Some(500), Some(429), None] {
            let w = world();
            let (a, b) = friends(&w, "NOTTAKEN");
            let secret = a.with(|c| c.account_secret());
            let mut sibling = register(Inside::new(&w.url, 0), "NOTTAKENAAA", Some(secret), &w.zk);
            for _ in 0..3 {
                sibling.maintenance().unwrap();
                a.with(|c| c.maintenance()).unwrap();
            }
            a.wire.take();
            a.wire.hook(move |method, path| {
                (format!("{method} {path}") == refused).then(|| match answer {
                    Some(status) => Ok(Response { status, body: Vec::new() }),
                    None => Err("no network".into()),
                })
            });
            let mut calls = Vec::new();
            if refused == "PUT /v1/prekeys" {
                a.with(|c| edit(c, |state| state.prekeys.signed_at = 0));
            }
            _ = shared::set_blocked(&a, b.user_id(), true);
            calls.push(("block", a.wire.take()));
            _ = shared::maintenance(&a, false);
            calls.push(("maintenance", a.wire.take()));
            assert!(calls.iter().any(|(_, asked)| asked.iter().any(|(_, r)| r == refused)), "{refused}: never asked");
            for (call, asked) in calls {
                let times = asked.iter().filter(|(_, r)| r == refused).count();
                let held = asked.iter().filter(|(locked, r)| *locked && !writes(r)).count();
                // A step of its own each but "block", which is more than one; a pause holds each of them.
                let most = if answer == Some(429) && call == "maintenance" { 1 } else { 2 };
                if times > most || held > 0 {
                    wrong.push(format!("{refused} {answer:?}, {call}: {times} times, {held} asked under the lock"));
                }
            }
            a.wire.itself();
            for _ in 0..3 {
                sync(&a).1.unwrap();
            }
            assert!(a.with(|c| c.saved()).state.access_key_told, "{refused} {answer:?}: told in the end");
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// While a page of the storage is on its way another process of this device writes it: the one asked for is an old one.
#[test]
fn a_page_written_meanwhile_is_not_taken_back() {
    let w = world();
    let (a, mut b) = friends(&w, "OLDPAGE");
    let friend = b.user_id().to_owned();
    b.send(&a.with(|c| c.user_id().to_owned()), text("due")).unwrap();
    sync(&a).1.unwrap();
    // Written here, not read since: the next read brings it.
    a.with(|c| c.set_friend(&friend, Some("first".into()), None)).unwrap();
    a.with(|c| c.write_storage()).unwrap();
    let mut saved = a.with(|c| c.saved());
    let now = saved.state.storage_read_at;
    saved.state.storage_read_at = 1;
    a.with(|c| c.reload(&saved)).unwrap();
    let a = Arc::new(a);
    let (other, url, zk) = (Arc::downgrade(&a), w.url.clone(), w.zk.clone());
    let written = Arc::new(Mutex::new(None));
    let wrote = written.clone();
    a.wire.meanwhile(move |method, path| {
        if method != "GET" || !path.starts_with("/v1/storage/pages") || wrote.lock().unwrap().is_some() {
            return;
        }
        let a = other.upgrade().unwrap();
        let mut saved = a.with(|c| c.saved());
        saved.state.storage_read_at = now;
        // At its page, the record not written yet.
        let line = Wire::new(&World { url: url.clone(), zk: zk.clone(), _node: None });
        line.hook(|method, path| (method == "PUT" && path == "/v1/storage").then(|| Err("not yet".into())));
        let mut process = Client::restore(line, &saved).unwrap();
        process.set_zk_params(&zk).unwrap();
        process.set_friend(&friend, Some("second".into()), None).unwrap();
        _ = process.write_storage();
        let mut saved = process.saved();
        *wrote.lock().unwrap() = Some(saved.state.storage_pages.clone());
        saved.state.storage_read_at = 1;
        a.with(|c| c.reload(&saved)).unwrap();
    });
    a.wire.take();
    shared::after_sync(&*a).unwrap();
    let asked = a.wire.take();
    let written = written.lock().unwrap().clone().expect("a page was asked for");
    let puts = asked.iter().filter(|(_, r)| r.starts_with("PUT /v1/storage/pages")).count();
    let pages = a.with(|c| c.saved()).state.storage_pages.clone();
    assert!(written.iter().all(|(page, version)| pages.get(page) >= Some(version)), "{written:?}, then {pages:?}");
    assert_eq!(puts, 0, "written again though nothing changed: {asked:?}");
}

/// A sibling takes a device out (a new vault key) and writes a page under the new key: read in the same sync that
/// brings the key.
#[test]
fn a_page_under_a_new_vault_key_is_read() {
    let w = world_with(true);
    let ready = |mut client: Client| {
        client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
        client.set_vault_enforced(true).unwrap();
        client
    };
    let wire = Wire::new(&w);
    let mut a = ready(register(wire.clone(), "VAULTAAA", None, &w.zk));
    let mut sibling = ready(register(Inside::new(&w.url, 0), "VAULTAAA", Some(a.account_secret()), &w.zk));
    let mut third = ready(register(Inside::new(&w.url, 0), "VAULTAAA", Some(a.account_secret()), &w.zk));
    let mut all = [&mut a, &mut sibling, &mut third].map(|c| {
        c.sync(0).unwrap();
        c
    });
    for c in &mut all {
        c.migrate_to_vault(None).unwrap();
    }
    for _ in 0..3 {
        for c in &mut all {
            c.vault_sync().unwrap();
            c.maintenance().unwrap();
        }
    }
    let number = all[2].device_number();
    assert!(all.iter().all(|c| c.has_vault()));
    let mut saved = a.saved();
    drop(a);
    let friend = register(Inside::new(&w.url, 0), "VAULTBBB", None, &w.zk);
    sibling.remove_device(number).unwrap();
    sibling.set_friend(friend.user_id(), Some("under the new key".into()), None).unwrap();
    sibling.write_storage().unwrap();
    saved.state.storage_fetched = false;
    let a = Held::new(ready(again(&w, &wire, &saved)), &wire);
    sync(&a).1.unwrap();
    let friends = a.with(|c| c.friends());
    let named = friends.iter().any(|f| f.name.as_deref() == Some("under the new key"));
    let locked = a.with(|c| c.saved()).state.storage_locked;
    assert!(named && !locked, "locked {locked}: {:?}", friends.iter().map(|f| &f.name).collect::<Vec<_>>());
    a.check("a new vault key");
}

/// The same with a change of this device's own to write: the sibling's record is read, with the key the vault has now,
/// before this device writes again.
#[test]
fn a_record_under_a_new_vault_key_is_read_before_it_is_written_again() {
    let w = world_with(true);
    let ready = |mut client: Client| {
        client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
        client.set_vault_enforced(true).unwrap();
        client
    };
    let wire = Wire::new(&w);
    let mut a = ready(register(wire.clone(), "RECORDAAA", None, &w.zk));
    let mut sibling = ready(register(Inside::new(&w.url, 0), "RECORDAAA", Some(a.account_secret()), &w.zk));
    let mut third = ready(register(Inside::new(&w.url, 0), "RECORDAAA", Some(a.account_secret()), &w.zk));
    let mut all = [&mut a, &mut sibling, &mut third].map(|c| {
        c.sync(0).unwrap();
        c
    });
    for c in &mut all {
        c.migrate_to_vault(None).unwrap();
    }
    for _ in 0..3 {
        for c in &mut all {
            c.vault_sync().unwrap();
            c.maintenance().unwrap();
        }
    }
    let number = all[2].device_number();
    let friend = register(Inside::new(&w.url, 0), "RECORDBBB", None, &w.zk);
    let a = Held::new(a, &wire);
    sibling.remove_device(number).unwrap();
    sibling.set_requests_open(false).unwrap();
    sibling.write_storage().unwrap();
    a.with(|c| c.set_friend(friend.user_id(), Some("mine".into()), None)).unwrap();
    a.wire.take();
    shared::write_storage(&a).unwrap();
    let asked = a.wire.take();
    let puts = asked.iter().filter(|(_, r)| r == "PUT /v1/storage").count();
    assert_eq!(puts, 2, "refused, then taken: {asked:?}");
    assert!(asked.iter().all(|(locked, r)| !locked || writes(r)), "asked under the lock: {asked:?}");
    assert!(!a.with(|c| c.saved()).state.storage_locked && !a.with(|c| c.requests_open()), "the sibling's choice");
}

/// Two devices taken out in one sync, the account's own first: the inbox is read before each goes, for what it sent
/// last.
#[test]
fn a_device_taken_out_late_loses_no_message() {
    let w = world();
    let (a, old) = friends(&w, "LATE");
    let new = register(Inside::new(&w.url, 0), "LATEBBB", Some(old.account_secret()), &w.zk);
    let (me, user) = (a.with(|c| c.user_id().to_owned()), old.user_id().to_owned());
    let secret = a.with(|c| c.account_secret());
    let mut own = register(Inside::new(&w.url, 0), "LATEAAA", Some(secret), &w.zk);
    let mut third = register(Inside::new(&w.url, 0), "LATEAAA", Some(secret), &w.zk);
    own.maintenance().unwrap();
    a.with(|c| c.maintenance()).unwrap();
    third.remove_device(own.device_number()).unwrap();
    // B's new phone is known here, no session with it yet, and a message for B waits.
    a.wire.hook(|_, _| Some(Err("offline".into())));
    // Within the hold, so on its thread.
    a.with(|c| c.deliver_here(true));
    _ = a.with(|c| c.send(&user, text("to B")));
    a.with(|c| c.deliver_here(false));
    a.wire.itself();
    let mut saved = a.with(|c| c.saved());
    saved.state.own_roster_at = 1;
    let slot = new.device_number();
    let key = new.device_key();
    let contact = saved.state.contacts.get_mut(&user).unwrap();
    if !contact.devices.iter().any(|d| d.key == key) {
        contact.devices.push(oy_client::state::Slot { key, slot });
    }
    saved.state.outbox.iter_mut().for_each(|item| item.payloads.clear());
    assert!(!saved.state.siblings.is_empty(), "the own device going is known");
    let a = Held::new(again(&w, &a.wire, &saved), &a.wire);
    // Right after the inbox was read for the own one, B's old phone sends its last, and the new one takes it out.
    let (mut phones, sent) = (Some((old, new)), Arc::new(Mutex::new(false)));
    let went = sent.clone();
    a.wire.meanwhile(move |method, path| {
        if method == "GET" && path.starts_with("/v1/inbox") {
            if let Some((mut old, mut new)) = phones.take() {
                old.send(&me, text("the last")).unwrap();
                new.remove_device(old.device_number()).unwrap();
                *went.lock().unwrap() = true;
            }
        }
    });
    let mut came = Vec::new();
    for _ in 0..4 {
        let (events, ended) = sync(&a);
        ended.unwrap();
        came.extend(texts(&events));
        _ = shared::after_sync(&a);
    }
    assert!(*sent.lock().unwrap());
    assert_eq!(came, ["the last"]);
}

/// One photo for two chats, while others save: asked is without the lock, one upload serves both, and its number is
/// named in a hold of its own, once.
#[test]
fn a_photo_for_several_chats_asks_nothing_under_the_lock() {
    let w = world();
    let (a, b) = friends(&w, "PHOTO");
    let c = register(Inside::new(&w.url, 0), "PHOTOCCC", None, &w.zk);
    let turns = shared::Turns::default();
    a.wire.take();
    let mut sent = Vec::new();
    for to in [b.user_id(), c.user_id()] {
        let target = shared::Target::User(to.to_owned());
        let (media, ciphertext) = oy_client::media::seal(b"a dog", 1, 1).unwrap();
        let (media, _) = shared::upload_shared(&a, &turns, &target, "pick", &media, &ciphertext).unwrap();
        shared::send(&a, &target, Demo::Media(media.clone())).unwrap();
        sent.push(media);
    }
    assert_eq!(sent[0], sent[1], "one upload");
    let asked = a.wire.take();
    let of = |asked: &[(bool, String)], what: &str| {
        asked.iter().filter(|(_, r)| r.starts_with(what)).cloned().collect::<Vec<_>>()
    };
    assert_eq!(of(&asked, "PUT /v1/blobs/").len(), 1, "{asked:?}");
    assert_eq!(of(&asked, "POST /v1/blobs/").len(), 1, "whether the hub knows it, once: {asked:?}");
    let held: Vec<_> = asked.iter().filter(|(locked, r)| *locked && !writes(r)).collect();
    assert!(held.is_empty(), "{held:?}");
    a.with(|c| c.age_shared_media_for_tests());
    a.wire.take();
    for _ in 0..3 {
        shared::maintenance(&a, false).unwrap();
        shared::after_sync(&a).unwrap();
    }
    let asked = a.wire.take();
    let named = of(&asked, "POST /v1/blobs/");
    assert!(named.len() == 1 && writes(&named[0].1), "{asked:?}");
}

/// An own device known only now writes while the hub cannot give the vault: its message waits here, saved before the hub
/// is told it is taken, what others wrote after it comes, nobody else is asked less for it, and it comes later, once.
#[test]
fn an_own_new_device_s_message_waits_for_the_vault() {
    let w = world_with(true);
    let ready = |mut client: Client| {
        client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
        client.set_vault_enforced(true).unwrap();
        client
    };
    let around = |clients: &mut [&mut Client]| {
        for _ in 0..3 {
            for c in clients.iter_mut() {
                c.vault_sync().unwrap();
                c.maintenance().unwrap();
                c.acknowledge_only(|_| true);
            }
        }
    };
    let wire = Wire::new(&w);
    let mut a = ready(register(wire.clone(), "OWNNEW", None, &w.zk));
    let mut friend = register(Inside::new(&w.url, 0), "OWNNEWFRIEND", None, &w.zk);
    friend.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
    befriend(&mut a, &mut friend);
    let mut by = ready(register(Inside::new(&w.url, 0), "OWNNEW", Some(a.account_secret()), &w.zk));
    for c in [&mut a, &mut by] {
        c.sync(0).unwrap();
        c.migrate_to_vault(None).unwrap();
    }
    around(&mut [&mut a, &mut by]);
    // Let in by the other one: A does not hear of it.
    let (secret, admit) = (by.account_secret(), by.admit_device().unwrap());
    let scope = oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap();
    let (line, store) = (Inside::new(&w.url, 0), Arc::new(Memory::<Demo>::default()));
    let push = oy_client::Push::none();
    let new = Client::register_admitted(line, store, [8; 32], "OWNNEW", secret, admit, None, push, scope).unwrap();
    let mut new = ready(new);
    new.set_zk_params(&w.zk).unwrap();
    around(&mut [&mut new, &mut by]);
    assert!(a.has_vault() && by.has_vault() && new.has_vault());
    let (me, them) = (a.user_id().to_owned(), friend.user_id().to_owned());
    let by_new = new.device_key();
    new.send(&them, text("from the new one")).unwrap();
    friend.send(&me, text("behind it")).unwrap();
    for _ in 0..3 {
        friend.maintenance().unwrap();
    }
    assert_eq!(friend.waiting(), 0, "{:?}", friend.drop_reasons());

    let a = Held::new(a, &wire);
    let all = |events: Vec<Event<Demo>>| -> Vec<String> {
        let said = |event: &Event<Demo>| match event {
            Event::Message { content: Demo::Text(t), .. } | Event::Sent { content: Demo::Text(t), .. } => {
                Some(t.clone())
            }
            _ => None,
        };
        events.iter().filter_map(said).collect()
    };
    a.wire.hook(|_, path| path.starts_with("/v1/vault").then(|| Ok(Response { status: 503, body: Vec::new() })));
    a.wire.take();
    let mut came = Vec::new();
    for _ in 0..3 {
        let (events, ended) = sync(&a);
        ended.unwrap();
        came.extend(all(events));
        a.with(|c| c.acknowledge_only(|_| true));
    }
    assert_eq!(came, ["behind it"], "{:?}", a.with(|c| c.drop_reasons().to_vec()));
    let asked = a.wire.take();
    let vault = asked.iter().filter(|(_, r)| r.contains("/v1/vault")).count();
    assert!((1..=3).contains(&vault), "{asked:?}");
    // It waits in what is saved, with what else that device wrote and nobody else's, and nothing is held for it that
    // others need.
    let parked = a.store.last().unwrap().state.deferred.clone();
    let its = |payload: &Vec<u8>| payload.windows(32).any(|part| part == by_new);
    assert!(!parked.is_empty() && parked.iter().all(its), "{} wait", parked.len());
    assert_eq!(a.with(|c| c.dropped()), 0, "{:?}", a.with(|c| c.drop_reasons().to_vec()));
    assert_eq!(a.with(|c| c.under_way()), Vec::<String>::new());
    shared::send(&a, &shared::Target::User(them), text("goes at once")).unwrap();
    assert!(drain(&mut friend).contains(&"goes at once".to_owned()));

    a.wire.itself();
    for _ in 0..3 {
        a.with(|c| c.pass_time_for_tests(61_000));
        a.with(|c| c.reset_recovery_limits_for_tests());
        came.extend(all(sync(&a).0));
        came.extend(all(shared::after_sync(&a).unwrap()));
        a.with(|c| c.acknowledge_only(|_| true));
    }
    assert_eq!(came, ["behind it", "from the new one"], "{:?}", a.with(|c| c.drop_reasons().to_vec()));
    assert_eq!(a.with(|c| (c.deferred(), c.dropped())), (0, 0), "{:?}", a.with(|c| c.drop_reasons().to_vec()));
}

/// The keychain door asks nothing under the lock but its one write, before which its secret is saved: with the answer
/// lost and the app started again it is the same door, never a second.
#[test]
fn a_keychain_door_is_made_once_and_asked_for_without_the_lock() {
    let w = world_with(true);
    for (n, lost) in [false, true].into_iter().enumerate() {
        let ready = |mut client: Client| {
            client.set_vault_scope(oy_client::vault::VaultScope::new("test.example", mesh_harness::APP).unwrap());
            client.set_vault_enforced(true).unwrap();
            client
        };
        let name = format!("DOOR{n}");
        let mut first = ready(register(Inside::new(&w.url, 0), &name, None, &w.zk));
        let wire = Wire::new(&w);
        let mut second = ready(register(wire.clone(), &name, Some(first.account_secret()), &w.zk));
        second.sync(0).unwrap();
        first.sync(0).unwrap();
        first.migrate_to_vault(None).unwrap();
        first.keychain_door_saved().unwrap();
        for _ in 0..3 {
            second.sync(0).unwrap();
            second.vault_sync().unwrap();
            first.vault_sync().unwrap();
        }
        assert!(second.has_vault());
        let doors = |c: &Client| c.vault_doors().iter().filter(|d| d.kind == oyip::net::vault::DOOR_KEYCHAIN).count();
        let before = doors(&second);
        let mut a = Held::new(second, &wire);
        let (store, saved) = (a.store.clone(), Arc::new(Mutex::new(Vec::new())));
        let noted = saved.clone();
        wire.hook(move |method, path| {
            if method == "PUT" && path.starts_with("/v1/vault") {
                noted.lock().unwrap().push(store.last().and_then(|s| s.state.keychain_door_due));
            }
            None
        });
        if lost {
            *wire.lost.lock().unwrap() = Some("PUT /v1/vault");
            _ = shared::keychain_door(&a, &[]);
            assert!(wire.lost.lock().unwrap().is_none(), "written, and the answer lost");
            a.check("the door, its answer lost");
            let left = a.store.last().unwrap();
            wire.itself();
            a = Held::new(ready(again(&w, &wire, &left)), &wire);
        }
        let secret = shared::keychain_door(&a, &[]).unwrap();
        a.check("the door");
        let saved = saved.lock().unwrap().clone();
        assert!(
            !saved.is_empty() && saved.iter().all(|due| *due == Some(secret)),
            "saved before the write, the same one"
        );
        assert_eq!(shared::keychain_door(&a, &[]).unwrap(), secret, "until the app has it");
        a.with(|c| c.keychain_door_saved()).unwrap();
        assert_eq!(shared::keychain_door(&a, &[secret]).unwrap(), secret);
        first.vault_sync().unwrap();
        assert_eq!((a.with(|c| doors(c)), doors(&first)), (before + 1, before + 1), "one door more");
    }
}
