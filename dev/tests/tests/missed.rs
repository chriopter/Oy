//! That messages are missing at a device (spec 3.2, "Left out") is told once whatever happens to the word for it, and
//! never makes a listener ask without a pause. Every fetch is counted and timed. `MISSED_MINUTE=1`: each window a whole
//! minute with the apps' 25 s polls, else short ones.
use oy_client::demo::Demo;
use oy_client::state::State;
use oy_client::vault::VaultScope;
use oy_client::{Push, Response, Saved, Store, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

type Client = oy_client::Client<Demo>;

/// What a device's inbox holds here.
const MOST: u32 = 4;

struct Http(String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request = self.1.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = request.header(oyip::net::api::HEADER_APP, "demo/cli/1").send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(1 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// What becomes of the device's word that it was told (`DELETE /inbox/missed`).
const ARRIVES: u8 = 0;
const NO_NETWORK: u8 = 1;
const HUB_FAILS: u8 = 2;
const ANSWER_LOST: u8 = 3;

/// The device's requests about its inbox: what, the answer, how long it took.
struct Line(Arc<dyn Transport>, AtomicU8, Mutex<Vec<(String, u16, Duration)>>);

impl Transport for Line {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let began = Instant::now();
        let word = path == oyip::net::api::INBOX_MISSED;
        let answer = match self.1.load(Ordering::Relaxed) {
            NO_NETWORK if word => Err("no network".into()),
            HUB_FAILS if word => Ok(Response { status: 503, body: Vec::new() }),
            ANSWER_LOST if word => {
                self.0.request(method, path, headers, body).and_then(|_| Err("the answer was lost".into()))
            }
            _ => self.0.request(method, path, headers, body),
        };
        if word || path.starts_with("/v1/inbox?") {
            let status = answer.as_ref().map_or(0, |a| a.status);
            self.2.lock().unwrap().push((format!("{method} {path}"), status, began.elapsed()));
        }
        answer
    }
}

fn line(url: &str) -> Arc<Line> {
    let http = || Arc::new(Http(url.to_owned(), reqwest::blocking::Client::new()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let inside = Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq]));
    Arc::new(Line(inside, AtomicU8::new(ARRIVES), Mutex::default()))
}

fn hub() -> (String, Vec<u8>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.add_devices = true;
            demo.limits.max_pending_per_device = MOST;
            let (zk, limits) = (demo.zk_params.clone(), demo.limits.clone());
            let config = Config { apps: vec![demo], limits, ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk)).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).unwrap();
    (url, zkgroup::serialize(&secret.get_public_params()))
}

/// A device that was off, its inbox read to its end since, the hub's note that messages are missing still there and its
/// app not told: as saved.
struct Off {
    url: String,
    zk: Vec<u8>,
    saved: Saved<Demo>,
}

impl Off {
    fn new(name: &str) -> Off {
        let (url, zk) = hub();
        let ready = |mut client: Client| {
            client.set_zk_params(&zk).unwrap();
            client.set_vault_scope(VaultScope::new("test.example", "demo").unwrap());
            client
        };
        let register = |name: &str, secret| {
            ready(Client::register_username(line(&url), name, secret, None, Push::none()).unwrap())
        };
        let settle = |all: [&mut Client; 3]| {
            for c in all {
                c.sync(0).unwrap();
                c.after_sync().unwrap();
            }
        };
        let mut friend = register(&format!("{name}PAL"), None);
        let mut used = register(name, None);
        let mut off = register(name, Some(used.account_secret()));
        friend.send(used.user_id(), Demo::Text("hello".into())).unwrap();
        used.sync(0).unwrap();
        used.accept(friend.user_id()).unwrap();
        for _ in 0..4 {
            settle([&mut friend, &mut used, &mut off]);
        }
        for i in 0..MOST + 2 {
            friend.send(used.user_id(), Demo::Text(i.to_string())).unwrap();
            used.sync(0).unwrap();
            used.after_sync().unwrap();
        }
        for _ in 0..3 {
            off.sync(0).unwrap();
            off.acknowledge_only(|_| true);
            off.after_sync().unwrap();
        }
        assert!(off.missed(), "the hub said it");
        Off { url, zk, saved: off.saved() }
    }

    fn opened(&self, guest: bool) -> (Client, Arc<Line>) {
        let line = line(&self.url);
        let mut client = match guest {
            true => Client::restore_guest(line.clone(), &self.saved).unwrap(),
            false => Client::restore(line.clone(), &self.saved).unwrap(),
        };
        client.set_zk_params(&self.zk).unwrap();
        client.set_vault_scope(VaultScope::new("test.example", "demo").unwrap());
        (client, line)
    }
}

/// An app's listener for a while, in front or not: how often it said that messages are missing. At most one of its long
/// polls (`quick`) comes back before its time, so it asks no more often than those take.
fn listens(what: &str, client: &mut Client, line: &Line, front: bool, quick: usize) -> usize {
    let (time, wait) = match std::env::var("MISSED_MINUTE").is_ok() {
        true => (Duration::from_secs(60), 25),
        false => (Duration::from_secs(9), 3),
    };
    line.2.lock().unwrap().clear();
    let (began, mut told) = (Instant::now(), 0);
    while began.elapsed() < time {
        client.sync(wait).unwrap();
        client.after_sync().unwrap();
        told += usize::from(front && client.take_missed().unwrap_or(false));
    }
    let log = std::mem::take(&mut *line.2.lock().unwrap());
    let polls: Vec<_> = log.iter().filter(|(what, ..)| what.starts_with("GET")).collect();
    let early = polls.iter().filter(|(.., took)| *took < Duration::from_secs(wait) * 9 / 10).count();
    let minutes = began.elapsed().as_secs_f64() / 60.0;
    println!(
        "{what}: {:.1} fetches a minute ({} in {:.0} s, {early} answered at once), {} words to the hub, told {told}",
        polls.len() as f64 / minutes,
        polls.len(),
        minutes * 60.0,
        log.len() - polls.len()
    );
    assert!(early <= quick, "{what}: {log:?}");
    assert!(polls.len() <= time.as_secs().div_ceil(wait) as usize + quick, "{what}: {log:?}");
    assert!(log.len() - polls.len() <= polls.len(), "{what}: at most a word after each fetch: {log:?}");
    told
}

/// The device's word does not get through, for whatever reason, and it fetches on: told once it does, and only then.
#[test]
fn a_word_that_does_not_get_through_makes_no_loop_and_loses_nothing() {
    let tries = [("NONET", NO_NETWORK), ("HUBFAIL", HUB_FAILS), ("NOANSWER", ANSWER_LOST)].map(|(name, fails)| {
        std::thread::spawn(move || {
            let off = Off::new(name);
            let (mut app, line) = off.opened(false);
            line.1.store(fails, Ordering::Relaxed);
            assert_eq!(listens(&format!("1 {name}, failing"), &mut app, &line, true, 1), 0);
            assert!(app.missed(), "kept");
            line.1.store(ARRIVES, Ordering::Relaxed);
            assert_eq!(listens(&format!("1 {name}, through again"), &mut app, &line, true, 0), 1);
            let (mut app, line) = off.opened(false);
            assert_eq!(listens(&format!("1 {name}, started again"), &mut app, &line, true, 0), 0, "once");
        })
    });
    tries.into_iter().for_each(|t| t.join().unwrap());
}

/// An app that ends before it told anybody forgets it: the hub says it again to the next one, at once, and only until
/// one told it.
#[test]
fn an_app_started_again_before_it_told_hears_it_again() {
    let off = Off::new("RESTART");
    for start in 1..=2 {
        let (mut app, line) = off.opened(false);
        assert_eq!(listens(&format!("2 start {start}, behind"), &mut app, &line, false, 1), 0);
        assert!(app.missed());
        assert_eq!(app.take_missed_of(&line, NO_NETWORK), None, "the word lost, then the app ends");
    }
    let (mut app, line) = off.opened(false);
    assert_eq!(listens("2 start 3, in front", &mut app, &line, true, 1), 1);
    let (mut app, line) = off.opened(false);
    assert_eq!(listens("2 start 4, in front", &mut app, &line, true, 0), 0, "once");
}

/// A guest (an iPhone's notification extension) cannot say it: it does not ask, is answered as before, and leaves it to
/// the app.
#[test]
fn a_guest_leaves_it_to_the_app() {
    let off = Off::new("GUEST");
    for push in 1..=3 {
        let (mut guest, line) = off.opened(true);
        guest.sync(0).unwrap();
        guest.after_sync().unwrap();
        assert!(!guest.missed() && !guest.take_missed().unwrap());
        let log = line.2.lock().unwrap().clone();
        println!("3 push {push}: {} fetches", log.len());
        assert!((1..=2).contains(&log.len()), "{log:?}");
        assert!(log.iter().all(|(what, status, _)| !what.contains("missed") && *status != 209), "{log:?}");
    }
    let (mut guest, line) = off.opened(true);
    assert_eq!(listens("3 a guest that listens", &mut guest, &line, true, 0), 0);
    let (mut app, line) = off.opened(false);
    assert_eq!(listens("3 the app after it", &mut app, &line, true, 1), 1);
    let (mut app, line) = off.opened(false);
    assert_eq!(listens("3 the app again", &mut app, &line, true, 0), 0, "once");
}

/// The device's disk: what was saved last, how often, and whether it is full.
#[derive(Default)]
struct Disk(Mutex<Option<Saved<Demo>>>, AtomicUsize, AtomicBool);

impl Store<Demo> for Disk {
    fn save_state(&self, state: &State<Demo>, records: oy_client::signal::Entries) -> Result<(), String> {
        if self.2.load(Ordering::Relaxed) {
            return Err("the disk is full".into());
        }
        *self.0.lock().unwrap() = Some(Saved::of(state, &records));
        self.1.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
}

impl Off {
    fn on_disk(&self) -> (Client, Arc<Line>, Arc<Disk>) {
        let (mut app, line) = self.opened(false);
        let disk = Arc::new(Disk::default());
        app.persist_to(disk.clone(), [42; 32]).unwrap();
        disk.1.store(0, Ordering::Relaxed);
        (app, line, disk)
    }

    /// The device as `disk` has it, after its app ended.
    fn after(&self, disk: &Disk) -> Off {
        Off { url: self.url.clone(), zk: self.zk.clone(), saved: disk.0.lock().unwrap().clone().unwrap() }
    }
}

/// The hub took the word, its answer was lost, and the app ended: the next one says it, once, though the hub forgot it.
/// A guest in between leaves it. One save before the word however often it is sent, one after it.
#[test]
fn an_answer_lost_and_an_app_that_ends_lose_nothing() {
    let off = Off::new("LOSTEND");
    let (mut app, line, disk) = off.on_disk();
    assert_eq!(listens("4 the answers lost", &mut app, &line, false, 1), 0);
    disk.1.store(0, Ordering::Relaxed);
    for _ in 0..3 {
        assert_eq!(app.take_missed_of(&line, ANSWER_LOST), None);
    }
    assert_eq!(disk.1.load(Ordering::Relaxed), 1, "saved once");
    drop(app);
    let off = off.after(&disk);
    let (mut guest, _) = off.opened(true);
    let beside = Arc::new(Disk::default());
    guest.persist_to(beside.clone(), [42; 32]).unwrap();
    guest.sync(0).unwrap();
    assert!(!guest.take_missed().unwrap());
    let off = off.after(&beside);
    let (mut app, line, disk) = off.on_disk();
    assert!(app.missed());
    assert_eq!(listens("4 started again", &mut app, &line, true, 0), 1);
    drop(app);
    let (mut app, line) = off.after(&disk).opened(false);
    assert_eq!(listens("4 and again", &mut app, &line, true, 0), 0, "once");
}

/// A full disk: told as before without the save. Full only after it was saved as not told: told once there is room, not
/// at every start.
#[test]
fn a_full_disk_neither_hides_nor_repeats_it() {
    let off = Off::new("FULL");
    let (mut app, _, disk) = off.on_disk();
    app.sync(0).unwrap();
    disk.2.store(true, Ordering::Relaxed);
    assert!(app.take_missed().unwrap());
    assert!(!app.take_missed().unwrap(), "once");

    let off = Off::new("FULLATER");
    let (mut app, line, disk) = off.on_disk();
    app.sync(0).unwrap();
    assert_eq!(app.take_missed_of(&line, NO_NETWORK), None);
    disk.2.store(true, Ordering::Relaxed);
    for _ in 0..2 {
        assert_eq!(app.take_missed_of(&line, ARRIVES), None, "it could not be noted as told");
    }
    disk.2.store(false, Ordering::Relaxed);
    assert!(app.take_missed().unwrap());
    let (mut app, _) = off.after(&disk).opened(false);
    app.sync(0).unwrap();
    assert!(!app.take_missed().unwrap(), "once");
}

trait Told {
    fn take_missed_of(&mut self, line: &Line, word: u8) -> Option<bool>;
}

impl Told for Client {
    /// `take_missed` with its word to the hub faring as `word`; none: an error.
    fn take_missed_of(&mut self, line: &Line, word: u8) -> Option<bool> {
        line.1.store(word, Ordering::Relaxed);
        self.take_missed().ok()
    }
}
