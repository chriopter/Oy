//! Several fetches of one client at once, as the apps have them (a listener, the app opened, a silent push), with new
//! senders waiting: who they are is asked once, and nobody waits for a fetch that hangs or broke off.

use super::*;
use std::sync::mpsc::channel;
use std::sync::Barrier;
use std::time::Instant;

type Hook = Box<dyn Fn(&str, &[u8]) + Send + Sync>;

/// A line that tells of each request before it goes: to hold it up, or to count.
struct Hooked(Arc<dyn Transport>, Mutex<Arc<Hook>>);

impl Transport for Hooked {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let hook = self.1.lock().unwrap().clone();
        hook(path, body);
        self.0.request(method, path, headers, body)
    }
}

impl Hooked {
    fn on(&self, hook: impl Fn(&str, &[u8]) + Send + Sync + 'static) {
        *self.1.lock().unwrap() = Arc::new(Box::new(hook));
    }
}

struct World {
    url: String,
    zk: Vec<u8>,
    me: Mutex<Client>,
    friend: Client,
    line: Arc<Hooked>,
}

fn world(name: &str) -> World {
    let (url, zk) = hub(GROUP_SIZE);
    let hooked = Arc::new(Hooked(line(&url), Mutex::new(Arc::new(Box::new(|_: &str, _: &[u8]| {})))));
    let mut me = client_on(hooked.clone(), &zk, name);
    let mut friend = client(&url, &zk, &format!("{name}FRIEND"));
    me.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    friend.sync(0).unwrap();
    friend.send(me.user_id(), Demo::Text("hi".into())).unwrap();
    me.sync(0).unwrap();
    me.after_sync().unwrap();
    me.acknowledge_only(|_| true);
    World { url, zk, me: Mutex::new(me), friend, line: hooked }
}

impl World {
    /// So many new senders write one Yo each: their texts.
    fn strangers(&self, name: &str, many: usize) -> Vec<String> {
        let to = self.me.lock().unwrap().user_id().to_owned();
        let (url, zk) = (&self.url, &self.zk);
        each(&mut (0..many).collect::<Vec<_>>(), |_, n| {
            let name = format!("{name}X{n}");
            client(url, zk, &name).send(&to, Demo::Text(name.clone())).unwrap();
            name
        })
    }

    fn friend_says(&mut self, text: &str) {
        let to = self.me.lock().unwrap().user_id().to_owned();
        self.friend.send(&to, Demo::Text(text.into())).unwrap();
    }

    /// Lookups from now on, each `ms` slower, and the inbox ids acknowledged.
    fn lookups(&self, ms: u64) -> (Arc<AtomicUsize>, Arc<Mutex<Vec<u64>>>) {
        let (asked, acked) = (Arc::new(AtomicUsize::new(0)), Arc::new(Mutex::new(Vec::new())));
        let (count, ids) = (asked.clone(), acked.clone());
        self.line.on(move |path, body| {
            if path == "/v1/lookup" {
                count.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(ms));
            }
            if path == "/v1/inbox/ack" {
                ids.lock().unwrap().extend(oyip::decode::<oyip::net::api::Ack>(body).unwrap().ids);
            }
        });
        (asked, acked)
    }
}

fn fetch(locked: &impl shared::Locked<Error = Error, Content = Demo>, parts: bool) -> Result<Vec<String>, Error> {
    let (wait, _) = shared::sync_begin(locked, 0)?;
    let response = wait.send();
    shared::sync_end(locked, &wait, response, false, parts).map(texts_of)
}

/// Every text once, nothing dropped or left.
fn all_once(me: &Mutex<Client>, mut got: Vec<String>, mut sent: Vec<String>) {
    let mut me = me.lock().unwrap();
    got.extend(texts_of(me.sync(0).unwrap()));
    got.sort();
    sent.sort();
    assert_eq!(got, sent);
    assert_eq!((me.deferred(), me.dropped()), (0, 0), "{:?}", me.drop_reasons());
}

/// Two and three fetches at once, while others take the client's lock again and again: one lookup for each new sender.
#[test]
fn fetches_at_once_ask_about_a_new_sender_once() {
    const SENDERS: usize = 130;
    for fetches in [2, 3] {
        let mut world = world(&format!("ATONCE{fetches}"));
        let mut sent = world.strangers(&format!("ATONCE{fetches}"), SENDERS);
        world.friend_says("friend");
        sent.push("friend".into());
        let (asked, acked) = world.lookups(2);
        let (got, over, start) = (Mutex::new(Vec::new()), AtomicBool::new(false), Barrier::new(fetches));
        let me = &world.me;
        let slowest = std::thread::scope(|scope| {
            // Whoever reads or sends meanwhile: it holds the lock, and must not wait for a turn.
            scope.spawn(|| {
                while !over.load(Ordering::SeqCst) {
                    let held = me.lock().unwrap();
                    std::thread::sleep(Duration::from_millis(3));
                    drop(held);
                    std::thread::sleep(Duration::from_millis(1));
                }
            });
            let fetching: Vec<_> = (0..fetches)
                .map(|n| {
                    let (got, start) = (&got, &start);
                    scope.spawn(move || {
                        start.wait();
                        let mut slowest = Duration::ZERO;
                        for _ in 0..6 {
                            let began = Instant::now();
                            let texts = fetch(&Shared(me), n > 0).unwrap();
                            slowest = slowest.max(began.elapsed());
                            got.lock().unwrap().extend(texts);
                        }
                        slowest
                    })
                })
                .collect();
            let ended: Vec<_> = fetching.into_iter().map(|t| t.join()).collect();
            over.store(true, Ordering::SeqCst);
            ended.into_iter().map(|t| t.unwrap()).max().unwrap()
        });
        // More only where one waited its 5 s in vain (a machine under heavy load): then it asks itself.
        let asked = asked.load(Ordering::SeqCst);
        let waited_out = slowest >= Duration::from_secs(5);
        assert!(asked == SENDERS || waited_out, "{fetches} at once: {asked} lookups, the slowest took {slowest:?}");
        println!("ASKED {asked} for {SENDERS}, {fetches} at once, the slowest took {slowest:?}");
        all_once(me, got.into_inner().unwrap(), sent);
        let acked: std::collections::BTreeSet<u64> = acked.lock().unwrap().iter().copied().collect();
        assert_eq!(acked.len(), SENDERS + 1, "the hub was told of each");
    }
}

/// A client whose caller goes away in the middle: an error for its lock, or a panic between two requests.
struct Breaks<'a> {
    me: &'a Mutex<Client>,
    after: AtomicUsize,
    panics: bool,
}

impl Breaks<'_> {
    fn over(&self) -> bool {
        self.after.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| Some(n.saturating_sub(1))).unwrap() <= 1
    }
}

impl shared::Locked for Breaks<'_> {
    type Error = Error;
    type Content = Demo;

    fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, Error> {
        if !self.panics && self.over() {
            return Err(Error::Network("broken off".into()));
        }
        Ok(step(&mut self.me.lock().unwrap()))
    }

    fn current(&self) -> Result<(), Error> {
        assert!(!self.panics || !self.over(), "broken off, as the test wants it");
        Ok(())
    }
}

/// Three fetches at once, one of them broken off at each point in turn: the others go on at once, and each Yo is shown
/// once.
#[test]
fn a_fetch_broken_off_frees_its_turn_and_loses_nothing() {
    let world = world("BROKEN");
    let mut sent = Vec::new();
    let got = Mutex::new(Vec::new());
    for (n, panics) in [(2, false), (3, false), (4, false), (5, false), (1, true), (2, true), (4, true)] {
        sent.extend(world.strangers(&format!("BR{n}{}", u8::from(panics)), 30));
        world.lookups(5);
        let me = &world.me;
        std::thread::scope(|scope| {
            let breaks = scope.spawn(move || {
                let breaks = Breaks { me, after: AtomicUsize::new(n), panics };
                let gone = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| fetch(&breaks, true)));
                gone.unwrap_or_else(|_| Err(Error::Network("a panic".into())))
            });
            for _ in 0..2 {
                scope.spawn(|| {
                    for _ in 0..3 {
                        let texts = fetch(&Shared(me), true).unwrap();
                        got.lock().unwrap().extend(texts);
                    }
                });
            }
            // Not broken off after all: what it was given counts.
            got.lock().unwrap().extend(breaks.join().unwrap().unwrap_or_default());
        });
        // Nobody has the turn any more.
        sent.extend(world.strangers(&format!("THEN{n}{}", u8::from(panics)), 1));
        let began = Instant::now();
        got.lock().unwrap().extend(fetch(&Shared(me), true).unwrap());
        assert!(began.elapsed() < Duration::from_secs(4), "{n} {panics}: waited {:?}", began.elapsed());
    }
    all_once(&world.me, got.into_inner().unwrap(), sent);
}

/// A fetch hangs in its lookups. One with nobody unknown to ask about shows a friend's Yo at once; one with the same
/// new senders waits a few seconds without the client's lock, then asks itself. Nothing is shown twice once the first
/// goes on.
#[test]
fn a_fetch_that_hangs_holds_up_no_friend() {
    let mut world = world("HANGS");
    world.friend_says("first");
    let early = shared::sync_begin(&Shared(&world.me), 0).unwrap().0;
    let friends = early.send();
    let mut sent = world.strangers("HANGS", 3);
    let (goes_on, waits) = channel::<()>();
    let (waits, asked) = (Arc::new(Mutex::new(waits)), Arc::new(AtomicUsize::new(0)));
    let count = asked.clone();
    // The first three lookups, all of the first fetch, hang until the test lets go.
    world.line.on(move |path, _| {
        if path == "/v1/lookup" && count.fetch_add(1, Ordering::SeqCst) < 3 {
            _ = waits.lock().unwrap().recv();
        }
    });
    let mut got = Vec::new();
    std::thread::scope(|scope| {
        let (me, friend) = (&world.me, &mut world.friend);
        // Whatever fails below, the scope ends.
        let goes_on = goes_on;
        let hangs = scope.spawn(move || fetch(&Shared(me), true).unwrap());
        while asked.load(Ordering::SeqCst) < 3 {
            assert!(!hangs.is_finished());
            std::thread::sleep(Duration::from_millis(5));
        }
        let began = Instant::now();
        let shown = texts_of(shared::sync_end(&Shared(me), &early, friends, false, true).unwrap());
        assert_eq!(shown, ["first"]);
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        got.extend(shown);

        let to = me.lock().unwrap().user_id().to_owned();
        friend.send(&to, Demo::Text("second".into())).unwrap();
        let began = Instant::now();
        let other = scope.spawn(move || (fetch(&Shared(me), true).unwrap(), began.elapsed()));
        // The client's lock is free all the while.
        while !other.is_finished() {
            let asks = Instant::now();
            drop(me.lock().unwrap());
            assert!(asks.elapsed() < Duration::from_secs(2), "the lock was held for {:?}", asks.elapsed());
            std::thread::sleep(Duration::from_millis(20));
        }
        let (shown, took) = other.join().unwrap();
        assert_eq!(shown.len(), 4, "{shown:?}");
        assert!(took >= Duration::from_secs(4) && took < Duration::from_secs(12), "{took:?}");
        got.extend(shown);
        drop(goes_on);
        got.extend(hangs.join().unwrap());
    });
    sent.extend(["first".to_owned(), "second".to_owned()]);
    all_once(&world.me, got, sent);
}
