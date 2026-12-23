//! What a device sent before its account removed it, read by a friend only afterwards (spec 3.2).

use oy_client::demo::Demo;
use oy_client::vault::{Migrated, VaultScope};
use oy_client::{Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use std::io::Read;
use std::sync::{Arc, Mutex};

type Client = oy_client::Client<Demo>;

fn hub() -> (String, Vec<u8>, Arc<Hub>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.add_devices = true;
            demo.vault = true;
            demo.vault_enforce = true;
            let zk = demo.zk_params.clone();
            let config = Config { apps: vec![demo], ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk, hub.clone())).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk, hub) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).expect("the app's zk params");
    (url, zkgroup::serialize(&secret.get_public_params()), hub)
}

type Kept = Vec<(String, Vec<(String, String)>, Vec<u8>)>;

/// The line to a hub. While `hold` is there, what goes to an inbox is taken and kept in it, as by a node whose Yos the
/// others do not have yet.
/// `hidden`: a device the lookups leave out, as a dormant one.
struct Line(Arc<dyn Transport>, Mutex<Option<Kept>>, Mutex<Option<[u8; 32]>>);

impl Line {
    fn new(url: &str) -> Arc<Line> {
        let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
        let http = || Arc::new(Http(url.to_owned(), reqwest::blocking::Client::new()));
        Arc::new(Line(
            Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq])),
            Mutex::new(None),
            Mutex::new(None),
        ))
    }

    fn deliver_kept(&self) -> usize {
        let kept = self.1.lock().unwrap().take().unwrap();
        for (path, headers, body) in &kept {
            let status = self.request("POST", path, headers, body).unwrap().status;
            assert_eq!(status, 202, "{path}");
        }
        kept.len()
    }
}

impl Transport for Line {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if let (Some(kept), "POST", true) = (&mut *self.1.lock().unwrap(), method, path.starts_with("/v1/inbox/")) {
            if path != "/v1/inbox/ack"
                && headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(oyip::net::api::HEADER_ACCESS))
            {
                kept.push((path.to_owned(), headers.to_vec(), body.to_vec()));
                return Ok(Response { status: 202, body: Vec::new() });
            }
        }
        let mut response = self.0.request(method, path, headers, body)?;
        if let (Some(hidden), oyip::net::api::LOOKUP, 200) = (*self.2.lock().unwrap(), path, response.status) {
            let mut found = oyip::net::api::LookupRemoved::read(&response.body).unwrap();
            found.identity.bot.named.found.devices.retain(|d| d.key != hidden);
            response.body = oyip::encode(&found);
        }
        Ok(response)
    }
}

struct Http(String, reqwest::blocking::Client);

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request = self.1.request(method.parse().unwrap(), format!("{}{path}", self.0)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let app = request.header(oyip::net::api::HEADER_APP, "demo/cli/1");
        let response = app.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

fn scope() -> VaultScope {
    VaultScope::new("test.example", "demo").unwrap()
}

fn ready(mut client: Client, zk: &[u8]) -> Client {
    client.set_zk_params(zk).unwrap();
    client.set_vault_scope(scope());
    client
}

fn client(line: Arc<dyn Transport>, zk: &[u8], name: &str) -> Client {
    let mut client = ready(Client::register_username(line, name, None, None, Push::none()).unwrap(), zk);
    assert!(matches!(client.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    client.set_vault_enforced(true).unwrap();
    client
}

fn second(line: Arc<dyn Transport>, zk: &[u8], name: &str, first: &mut Client) -> Client {
    let (secret, admit) = (first.account_secret(), first.admit_device().unwrap());
    let store = Arc::new(oy_client::Memory::<Demo>::default());
    let added = Client::register_admitted(line, store, [8; 32], name, secret, admit, None, Push::none(), scope());
    let mut added = ready(added.unwrap(), zk);
    added.set_vault_enforced(true).unwrap();
    first.vault_sync().unwrap();
    added.vault_sync().unwrap();
    settle(&mut [first, &mut added]);
    added
}

fn reads(me: &mut Client) -> Vec<String> {
    let text = |e| match e {
        Event::Message { content: Demo::Text(text), .. } => Some(text),
        _ => None,
    };
    let texts = me.sync(0).unwrap().into_iter().filter_map(text).collect();
    me.acknowledge_only(|_| true);
    me.after_sync().unwrap();
    texts
}

/// What each owes the others goes and is read, nothing said.
fn settle(clients: &mut [&mut Client]) {
    for _ in 0..3 {
        for c in &mut *clients {
            c.sync(0).unwrap();
            c.acknowledge_only(|_| true);
            c.after_sync().unwrap();
        }
    }
}

/// Two friends, each with the other's key.
fn friends(url: &str, zk: &[u8]) -> (Client, Client) {
    let mut me = client(Line::new(url), zk, "REPLACEDME");
    let mut first = client(Line::new(url), zk, "REPLACEDFRIEND");
    say(&mut me, &first, "hi");
    first.sync(0).unwrap();
    say(&mut first, &me, "hi");
    settle(&mut [&mut me, &mut first]);
    (me, first)
}

fn say(from: &mut Client, to: &Client, text: &str) {
    from.send(to.user_id(), Demo::Text(text.into())).unwrap();
}

/// A friend's device `me` knows, and what it said when it was there held back (`Line`).
struct Gone {
    url: String,
    zk: Vec<u8>,
    hub: Arc<Hub>,
    me: Client,
    first: Client,
    old: Client,
    line: Arc<Line>,
}

impl Gone {
    fn new() -> Gone {
        let (url, zk, hub) = hub();
        let (mut me, mut first) = friends(&url, &zk);
        let line = Line::new(&url);
        let mut old = second(line.clone(), &zk, "REPLACEDFRIEND", &mut first);
        for text in ["known", "known 2"] {
            say(&mut old, &me, text);
            assert_eq!(reads(&mut me), [text], "{:?}", me.drop_reasons());
        }
        me.set_clock(Arc::new(|| oy_client::wall_ms() + 61_000));
        *line.1.lock().unwrap() = Some(Vec::new());
        Gone { url, zk, hub, me, first, old, line }
    }

    /// The old device removed, another in its place (with its number, as days later or from an older hub): `me` learns of it by what that one says.
    fn replaced(&mut self) -> Client {
        self.first.remove_device(self.old.device_number()).unwrap();
        self.hub.numbers_rested();
        let mut new = second(Line::new(&self.url), &self.zk, "REPLACEDFRIEND", &mut self.first);
        assert_eq!(new.device_number(), self.old.device_number());
        say(&mut new, &self.me, "after");
        assert_eq!(reads(&mut self.me), ["after"], "{:?}", self.me.drop_reasons());
        new
    }

    /// What was held back reaches `me` now; the hub took it `ms` from now by its clock.
    fn taken(&mut self, ms: i64) -> Vec<String> {
        self.hub.shift_clock(ms);
        assert!(self.line.deliver_kept() > 0);
        self.hub.shift_clock(0);
        reads(&mut self.me)
    }
}

/// A Yo of the device that took its place is read first: what the hub took from it before is shown all the same, once,
/// and both sessions go on.
#[test]
fn a_yo_from_before_the_removal_is_shown() {
    let mut g = Gone::new();
    say(&mut g.old, &g.me, "before");
    say(&mut g.old, &g.me, "before 2");
    let mut new = g.replaced();
    let dropped = g.me.dropped();
    let again = g.line.1.lock().unwrap().clone();
    assert_eq!(g.taken(-10_000), ["before", "before 2"], "{:?}", g.me.drop_reasons());
    assert_eq!(g.me.dropped(), dropped);
    *g.line.1.lock().unwrap() = again;
    assert_eq!(g.taken(-10_000), [""; 0], "once");
    say(&mut new, &g.me, "after 2");
    assert_eq!(reads(&mut g.me), ["after 2"], "{:?}", g.me.drop_reasons());
    say(&mut g.me, &new, "back");
    assert_eq!(reads(&mut new), ["back"], "{:?}", new.drop_reasons());
}

/// Taken after the removal, or too close to it for the nodes' clocks: not shown, but counted. The clock of the device
/// that sent it says nothing.
#[test]
fn a_yo_from_after_the_removal_is_not_shown() {
    for (ms, hours) in [(0, 0), (-3_000, 0), (0, -2), (60_000, 0), (-3_000, 2)] {
        let mut g = Gone::new();
        g.old.set_clock(Arc::new(move || oy_client::wall_ms().saturating_add_signed(hours * 3_600_000)));
        say(&mut g.old, &g.me, "late");
        g.replaced();
        let dropped = g.me.dropped();
        assert_eq!(g.taken(ms), [""; 0], "{ms} ms, its clock {hours} h off");
        assert_eq!(g.me.dropped(), dropped + 1, "{:?}", g.me.drop_reasons());
    }
}

/// An hour after this device learned of the removal its session is gone, and with a clock set back at once.
#[test]
fn it_is_kept_for_an_hour() {
    for (minutes, shown) in [(50, true), (62, false), (-10, false)] {
        let mut g = Gone::new();
        say(&mut g.old, &g.me, "before");
        g.replaced();
        g.me.set_clock(Arc::new(move || oy_client::wall_ms().saturating_add_signed(61_000 + minutes * 60_000)));
        let got = g.taken(-10_000);
        assert_eq!(got == ["before"], shown, "{minutes} min: {got:?} {:?}", g.me.drop_reasons());
    }
}

/// A Yo parked behind one that waits for the list keeps the time the hub took it.
#[test]
fn a_parked_yo_keeps_its_time() {
    let mut g = Gone::new();
    let mut one = second(Line::new(&g.url), &g.zk, "REPLACEDFRIEND", &mut g.first);
    say(&mut one, &g.me, "one");
    assert_eq!(reads(&mut g.me), ["one"], "{:?}", g.me.drop_reasons());
    // Asked for the list just now: the next new device waits, and the old one's Yo behind it.
    let mut two = second(Line::new(&g.url), &g.zk, "REPLACEDFRIEND", &mut g.first);
    say(&mut two, &g.me, "two");
    say(&mut g.old, &g.me, "before");
    assert_eq!(g.taken(-10_000), [""; 0]);
    assert_eq!(g.me.deferred(), 2, "{:?}", g.me.drop_reasons());
    g.first.remove_device(g.old.device_number()).unwrap();
    g.me.set_clock(Arc::new(|| oy_client::wall_ms() + 130_000));
    assert_eq!(reads(&mut g.me), ["two", "before"], "{:?}", g.me.drop_reasons());
}

/// Added and removed again before it could be asked for: not shown, as no list checked here had it, but counted.
#[test]
fn a_device_never_listed_here_is_not_shown() {
    let (url, zk, _hub) = hub();
    let (mut me, mut first) = friends(&url, &zk);
    let mut one = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
    say(&mut one, &me, "one");
    assert_eq!(reads(&mut me), ["one"], "{:?}", me.drop_reasons());
    let mut two = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
    say(&mut two, &me, "two");
    assert_eq!((reads(&mut me).len(), me.deferred()), (0, 1), "{:?}", me.drop_reasons());
    first.remove_device(two.device_number()).unwrap();
    me.set_clock(Arc::new(|| oy_client::wall_ms() + 61_000));
    let dropped = me.dropped();
    assert_eq!((reads(&mut me).len(), me.deferred(), me.dropped()), (0, 0, dropped + 1), "{:?}", me.drop_reasons());
}

/// A device the hub left out for a while (dormant) and names again is no removed one: its session goes on.
#[test]
fn a_device_that_was_only_dormant_is_heard_again() {
    let (url, zk, _hub) = hub();
    let line = Line::new(&url);
    let mut me = client(line.clone(), &zk, "REPLACEDME");
    let mut first = client(Line::new(&url), &zk, "REPLACEDFRIEND");
    say(&mut me, &first, "hi");
    first.sync(0).unwrap();
    say(&mut first, &me, "hi");
    settle(&mut [&mut me, &mut first]);
    let mut old = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
    say(&mut old, &me, "known");
    assert_eq!(reads(&mut me), ["known"], "{:?}", me.drop_reasons());
    me.set_clock(Arc::new(|| oy_client::wall_ms() + 61_000));
    *line.2.lock().unwrap() = Some(old.device_key());
    let mut new = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
    say(&mut new, &me, "new");
    assert_eq!(reads(&mut me), ["new"], "{:?}", me.drop_reasons());
    *line.2.lock().unwrap() = None;
    for text in ["awake", "awake 2"] {
        say(&mut old, &me, text);
        assert_eq!(reads(&mut me), [text], "{:?}", me.drop_reasons());
    }
    say(&mut me, &old, "back");
    assert_eq!(reads(&mut old), ["back"], "{:?}", old.drop_reasons());
}

/// The same for one whose session is not here or was begun anew: it is heard, and written to, once it is there again.
#[test]
fn a_dormant_device_with_no_session_here_is_heard_and_written_to() {
    for heard_first in [true, false] {
        let (url, zk, _hub) = hub();
        let line = Line::new(&url);
        let mut me = client(line.clone(), &zk, "REPLACEDME");
        let mut first = client(Line::new(&url), &zk, "REPLACEDFRIEND");
        say(&mut me, &first, "hi");
        first.sync(0).unwrap();
        say(&mut first, &me, "hi");
        settle(&mut [&mut me, &mut first]);
        let mut old = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
        say(&mut old, &me, "known");
        assert_eq!(reads(&mut me), ["known"], "{:?}", me.drop_reasons());
        settle(&mut [&mut me, &mut first, &mut old]);
        // Left out a while ago, with nothing kept to open with.
        let device = oy_client::state::Slot { key: old.device_key(), slot: old.device_number() };
        let mut saved = me.saved();
        let learned = oy_client::wall_ms();
        let user = first.user_id().to_owned();
        saved.state.contacts.get_mut(&user).unwrap().devices.retain(|d| *d != device);
        saved.state.gone_devices.push(oy_client::state::GoneDevice { user, device, learned, removed: None });
        let sessions = saved.records.len();
        saved.records.retain(|name, _| !(name.starts_with("s/") && name.ends_with(&format!(".{}", device.slot))));
        assert_eq!(saved.records.len(), sessions - 1);
        me = ready(Client::restore(line, &saved).unwrap(), &zk);
        me.set_vault_enforced(true).unwrap();
        me.set_clock(Arc::new(|| oy_client::wall_ms() + 61_000));
        if heard_first {
            // It begins anew, too.
            let mut saved = old.saved();
            let mine = format!(".{}", me.device_number());
            saved.records.retain(|name, _| !(name.starts_with("s/") && name.ends_with(&mine)));
            old = ready(Client::restore(Line::new(&url), &saved).unwrap(), &zk);
            old.set_vault_enforced(true).unwrap();
            say(&mut old, &me, "awake");
            assert_eq!(reads(&mut me), ["awake"], "{:?}", me.drop_reasons());
        }
        say(&mut me, &old, "to you");
        assert_eq!(me.waiting(), 0, "{heard_first}");
        assert_eq!(reads(&mut old), ["to you"], "{heard_first} {:?}", old.drop_reasons());
    }
}
