//! What a device sent before its account removed it, read by a friend only afterwards (spec 3.2).

use oy_client::demo::Demo;
use oy_client::vault::{Migrated, VaultScope};
use oy_client::{Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::net::api::{Lookup, LookupLate, HEADER_ACCESS, HEADER_GROUP_SEND, LOOKUP, LOOKUP_LATE};
use std::io::Read;
use std::sync::{Arc, Mutex};

type Client = oy_client::Client<Demo>;

fn hub() -> (String, Vec<u8>, Arc<Hub>) {
    hub_with(true)
}

/// `enforce`: the old path off; else the dry run.
fn hub_with(enforce: bool) -> (String, Vec<u8>, Arc<Hub>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.add_devices = true;
            demo.vault = true;
            demo.vault_enforce = enforce;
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
/// `bent`: what becomes of an answer about a device never seen listed.
/// `late`: how often one was asked after.
/// `fails`: what the next question after one gets instead of an answer: this status, or with 0 none at all.
struct Line(
    Arc<dyn Transport>,
    Mutex<Option<Kept>>,
    Mutex<Option<[u8; 32]>>,
    Mutex<Option<Bend>>,
    Mutex<usize>,
    Mutex<Option<u16>>,
);

type Bend = fn(LookupLate) -> Vec<u8>;

impl Line {
    fn new(url: &str) -> Arc<Line> {
        let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
        let http = || Arc::new(Http(url.to_owned(), reqwest::blocking::Client::new()));
        Arc::new(Line(
            Arc::new(oy_client::ohttp::Ohttp::new(http(), http(), vec![pq])),
            Mutex::new(None),
            Mutex::new(None),
            Mutex::new(None),
            Mutex::new(0),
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
                && headers
                    .iter()
                    .any(|(n, _)| n.eq_ignore_ascii_case(HEADER_ACCESS) || n.eq_ignore_ascii_case(HEADER_GROUP_SEND))
            {
                kept.push((path.to_owned(), headers.to_vec(), body.to_vec()));
                return Ok(Response { status: 202, body: Vec::new() });
            }
        }
        if path == LOOKUP && oyip::decode::<Lookup>(body).unwrap().flags & LOOKUP_LATE != 0 {
            *self.4.lock().unwrap() += 1;
            match self.5.lock().unwrap().take() {
                Some(0) => return Err("no answer".into()),
                Some(status) => return Ok(Response { status, body: Vec::new() }),
                None => {}
            }
        }
        let mut response = self.0.request(method, path, headers, body)?;
        if let (Some(hidden), LOOKUP, 200) = (*self.2.lock().unwrap(), path, response.status) {
            let mut found = LookupLate::read(&response.body).unwrap();
            found.told.identity.bot.named.found.devices.retain(|d| d.key != hidden);
            response.body = oyip::encode(&found);
        }
        if let (Some(bend), LOOKUP, 200) = (*self.3.lock().unwrap(), path, response.status) {
            if let Ok(found) = oyip::decode::<LookupLate>(&response.body) {
                response.body = bend(found);
            }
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
    client_of(line, zk, name, true)
}

fn client_of(line: Arc<dyn Transport>, zk: &[u8], name: &str, enforce: bool) -> Client {
    let mut client = ready(Client::register_username(line, name, None, None, Push::none()).unwrap(), zk);
    assert!(matches!(client.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    client.set_vault_enforced(enforce).unwrap();
    client
}

fn second(line: Arc<dyn Transport>, zk: &[u8], name: &str, first: &mut Client) -> Client {
    let (secret, admit) = (first.account_secret(), first.admit_device().unwrap());
    let store = Arc::new(oy_client::Memory::<Demo>::default());
    let added = Client::register_admitted(line, store, [8; 32], name, secret, admit, None, Push::none(), scope());
    let mut added = ready(added.unwrap(), zk);
    added.set_vault_enforced(first.vault_enforced()).unwrap();
    first.vault_sync().unwrap();
    added.vault_sync().unwrap();
    settle(&mut [first, &mut added]);
    added
}

fn reads(me: &mut Client) -> Vec<String> {
    try_reads(me).unwrap()
}

fn try_reads(me: &mut Client) -> oy_client::Result<Vec<String>> {
    let text = |e| match e {
        Event::Message { content: Demo::Text(text), .. } | Event::GroupMessage { content: Demo::Text(text), .. } => {
            Some(text)
        }
        _ => None,
    };
    let texts = me.sync(0)?.into_iter().filter_map(text).collect();
    me.acknowledge_only(|_| true);
    me.after_sync()?;
    Ok(texts)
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
    friends_of(url, zk, Line::new(url), true)
}

fn friends_of(url: &str, zk: &[u8], mine: Arc<Line>, enforce: bool) -> (Client, Client) {
    let mut me = client_of(mine, zk, "REPLACEDME", enforce);
    let mut first = client_of(Line::new(url), zk, "REPLACEDFRIEND", enforce);
    say(&mut me, &first, "hi");
    first.sync(0).unwrap();
    say(&mut first, &me, "hi");
    settle(&mut [&mut me, &mut first]);
    (me, first)
}

/// Three new devices of the friend, one after the other, each asked for at once: all the lookups `me` may make now.
fn asked_all(url: &str, zk: &[u8], first: &mut Client, me: &mut Client) {
    for text in ["one", "one 2", "one 3"] {
        let mut one = second(Line::new(url), zk, "REPLACEDFRIEND", first);
        say(&mut one, me, text);
        assert_eq!(reads(me), [text], "{:?}", me.drop_reasons());
    }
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
    asked_all(&g.url, &g.zk, &mut g.first, &mut g.me);
    // Asked for the list as often as it may just now: the next new device waits, and the old one's Yo behind it.
    let mut two = second(Line::new(&g.url), &g.zk, "REPLACEDFRIEND", &mut g.first);
    say(&mut two, &g.me, "two");
    say(&mut g.old, &g.me, "before");
    assert_eq!(g.taken(-10_000), [""; 0]);
    assert_eq!(g.me.deferred(), 2, "{:?}", g.me.drop_reasons());
    g.first.remove_device(g.old.device_number()).unwrap();
    g.me.set_clock(Arc::new(|| oy_client::wall_ms() + 130_000));
    assert_eq!(reads(&mut g.me), ["two", "before"], "{:?}", g.me.drop_reasons());
}

/// A friend's device linked, writing and removed while `me` was away: what it said is held back (`Line`).
struct Late {
    url: String,
    zk: Vec<u8>,
    hub: Arc<Hub>,
    mine: Arc<Line>,
    me: Client,
    first: Client,
    line: Arc<Line>,
    late: Client,
}

impl Late {
    fn new(enforce: bool) -> Late {
        let (url, zk, hub) = hub_with(enforce);
        let (mine, line) = (Line::new(&url), Line::new(&url));
        let (me, mut first) = friends_of(&url, &zk, mine.clone(), enforce);
        let late = second(line.clone(), &zk, "REPLACEDFRIEND", &mut first);
        *line.1.lock().unwrap() = Some(Vec::new());
        Late { url, zk, hub, mine, me, first, line, late }
    }

    /// The one who reads it is a device of `me` linked just before it was said: it has read nothing yet, so it knows no
    /// key of the friend's account.
    fn to_a_new_device(enforce: bool) -> Late {
        let (url, zk, hub) = hub_with(enforce);
        let (mine, line) = (Line::new(&url), Line::new(&url));
        let (mut one, mut first) = friends_of(&url, &zk, Line::new(&url), enforce);
        let me = second(mine.clone(), &zk, "REPLACEDME", &mut one);
        let late = second(line.clone(), &zk, "REPLACEDFRIEND", &mut first);
        assert!(!knows(&me, &first));
        *line.1.lock().unwrap() = Some(Vec::new());
        Late { url, zk, hub, mine, me, first, line, late }
    }

    fn removed(&mut self) {
        self.first.remove_device(self.late.device_number()).unwrap();
    }

    /// What was held back reaches the hub now, `ms` from now by its clock.
    fn deliver(&mut self, ms: i64) {
        self.hub.shift_clock(ms);
        assert!(self.line.deliver_kept() > 0);
        self.hub.shift_clock(0);
    }

    /// Dropped, one more, and why.
    fn dropped(&mut self, why: &str) {
        let dropped = self.me.dropped();
        assert_eq!(reads(&mut self.me), [""; 0], "{why}");
        assert_eq!((self.me.dropped(), self.me.deferred()), (dropped + 1, 0), "{why}: {:?}", self.me.drop_reasons());
        let said = format!("{:?}", self.me.drop_reasons().iter().last());
        assert!(said.contains(why), "{why}: {said}");
    }
}

/// Whether `me` holds the account key of `friend`.
fn knows(me: &Client, friend: &Client) -> bool {
    me.saved().state.contacts.get(friend.user_id()).is_some_and(|c| c.account_key != [0; 32])
}

/// Never in a list checked here, it is shown on the roster its account signed with it in: once, with the old path off
/// and in the dry run (no identity held here), and the friend's chat goes on.
#[test]
fn a_device_never_listed_here_is_shown_by_its_accounts_roster() {
    for enforce in [true, false] {
        let mut l = Late::new(enforce);
        say(&mut l.late, &l.me, "late");
        say(&mut l.late, &l.me, "late 2");
        l.removed();
        let again = l.line.1.lock().unwrap().clone();
        let dropped = l.me.dropped();
        l.deliver(-10_000);
        assert_eq!(reads(&mut l.me), ["late", "late 2"], "{enforce} {:?}", l.me.drop_reasons());
        assert_eq!(l.me.dropped(), dropped);
        *l.line.1.lock().unwrap() = again;
        l.deliver(-10_000);
        assert_eq!(reads(&mut l.me), [""; 0], "once");
        // It is a removed one from here on: what it sends now is not shown.
        *l.line.1.lock().unwrap() = Some(Vec::new());
        say(&mut l.late, &l.me, "after it");
        l.deliver(0);
        l.dropped("not from before its removal");
        say(&mut l.first, &l.me, "still");
        assert_eq!(reads(&mut l.me), ["still"], "{:?}", l.me.drop_reasons());
        say(&mut l.me, &l.first, "back");
        assert_eq!(reads(&mut l.first), ["back"], "{:?}", l.first.drop_reasons());
    }
}

/// Two of them in one answer of the inbox, the hub asked after each; and one beside a newer device.
#[test]
fn late_devices_beside_others_are_shown() {
    let mut l = Late::new(true);
    let line = Line::new(&l.url);
    let mut other = second(line.clone(), &l.zk, "REPLACEDFRIEND", &mut l.first);
    *line.1.lock().unwrap() = Some(Vec::new());
    say(&mut other, &l.me, "other");
    say(&mut l.late, &l.me, "late");
    l.first.remove_device(other.device_number()).unwrap();
    l.removed();
    l.hub.shift_clock(-10_000);
    assert!(line.deliver_kept() > 0);
    l.deliver(-10_000);
    assert_eq!(reads(&mut l.me), ["other", "late"], "{:?}", l.me.drop_reasons());

    let mut l = Late::new(true);
    say(&mut l.late, &l.me, "late");
    l.removed();
    l.hub.numbers_rested();
    let mut new = second(Line::new(&l.url), &l.zk, "REPLACEDFRIEND", &mut l.first);
    assert_eq!(new.device_number(), l.late.device_number());
    say(&mut new, &l.me, "after");
    assert_eq!(reads(&mut l.me), ["after"], "{:?}", l.me.drop_reasons());
    l.me.set_clock(Arc::new(|| oy_client::wall_ms() + 61_000));
    l.deliver(-10_000);
    assert_eq!(reads(&mut l.me), ["late"], "{:?}", l.me.drop_reasons());
    say(&mut new, &l.me, "after 2");
    assert_eq!(reads(&mut l.me), ["after 2"], "{:?}", l.me.drop_reasons());
}

/// Taken after the removal, or too close to it: not shown, but counted, whatever the sender's own clock says.
#[test]
fn a_late_device_says_nothing_after_its_removal() {
    for (ms, hours) in [(0, 0), (-3_000, 0), (0, -2), (60_000, 0)] {
        let mut l = Late::new(true);
        l.late.set_clock(Arc::new(move || oy_client::wall_ms().saturating_add_signed(hours * 3_600_000)));
        say(&mut l.late, &l.me, "late");
        l.removed();
        l.deliver(ms);
        l.dropped("not from before its removal");
    }
}

fn flipped(bytes: &[u8]) -> Vec<u8> {
    let mut bytes = bytes.to_vec();
    *bytes.last_mut().unwrap() ^= 1;
    bytes
}

/// Any proof missing or not agreeing: dropped, and counted, as before there was any.
#[test]
fn a_late_device_without_proof_is_not_shown() {
    let bends: [(&str, Bend); 8] = [
        // A hub from before.
        ("no roster to prove it", |l| oyip::encode(&l.told)),
        // An account with no vault.
        ("no roster to prove it", |mut l| {
            l.proof = None;
            oyip::encode(&l)
        }),
        ("no roster to prove it", |mut l| {
            l.proof.as_mut().unwrap().rosters[0].key = [9; 32];
            oyip::encode(&l)
        }),
        ("the hub says no time", |mut l| {
            l.told.removed.clear();
            oyip::encode(&l)
        }),
        ("not from before its removal", |mut l| {
            l.proof.as_mut().unwrap().rosters[0].until_ms = 1;
            oyip::encode(&l)
        }),
        // The present roster, signed, but without it.
        ("not in their roster", |mut l| {
            l.proof.as_mut().unwrap().rosters[0].roster = l.told.identity.identity.as_ref().unwrap().roster.clone();
            oyip::encode(&l)
        }),
        ("a roster not signed", |mut l| {
            let roster = &mut l.proof.as_mut().unwrap().rosters[0].roster;
            roster.signature = flipped(roster.signature.as_slice()).into();
            oyip::encode(&l)
        }),
        ("an identity not bound", |mut l| {
            let identity = &mut l.proof.as_mut().unwrap().identity;
            identity.by_account_key = flipped(identity.by_account_key.as_slice()).into();
            oyip::encode(&l)
        }),
    ];
    for (why, bend) in bends {
        let mut l = Late::new(true);
        say(&mut l.late, &l.me, "late");
        l.removed();
        l.deliver(-10_000);
        *l.mine.3.lock().unwrap() = Some(bend);
        l.dropped(why);
    }
}

/// Shown from a friend, and from nobody else.
#[test]
fn a_late_device_is_shown_only_from_a_friend() {
    let mut l = Late::new(true);
    say(&mut l.late, &l.me, "late");
    l.removed();
    l.deliver(-10_000);
    l.me.set_blocked("REPLACEDFRIEND", true).unwrap();
    assert_eq!(reads(&mut l.me), [""; 0]);
}

/// The same in a group.
#[test]
fn a_late_device_is_shown_in_a_group() {
    let (url, zk, hub) = hub();
    let (mine, line) = (Line::new(&url), Line::new(&url));
    let (mut me, mut first) = friends_of(&url, &zk, mine.clone(), true);
    let id = first.create_group("LATE", &[me.user_id().to_owned()]).unwrap().0;
    me.sync(0).unwrap();
    me.accept_group(&id).unwrap();
    settle(&mut [&mut me, &mut first]);
    let late = second(line.clone(), &zk, "REPLACEDFRIEND", &mut first);
    *line.1.lock().unwrap() = Some(Vec::new());
    let mut l = Late { url, zk, hub, mine, me, first, line, late };
    l.late.send_group(&id, Demo::Text("late".into())).unwrap();
    l.removed();
    l.deliver(-10_000);
    assert_eq!(reads(&mut l.me), ["late"], "{:?}", l.me.drop_reasons());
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

/// A reader that asked for the account's devices a moment ago hears of a new one, and at once from one it knows, whose
/// account removes it in the same moment: the new one is asked for at once, the other's Yo waits for nothing, and both
/// are shown. Six times, each with devices of its own.
#[test]
fn a_yo_right_behind_a_new_devices_is_shown_though_its_device_goes_at_once() {
    for n in 0..6 {
        let (url, zk, _hub) = hub();
        let (mut me, mut first) = friends(&url, &zk);
        let mut old = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
        say(&mut old, &me, "known");
        assert_eq!(reads(&mut me), ["known"], "{n}: {:?}", me.drop_reasons());
        let mut new = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
        say(&mut new, &me, "from the new one");
        say(&mut old, &me, "its last");
        assert_eq!(reads(&mut me), ["from the new one", "its last"], "{n}: {:?}", me.drop_reasons());
        first.remove_device(old.device_number()).unwrap();
        assert_eq!(me.deferred(), 0, "{n}");
        say(&mut first, &me, "after");
        assert_eq!(reads(&mut me), ["after"], "{n}: {:?}", me.drop_reasons());
    }
}

/// Read by a device that knows nothing of the account yet: shown on the same proof, once, and what comes after goes on.
#[test]
fn a_late_device_is_shown_to_a_device_that_does_not_know_its_account() {
    for enforce in [true, false] {
        let mut l = Late::to_a_new_device(enforce);
        say(&mut l.late, &l.me, "late");
        say(&mut l.late, &l.me, "late 2");
        l.removed();
        let again = l.line.1.lock().unwrap().clone();
        let dropped = l.me.dropped();
        l.deliver(-10_000);
        assert_eq!(reads(&mut l.me), ["late", "late 2"], "{enforce} {:?}", l.me.drop_reasons());
        assert_eq!((l.me.dropped(), *l.mine.4.lock().unwrap()), (dropped, 1), "asked once for both");
        *l.line.1.lock().unwrap() = again;
        l.deliver(-10_000);
        assert_eq!(reads(&mut l.me), [""; 0], "once");
        say(&mut l.first, &l.me, "still");
        assert_eq!(reads(&mut l.me), ["still"], "{:?}", l.me.drop_reasons());
        say(&mut l.me, &l.first, "back");
        assert_eq!(reads(&mut l.first), ["back"], "{:?}", l.first.drop_reasons());
    }
}

/// The same in a group: from a member who is no contact.
#[test]
fn a_late_device_is_shown_to_a_new_device_in_a_group() {
    let (url, zk, hub) = hub();
    let (mine, line) = (Line::new(&url), Line::new(&url));
    let (mut one, mut first) = friends(&url, &zk);
    let id = first.create_group("LATE", &[one.user_id().to_owned()]).unwrap().0;
    one.sync(0).unwrap();
    one.accept_group(&id).unwrap();
    settle(&mut [&mut one, &mut first]);
    let me = second(mine.clone(), &zk, "REPLACEDME", &mut one);
    let late = second(line.clone(), &zk, "REPLACEDFRIEND", &mut first);
    assert!(!knows(&me, &first));
    *line.1.lock().unwrap() = Some(Vec::new());
    let mut l = Late { url, zk, hub, mine, me, first, line, late };
    l.late.send_group(&id, Demo::Text("late".into())).unwrap();
    l.removed();
    l.deliver(-10_000);
    assert_eq!(reads(&mut l.me), ["late"], "{:?}", l.me.drop_reasons());
}

/// Taken too late, without the proof, or from no friend: a device that does not know the account shows it no more than
/// one that does.
#[test]
fn a_device_that_does_not_know_the_account_shows_no_more_than_any() {
    let none: Bend = |mut l| {
        l.proof = None;
        oyip::encode(&l)
    };
    for (ms, bend, why) in [
        (0, None, "not from before its removal"),
        (-3_000, None, "not from before its removal"),
        (-10_000, Some(none), "no roster to prove it"),
    ] {
        let mut l = Late::to_a_new_device(true);
        say(&mut l.late, &l.me, "late");
        l.removed();
        l.deliver(ms);
        *l.mine.3.lock().unwrap() = bend;
        l.dropped(why);
    }
    let mut l = Late::to_a_new_device(true);
    say(&mut l.late, &l.me, "late");
    l.removed();
    l.deliver(-10_000);
    l.me.set_blocked("REPLACEDFRIEND", true).unwrap();
    assert_eq!(reads(&mut l.me), [""; 0]);
    let friend = l.first.user_id().to_owned();
    assert!(!l.me.saved().state.outbox.iter().any(|o| o.user == friend), "nor is anything said back");
}

/// Many such devices of one account at once, each under a number of its own: the hub is asked after no more of them than of
/// a day's lookups for recovery, and none is shown twice, however often the rest is tried.
#[test]
fn many_late_devices_of_an_account_not_known_ask_a_few_times_only() {
    const DEVICES: usize = 13;
    let mut l = Late::to_a_new_device(true);
    for n in 0..DEVICES {
        let line = Line::new(&l.url);
        let mut late = second(line.clone(), &l.zk, "REPLACEDFRIEND", &mut l.first);
        *line.1.lock().unwrap() = Some(Vec::new());
        say(&mut late, &l.me, &format!("late {n}"));
        l.first.remove_device(late.device_number()).unwrap();
        l.hub.shift_clock(-10_000);
        assert!(line.deliver_kept() > 0);
        l.hub.shift_clock(0);
    }
    let mut got = reads(&mut l.me);
    assert!(!got.is_empty(), "{:?}", l.me.drop_reasons());
    for minutes in 1..=20 {
        l.me.set_clock(Arc::new(move || oy_client::wall_ms() + minutes * 61_000));
        got.extend(reads(&mut l.me));
    }
    let asked = *l.mine.4.lock().unwrap();
    assert!(asked <= oy_client::RECOVERY_LOOKUPS_PER_DAY as usize, "{asked} asked, {got:?}");
    let once: std::collections::BTreeSet<_> = got.iter().collect();
    assert_eq!(once.len(), got.len(), "none twice: {got:?}");
}

/// The hub refused the question, or no answer came: the message waits, and is shown once.
#[test]
fn a_late_device_of_an_account_not_known_waits_for_the_answer() {
    for fails in [429, 0] {
        let mut l = Late::to_a_new_device(true);
        say(&mut l.late, &l.me, "late");
        l.removed();
        l.deliver(-10_000);
        *l.mine.5.lock().unwrap() = Some(fails);
        let dropped = l.me.dropped();
        let mut got = Vec::new();
        for minutes in 0..4 {
            l.me.set_clock(Arc::new(move || oy_client::wall_ms() + minutes * 61_000));
            for _ in 0..2 {
                got.extend(try_reads(&mut l.me).unwrap_or_default());
            }
        }
        assert_eq!(got, ["late"], "{fails}: {:?}", l.me.drop_reasons());
        assert_eq!((l.me.dropped(), l.me.deferred()), (dropped, 0), "{fails}");
    }
}

/// Many accounts not known, each with such a device: past the day's lookups for recovery the hub is asked after none, and
/// nothing of theirs waits to be asked for again.
#[test]
fn many_accounts_not_known_ask_no_more_than_a_day_allows() {
    const FRIENDS: usize = 4;
    let (url, zk, hub) = hub();
    let mine = Line::new(&url);
    let mut one = client(Line::new(&url), &zk, "REPLACEDME");
    let mut friends = Vec::new();
    for n in 0..FRIENDS {
        let name = format!("REPLACEDFRIEND{}", ["A", "B", "C", "D"][n]);
        let mut first = client(Line::new(&url), &zk, &name);
        say(&mut one, &first, "hi");
        first.sync(0).unwrap();
        say(&mut first, &one, "hi");
        settle(&mut [&mut one, &mut first]);
        friends.push((name, first));
    }
    let mut me = second(mine.clone(), &zk, "REPLACEDME", &mut one);
    me.set_recovery_lookups_per_day(2);
    for (name, first) in &mut friends {
        let line = Line::new(&url);
        let mut late = second(line.clone(), &zk, name, first);
        *line.1.lock().unwrap() = Some(Vec::new());
        assert!(!knows(&me, first));
        say(&mut late, &me, name);
        first.remove_device(late.device_number()).unwrap();
        hub.shift_clock(-10_000);
        assert!(line.deliver_kept() > 0);
        hub.shift_clock(0);
    }
    let dropped = me.dropped();
    let mut got = reads(&mut me);
    for minutes in 1..=5 {
        me.set_clock(Arc::new(move || oy_client::wall_ms() + minutes * 61_000));
        got.extend(reads(&mut me));
    }
    assert_eq!((got.len(), *mine.4.lock().unwrap()), (2, 2), "{got:?} {:?}", me.drop_reasons());
    assert_eq!((me.dropped(), me.deferred()), (dropped + 2, 0), "{:?}", me.drop_reasons());
}

/// A stranger's request is not sealed: from a device removed since it is dropped, and the hub is not asked after it.
#[test]
fn a_request_of_a_late_device_asks_nothing() {
    let (url, zk, _hub) = hub();
    let mine = Line::new(&url);
    let mut me = client(mine.clone(), &zk, "REPLACEDME");
    let mut first = client(Line::new(&url), &zk, "REPLACEDFRIEND");
    let mut late = second(Line::new(&url), &zk, "REPLACEDFRIEND", &mut first);
    say(&mut late, &me, "a request");
    first.remove_device(late.device_number()).unwrap();
    let dropped = me.dropped();
    assert_eq!(reads(&mut me), [""; 0]);
    assert!(me.dropped() > dropped && *mine.4.lock().unwrap() == 0, "{:?}", me.drop_reasons());
    assert!(!knows(&me, &first));
}

/// An account without a vault.
fn unvaulted(line: Arc<dyn Transport>, zk: &[u8], name: &str) -> Client {
    let mut c = Client::register_username(line, name, None, None, Push::none()).unwrap();
    c.set_zk_params(zk).unwrap();
    c.set_vault_scope(scope());
    c
}

/// Another device of an account without a vault.
fn second_unvaulted(line: Arc<dyn Transport>, zk: &[u8], first: &mut Client) -> Client {
    let request = oy_client::link::start(line.as_ref()).unwrap();
    first.link_approve(&oy_client::link::offer(&request.text).unwrap()).unwrap();
    let linked = oy_client::link::wait(line.as_ref(), &request, 5).unwrap().expect("the bundle");
    let store = Arc::new(oy_client::Memory::<Demo>::default());
    let mut added = Client::register_linked(line, store, [8; 32], &linked, None, Push::none(), None).unwrap();
    added.set_zk_params(zk).unwrap();
    added.set_vault_scope(scope());
    settle(&mut [first, &mut added]);
    added
}

impl Late {
    /// The friend's account has no vault; `me` has one, or none either. `new`: read by a device of `me` that knows
    /// nothing of the friend's account yet.
    fn unvaulted(vault: bool, new: bool) -> Late {
        let (url, zk, hub) = hub_with(true);
        let (mine, line) = (Line::new(&url), Line::new(&url));
        let own = if new { Line::new(&url) } else { mine.clone() };
        let mut me = match vault {
            true => client(own, &zk, "REPLACEDME"),
            false => unvaulted(own, &zk, "REPLACEDME"),
        };
        let mut first = unvaulted(Line::new(&url), &zk, "REPLACEDFRIEND");
        say(&mut me, &first, "hi");
        first.sync(0).unwrap();
        say(&mut first, &me, "hi");
        settle(&mut [&mut me, &mut first]);
        if new {
            me = match vault {
                true => second(mine.clone(), &zk, "REPLACEDME", &mut me),
                false => second_unvaulted(mine.clone(), &zk, &mut me),
            };
        }
        let late = second_unvaulted(line.clone(), &zk, &mut first);
        *line.1.lock().unwrap() = Some(Vec::new());
        Late { url, zk, hub, mine, me, first, line, late }
    }
}

const READERS: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

/// Of an account without a vault it is shown by the hub's time of the removal: what the hub took a minute before, and six
/// seconds before, once; and nothing the device says after.
#[test]
fn a_late_device_of_an_account_without_a_vault_is_shown() {
    for (vault, new) in READERS {
        for ms in [-60_000, -6_000] {
            let way = format!("vault {vault}, new {new}, {ms} ms");
            let mut l = Late::unvaulted(vault, new);
            say(&mut l.late, &l.me, "late");
            say(&mut l.late, &l.me, "late 2");
            let again = l.line.1.lock().unwrap().clone();
            let dropped = l.me.dropped();
            l.removed();
            l.deliver(ms);
            assert_eq!(reads(&mut l.me), ["late", "late 2"], "{way} {:?}", l.me.drop_reasons());
            assert_eq!(l.me.dropped(), dropped, "{way}");
            *l.line.1.lock().unwrap() = again;
            l.deliver(-60_000);
            assert_eq!(reads(&mut l.me), [""; 0], "once: {way}");
            *l.line.1.lock().unwrap() = Some(Vec::new());
            say(&mut l.late, &l.me, "after it");
            l.deliver(0);
            l.dropped("not from before its removal");
            say(&mut l.first, &l.me, "still");
            assert_eq!(reads(&mut l.me), ["still"], "{way} {:?}", l.me.drop_reasons());
            say(&mut l.me, &l.first, "back");
            assert_eq!(reads(&mut l.first), ["back"], "{way} {:?}", l.first.drop_reasons());
        }
    }
}

/// Taken after the removal it is not shown: neither at once, nor by a node whose clock is up to 4 s behind the one that
/// removed. The hub says of no time which clock it is by, so nothing of the last 5 s is shown.
#[test]
fn a_late_device_without_a_vault_says_nothing_after_its_removal() {
    for ms in [0, -500, -1_500, -4_000, 60_000] {
        let mut l = Late::unvaulted(false, false);
        l.late.set_clock(Arc::new(|| oy_client::wall_ms() - 7_200_000));
        say(&mut l.late, &l.me, "late");
        l.removed();
        l.deliver(ms);
        l.dropped("not from before its removal");
    }
}

/// Without the hub's time, or where the hub names an identity but no roster, nothing is taken on its word.
#[test]
fn a_late_device_without_a_vault_needs_the_hubs_time() {
    let mut l = Late::unvaulted(false, false);
    say(&mut l.late, &l.me, "late");
    l.removed();
    l.deliver(-60_000);
    let none: Bend = |mut l| {
        l.told.removed.clear();
        oyip::encode(&l)
    };
    *l.mine.3.lock().unwrap() = Some(none);
    l.dropped("the hub says no time");
}

/// An account known here to have a vault is taken at its own word alone, though the hub now says it has none.
#[test]
fn an_account_known_with_a_vault_is_not_taken_at_the_hubs_word() {
    let mut l = Late::new(true);
    say(&mut l.late, &l.me, "late");
    l.removed();
    l.deliver(-60_000);
    let none: Bend = |mut l| {
        l.proof = None;
        l.told.identity.identity = None;
        oyip::encode(&l)
    };
    *l.mine.3.lock().unwrap() = Some(none);
    l.dropped("identity withheld");
}

/// One that writes in the name of the account, but not with its account key, is not shown.
#[test]
fn a_late_device_with_another_account_key_is_not_shown() {
    let mut l = Late::unvaulted(false, false);
    say(&mut l.late, &l.me, "known to the hub");
    l.line.1.lock().unwrap().as_mut().unwrap().clear();
    let mut saved = l.late.saved();
    saved.state.account_secret = [7; 32];
    l.late = Client::restore(l.line.clone(), &saved).unwrap();
    l.late.set_zk_params(&l.zk).unwrap();
    let _ = l.late.send(l.me.user_id(), Demo::Text("late".into()));
    l.removed();
    l.deliver(-60_000);
    assert_eq!(reads(&mut l.me), [""; 0]);
    assert!(!format!("{:?}", l.me.drop_reasons()).contains("no roster"), "{:?}", l.me.drop_reasons());
}

/// The same in a group.
#[test]
fn a_late_device_without_a_vault_is_shown_in_a_group() {
    let mut l = Late::unvaulted(false, false);
    let id = l.first.create_group("LATE", &[l.me.user_id().to_owned()]).unwrap().0;
    l.me.sync(0).unwrap();
    l.me.accept_group(&id).unwrap();
    settle(&mut [&mut l.me, &mut l.first, &mut l.late]);
    let line = Line::new(&l.url);
    l.late = second_unvaulted(line.clone(), &l.zk, &mut l.first);
    settle(&mut [&mut l.first, &mut l.late]);
    l.line = line;
    *l.line.1.lock().unwrap() = Some(Vec::new());
    l.late.send_group(&id, Demo::Text("late".into())).unwrap();
    l.removed();
    l.deliver(-60_000);
    assert_eq!(reads(&mut l.me), ["late"], "{:?}", l.me.drop_reasons());
}
