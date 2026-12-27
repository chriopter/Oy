//! A group as large as groups get (spec 3.4, issue YoAgain/yo#56): made, grown to the limit, used by every member with
//! two devices each, renamed, left; one more refused by the phone; and beside it a client that knows 20 only.

use oy_client::demo::Demo;
use oy_client::receipts::Receipts;
use oy_client::shared::{self, Target};
use oy_client::vault::{Migrated, VaultScope};
use oy_client::{Error, Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::seal::control::{GROUP_SIZE, MAX_GROUP};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[path = "large_groups/at_once.rs"]
mod at_once;
mod one_node;
#[path = "large_groups/random.rs"]
mod random;

type Client = oy_client::Client<Demo>;

/// A hub serving `demo` with groups of `size`, on a free port of localhost, in a thread of its own.
fn hub(size: usize) -> (String, Vec<u8>) {
    let (url, zk, _) = hub_itself(size);
    (url, zk)
}

fn hub_itself(size: usize) -> (String, Vec<u8>, Arc<Hub>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.group_size = size;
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

fn http(url: &str) -> Arc<Http> {
    let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(60)).build().unwrap();
    Arc::new(Http(url.to_owned(), client))
}

fn client(url: &str, zk: &[u8], name: &str) -> Client {
    client_on(line(url), zk, name)
}

/// The account's next device, let in by `first`.
fn second(url: &str, zk: &[u8], name: &str, first: &mut Client) -> Client {
    second_on(line(url), zk, name, first)
}

fn second_on(line: Arc<dyn Transport>, zk: &[u8], name: &str, first: &mut Client) -> Client {
    let (secret, admit) = (first.account_secret(), first.admit_device().unwrap());
    let store = Arc::new(oy_client::Memory::<Demo>::default());
    let added = Client::register_admitted(line, store, [8; 32], name, secret, admit, None, Push::none(), scope());
    let mut added = ready(added.unwrap(), zk);
    added.set_vault_enforced(true).unwrap();
    first.vault_sync().unwrap();
    added.vault_sync().unwrap();
    assert!(added.has_vault());
    added
}

fn scope() -> VaultScope {
    VaultScope::new("test.example", "demo").unwrap()
}

/// What an app sets at each start.
fn ready(mut client: Client, zk: &[u8]) -> Client {
    client.set_zk_params(zk).unwrap();
    client.set_vault_scope(scope());
    client
}

fn line(url: &str) -> Arc<dyn Transport> {
    line_of(url, "demo/cli/1")
}

/// As the app and build named (`Yo-App`).
fn line_of(url: &str, app: &str) -> Arc<dyn Transport> {
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    Arc::new(oy_client::ohttp::Ohttp::new(http(url), http(url), vec![pq]).with_app(app))
}

/// What a hub answers instead of itself: to a path, with the names of its headers.
type Instead = Arc<Mutex<Option<Box<dyn FnMut(&str, &[(String, String)]) -> Option<Response> + Send>>>>;

struct Answering(Arc<dyn Transport>, Instead);

impl Transport for Answering {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let instead = self.1.lock().unwrap().as_mut().and_then(|f| f(path, headers));
        instead.map_or_else(|| self.0.request(method, path, headers, body), Ok)
    }
}

/// `status` with `body` to every path starting with `prefix`.
fn answer(instead: &Instead, prefix: &'static str, status: u16, body: &'static str) {
    *instead.lock().unwrap() = Some(Box::new(move |path, _| {
        path.starts_with(prefix).then(|| Response { status, body: body.as_bytes().to_vec() })
    }));
}

/// An account with a vault (spec 2.6), as every live one: its devices are those its signed roster lists.
fn client_on(line: Arc<dyn Transport>, zk: &[u8], name: &str) -> Client {
    let mut client = ready(Client::register_username(line, name, None, None, Push::none()).unwrap(), zk);
    assert!(matches!(client.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    client.set_vault_enforced(true).unwrap();
    client
}

/// A client behind a lock, as the CLI and the apps have it.
struct Shared<'a>(&'a Mutex<Client>);

impl shared::Locked for Shared<'_> {
    type Error = Error;
    type Content = Demo;

    fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, Error> {
        Ok(step(&mut self.0.lock().unwrap()))
    }

    fn forget(&self, deliveries: &oy_client::Deliveries) {
        self.0.lock().unwrap().forget_deliveries(deliveries);
    }
}

/// `f` for each, eight at a time.
fn each<T: Send, R: Send>(items: &mut [T], f: impl Fn(usize, &mut T) -> R + Sync) -> Vec<R> {
    let next = Mutex::new(items.iter_mut().enumerate());
    let done = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..8 {
            scope.spawn(|| loop {
                let Some((i, item)) = next.lock().unwrap().next() else { return };
                let result = f(i, item);
                done.lock().unwrap().push((i, result));
            });
        }
    });
    let mut done = done.into_inner().unwrap();
    done.sort_by_key(|(i, _)| *i);
    done.into_iter().map(|(_, r)| r).collect()
}

/// Everyone reads until nobody gets more; how many devices got `wanted` to a group.
fn read(devices: &mut [Client], wanted: impl Fn(&Demo) -> bool + Sync) -> usize {
    let got = AtomicUsize::new(0);
    let mut quiet = 0;
    while quiet < 2 {
        let any = each(devices, |_, c| {
            let events = c.sync(0).unwrap();
            c.acknowledge_only(|_| true);
            let is = |e: &&Event<Demo>| matches!(e, Event::GroupMessage { content, .. } if wanted(content));
            got.fetch_add(events.iter().filter(is).count(), Ordering::Relaxed);
            !events.is_empty()
        });
        quiet = if any.contains(&true) { 0 } else { quiet + 1 };
    }
    got.into_inner()
}

fn text(t: &str) -> impl Fn(&Demo) -> bool + Sync + '_ {
    move |c| matches!(c, Demo::Text(x) if x == t)
}

#[test]
fn a_group_at_the_limit_works_for_everyone_with_two_devices_each() {
    let (url, zk) = hub(MAX_GROUP);
    // One more than fits; each account's first device, then the second ones of those in the group.
    let mut names: Vec<String> = (0..=MAX_GROUP).map(|i| format!("LIMITTEST{i:03}")).collect();
    let mut devices = each(&mut names, |_, name| client(&url, &zk, name));
    let extra = devices.pop().unwrap();
    let seconds = each(&mut devices, |i, first| second(&url, &zk, &names[i], first));
    devices.extend(seconds);
    let ids: Vec<String> = devices[..MAX_GROUP].iter().map(|c| c.user_id().to_owned()).collect();
    let one_more = [extra.user_id().to_owned()];

    // Until the app reads the hub's limit a client keeps to 20, as every one from before.
    let maker = &mut devices[0];
    assert_eq!(maker.create_group("SMALL", &ids[1..=GROUP_SIZE]).unwrap_err(), Error::GroupFull(GROUP_SIZE));
    let size = Client::hub_group_size(&*http(&url)).unwrap();
    assert_eq!(size, MAX_GROUP);
    maker.set_group_size(size);
    let everyone_and_more: Vec<String> = ids[1..].iter().chain(&one_more).cloned().collect();
    let full = maker.create_group("BIG", &everyone_and_more).unwrap_err();
    assert_eq!(full.to_string(), format!("a group has {MAX_GROUP} members at most"));

    assert_eq!(maker.strangers(&ids), MAX_GROUP - 1, "nobody's key yet, itself left out");
    // As `create_group` takes them: in capitals too, and once each.
    let twice: Vec<String> = ids.iter().cloned().chain(ids.iter().map(|id| id.to_uppercase())).collect();
    assert_eq!(maker.strangers(&twice), MAX_GROUP - 1);
    let id = maker.create_group("BIG", &ids[1..MAX_GROUP - 1]).unwrap().0;
    maker.add_to_group(&id, &ids[MAX_GROUP - 1..]).unwrap();
    assert_eq!(maker.add_to_group(&id, &one_more).unwrap_err(), Error::GroupFull(MAX_GROUP));
    read(&mut devices, |_| false);
    // Everyone says yes; their keys to each other.
    each(&mut devices[1..MAX_GROUP], |_, c| c.accept_group(&id).map(drop)).into_iter().for_each(|r| r.unwrap());
    read(&mut devices, |_| false);

    assert_eq!(devices[0].strangers(&ids), 0, "all joined");

    let others = 2 * (MAX_GROUP - 1);
    devices[0].send_group(&id, Demo::Text("one".into())).unwrap();
    assert_eq!(read(&mut devices, text("one")), others, "every device of every other member");
    // A member whose app knows 20 only (its limit never read): sends, renames, and leaves, all past it.
    devices[1].send_group(&id, Demo::Text("two".into())).unwrap();
    assert_eq!(read(&mut devices, text("two")), others);
    let (fetches, _) = devices[2].open_group(&id).unwrap();
    assert_eq!(fetches as usize, others, "a photo's fetches: one per device");
    let (media, sealed) = oy_client::media::seal(&[7; 100_000], 640, 480).unwrap();
    devices[2].upload(&media, fetches).unwrap().send(&sealed).unwrap();
    devices[2].send_group(&id, Demo::Media(media)).unwrap();
    assert_eq!(read(&mut devices, |c| matches!(c, Demo::Media(_))), others);
    devices[1].rename_group(&id, "NAMED").unwrap();
    devices[1].leave_group(&id).unwrap();
    read(&mut devices, |_| false);
    devices[0].remove_from_group(&id, &ids[2..3]).unwrap();
    read(&mut devices, |_| false);
    // The remover's own second device hears of it with the next message in the group.
    devices[3].send_group(&id, Demo::Text("three".into())).unwrap();
    assert_eq!(read(&mut devices, text("three")), 2 * (MAX_GROUP - 3), "those still in it");
    let view = |c: &Client| c.groups().into_iter().find(|g| g.id == id).unwrap();
    for (i, device) in devices.iter().enumerate() {
        let group = view(device);
        match i % MAX_GROUP {
            1 | 2 => assert!(group.left, "device {i} is out"),
            _ => assert_eq!(
                (group.members.len(), group.name.as_str(), group.left),
                (MAX_GROUP - 2, "NAMED", false),
                "device {i}"
            ),
        }
    }
    // Room again.
    devices[0].add_to_group(&id, &one_more).unwrap();
    assert_eq!(view(&devices[0]).members.len(), MAX_GROUP - 1);
}

/// More Yos than are held while their groups are fetched (`MAX_HELD`), in one inbox answer, to two groups changed since
/// the receiver last read: all of them show, once each, whether the hub answers for the groups at once or first not, for
/// whatever reason. Those with no room stay at the hub meanwhile, none is parked here.
#[test]
fn a_burst_to_changed_groups_loses_nothing() {
    const EACH: usize = 45;
    let (url, zk) = hub(MAX_GROUP);
    let instead = Instead::default();
    let mut from = client(&url, &zk, "BURSTFROM");
    let mut to = client_on(Arc::new(Answering(line(&url), instead.clone())), &zk, "BURSTTO");
    let member = [to.user_id().to_owned()];
    let groups = ["FIRST", "SECOND"].map(|name| from.create_group(name, &member).unwrap().0);
    to.sync(0).unwrap();
    for id in &groups {
        to.accept_group(id).unwrap();
    }
    from.sync(0).unwrap();
    to.sync(0).unwrap();
    let texts = |events: Vec<Event<Demo>>| -> Vec<String> {
        (events.into_iter())
            .filter_map(|event| match event {
                Event::GroupMessage { content: Demo::Text(text), .. } => Some(text),
                _ => None,
            })
            .collect()
    };
    // The last one says this device was replaced: the app is told, nothing is lost by it.
    let answers = [None, Some((503, "")), Some((401, "")), Some((429, "device")), Some((410, ""))];
    for (round, hub_later) in answers.into_iter().enumerate() {
        let mut sent = Vec::new();
        for (g, id) in groups.iter().enumerate() {
            from.rename_group(id, &format!("ROUND{round}")).unwrap();
            for i in 0..EACH {
                sent.push(format!("{round} {g} {i:02}"));
                from.send_group(id, Demo::Text(sent.last().unwrap().clone())).unwrap();
            }
        }
        let mut got = Vec::new();
        if let Some((status, body)) = hub_later {
            answer(&instead, "/v1/groups/", status, body);
            for _ in 0..3 {
                let synced = to.sync(0);
                assert!(status != 410 || matches!(synced, Err(Error::Replaced)), "told: {synced:?}");
                got.extend(synced.map(texts).unwrap_or_default());
                to.acknowledge_only(|_| true);
            }
            assert_eq!(got.len(), 0, "their groups are not known at that revision yet");
            assert_eq!(to.deferred(), 0, "{status}: the hub keeps them");
            *instead.lock().unwrap() = None;
            if status == 410 {
                to = ready(Client::restore(line(&url), &to.saved()).unwrap(), &zk);
            }
        }
        for _ in 0..3 {
            got.extend(texts(to.sync(0).unwrap()));
            to.acknowledge_only(|_| true);
        }
        got.sort();
        assert_eq!(got, sent, "hub first: {hub_later:?}");
    }
}

/// A group's Yo to a member who takes no requests and whose key is not here, the group's endorsements out of date: it
/// waits until the hub gave new ones, whatever it says first and over a restart of the app, then goes once, sealed.
/// Never signed instead, which names its sender and is refused. So also after the hub refused an endorsement.
#[test]
fn a_group_yo_waits_for_endorsements_and_never_goes_signed() {
    let (url, zk) = hub(GROUP_SIZE);
    let instead = Instead::default();
    let line_to = || Arc::new(Answering(line(&url), instead.clone()));
    let mut ann = client(&url, &zk, "ENDORSEANN");
    let mut ben = client_on(line_to(), &zk, "ENDORSEBEN");
    let mut cleo = client(&url, &zk, "ENDORSECLEO");
    let cleo_id = cleo.user_id().to_owned();
    let id = ann.create_group("ENDORSED", &[ben.user_id().to_owned(), cleo_id.clone()]).unwrap().0;
    for c in [&mut cleo, &mut ben] {
        c.sync(0).unwrap();
        c.accept_group(&id).unwrap();
        c.sync(0).unwrap();
        c.after_sync().unwrap();
    }
    cleo.set_requests_open(false).unwrap();
    cleo.sync(0).unwrap();
    cleo.after_sync().unwrap();
    cleo.maintenance().unwrap();
    ben.sync(0).unwrap();
    let texts = |c: &mut Client| -> Vec<String> {
        let mut texts = Vec::new();
        for _ in 0..3 {
            for event in c.sync(0).unwrap() {
                if let Event::GroupMessage { content: Demo::Text(text), .. } = event {
                    texts.push(text);
                }
            }
            c.acknowledge_only(|_| true);
        }
        texts
    };
    // Cleo's key not here; the endorsements of before.
    let without_key = |ben: &Client, fresh: bool| {
        let mut saved = ben.saved();
        let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&cleo_id).unwrap());
        contact.profile_key = None;
        saved.state.contacts.insert(cleo_id.clone(), contact);
        if !fresh {
            saved.state.groups.get_mut(&id).unwrap().endorsed_until = 0;
        }
        ready(Client::restore(line_to(), &saved).unwrap(), &zk)
    };
    let mut ben = without_key(&ben, false);
    let dropped = ben.dropped();
    answer(&instead, "/v1/group-auth", 429, "device");
    ben.send_group(&id, Demo::Text("one".into())).expect("taken: it waits");
    assert_eq!(
        (texts(&mut cleo).len(), ben.waiting() > 0, ben.dropped()),
        (0, true, dropped),
        "{:?}",
        ben.drop_reasons()
    );
    answer(&instead, "/v1/group-auth", 503, "");
    ben.pass_time_for_tests(61_000);
    let _ = ben.sync(0);
    assert_eq!(
        (texts(&mut cleo).len(), ben.waiting() > 0, ben.dropped()),
        (0, true, dropped),
        "{:?}",
        ben.drop_reasons()
    );
    // The app ends: the group's params come only after the first delivery could go.
    let mut ben = Client::restore(line_to(), &ben.saved()).unwrap();
    ben.set_vault_scope(scope());
    let _ = ben.sync(0);
    ben.set_zk_params(&zk).unwrap();
    let _ = ben.sync(0);
    assert_eq!((texts(&mut cleo).len(), ben.waiting() > 0), (0, true), "{:?}", ben.drop_reasons());
    *instead.lock().unwrap() = None;
    ben.sync(0).unwrap();
    assert_eq!((ben.waiting(), ben.endorsed_deliveries() > 0), (0, true), "{:?}", ben.drop_reasons());
    assert_eq!(texts(&mut cleo), ["one"]);

    // The hub refuses an endorsement once: a new one, then it goes. Refused every time, it is not asked for ever.
    ben.sync(0).unwrap();
    let mut ben = without_key(&ben, true);
    let mut left = 1;
    *instead.lock().unwrap() = Some(Box::new(move |_, headers| {
        let endorsed = headers.iter().any(|(name, _)| name == oyip::net::api::HEADER_GROUP_SEND);
        (endorsed && std::mem::replace(&mut left, 0) == 1).then(|| Response { status: 403, body: Vec::new() })
    }));
    ben.send_group(&id, Demo::Text("two".into())).unwrap();
    let _ = ben.sync(0);
    assert_eq!((texts(&mut cleo), ben.waiting()), (vec!["two".to_owned()], 0), "{:?}", ben.drop_reasons());
    let mut ben = without_key(&ben, true);
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    *instead.lock().unwrap() = Some(Box::new(move |path, headers| {
        count.fetch_add(path.starts_with("/v1/groups/") as usize, Ordering::Relaxed);
        let endorsed = headers.iter().any(|(name, _)| name == oyip::net::api::HEADER_GROUP_SEND);
        endorsed.then(|| Response { status: 403, body: Vec::new() })
    }));
    ben.send_group(&id, Demo::Text("three".into())).unwrap();
    for _ in 0..4 {
        let _ = ben.sync(0);
    }
    assert!(asked.load(Ordering::Relaxed) <= 2, "{asked:?}");
    assert_eq!(ben.waiting(), 2, "for Ann and Cleo: {:?}", ben.outbox_view());
}

fn hex_byte(two: &[u8]) -> u8 {
    u8::from_str_radix(std::str::from_utf8(two).unwrap(), 16).unwrap()
}

/// Ben in a group with Cleo, without her key; what the hub says to Ben first is `instead`.
struct Fellows {
    ben: Client,
    cleo: Client,
    id: String,
    instead: Instead,
    line: Arc<dyn Transport>,
    zk: Vec<u8>,
    /// Deliveries to Cleo that went signed, naming Ben, since `refuse_endorsed`.
    signed: Arc<AtomicUsize>,
    /// Deliveries to Cleo with an endorsement it refused.
    refused: Arc<AtomicUsize>,
}

impl Fellows {
    fn new(name: &str) -> Fellows {
        let (url, zk) = hub(GROUP_SIZE);
        let instead = Instead::default();
        let line_to: Arc<dyn Transport> = Arc::new(Answering(line(&url), instead.clone()));
        let mut ann = client(&url, &zk, &format!("{name}ANN"));
        let mut cleo = client(&url, &zk, &format!("{name}CLEO"));
        let ben = client_on(line_to.clone(), &zk, &format!("{name}BEN"));
        let id = ann.create_group("FELLOWS", &[cleo.user_id().to_owned()]).unwrap().0;
        cleo.sync(0).unwrap();
        cleo.accept_group(&id).unwrap();
        cleo.sync(0).unwrap();
        cleo.after_sync().unwrap();
        // Cleo's app is not opened from here on: her key does not come to Ben.
        ann.add_to_group(&id, &[ben.user_id().to_owned()]).unwrap();
        Fellows { ben, cleo, id, instead, line: line_to, zk, signed: Arc::default(), refused: Arc::default() }
    }

    /// Ben says yes, and his key is in his entry.
    fn joined(mut self) -> Fellows {
        self.ben.sync(0).unwrap();
        self.ben.accept_group(&self.id).unwrap();
        self.ben.sync(0).unwrap();
        self.ben.after_sync().unwrap();
        assert_eq!(self.ben.waiting(), 0, "{:?}", self.ben.outbox_view());
        self
    }

    /// Ben's app opened again after days.
    fn out_of_date(&mut self) {
        let mut saved = self.ben.saved();
        saved.state.groups.values_mut().for_each(|g| g.endorsed_until = 0);
        self.ben = ready(Client::restore(self.line.clone(), &saved).unwrap(), &self.zk);
    }

    /// The hub refuses the first `times` deliveries to Cleo with an endorsement.
    fn refuse_endorsed(&self, mut times: usize) {
        let id: Vec<u8> = self.cleo.user_id().as_bytes().chunks(2).map(hex_byte).collect();
        let cleo = oyip::net::api::deliver_path(&id.try_into().unwrap());
        let (signed, refused) = (self.signed.clone(), self.refused.clone());
        *self.instead.lock().unwrap() = Some(Box::new(move |path, headers| {
            let has = |wanted: &str| path == cleo && headers.iter().any(|(name, _)| name == wanted);
            signed.fetch_add(has(oyip::net::request::HEADER_SIGNATURE) as usize, Ordering::Relaxed);
            let endorsed = has(oyip::net::api::HEADER_GROUP_SEND);
            (endorsed && times > 0).then(|| {
                times -= 1;
                refused.fetch_add(1, Ordering::Relaxed);
                Response { status: 403, body: Vec::new() }
            })
        }));
    }

    fn cleo_reads(&mut self) -> Vec<String> {
        let mut texts = Vec::new();
        for _ in 0..3 {
            for event in self.cleo.sync(0).unwrap() {
                if let Event::GroupMessage { content: Demo::Text(text), .. } = event {
                    texts.push(text);
                }
            }
            self.cleo.acknowledge_only(|_| true);
        }
        texts
    }
}

/// A group whose endorsements the hub did not give at first (this account's key not in its entry yet) gives them later,
/// by any answer about it: from then on a Yo waits for new ones as in every group, it does not go signed.
#[test]
fn a_group_once_without_endorsements_waits_for_them_later() {
    let mut f = Fellows::new("LATER");
    f.ben.sync(0).unwrap();
    answer(&f.instead, "/v1/group-credential", 503, "");
    let _ = f.ben.accept_group(&f.id);
    f.ben.send_group(&f.id, Demo::Text("before".into())).unwrap();
    assert!(f.ben.waiting() > 0 && f.ben.request_held(&f.id), "it waits: {:?}", f.ben.outbox_view());
    *f.instead.lock().unwrap() = None;
    for _ in 0..3 {
        f.ben.sync(0).unwrap();
        f.ben.after_sync().unwrap();
        f.ben.pass_time_for_tests(3_600_001);
    }
    assert_eq!((f.ben.waiting(), f.cleo_reads()), (0, vec!["before".to_owned()]));
    let dropped = f.ben.dropped();
    f.refuse_endorsed(1);
    f.ben.send_group(&f.id, Demo::Text("one".into())).unwrap();
    let _ = f.ben.sync(0);
    assert_eq!((f.ben.waiting(), f.ben.dropped()), (0, dropped), "{:?}", f.ben.drop_reasons());
    assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
    assert!(f.cleo_reads().contains(&"one".to_owned()));
}

/// Cleo's key here is not hers any more, then the group's endorsement is refused too: that is its first refusal, a new
/// one is fetched and the Yo goes sealed.
#[test]
fn an_endorsement_refused_after_a_key_is_fetched_anew() {
    let mut f = Fellows::new("BOTH").joined();
    let mut saved = f.ben.saved();
    let cleo = f.cleo.user_id().to_owned();
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(&cleo).unwrap());
    contact.profile_key = Some([9; 32]);
    saved.state.contacts.insert(cleo, contact);
    f.ben = ready(Client::restore(f.line.clone(), &saved).unwrap(), &f.zk);
    let dropped = f.ben.dropped();
    f.refuse_endorsed(1);
    f.ben.send_group(&f.id, Demo::Text("one".into())).unwrap();
    let _ = f.ben.sync(0);
    assert_eq!((f.ben.waiting(), f.ben.dropped()), (0, dropped), "{:?}", f.ben.drop_reasons());
    assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
    assert_eq!(f.cleo_reads(), ["one"]);
}

/// The hub refuses every endorsement: the Yo waits, told as waiting for this member, tried once an hour, never signed
/// instead. It goes once, sealed, when the hub takes them again, or at once when Cleo's key comes.
#[test]
fn a_group_yo_refused_twice_waits_and_goes_sealed_later() {
    let mut f = Fellows::new("TWICE").joined();
    let dropped = f.ben.dropped();
    f.refuse_endorsed(usize::MAX);
    f.ben.send_group(&f.id, Demo::Text("one".into())).expect("taken: it waits");
    for _ in 0..4 {
        f.ben.sync(0).unwrap();
    }
    let view = f.ben.outbox_view();
    let entry = view.iter().find(|e| e.user == f.cleo.user_id()).expect("it waits");
    assert_eq!((entry.reason, entry.sealed, entry.request), (oy_client::OutboxReason::TheirKey, true, false));
    assert!(entry.retry_at_ms.is_some() && f.ben.request_held(&f.id), "her row says so: {view:?}");
    assert_eq!(f.ben.waiting_unheld(), 0, "no banner over everyone else");
    assert_eq!(f.refused.swap(0, Ordering::Relaxed), 2, "not tried again and again");
    f.ben.pass_time_for_tests(3_600_001);
    for _ in 0..4 {
        f.ben.sync(0).unwrap();
    }
    assert_eq!((f.refused.load(Ordering::Relaxed), f.ben.waiting()), (2, 1), "once more an hour later");
    f.refuse_endorsed(0);
    f.ben.pass_time_for_tests(3_600_001);
    f.ben.sync(0).unwrap();
    assert_eq!((f.ben.waiting(), f.ben.dropped()), (0, dropped), "{:?}", f.ben.drop_reasons());
    assert_eq!((f.cleo_reads(), f.signed.load(Ordering::Relaxed)), (vec!["one".to_owned()], 0));

    let mut f = Fellows::new("KEYCOMES").joined();
    f.refuse_endorsed(usize::MAX);
    f.ben.send_group(&f.id, Demo::Text("two".into())).unwrap();
    f.ben.sync(0).unwrap();
    assert_eq!(f.ben.waiting(), 1);
    let (ben, cleo) = (f.ben.user_id().to_owned(), f.cleo.user_id().to_owned());
    f.cleo.after_sync().unwrap();
    f.cleo.send(&ben, Demo::Text("hi".into())).unwrap();
    f.ben.sync(0).unwrap();
    f.ben.sync(0).unwrap();
    assert!(f.ben.saved().state.contacts.get(&cleo).unwrap().profile_key.is_some());
    assert_eq!((f.ben.waiting(), f.cleo_reads()), (0, vec!["two".to_owned()]), "{:?}", f.ben.outbox_view());
    assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
}

/// A member the hub never endorses to: after three days the Yo ends with the hub's next "no", and the app is told,
/// once, over a restart too. Days without a network end nothing by themselves. So also where the hub gives none at all.
#[test]
fn a_group_yo_that_can_never_go_ends_and_is_told() {
    for none_given in [false, true] {
        let mut f = Fellows::new(["REFUSED", "NONE"][none_given as usize]);
        if none_given {
            f.ben.sync(0).unwrap();
            answer(&f.instead, "/v1/group-credential", 503, "");
            let _ = f.ben.accept_group(&f.id);
        } else {
            f = f.joined();
            f.refuse_endorsed(usize::MAX);
        }
        f.ben.send_group(&f.id, Demo::Text("one".into())).unwrap();
        let _ = f.ben.sync(0);
        assert!(f.ben.waiting() > 0);
        let hours = |ben: &mut Client, n: u64| {
            ben.set_clock(Arc::new(move || oy_client::wall_ms() + n * 3_600_000));
            ben.pass_time_for_tests(3_600_001);
        };
        let told = |events: Vec<Event<Demo>>| -> Vec<(String, Option<String>)> {
            let ends = events.into_iter().filter_map(|e| match e {
                Event::NotSent { user, group, .. } => Some((user, group)),
                _ => None,
            });
            ends.collect()
        };
        hours(&mut f.ben, 48);
        assert_eq!(told(f.ben.sync(0).unwrap()), []);
        assert!(f.ben.waiting() > 0, "two days: it waits");
        let before = std::mem::take(&mut *f.instead.lock().unwrap());
        *f.instead.lock().unwrap() = Some(Box::new(|_, _| Some(Response { status: 503, body: Vec::new() })));
        hours(&mut f.ben, 96);
        let _ = f.ben.sync(0);
        assert!(f.ben.waiting() > 0, "no answer ends nothing");
        *f.instead.lock().unwrap() = before;
        hours(&mut f.ben, 98);
        let ends = told(f.ben.sync(0).unwrap());
        let cleo = (f.cleo.user_id().to_owned(), Some(f.id.clone()));
        assert_eq!(ends.iter().filter(|e| **e == cleo).count(), 1, "{ends:?} {:?}", f.ben.outbox_view());
        assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
        // Not acknowledged by the app: told again after a restart, then no more.
        let mut ben = Client::restore(f.line.clone(), &f.ben.saved()).unwrap();
        assert_eq!(told(ben.sync(0).unwrap()), ends);
        ben.acknowledge_only(|_| true);
        assert_eq!(told(ben.sync(0).unwrap()), []);
        assert!(f.cleo_reads().is_empty());
    }
}

/// The word of a group's change, its endorsement refused once: fetched anew as for a Yo, never signed instead.
#[test]
fn a_groups_change_waits_for_endorsements_too() {
    let mut f = Fellows::new("CHANGE").joined();
    let dropped = f.ben.dropped();
    let sealed = f.ben.endorsed_deliveries();
    f.refuse_endorsed(1);
    f.ben.rename_group(&f.id, "NAMED").unwrap();
    let _ = f.ben.sync(0);
    assert_eq!((f.ben.waiting(), f.ben.dropped()), (0, dropped), "{:?}", f.ben.drop_reasons());
    assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
    assert!(f.ben.endorsed_deliveries() > sealed);
    f.cleo_reads();
    assert_eq!(f.cleo.groups()[0].name, "NAMED");
}

/// A Yo to Cleo herself goes under the group's endorsement as well: refused once, it waits for a new one too, though
/// it names no group.
#[test]
fn a_yo_to_a_fellow_member_waits_for_endorsements_too() {
    let mut f = Fellows::new("DIRECT").joined();
    // Ben's key goes with the first one, and that waits as the group's: so not with the next.
    f.ben.send(f.cleo.user_id(), Demo::Text("first".into())).unwrap();
    f.ben.sync(0).unwrap();
    assert_eq!(f.ben.waiting(), 0);
    let dropped = f.ben.dropped();
    f.refuse_endorsed(1);
    f.ben.send(f.cleo.user_id(), Demo::Text("one".into())).unwrap();
    let _ = f.ben.sync(0);
    assert_eq!((f.ben.waiting(), f.ben.dropped()), (0, dropped), "{:?}", f.ben.drop_reasons());
    assert_eq!(f.signed.load(Ordering::Relaxed), 0, "never signed instead");
}

/// The endorsements out of date, a Yo to Cleo herself sent as the CLI and the apps do (its way to the hub without the
/// client): it fetches them and goes in the same call. The CLI ends right after.
#[test]
fn a_yo_to_a_fellow_member_goes_with_the_send_itself() {
    let mut f = Fellows::new("CLISEND").joined();
    f.ben.send(f.cleo.user_id(), Demo::Text("first".into())).unwrap();
    f.ben.sync(0).unwrap();
    f.refuse_endorsed(0);
    f.out_of_date();
    let id = f.id.clone();
    for target in [Target::User(f.cleo.user_id().to_owned()), Target::Group(id)] {
        f.out_of_date();
        let ben = Mutex::new(f.ben);
        shared::send(&Shared(&ben), &target, Demo::Text("one".into())).unwrap();
        f.ben = ben.into_inner().unwrap();
        assert_eq!(f.ben.waiting(), 0, "{target:?}: {:?}", f.ben.outbox_view());
    }
    assert_eq!(f.signed.load(Ordering::Relaxed), 0);
}

/// Something for Cleo waits for endorsements: a Yo to Ann, and one to a group with Ann alone, need none, so their way
/// without the client begins without a request (it is under the lock).
#[test]
fn a_send_does_not_wait_for_somebody_elses_endorsements() {
    let mut f = Fellows::new("OTHERS").joined();
    let mut dora = client_on(f.line.clone(), &f.zk, "OTHERSDORA");
    let other = dora.create_group("OTHER", &[f.ben.user_id().to_owned()]).unwrap().0;
    f.ben.sync(0).unwrap();
    f.ben.accept_group(&other).unwrap();
    for _ in 0..2 {
        f.ben.sync(0).unwrap();
        f.ben.after_sync().unwrap();
        dora.sync(0).unwrap();
        dora.after_sync().unwrap();
    }
    f.ben.send(dora.user_id(), Demo::Text("known".into())).unwrap();
    f.ben.send_group(&other, Demo::Text("known".into())).unwrap();
    assert_eq!(f.ben.waiting(), 0, "{:?}", f.ben.outbox_view());
    // The first group's are out of date and not to be had: what is for Cleo waits.
    let mut saved = f.ben.saved();
    saved.state.groups.get_mut(&f.id).unwrap().endorsed_until = 0;
    f.ben = ready(Client::restore(f.line.clone(), &saved).unwrap(), &f.zk);
    answer(&f.instead, "/v1/groups/", 503, "");
    f.ben.send(f.cleo.user_id(), Demo::Text("later".into())).unwrap();
    assert_ne!(f.ben.waiting(), 0);
    let asked = Arc::new(Mutex::new(Vec::new()));
    let kept = asked.clone();
    *f.instead.lock().unwrap() = Some(Box::new(move |path, _| {
        kept.lock().unwrap().push(path.to_owned());
        Some(Response { status: 503, body: Vec::new() })
    }));
    for group in [false, true] {
        let begun = match group {
            false => f.ben.send_begin(dora.user_id(), Demo::Text("one".into())),
            true => f.ben.send_group_begin(&other, Demo::Text("one".into())),
        };
        let deliveries = begun.expect("nothing it needs is missing");
        assert_eq!(asked.lock().unwrap().as_slice(), [""; 0], "group: {group}");
        assert!(!deliveries.is_empty(), "group: {group}");
        f.ben.forget_deliveries(&deliveries);
    }
    // One to Cleo needs them: nothing is queued, `send` does it.
    assert!(f.ben.send_begin(f.cleo.user_id(), Demo::Text("two".into())).is_none());
}

/// Two groups with Cleo, the first asked for its endorsements has none to give, or not now: the other's are asked for
/// in the same call.
#[test]
fn another_groups_endorsements_do_as_well() {
    for (name, status) in [("NOTNOW", 503), ("NEVER", 400)] {
        let mut f = Fellows::new(name).joined();
        let second = f.cleo.create_group("SECOND", &[f.ben.user_id().to_owned()]).unwrap().0;
        f.ben.sync(0).unwrap();
        f.ben.accept_group(&second).unwrap();
        f.ben.sync(0).unwrap();
        f.ben.after_sync().unwrap();
        f.out_of_date();
        let mut first = None;
        *f.instead.lock().unwrap() = Some(Box::new(move |path, _| {
            let asked = path.starts_with("/v1/groups/") && *first.get_or_insert_with(|| path.to_owned()) == path;
            asked.then(|| Response { status, body: Vec::new() })
        }));
        f.ben.send(f.cleo.user_id(), Demo::Text("one".into())).unwrap();
        assert_eq!(f.ben.waiting(), 0, "{status}: {:?}", f.ben.outbox_view());
    }
}

/// A device of the account that knows neither of two that came meanwhile: what the one gone since sent is read first,
/// then what the new one did. That one's is shown, also when the hub cannot say at first whether it is the account's.
#[test]
fn a_new_siblings_yo_after_a_removed_ones_is_shown() {
    for vault_later in [false, true] {
        let (url, zk) = hub(GROUP_SIZE);
        let name = "SIBLINGS";
        let instead = Instead::default();
        let friend = client(&url, &zk, "SIBLINGSFRIEND").user_id().to_owned();
        let mut first = client(&url, &zk, name);
        first.send(&friend, Demo::Text("known".into())).unwrap();
        let mut other = second_on(Arc::new(Answering(line(&url), instead.clone())), &zk, name, &mut first);
        for _ in 0..2 {
            first.sync(0).unwrap();
            other.sync(0).unwrap();
            other.after_sync().unwrap();
        }
        other.send(&friend, Demo::Text("known here too".into())).unwrap();
        let mut gone = second(&url, &zk, name, &mut first);
        gone.send(&friend, Demo::Text("gone".into())).unwrap();
        first.remove_device(gone.device_number()).unwrap();
        let mut new = second(&url, &zk, name, &mut first);
        new.send(&friend, Demo::Text("new".into())).unwrap();
        if vault_later {
            answer(&instead, "/v1/vault", 503, "");
        }
        let mut got = Vec::new();
        for _ in 0..4 {
            for event in other.sync(0).unwrap_or_default() {
                if let Event::Sent { content: Demo::Text(text), .. } = event {
                    got.push(text);
                }
            }
            other.acknowledge_only(|_| true);
            *instead.lock().unwrap() = None;
            other.reset_recovery_limits_for_tests();
        }
        assert!(got.contains(&"new".to_owned()), "vault later {vault_later}: {got:?} {:?}", other.drop_reasons());
    }
}

/// A device that gets the number of one removed starts its own session: what the account's other device sends, before it
/// got anything from the new one, is not made in the one of before.
#[test]
fn a_new_device_with_a_removed_ones_number_opens_what_it_gets() {
    let (url, zk, hub) = hub_itself(GROUP_SIZE);
    let friend = client(&url, &zk, "NUMBERFRIEND").user_id().to_owned();
    let mut first = client(&url, &zk, "NUMBER");
    // One that stays: with a copy for it the hub names the others.
    let mut stays = second(&url, &zk, "NUMBER", &mut first);
    stays.send(&friend, Demo::Text("known".into())).unwrap();
    first.sync(0).unwrap();
    let mut number = None;
    for round in 0..2 {
        let mut other = second(&url, &zk, "NUMBER", &mut first);
        assert_eq!(*number.get_or_insert(other.device_number()), other.device_number());
        // It knows the friend; the first one reads nothing of it.
        other.send(&friend, Demo::Text("hi".into())).unwrap();
        // The hub names the new device with the first; the second is for it as well.
        for text in ["hello", "one"] {
            first.send(&friend, Demo::Text(format!("{text} {round}"))).unwrap();
        }
        let got = other.sync(0).unwrap();
        let one =
            |e: &Event<Demo>| matches!(e, Event::Sent { content: Demo::Text(t), .. } if *t == format!("one {round}"));
        assert_eq!(got.iter().filter(|e| one(e)).count(), 1, "{round}: {got:?} {:?}", other.drop_reasons());
        first.remove_device(other.device_number()).unwrap();
        hub.numbers_rested();
    }
}

/// An own device known only now is told that the storage changed (`catch_up_with`): it may have read it before this one's
/// last change, of which it was not told, and would else look an hour later. That word waits for the vault as the copies.
const TOLD: usize = 1;

/// An account whose first device does not know of its newest yet, let in by another; what the hub says to the first is
/// `instead`. (Oy#17)
struct NewDevice {
    friend: String,
    first: Client,
    by: Client,
    new: Client,
    instead: Instead,
    line: Arc<dyn Transport>,
    zk: Vec<u8>,
}

impl NewDevice {
    fn new(name: &str) -> NewDevice {
        let (url, zk) = hub(GROUP_SIZE);
        let instead = Instead::default();
        let to: Arc<dyn Transport> = Arc::new(Answering(line(&url), instead.clone()));
        let friend = client(&url, &zk, &format!("{name}FRIEND")).user_id().to_owned();
        let mut first = client_on(to.clone(), &zk, name);
        first.send(&friend, Demo::Text("known".into())).unwrap();
        let mut by = second(&url, &zk, name, &mut first);
        for _ in 0..2 {
            for c in [&mut first, &mut by] {
                c.sync(0).unwrap();
                c.after_sync().unwrap();
            }
        }
        by.send(&friend, Demo::Text("known here too".into())).unwrap();
        let mut new = second(&url, &zk, name, &mut by);
        new.send(&friend, Demo::Text("known there as well".into())).unwrap();
        assert_eq!(first.waiting(), 0);
        NewDevice { friend, first, by, new, instead, line: to, zk }
    }

    /// The vault away (`status`), the first device hears of the new one from the hub: what it sends from now on is for
    /// that one too.
    fn hears(&mut self, status: u16, body: &'static str) {
        answer(&self.instead, "/v1/vault", status, body);
        self.says("zero");
    }

    fn says(&mut self, text: &str) {
        self.first.send(&self.friend, Demo::Text(text.into())).unwrap();
    }

    /// What waits at the first device, copies for unlisted devices too: with the first of them the word that the storage
    /// changed (`TOLD`).
    fn waits(&self) -> usize {
        self.first.saved().state.outbox.len()
    }

    fn vault_back(&mut self) {
        *self.instead.lock().unwrap() = None;
        self.first.pass_time_for_tests(3_600_001);
        self.first.sync(0).unwrap();
        self.first.after_sync().unwrap();
    }
}

/// What the account's device shows as sent from another one.
fn sent_copies(c: &mut Client) -> Vec<String> {
    let mut texts = Vec::new();
    for _ in 0..3 {
        for event in c.sync(0).unwrap() {
            if let Event::Sent { content: Demo::Text(text), .. } = event {
                texts.push(text);
            }
        }
        c.acknowledge_only(|_| true);
    }
    texts
}

/// The vault not to be had when the hub names a new own device: its copy waits, over a restart too, and comes once
/// when the vault can be read. The account's other device has its own at once.
#[test]
fn a_copy_for_a_new_device_waits_for_the_vault() {
    for (status, body) in [(503, ""), (429, "device 20")] {
        let mut a = NewDevice::new(&format!("AWAY{status}"));
        a.hears(status, body);
        a.says("one");
        a.first.pass_time_for_tests(61_000);
        a.says("two");
        let theirs = sent_copies(&mut a.by);
        assert!(theirs.ends_with(&["one".into(), "two".into()]), "{status}: the others do not wait: {theirs:?}");
        assert!(sent_copies(&mut a.new).is_empty(), "{status}: nothing to a device no roster lists");
        a.first = ready(Client::restore(a.line.clone(), &a.first.saved()).unwrap(), &a.zk);
        assert_eq!(a.waits(), 2 + TOLD, "{status}: {:?}", a.first.outbox_view());
        assert_eq!(a.first.waiting(), 0, "{status}: no work left for the app: {:?}", a.first.outbox_view());
        a.vault_back();
        assert_eq!(sent_copies(&mut a.new), ["one", "two"], "{status}: {:?}", a.first.drop_reasons());
        assert_eq!((a.waits(), a.first.dropped()), (0, 0), "{status}");
        assert!(sent_copies(&mut a.by).is_empty(), "{status}: once");
    }
}

/// The same with no other device: nothing is dropped for want of one.
#[test]
fn a_copy_for_the_only_other_device_waits_for_the_vault() {
    let mut a = NewDevice::new("VAULTONLY");
    let number = a.by.device_number();
    a.new.remove_device(number).unwrap();
    a.hears(503, "");
    a.says("one");
    assert_eq!((a.waits(), a.first.dropped()), (1 + TOLD, 0), "{:?}", a.first.drop_reasons());
    a.vault_back();
    assert_eq!(sent_copies(&mut a.new), ["one"]);
}

/// A message of the new device in the inbox while the vault is away: it waits, and what others sent after it comes.
#[test]
fn a_new_devices_message_without_the_vault_holds_up_nobody_elses() {
    let mut a = NewDevice::new("VAULTINBOX");
    let mut other = client_on(a.line.clone(), &a.zk, "VAULTINBOXOTHER");
    other.send(a.first.user_id(), Demo::Text("behind it".into())).unwrap();
    answer(&a.instead, "/v1/vault", 503, "");
    let events = a.first.sync(0).unwrap();
    let texts = |events: &[Event<Demo>]| {
        let text = |e: &Event<Demo>| match e {
            Event::Message { content: Demo::Text(t), .. } | Event::Sent { content: Demo::Text(t), .. } => {
                Some(t.clone())
            }
            _ => None,
        };
        events.iter().filter_map(text).collect::<Vec<_>>()
    };
    assert_eq!(texts(&events), ["known here too", "behind it"], "{:?}", a.first.drop_reasons());
    a.first.acknowledge_only(|_| true);
    *a.instead.lock().unwrap() = None;
    a.first.pass_time_for_tests(3_600_001);
    a.first.reset_recovery_limits_for_tests();
    assert_eq!(sent_copies(&mut a.first), ["known there as well"], "{:?}", a.first.drop_reasons());
}

/// The new device removed again while the vault is away: what waits for it goes with it.
#[test]
fn a_copy_for_a_device_gone_again_does_not_stay() {
    let mut a = NewDevice::new("VAULTGONE");
    a.hears(503, "");
    a.says("one");
    assert_eq!(a.waits(), 1 + TOLD);
    let number = a.new.device_number();
    a.by.remove_device(number).unwrap();
    a.says("two");
    assert_eq!(a.waits(), 0, "{:?}", a.first.outbox_view());
    assert!(sent_copies(&mut a.by).ends_with(&["one".into(), "two".into()]));
}

/// A vault that stays away is asked for ever more rarely, never during a hold it named, and what waits for it ends as
/// any message kept too long.
#[test]
fn a_vault_that_stays_away_is_not_hammered() {
    let mut a = NewDevice::new("VAULTLONG");
    let asked = Arc::new(AtomicUsize::new(0));
    let refuse = |a: &NewDevice, status, body: &'static str| {
        let asked = asked.clone();
        *a.instead.lock().unwrap() = Some(Box::new(move |path, _| {
            path.starts_with("/v1/vault").then(|| {
                asked.fetch_add(1, Ordering::Relaxed);
                Response { status, body: body.as_bytes().to_vec() }
            })
        }));
    };
    refuse(&a, 503, "");
    for n in 0..30 {
        a.says(&format!("{n}"));
        a.first.pass_time_for_tests(60_000);
    }
    // From the second on: at 1, 2, 4, 8 and 16 minutes.
    assert_eq!(asked.swap(0, Ordering::Relaxed), 5);
    refuse(&a, 429, "device 3000");
    a.first.pass_time_for_tests(3_600_000);
    for n in 30..40 {
        a.says(&format!("{n}"));
    }
    assert_eq!(asked.load(Ordering::Relaxed), 1, "a 429 holds the next");
    assert_eq!(a.waits(), 39 + TOLD, "{:?}", a.first.outbox_view());
    a.first.set_clock(Arc::new(|| oy_client::wall_ms() + 31 * 24 * 3_600_000));
    let _ = a.first.sync(0);
    let _ = a.first.after_sync();
    assert_eq!(a.waits(), 0, "{:?}", a.first.outbox_view());
}

/// Many Yos of new senders while the hub answers no lookup (`429`): asked once for them all, a friend's are shown
/// meanwhile, and each of theirs comes once, in order, when the limit is over; over a restart too.
#[test]
fn new_senders_under_a_lookup_limit_lose_nothing_and_hold_nobody_up() {
    let (url, zk) = hub(GROUP_SIZE);
    let instead = Instead::default();
    let to: Arc<dyn Transport> = Arc::new(Answering(line(&url), instead.clone()));
    let mut me = client_on(to.clone(), &zk, "FLOODED");
    let mut friend = client(&url, &zk, "FLOODFRIEND");
    me.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    friend.sync(0).unwrap();
    friend.send(me.user_id(), Demo::Text("hi".into())).unwrap();
    me.sync(0).unwrap();
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    *instead.lock().unwrap() = Some(Box::new(move |path, _| {
        path.starts_with("/v1/lookup").then(|| {
            count.fetch_add(1, Ordering::Relaxed);
            Response { status: 429, body: b"device 60".to_vec() }
        })
    }));
    let texts = |events: Vec<Event<Demo>>| -> Vec<String> {
        let text = |e| match e {
            Event::Message { content: Demo::Text(text), .. } => Some(text),
            _ => None,
        };
        events.into_iter().filter_map(text).collect()
    };
    let mut names: Vec<String> = (0..3).map(|n| format!("FLOOD{n}")).collect();
    let my_id = me.user_id().to_owned();
    each(&mut names, |_, name| {
        let mut stranger = client(&url, &zk, name);
        for n in 0..80 {
            stranger.send(&my_id, Demo::Text(format!("{name} {n:02}"))).unwrap();
        }
    });
    friend.send(&my_id, Demo::Text("meanwhile".into())).unwrap();
    assert_eq!(texts(me.sync(0).unwrap()), ["meanwhile"], "{:?}", me.drop_reasons());
    me.acknowledge_only(|_| true);
    assert_eq!((me.deferred(), me.dropped()), (240, 0), "{:?}", me.drop_reasons());
    me.sync(0).unwrap();
    assert_eq!(asked.load(Ordering::Relaxed), 1, "one 429, then none asked for its time");
    *instead.lock().unwrap() = None;
    let mut me = ready(Client::restore(to, &me.saved()).unwrap(), &zk);
    let mut got = texts(me.sync(0).unwrap());
    me.acknowledge_only(|_| true);
    got.extend(texts(me.sync(0).unwrap()));
    for name in &names {
        let theirs: Vec<&String> = got.iter().filter(|t| t.starts_with(&format!("{name} "))).collect();
        let all: Vec<String> = (0..80).map(|n| format!("{name} {n:02}")).collect();
        assert_eq!(theirs, all.iter().collect::<Vec<_>>(), "{name}");
    }
    assert_eq!((got.len(), me.deferred(), me.dropped()), (240, 0, 0), "{:?}", me.drop_reasons());
}

/// The texts among `events`, in order.
fn texts_of(events: Vec<Event<Demo>>) -> Vec<String> {
    let text = |e| match e {
        Event::Message { content: Demo::Text(text), .. } => Some(text),
        _ => None,
    };
    events.into_iter().filter_map(text).collect()
}

/// `name` with a friend, and what the hub answers it instead.
fn with_a_friend(url: &str, zk: &[u8], name: &str) -> (Client, Client, Arc<dyn Transport>, Instead) {
    let instead = Instead::default();
    let to: Arc<dyn Transport> = Arc::new(Answering(line(url), instead.clone()));
    let mut me = client_on(to.clone(), zk, name);
    let mut friend = client(url, zk, &format!("{name}FRIEND"));
    me.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    friend.sync(0).unwrap();
    friend.send(me.user_id(), Demo::Text("hi".into())).unwrap();
    me.sync(0).unwrap();
    me.acknowledge_only(|_| true);
    (me, friend, to, instead)
}

/// More Yos of new senders than can be parked while the hub answers no lookup (`429`): the rest stays at the hub, a
/// friend's behind them on the same page is shown at once, behind more than a page as soon as the limit is over. None is
/// lost or shown twice, over a restart too.
#[test]
fn more_than_can_be_parked_waits_at_the_hub() {
    let (url, zk) = hub(GROUP_SIZE);
    for (of_each, at_once) in [(190, true), (250, false)] {
        let (mut me, mut friend, to, instead) = with_a_friend(&url, &zk, &format!("PARKS{of_each}"));
        answer(&instead, "/v1/lookup", 429, "device 60");
        let my_id = me.user_id().to_owned();
        let mut names: Vec<String> = (0..3).map(|n| format!("PARK{of_each}X{n}")).collect();
        each(&mut names, |_, name| {
            let mut stranger = client(&url, &zk, name);
            for n in 0..of_each {
                stranger.send(&my_id, Demo::Text(format!("{name} {n:03}"))).unwrap();
            }
        });
        friend.send(&my_id, Demo::Text("meanwhile".into())).unwrap();
        let mut got = match me.sync(0) {
            Err(Error::InboxBusy) if !at_once => Vec::new(),
            events => texts_of(events.unwrap()),
        };
        me.acknowledge_only(|_| true);
        assert_eq!(got.len(), usize::from(at_once), "{got:?}");
        assert_eq!((me.deferred(), me.dropped()), (512, 0), "{:?}", me.drop_reasons());
        // Not asked in a circle: a listener pauses after it.
        assert_eq!(me.sync(0).unwrap_err(), Error::InboxBusy);
        assert!(!me.missed());
        *instead.lock().unwrap() = None;
        let mut me = ready(Client::restore(to, &me.saved()).unwrap(), &zk);
        for _ in 0..2 {
            got.extend(texts_of(me.sync(0).unwrap()));
            me.acknowledge_only(|_| true);
        }
        for name in &names {
            let theirs: Vec<&String> = got.iter().filter(|t| t.starts_with(&format!("{name} "))).collect();
            let all: Vec<String> = (0..of_each).map(|n| format!("{name} {n:03}")).collect();
            assert_eq!(theirs, all.iter().collect::<Vec<_>>(), "{name}");
        }
        assert_eq!(got.iter().filter(|t| *t == "meanwhile").count(), 1);
        assert_eq!((got.len(), me.deferred(), me.dropped()), (3 * of_each + 1, 0, 0), "{:?}", me.drop_reasons());
    }
}

/// `of_each` Yos of three new senders to `to`, each with `more` behind it.
fn strangers_write(url: &str, zk: &[u8], to: &str, name: &str, of_each: usize, more: &str) {
    each(&mut (0..3).collect::<Vec<_>>(), |_, k| {
        let mut stranger = client(url, zk, &format!("{name}X{k}"));
        for n in 0..of_each {
            stranger.send(to, Demo::Text(format!("{k} {n:03}{more}"))).unwrap();
        }
    });
}

/// A hub that goes on refusing every lookup holds a friend's Yo up for ten minutes, not for good, also where each fetch
/// is a new process: then strangers' go, counted, and the app is told that some are missing, once. Fetches in quick
/// succession are no minutes.
#[test]
fn a_limit_without_end_drops_strangers_and_says_so() {
    let (url, zk) = hub(GROUP_SIZE);
    let (mut me, mut friend, to, instead) = with_a_friend(&url, &zk, "ENDLESS");
    answer(&instead, "/v1/lookup", 429, "device 60");
    strangers_write(&url, &zk, me.user_id(), "ENDLESS", 250, "");
    friend.send(me.user_id(), Demo::Text("behind".into())).unwrap();
    let again = |me: &Client| ready(Client::restore(to.clone(), &me.saved()).unwrap(), &zk);
    for _ in 0..12 {
        assert_eq!(me.sync(0).unwrap_err(), Error::InboxBusy);
        assert_eq!((me.deferred(), me.dropped()), (512, 0));
        me = again(&me);
    }
    let mut minutes = 0;
    let got = loop {
        me.refused_earlier_for_tests(4 * 60_000);
        minutes += 4;
        match me.sync(0) {
            Err(Error::InboxBusy) => assert_eq!((me.deferred(), me.dropped()), (512, 0)),
            events => break texts_of(events.unwrap()),
        }
        me = again(&me);
    };
    assert_eq!((got, minutes), (vec!["behind".to_owned()], 12));
    assert_eq!((me.deferred(), me.dropped()), (512, 750 - 512), "{:?}", me.drop_reasons());
    assert!(me.take_missed().unwrap(), "told");
    assert!(!me.take_missed().unwrap(), "once");
}

/// A hub (a mesh's slower node) that gives out what was acknowledged for a while yet, beside what stays there: no page
/// is asked for again and again without a pause. What is parked and comes again takes no second place.
#[test]
fn a_page_of_nothing_new_is_not_asked_for_again_at_once() {
    let (url, zk) = hub(GROUP_SIZE);
    let (mut me, mut friend, _, instead) = with_a_friend(&url, &zk, "STALE");
    let fetches = Arc::new(AtomicUsize::new(0));
    let count = fetches.clone();
    *instead.lock().unwrap() = Some(Box::new(move |path, _| match path {
        // The acknowledgement is refused as well: the limit counts every signed request.
        "/v1/lookup" | "/v1/inbox/ack" => Some(Response { status: 429, body: b"device 60".to_vec() }),
        _ => {
            count.fetch_add(usize::from(path.starts_with("/v1/inbox?")), Ordering::Relaxed);
            None
        }
    }));
    strangers_write(&url, &zk, me.user_id(), "STALE", 20, "");
    for _ in 0..12 {
        let _ = me.sync(0);
        assert_eq!((me.deferred(), me.dropped()), (60, 0), "each once");
    }
    *instead.lock().unwrap() = None;
    let count = fetches.clone();
    let refused = Arc::new(AtomicBool::new(false));
    let no_acks = refused.clone();
    *instead.lock().unwrap() = Some(Box::new(move |path, _| match path {
        "/v1/lookup" => Some(Response { status: 429, body: b"device 60".to_vec() }),
        "/v1/inbox/ack" if no_acks.load(Ordering::Relaxed) => Some(Response { status: 204, body: Vec::new() }),
        _ => {
            count.fetch_add(usize::from(path.starts_with("/v1/inbox?")), Ordering::Relaxed);
            None
        }
    }));
    // 60 parked, 452 more find room, 58 stay; from here on the hub hears no acknowledgement and says it did.
    strangers_write(&url, &zk, me.user_id(), "STALEMORE", 170, "");
    let _ = me.sync(0);
    let _ = me.sync(0);
    assert_eq!((me.deferred(), me.dropped()), (512, 0));
    refused.store(true, Ordering::Relaxed);
    friend.send(me.user_id(), Demo::Text("friend".into())).unwrap();
    fetches.store(0, Ordering::Relaxed);
    assert_eq!(texts_of(me.sync(0).unwrap()), ["friend"]);
    me.acknowledge_only(|_| true);
    assert_eq!(me.sync(0).unwrap_err(), Error::InboxBusy);
    assert!(fetches.load(Ordering::Relaxed) <= 4, "{fetches:?} fetches");
}

/// The bound by bytes as the one by number; and a guest (the notification extension) shows a friend's Yo beside what
/// stays at the hub, ends its reading there, and leaves all to the app.
#[test]
fn large_ones_wait_at_the_hub_and_a_guest_shows_a_friends() {
    let (url, zk) = hub(GROUP_SIZE);
    let (me, mut friend, to, instead) = with_a_friend(&url, &zk, "HEAVY");
    answer(&instead, "/v1/lookup", 429, "device 60");
    let mut guest = ready(Client::restore_guest(to.clone(), &me.saved()).unwrap(), &zk);
    // How a guest reads on until it is told to stop: what it shows.
    let reads = |guest: &mut Client| {
        let mut shown = Vec::new();
        for _ in 0..12 {
            match guest.sync(0) {
                Ok(events) => shown.extend(texts_of(events)),
                Err(error) => {
                    assert_eq!(error, Error::InboxBusy);
                    return (shown, true);
                }
            }
            if !guest.inbox_more() {
                return (shown, false);
            }
        }
        panic!("a guest reads on without an end");
    };
    let mut strangers: Vec<Client> = (0..3).map(|k| client(&url, &zk, &format!("HEAVYX{k}"))).collect();
    let (mut sent, mut stays) = (0, false);
    while !stays {
        assert!(sent < 170, "no bound by bytes: {} parked", guest.deferred());
        for _ in 0..10 {
            for (k, stranger) in strangers.iter_mut().enumerate() {
                let text = Demo::Text(format!("{k} {sent:03}{}", "x".repeat(900)));
                stranger.send(me.user_id(), text).unwrap();
            }
            sent += 1;
        }
        stays = reads(&mut guest).1;
    }
    assert!(guest.deferred() < 512, "{}", guest.deferred());
    friend.send(me.user_id(), Demo::Text("friend".into())).unwrap();
    assert_eq!(reads(&mut guest), (vec!["friend".to_owned()], true));
    assert_eq!(guest.dropped(), 0);
    *instead.lock().unwrap() = None;
    let mut app = ready(Client::restore(to, &guest.saved()).unwrap(), &zk);
    let mut got = texts_of(app.saved_for_app().unwrap());
    for _ in 0..3 {
        got.extend(texts_of(app.sync(0).unwrap()));
    }
    assert_eq!((got.len(), app.deferred(), app.dropped()), (3 * sent + 1, 0, 0));
    for k in 0..3 {
        let theirs: Vec<&str> = got.iter().filter(|t| t.starts_with(&format!("{k} "))).map(|t| &t[2..5]).collect();
        assert_eq!(theirs, (0..sent).map(|n| format!("{n:03}")).collect::<Vec<_>>(), "{k}");
    }
}

/// More than 1,100 new senders at once, 300 lookups a minute answered, the app killed after each minute with what it
/// had not saved: each Yo comes, and once.
#[test]
fn many_new_senders_under_a_lookup_limit_all_arrive() {
    const SENDERS: usize = 1_150;
    const A_MINUTE: usize = 300;
    let (url, zk) = hub(GROUP_SIZE);
    let (mut me, mut friend, to, instead) = with_a_friend(&url, &zk, "CROWD");
    let my_id = me.user_id().to_owned();
    each(&mut (0..SENDERS).collect::<Vec<_>>(), |_, n| {
        client(&url, &zk, &format!("CROWDX{n}")).send(&my_id, Demo::Text(format!("{n}"))).unwrap();
    });
    friend.send(&my_id, Demo::Text("friend".into())).unwrap();
    let (asked, all) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (count, total) = (asked.clone(), all.clone());
    *instead.lock().unwrap() = Some(Box::new(move |path, _| {
        if !path.starts_with("/v1/lookup") {
            return None;
        }
        total.fetch_add(1, Ordering::Relaxed);
        let over = count.fetch_add(1, Ordering::Relaxed) >= A_MINUTE;
        over.then(|| Response { status: 429, body: b"device 60".to_vec() })
    }));
    let (mut got, mut minutes) = (Vec::new(), 0);
    while got.len() <= SENDERS {
        minutes += 1;
        assert!(minutes < 20, "{} after {minutes} minutes, {:?}", got.len(), me.drop_reasons());
        for _ in 0..3 {
            match me.sync(0) {
                Err(Error::InboxBusy) => break,
                events => got.extend(texts_of(events.unwrap())),
            }
            me.acknowledge_only(|_| true);
        }
        assert_eq!((me.dropped(), me.missed()), (0, false), "{:?}", me.drop_reasons());
        me = ready(Client::restore(to.clone(), &me.saved()).unwrap(), &zk);
        asked.store(0, Ordering::Relaxed);
    }
    eprintln!("{} lookups for {SENDERS} new senders in {minutes} minutes", all.load(Ordering::Relaxed));
    got.extend(texts_of(me.sync(0).unwrap()));
    got.sort();
    let mut every: Vec<String> = (0..SENDERS).map(|n| n.to_string()).chain(["friend".to_owned()]).collect();
    every.sort();
    assert_eq!(got, every);
    assert_eq!(me.deferred(), 0);
}

/// As the apps fetch (`shared`, whole or in parts): who a new sender is costs one lookup, so a minute's limit holds for
/// as many senders as it has requests.
#[test]
fn a_new_sender_costs_an_app_one_lookup() {
    const SENDERS: usize = 120;
    let (url, zk) = hub(GROUP_SIZE);
    for parts in [false, true] {
        let (me, _friend, _, instead) = with_a_friend(&url, &zk, &format!("ONCE{parts}").to_uppercase());
        let my_id = me.user_id().to_owned();
        each(&mut (0..SENDERS).collect::<Vec<_>>(), |_, n| {
            let name = format!("ONCE{parts}X{n}").to_uppercase();
            client(&url, &zk, &name).send(&my_id, Demo::Text(name.clone())).unwrap();
        });
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        *instead.lock().unwrap() = Some(Box::new(move |path, _| {
            count.fetch_add(usize::from(path == "/v1/lookup"), Ordering::Relaxed);
            None
        }));
        let (me, mut got) = (Mutex::new(me), 0);
        for _ in 0..4 {
            let (wait, _) = shared::sync_begin(&Shared(&me), 0).unwrap();
            let response = wait.send();
            got += texts_of(shared::sync_end(&Shared(&me), &wait, response, false, parts).unwrap()).len();
            me.lock().unwrap().acknowledge_only(|_| true);
        }
        assert_eq!((got, asked.load(Ordering::Relaxed)), (SENDERS, SENDERS), "parts: {parts}");
    }
}

/// Who has a friend whose new device has the number of one removed: what it sends first, a Yo among it, waits, parked,
/// for a lookup the hub does not answer now (`429`).
struct Parked {
    me: Client,
    friend: Client,
    instead: Instead,
    url: String,
    zk: Vec<u8>,
}

impl Parked {
    fn new(name: &str) -> Parked {
        let (url, zk, hub) = hub_itself(GROUP_SIZE);
        let instead = Instead::default();
        let mut me = client_on(Arc::new(Answering(line(&url), instead.clone())), &zk, name);
        let theirs = format!("{name}FRIEND");
        let mut friend = client(&url, &zk, &theirs);
        me.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
        friend.sync(0).unwrap();
        let mut gone = second(&url, &zk, &theirs, &mut friend);
        for c in [&mut friend, &mut gone] {
            c.send(me.user_id(), Demo::Text("hi".into())).unwrap();
        }
        me.sync(0).unwrap();
        me.acknowledge_only(|_| true);
        friend.remove_device(gone.device_number()).unwrap();
        hub.numbers_rested();
        let mut new = second(&url, &zk, &theirs, &mut friend);
        assert_eq!(new.device_number(), gone.device_number());
        answer(&instead, "/v1/lookup", 429, "device 60");
        new.send(me.user_id(), Demo::Text("real".into())).unwrap();
        Parked { me, friend: new, instead, url, zk }
    }

    fn reads(&mut self) -> Vec<String> {
        let text = |e| match e {
            Event::Message { content: Demo::Text(text), .. } => Some(text),
            _ => None,
        };
        let texts = self.me.sync(0).unwrap().into_iter().filter_map(text).collect();
        self.me.acknowledge_only(|_| true);
        texts
    }

    /// Two minutes later for how often a contact's devices are asked for.
    fn may_ask_again(&mut self) {
        self.me.set_clock(Arc::new(|| oy_client::wall_ms() + 120_000));
    }
}

/// Requests that only claim to be a friend's, whose key anybody can look up, while a real Yo of theirs is parked: they
/// are not parked behind it, however many and large, and do not push it out.
#[test]
fn forged_requests_do_not_push_a_friends_parked_yo_out() {
    use oyip::net::api;
    use oyip::seal::envelope;
    let mut p = Parked::new("FORGED");
    assert!(p.reads().is_empty());
    let waiting = p.me.deferred();
    assert!(waiting > 0, "{:?}", p.me.drop_reasons());
    let mine = p.me.device_key();
    let friend = p.me.saved().state.contacts.get(p.friend.user_id()).unwrap().account_key;
    let forged = |id: u64| {
        let copy = envelope::ForDevice { device_key: mine, kind: 1, message: vec![id as u8; 60_000].into() };
        let payload = envelope::Payload {
            account_key: friend,
            device_key: [9; 32],
            device_id: p.friend.device_number(),
            sent_at: id,
            copies: vec![copy],
        };
        let envelope = envelope::pad(&oyip::encode(&payload), &envelope::BUCKETS).unwrap().into();
        api::InboxItem { id, received_ms: oy_client::wall_ms(), envelope }
    };
    let mut inbox = Some(api::Inbox { prekeys_left: 100, items: (1..40).map(forged).collect() });
    *p.instead.lock().unwrap() = Some(Box::new(move |path, _| {
        let refused = path.starts_with("/v1/lookup").then(|| Response { status: 429, body: b"device 60".to_vec() });
        let ack = path.starts_with(api::INBOX_ACK);
        let inbox = (!ack && path.starts_with("/v1/inbox?")).then(|| inbox.take()).flatten();
        refused.or(inbox.map(|inbox| Response { status: 200, body: oyip::encode(&inbox) }))
    }));
    assert_eq!((p.reads(), p.me.deferred()), (vec![], waiting), "{:?}", p.me.drop_reasons());
    *p.instead.lock().unwrap() = None;
    p.may_ask_again();
    assert_eq!(p.reads(), ["real"], "{:?}", p.me.drop_reasons());
}

/// The limit on lookups ends while the parked ones are gone through: a new sender's second Yo does not overtake the
/// first, which was not tried.
#[test]
fn a_limit_that_ends_midway_swaps_no_yos() {
    let mut p = Parked::new("MIDWAY");
    let mut stranger = client(&p.url, &p.zk, "MIDWAYNEW");
    assert!(p.reads().is_empty());
    let friends = p.me.deferred();
    assert!(friends > 0, "{:?}", p.me.drop_reasons());
    let mut waiting = vec![friends];
    for text in ["one", "two"] {
        stranger.send(p.me.user_id(), Demo::Text(text.into())).unwrap();
        assert!(p.reads().is_empty());
        assert!(p.me.deferred() > waiting[waiting.len() - 1], "{:?}", p.me.drop_reasons());
        waiting.push(p.me.deferred());
    }
    // The last page is acknowledged with the next sync: else it came again.
    assert!(p.reads().is_empty());
    // The stranger's first before the friend's, the second after them.
    let mut saved = p.me.saved();
    saved.state.deferred.make_contiguous()[..waiting[1]].rotate_left(friends);
    let line: Arc<dyn Transport> = Arc::new(Answering(line(&p.url), p.instead.clone()));
    p.me = ready(Client::restore(line, &saved).unwrap(), &p.zk);
    // The limit begins anew, and ends while the hub is asked for the friend's devices.
    assert!(p.reads().is_empty());
    assert_eq!(p.me.deferred(), waiting[2], "{:?}", p.me.drop_reasons());
    stranger.send(p.me.user_id(), Demo::Text("three".into())).unwrap();
    p.may_ask_again();
    p.me.pass_time_for_tests(59_000);
    *p.instead.lock().unwrap() = Some(Box::new(|path, _| {
        if path.starts_with("/v1/lookup") {
            std::thread::sleep(Duration::from_millis(1_500));
        }
        None
    }));
    let mut got = p.reads();
    *p.instead.lock().unwrap() = None;
    p.me.pass_time_for_tests(61_000);
    got.extend(p.reads());
    got.retain(|t| t != "real");
    assert_eq!(got, ["one", "two", "three"], "{:?}", p.me.drop_reasons());
}

/// What becomes of a group's next change or making on its way (Oy#18).
#[derive(Clone, Copy, Debug, PartialEq)]
enum Fate {
    /// `503`, and the hub did nothing.
    NotStored,
    /// `503`, though the hub has it.
    Stored,
    /// The hub has it, its answer does not arrive.
    Lost,
}

#[derive(Default)]
struct Fates {
    next: Option<Fate>,
    /// After it nothing about groups is answered.
    then_away: bool,
    away: bool,
    /// Another member's doing, right after the hub has it.
    meanwhile: Option<Box<dyn FnOnce() + Send>>,
    /// After it a fetch is answered from a node's copy of before.
    stale: bool,
    /// So many asks of the newest are answered `403` without a word, as an older hub does to an old credential.
    refused: usize,
    /// Credentials fetched to ask with.
    credentials: usize,
    copy: Option<Vec<u8>>,
    changes: usize,
    what: Vec<Vec<u8>>,
    /// Messages handed to the hub.
    sent: usize,
}

struct Fateful(Arc<dyn Transport>, Arc<Mutex<Fates>>);

impl Transport for Fateful {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if !path.starts_with(&format!("{}/", oyip::net::api::GROUPS)) {
            let mut fates = self.1.lock().unwrap();
            fates.sent += path.starts_with("/v1/inbox/") as usize;
            fates.credentials += path.starts_with(oyip::net::api::GROUP_AUTH) as usize;
            drop(fates);
            return self.0.request(method, path, headers, body);
        }
        let request = oyip::decode::<oyip::net::api::GroupRequest>(body);
        let change = method == "PUT" || request.as_ref().is_ok_and(|r| r.revision > 0 && !r.actions.is_empty());
        let fetch = method == "POST" && request.is_ok_and(|r| r.actions.is_empty());
        let (fate, meanwhile) = {
            let mut fates = self.1.lock().unwrap();
            if fates.away {
                return Err("no way to the hub".into());
            }
            if let Some(copy) = fates.copy.clone().filter(|_| fetch && fates.stale && fates.next.is_none()) {
                return Ok(Response { status: 200, body: copy });
            }
            if !fetch && !change && fates.refused > 0 {
                fates.refused -= 1;
                return Ok(Response { status: 403, body: Vec::new() });
            }
            fates.changes += change as usize;
            if let Some(r) = oyip::decode::<oyip::net::api::GroupRequest>(body).ok().filter(|_| change) {
                fates.what.push(r.actions.iter().map(|a| a.kind).collect());
            }
            let fate = if change { fates.next.take() } else { None };
            fates.away = fate.is_some() && fates.then_away;
            (fate, fate.and_then(|_| fates.meanwhile.take()))
        };
        let later = Ok(Response { status: 503, body: Vec::new() });
        if fate == Some(Fate::NotStored) {
            return later;
        }
        let answer = self.0.request(method, path, headers, body)?;
        if fate.is_some() {
            assert_eq!(answer.status, 200, "stored");
        } else if answer.status == 200 {
            self.1.lock().unwrap().copy = Some(answer.body.clone());
        }
        if let Some(meanwhile) = meanwhile {
            meanwhile();
        }
        match fate {
            Some(Fate::Stored) => later,
            Some(Fate::Lost) => Err("the answer is lost".into()),
            _ => Ok(answer),
        }
    }
}

type Wish = fn(&mut Client, &str, &[String]) -> Result<Vec<Event<Demo>>, Error>;

const RENAME: Wish = |c, id, _| c.rename_group(id, "TWO");
const ADD: Wish = |c, id, ids| c.add_to_group(id, &ids[2..]);
const REMOVE: Wish = |c, id, ids| c.remove_from_group(id, &ids[1..2]);
const LEAVE: Wish = |c, id, _| c.leave_group(id);
const LEAVE_WITH: Wish = |c, id, ids| {
    let me = c.user_id().to_owned();
    c.remove_from_group(id, &[ids[1].clone(), me])
};
const END: Wish = |c, id, ids| {
    let me = c.user_id().to_owned();
    c.remove_from_group(id, &[ids[0].clone(), ids[1].clone(), me])
};
const WISHES: [(&str, Wish); 6] =
    [("rename", RENAME), ("add", ADD), ("remove", REMOVE), ("leave", LEAVE), ("leave with", LEAVE_WITH), ("end", END)];

/// Ann in a group with Ben and Cleo; Dan beside it. What becomes of what Ann asks for is `fates`.
struct Four {
    ann: Client,
    others: Arc<Mutex<Vec<Client>>>,
    ids: Vec<String>,
    id: String,
    fates: Arc<Mutex<Fates>>,
    line: Arc<dyn Transport>,
    zk: Vec<u8>,
}

impl Four {
    fn new(url: &str, zk: &[u8], name: &str) -> Four {
        let fates = Arc::new(Mutex::new(Fates::default()));
        let to: Arc<dyn Transport> = Arc::new(Fateful(line(url), fates.clone()));
        let mut ann = client_on(to.clone(), zk, &format!("{name}ANN"));
        let mut others: Vec<Client> =
            ["BEN", "CLEO", "DAN"].iter().map(|who| client(url, zk, &format!("{name}{who}"))).collect();
        let ids: Vec<String> = others.iter().map(|c| c.user_id().to_owned()).collect();
        let id = ann.create_group("ONE", &ids[..2]).unwrap().0;
        for c in &mut others[..2] {
            c.sync(0).unwrap();
            c.accept_group(&id).unwrap();
        }
        let mut four = Four { ann, others: Arc::new(Mutex::new(others)), ids, id, fates, line: to, zk: zk.to_vec() };
        four.all_read();
        four.fates.lock().unwrap().changes = 0;
        four
    }

    fn all_read(&mut self) {
        for _ in 0..2 {
            for c in std::iter::once(&mut self.ann).chain(self.others.lock().unwrap().iter_mut()) {
                c.sync(0).unwrap();
                c.after_sync().unwrap();
                c.acknowledge_only(|_| true);
            }
        }
    }

    fn fate(&self, next: Fate, then_away: bool) {
        *self.fates.lock().unwrap() = Fates { next: Some(next), then_away, ..Fates::default() };
    }

    /// How many changes Ann asked for.
    fn made(&self, count: usize, when: &str) {
        let fates = self.fates.lock().unwrap();
        assert_eq!(fates.changes, count, "{when}: {:?}", fates.what);
    }

    fn back(&self) {
        self.fates.lock().unwrap().away = false;
    }

    fn restart(&mut self) {
        self.ann = ready(Client::restore(self.line.clone(), &self.ann.saved()).unwrap(), &self.zk);
    }

    fn wish(&mut self, wish: Wish) -> Result<Vec<Event<Demo>>, Error> {
        wish(&mut self.ann, &self.id, &self.ids)
    }

    /// The group as each of Ann, Ben, Cleo and Dan has it: revision, name, how many are in it; none: not in it.
    fn seen(&self) -> Vec<Option<(u32, String, usize)>> {
        let others = self.others.lock().unwrap();
        std::iter::once(&self.ann)
            .chain(others.iter())
            .map(|c| c.groups().into_iter().find(|g| g.id == self.id && !g.left))
            .map(|g| g.map(|g| (g.revision, g.name, g.members.len())))
            .collect()
    }
}

/// Word of a change comes before the change itself is at the node this device asks: the copy of before is not taken for
/// the newest, which nobody would tell of again.
#[test]
fn a_change_told_of_is_not_missed_at_a_node_behind() {
    let (url, zk) = hub(1000);
    for (refused, name) in [(0, "BEHIND"), (1, "REFUSED")] {
        let mut four = Four::new(&url, &zk, name);
        four.others.lock().unwrap()[0].add_to_group(&four.id, &four.ids[2..]).unwrap();
        {
            let mut fates = four.fates.lock().unwrap();
            (fates.stale, fates.refused, fates.credentials) = (true, refused, 0);
        }
        // A credential the first node still takes and the newest no more: a new one is fetched, it is not out of it.
        four.ann.pass_time_for_tests(61_000);
        four.ann.sync(0).unwrap();
        four.ann.after_sync().unwrap();
        let seen = four.seen();
        assert_eq!((&seen[0], seen[0].as_ref().map(|g| g.2)), (&seen[1], Some(4)), "{name}: as the one who made it");
        let fates = four.fates.lock().unwrap();
        assert_eq!((fates.refused, fates.credentials), (0, refused), "{name}: a new credential only when refused");
    }
}

/// A change the hub made though it said `503`, or whose answer did not arrive: done, once, and everyone hears of it
/// from this account, the removed too.
#[test]
fn a_groups_change_made_without_an_answer_is_told() {
    let (url, zk) = hub(GROUP_SIZE);
    for (n, (what, wish)) in WISHES.into_iter().enumerate() {
        let mut usual = Four::new(&url, &zk, &format!("USUAL{n}"));
        usual.wish(wish).unwrap();
        usual.all_read();
        for (f, fate) in [Fate::Stored, Fate::Lost].into_iter().enumerate() {
            let mut four = Four::new(&url, &zk, &format!("TOLD{n}{f}"));
            four.fate(fate, false);
            four.wish(wish).unwrap_or_else(|e| panic!("{what}, {fate:?}: {e}"));
            four.made(1, &format!("{what}, {fate:?}"));
            four.all_read();
            assert_eq!(four.seen(), usual.seen(), "{what}, {fate:?}");
        }
    }
}

/// The node asked after it is behind the others: it is not taken at its copy's word, that nothing was made.
#[test]
fn a_change_made_is_seen_past_a_copy_that_is_behind() {
    let (url, zk) = hub(GROUP_SIZE);
    for (n, (what, wish)) in WISHES.into_iter().enumerate() {
        let mut four = Four::new(&url, &zk, &format!("BEHIND{n}"));
        let id = four.id.clone();
        four.ann.rename_group(&id, "ONCE").unwrap();
        {
            let mut fates = four.fates.lock().unwrap();
            assert!(fates.copy.is_some());
            (fates.next, fates.stale) = (Some(Fate::Lost), true);
        }
        four.wish(wish).unwrap_or_else(|e| panic!("{what}: {e}"));
        four.fates.lock().unwrap().stale = false;
        four.all_read();
        four.made(2, what);
        assert!(four.seen().iter().flatten().all(|(revision, ..)| *revision == 5), "{what}: {:?}", four.seen());
    }
}

/// The app is killed when the hub has the change and the app does not know: what was saved before it was sent is enough.
/// The next start's first sync settles it and tells everyone, one time.
#[test]
fn an_app_killed_before_the_answer_settles_it_at_its_next_start() {
    let (url, zk) = hub(GROUP_SIZE);
    let new: Wish = |c, _, ids| c.create_group("NEW", &ids[..2]).map(|(_, events)| events);
    for (n, (what, wish)) in WISHES.into_iter().chain([("new", new)]).enumerate() {
        let mut usual = Four::new(&url, &zk, &format!("KUSUAL{n}"));
        usual.wish(wish).unwrap();
        usual.all_read();
        let mut four = Four::new(&url, &zk, &format!("KILLED{n}"));
        let store = Arc::new(oy_client::Memory::<Demo>::default());
        four.ann.persist_to(store.clone(), [8; 32]).unwrap();
        let disk = Arc::new(Mutex::new(None));
        four.fate(Fate::Lost, true);
        let kept = disk.clone();
        four.fates.lock().unwrap().meanwhile = Some(Box::new(move || *kept.lock().unwrap() = store.last()));
        assert!(four.wish(wish).is_err(), "{what}");
        let disk = disk.lock().unwrap().take().unwrap();
        four.ann = ready(Client::restore(four.line.clone(), &disk).unwrap(), &four.zk);
        four.back();
        four.all_read();
        assert_eq!(four.seen(), usual.seen(), "{what}");
        assert_eq!(four.ann.groups().len(), usual.ann.groups().len(), "{what}");
        assert_eq!(four.others.lock().unwrap()[0].groups().len(), usual.others.lock().unwrap()[0].groups().len());
        four.made(1, what);
        four.fates.lock().unwrap().sent = 0;
        four.restart();
        four.all_read();
        assert_eq!(four.fates.lock().unwrap().sent, 0, "{what}: told once");
    }
}

/// The hub not to be had right after it as well: an error. What was made is found by the next sync, also after a
/// restart, or by the person's next try, which does not make it twice.
#[test]
fn a_groups_change_made_unseen_is_told_later() {
    let (url, zk) = hub(GROUP_SIZE);
    for (n, (what, wish)) in WISHES.into_iter().enumerate() {
        let mut usual = Four::new(&url, &zk, &format!("LUSUAL{n}"));
        usual.wish(wish).unwrap();
        usual.all_read();
        for again in [false, true] {
            let mut four = Four::new(&url, &zk, &format!("LATER{n}{again}"));
            four.fate(Fate::Lost, true);
            assert!(matches!(four.wish(wish), Err(Error::Network(_))), "{what}");
            assert_eq!(four.seen()[0], Some((four.seen()[1].clone().unwrap().0, "ONE".into(), 3)), "{what}");
            four.restart();
            four.back();
            if again {
                four.wish(wish).unwrap_or_else(|e| panic!("{what} again: {e}"));
            }
            four.all_read();
            assert_eq!(four.seen(), usual.seen(), "{what}, again: {again}");
            four.made(1, &format!("{what}, again: {again}"));
        }
    }
}

/// Not made: an error, nobody is told, and it is not made by itself later. Tried again it is.
#[test]
fn a_groups_change_not_made_is_an_error_and_works_the_next_time() {
    let (url, zk) = hub(GROUP_SIZE);
    for (n, (what, wish)) in WISHES.into_iter().enumerate() {
        let mut usual = Four::new(&url, &zk, &format!("NUSUAL{n}"));
        usual.wish(wish).unwrap();
        usual.all_read();
        for away in [false, true] {
            let mut four = Four::new(&url, &zk, &format!("NOT{n}{away}"));
            let before = four.seen();
            four.fate(Fate::NotStored, away);
            assert!(matches!(four.wish(wish), Err(Error::Refused(503))), "{what}");
            four.back();
            four.all_read();
            assert_eq!(four.seen(), before, "{what}");
            four.wish(wish).unwrap();
            four.all_read();
            assert_eq!(four.seen(), usual.seen(), "{what}");
        }
    }
}

/// An older version runs between the question and its answer (an update taken back, or its extension): it loses the note,
/// so perhaps nobody is told, but nothing of the state. By hand: `OLD_BIN` is `old_client.rs` built in that version.
#[test]
#[ignore = "needs OLD_BIN"]
fn a_state_an_older_client_saved_in_between_is_whole() {
    let old = std::env::var("OLD_BIN").expect("OLD_BIN");
    let (url, zk) = hub(GROUP_SIZE);
    let new: Wish = |c, _, ids| c.create_group("NEW", &ids[..2]).map(|(_, events)| events);
    let dir = std::env::temp_dir().join(format!("oy-old-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (n, (what, wish)) in WISHES.into_iter().chain([("new", new)]).enumerate() {
        for online in [false, true] {
            let mut four = Four::new(&url, &zk, &format!("OLD{n}{online}"));
            four.fate(Fate::Lost, true);
            assert!(four.wish(wish).is_err(), "{what}");
            four.back();
            let file = dir.join("state.json");
            std::fs::write(
                &file,
                serde_json::to_vec(&(&url, &zk, if online { "online" } else { "" }, four.ann.saved())).unwrap(),
            )
            .unwrap();
            let ran = std::process::Command::new(&old).env("STATE", &file).arg("--nocapture").output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));
            let before = four.ann.saved().state;
            let (saved, _): (oy_client::Saved<Demo>, Option<[u8; 32]>) =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            if !online {
                assert_eq!(saved.state.contacts.len(), before.contacts.len(), "{what}");
                let mut groups = before.groups.clone();
                groups.values_mut().for_each(|g| g.asked = None);
                assert_eq!(saved.state.groups, groups, "{what}: all but the note");
            }
            four.ann = ready(Client::restore(four.line.clone(), &saved).unwrap(), &four.zk);
            four.all_read();
            // Whatever nobody was told of, each finds with their own next change: made, or refused as they are out.
            let id = four.id.clone();
            let _ = four.ann.rename_group(&id, "AFTER");
            for c in four.others.lock().unwrap().iter_mut() {
                let _ = c.rename_group(&id, "AFTER");
            }
            for g in four.ann.groups().into_iter().filter(|g| g.name == "NEW") {
                four.ann.rename_group(&g.id, "NEWER").unwrap();
            }
            four.all_read();
            let seen: Vec<_> = four.seen().into_iter().flatten().collect();
            assert!(seen.iter().all(|s| *s == seen[0]), "{what}, {online}: {seen:?}");
            let ben = four.ids[0].clone();
            four.ann.send(&ben, Demo::Text("still".into())).unwrap();
            let got = four.others.lock().unwrap()[0].sync(0).unwrap();
            assert!(got.iter().any(|e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "still")));
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// Another member acts between the change and its next try. Theirs stands: what they took back is not made again, and
/// what they left alone is told by this account all the same.
#[test]
fn another_members_change_meanwhile_stands() {
    let (url, zk) = hub(GROUP_SIZE);
    let back: Wish = |c, id, ids| {
        c.rename_group(id, "BENS")?;
        c.add_to_group(id, &ids[1..2])
    };
    // Ben hears of Dan from the hub first, with a change of his own.
    let out: Wish = |c, id, ids| {
        c.rename_group(id, "BENS")?;
        c.remove_from_group(id, &ids[2..])
    };
    let other: Wish = |c, id, _| c.rename_group(id, "BENS");
    // What Ann wants, what Ben does then, whether Ann's was undone, the name and who is in it in the end.
    #[allow(clippy::type_complexity)]
    let cases: [(&str, Wish, Wish, bool, &str, usize, [bool; 4]); 5] = [
        ("name", RENAME, other, true, "BENS", 3, [true, true, true, false]),
        ("in and out", ADD, out, true, "BENS", 3, [true, true, true, false]),
        ("out and in", REMOVE, back, true, "BENS", 3, [true, true, true, false]),
        ("out, and a name", REMOVE, other, false, "BENS", 2, [true, true, false, false]),
        ("in, and a name", ADD, other, false, "BENS", 4, [true, true, true, true]),
    ];
    for (n, (what, wish, bens, undone, name, size, there)) in cases.into_iter().enumerate() {
        for away in [false, true] {
            let mut four = Four::new(&url, &zk, &format!("MEAN{n}{away}"));
            four.fate(Fate::Lost, away);
            let (others, id, ids) = (four.others.clone(), four.id.clone(), four.ids.clone());
            four.fates.lock().unwrap().meanwhile = Some(Box::new(move || {
                let mut others = others.lock().unwrap();
                bens(&mut others[0], &id, &ids).unwrap();
            }));
            let mut said = four.wish(wish);
            if away {
                assert!(matches!(said, Err(Error::Network(_))), "{what}");
                four.back();
                said = four.wish(wish);
            }
            assert_eq!(said.is_err(), undone, "{what}, {away}: {said:?}");
            four.all_read();
            let seen = four.seen();
            assert_eq!(seen.iter().map(Option::is_some).collect::<Vec<_>>(), there, "{what}, {away}: {seen:?}");
            let (revision, ..) = seen[0].clone().unwrap();
            assert!(seen.iter().flatten().all(|s| *s == (revision, name.into(), size)), "{what}, {away}: {seen:?}");
            four.made(1, &format!("{what}, {away}: not made again by itself"));
            // Asked for once more, with the group as it is now to be seen: a wish of its own.
            four.wish(wish).unwrap();
        }
    }
}

/// Two members remove the same one at once, the first without an answer: the hub's note of who made it may be either's.
/// Everyone hears of it.
#[test]
fn the_same_change_by_two_at_once_is_told() {
    let (url, zk) = hub(GROUP_SIZE);
    let mut four = Four::new(&url, &zk, "EQUAL");
    four.fate(Fate::Stored, true);
    let (others, id, ids) = (four.others.clone(), four.id.clone(), four.ids.clone());
    four.fates.lock().unwrap().meanwhile = Some(Box::new(move || {
        let mut others = others.lock().unwrap();
        REMOVE(&mut others[0], &id, &ids).unwrap();
    }));
    assert!(four.wish(REMOVE).is_err());
    four.restart();
    four.back();
    four.all_read();
    let seen = four.seen();
    assert!(seen[0].is_some() && seen[0] == seen[1] && seen[2].is_none(), "{seen:?}");
    assert!(four.ann.saved().state.groups[&four.id].asked.is_none());
}

/// Making a group without an answer: one group, whether found at once, by a sync or by trying again.
#[test]
fn a_group_made_without_an_answer_is_one_group() {
    let (url, zk) = hub(GROUP_SIZE);
    let new = |four: &mut Four| four.ann.create_group("NEW", &four.ids[..2]).map(|(id, _)| id);
    let count = |four: &Four| -> Vec<usize> {
        let others = four.others.lock().unwrap();
        let new = |c: &Client| c.groups().iter().filter(|g| g.name == "NEW").count();
        std::iter::once(&four.ann).chain(others.iter()).map(new).collect()
    };
    for (f, fate) in [Fate::Stored, Fate::Lost, Fate::NotStored].into_iter().enumerate() {
        let mut four = Four::new(&url, &zk, &format!("MADE{f}"));
        four.fate(fate, false);
        let made = new(&mut four);
        assert_eq!(made.is_ok(), fate != Fate::NotStored, "{fate:?}: {made:?}");
        four.all_read();
        assert_eq!(count(&four), if made.is_ok() { [1, 1, 1, 0] } else { [0; 4] }, "{fate:?}");
        for again in [false, true] {
            let mut four = Four::new(&url, &zk, &format!("MADE{f}{again}"));
            four.fate(fate, true);
            let command = "a".repeat(32);
            let made = four.ann.for_command(Some(&command), |c| c.create_group("NEW", &four.ids[..2]));
            assert!(made.is_err(), "{fate:?}");
            assert_eq!(four.ann.command(&command), None, "{fate:?}: not known to be made");
            four.restart();
            four.back();
            if again {
                let id = new(&mut four).unwrap();
                assert_eq!(four.ann.command(&command), Some(oy_client::once::Became::Group(id)), "{fate:?}");
            }
            four.all_read();
            let there = again || fate != Fate::NotStored;
            assert_eq!(count(&four), if there { [1, 1, 1, 0] } else { [0; 4] }, "{fate:?}, again: {again}");
            assert_eq!(four.ann.command(&command).is_some(), there);
            // One more on purpose is one more.
            new(&mut four).unwrap();
            assert_eq!(count(&four)[0], 1 + there as usize, "{fate:?}, again: {again}");
        }
    }
}

/// Made without an answer, then tried again and refused for now (`429`): still the one group.
#[test]
fn a_group_tried_again_and_refused_is_not_forgotten() {
    let (url, zk) = hub(GROUP_SIZE);
    let instead = Instead::default();
    let fates = Arc::new(Mutex::new(Fates { next: Some(Fate::Lost), then_away: true, ..Fates::default() }));
    let to = Arc::new(Fateful(Arc::new(Answering(line(&url), instead.clone())), fates.clone()));
    let mut ann = client_on(to, &zk, "AGAINANN");
    let mut ben = client(&url, &zk, "AGAINBEN");
    let ids = [ben.user_id().to_owned()];
    assert!(ann.create_group("NEW", &ids).is_err());
    fates.lock().unwrap().away = false;
    answer(&instead, "/v1/groups/", 429, "ip 20");
    assert!(ann.create_group("NEW", &ids).is_err());
    *instead.lock().unwrap() = None;
    let asked: Vec<String> = ann.saved().state.groups.keys().cloned().collect();
    let (id, _) = ann.create_group("NEW", &ids).unwrap();
    assert_eq!(asked, [id], "the one the hub has");
    ben.sync(0).unwrap();
    assert_eq!((ann.groups().len(), ben.groups().len()), (1, 1));
}

/// The change is made and answered, but the members cannot be reached now: done, and they are told later.
#[test]
fn a_change_made_is_done_though_nobody_can_be_told_now() {
    let (url, zk) = hub(GROUP_SIZE);
    let instead = Instead::default();
    let mut ann = client_on(Arc::new(Answering(line(&url), instead.clone())), &zk, "UNTOLDANN");
    let mut ben = client(&url, &zk, "UNTOLDBEN");
    answer(&instead, "/v1/lookup", 503, "");
    let made = ann.create_group("ONCE", &[ben.user_id().to_owned()]);
    assert!(made.is_ok(), "{made:?}");
    *instead.lock().unwrap() = None;
    ann.sync(0).unwrap();
    ann.after_sync().unwrap();
    ben.sync(0).unwrap();
    assert_eq!((ann.groups().len(), ben.groups().len()), (1, 1));
}

/// The hold full, one of the groups in it not to be had now: the others' Yos show and their room is used again, for
/// as many groups as come.
#[test]
fn a_group_not_to_be_had_does_not_keep_the_others_from_room() {
    let (url, zk) = hub(GROUP_SIZE);
    let instead = Instead::default();
    let mut from = client(&url, &zk, "ROOMSFROM");
    let mut to = client_on(Arc::new(Answering(line(&url), instead.clone())), &zk, "ROOMSTO");
    let member = [to.user_id().to_owned()];
    let groups = ["A", "B", "C"].map(|name| from.create_group(name, &member).unwrap().0);
    to.sync(0).unwrap();
    for id in &groups {
        to.accept_group(id).unwrap();
    }
    from.sync(0).unwrap();
    to.sync(0).unwrap();
    // The path of the first, by asking for it alone.
    let path = Arc::new(Mutex::new(String::new()));
    let kept = path.clone();
    from.rename_group(&groups[0], "CHANGED").unwrap();
    *instead.lock().unwrap() = Some(Box::new(move |path, _| {
        if path.starts_with("/v1/groups/") {
            *kept.lock().unwrap() = path.to_owned();
        }
        None
    }));
    to.sync(0).unwrap();
    let path = path.lock().unwrap().clone();
    assert!(!path.is_empty());
    for (id, many) in groups.iter().zip([32, 32, 34]) {
        from.rename_group(id, "MANY").unwrap();
        for i in 0..many {
            from.send_group(id, Demo::Text(format!("{i}"))).unwrap();
        }
    }
    *instead.lock().unwrap() =
        Some(Box::new(move |asked, _| (asked == path).then(|| Response { status: 503, body: Vec::new() })));
    let shown = to.sync(0).unwrap_or_default().into_iter().filter(|e| matches!(e, Event::GroupMessage { .. })).count();
    assert_eq!(shown, 32 + 34, "{:?}", to.drop_reasons());
}

/// Ben leaves, or takes Cleo out, and has no key of hers: she is told under the endorsement from before, also if that
/// was out of date. The hub giving none, she is not told at all rather than signed, and learns it from the group itself
/// with her next fetch, before a Yo of hers once her own endorsements are out of date (two days at most).
#[test]
fn the_word_of_leaving_goes_under_the_endorsement_from_before() {
    for (name, fresh, given, leaves) in [
        ("LEAVES", true, true, true),
        ("LEAVESOLD", false, true, true),
        ("LEAVESNONE", false, false, true),
        ("TAKESOUT", true, true, false),
    ] {
        let mut f = Fellows::new(name).joined();
        if !fresh {
            let mut saved = f.ben.saved();
            saved.state.groups.get_mut(&f.id).unwrap().endorsed_until = 0;
            f.ben = Client::restore(f.line.clone(), &saved).unwrap();
            f.ben.set_zk_params(&f.zk).unwrap();
        }
        f.refuse_endorsed(0);
        f.cleo_reads(); // Ben is in her group; her key waits in his inbox, not read
        if !given {
            let mut asked = 0;
            *f.instead.lock().unwrap() = Some(Box::new(move |path, _| {
                asked += path.starts_with("/v1/groups/") as usize;
                (asked == 1 && path.starts_with("/v1/groups/")).then(|| Response { status: 503, body: Vec::new() })
            }));
        }
        let (cleo, sealed) = (f.cleo.user_id().to_owned(), f.ben.endorsed_deliveries());
        match leaves {
            true => f.ben.leave_group(&f.id).unwrap(),
            false => f.ben.remove_from_group(&f.id, std::slice::from_ref(&cleo)).unwrap(),
        };
        f.ben.sync(0).unwrap();
        assert_eq!((f.ben.waiting(), f.signed.load(Ordering::Relaxed)), (0, 0), "{name}: never signed");
        assert_eq!(f.ben.endorsed_deliveries() > sealed, given, "{name}");
        f.cleo_reads();
        let ben = f.ben.user_id().to_owned();
        let knows = |cleo: &Client| {
            let group = cleo.groups().into_iter().find(|g| g.id == f.id);
            group.is_none_or(|g| g.left || !g.members.contains(&ben))
        };
        assert_eq!(knows(&f.cleo), given, "{name}");
        if !given {
            let mut saved = f.cleo.saved();
            saved.state.groups.get_mut(&f.id).unwrap().endorsed_until = 0;
            let mut cleo = Client::restore(f.line.clone(), &saved).unwrap();
            cleo.set_zk_params(&f.zk).unwrap();
            cleo.send_group(&f.id, Demo::Text("who is here".into())).unwrap();
            assert!(knows(&cleo), "from the group itself");
        }
    }
}

/// The word of leaving waits (the hub takes no deliveries now), and another group is made: it keeps its endorsement, and
/// goes under it. And someone who cannot be told is not looked up at the hub.
#[test]
fn the_word_of_leaving_keeps_its_endorsement_while_it_waits() {
    let mut f = Fellows::new("KEEPS").joined();
    f.cleo_reads();
    let busy = || Some(Response { status: 503, body: Vec::new() });
    *f.instead.lock().unwrap() = Some(Box::new(move |path, _| path.starts_with("/v1/inbox/").then(busy).flatten()));
    let _ = f.ben.leave_group(&f.id);
    assert!(f.ben.waiting() > 0);
    let _ = f.ben.create_group("OTHER", &[]);
    f.refuse_endorsed(0);
    let sealed = f.ben.endorsed_deliveries();
    f.ben.sync(0).unwrap();
    f.ben.maintenance().unwrap();
    assert_eq!((f.ben.waiting(), f.signed.load(Ordering::Relaxed)), (0, 0), "never signed");
    assert!(f.ben.endorsed_deliveries() > sealed);

    let mut f = Fellows::new("UNASKED").joined();
    let mut saved = f.ben.saved();
    saved.state.groups.get_mut(&f.id).unwrap().endorsed_until = 0;
    let mut contact = oy_client::state::Contact::clone(&saved.state.contacts.get(f.cleo.user_id()).unwrap());
    (contact.devices, contact.profile_key) = (Vec::new(), None);
    saved.state.contacts.insert(f.cleo.user_id().to_owned(), contact);
    f.ben = Client::restore(f.line.clone(), &saved).unwrap();
    f.ben.set_zk_params(&f.zk).unwrap();
    let (mut asked, lookups) = (0, Arc::new(AtomicUsize::new(0)));
    let seen = lookups.clone();
    *f.instead.lock().unwrap() = Some(Box::new(move |path, _| {
        asked += path.starts_with("/v1/groups/") as usize;
        seen.fetch_add((path == oyip::net::api::LOOKUP) as usize, Ordering::Relaxed);
        (asked == 1 && path.starts_with("/v1/groups/")).then(|| Response { status: 503, body: Vec::new() })
    }));
    f.ben.remove_from_group(&f.id, &[f.cleo.user_id().to_owned()]).unwrap();
    assert_eq!(lookups.load(Ordering::Relaxed), 0, "she cannot be told: not looked up");
}

/// The hold full, and the next Yo comes from a device of a member added since: it is read a second time once there is
/// room, and not taken for a replaced device's.
#[test]
fn a_new_devices_yo_with_no_room_is_not_lost() {
    new_device_with_no_room(false);
}

/// So also with the groups not to be had at first: the Yo stays at the hub, and read again it does not make this device
/// ask for its sender's devices again (once a minute; the receipts due look the new device up themselves, later).
#[test]
fn a_new_devices_yo_with_no_room_for_long_asks_once() {
    new_device_with_no_room(true);
}

fn new_device_with_no_room(for_long: bool) {
    const HELD: usize = 64;
    let (url, zk) = hub(GROUP_SIZE);
    let mut from = client(&url, &zk, "ROOMFROM");
    let instead = Instead::default();
    let mut to = client_on(Arc::new(Answering(line(&url), instead.clone())), &zk, "ROOMTO");
    let id = from.create_group("ROOM", &[to.user_id().to_owned()]).unwrap().0;
    to.sync(0).unwrap();
    to.accept_group(&id).unwrap();
    from.sync(0).unwrap();
    to.sync(0).unwrap();
    from.rename_group(&id, "CHANGED").unwrap();
    let mut sent: Vec<String> = (0..HELD).map(|i| format!("{i:02}")).collect();
    for text in &sent {
        from.send_group(&id, Demo::Text(text.clone())).unwrap();
    }
    from.after_sync().unwrap();
    from.maintenance().unwrap();
    let mut added = second(&url, &zk, "ROOMFROM", &mut from);
    added.sync(0).unwrap();
    added.after_sync().unwrap();
    for text in ["new 1", "new 2"] {
        added.send_group(&id, Demo::Text(text.into())).unwrap();
        sent.push(text.into());
    }
    if for_long {
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        *instead.lock().unwrap() = Some(Box::new(move |path, _| {
            count.fetch_add((path == oyip::net::api::LOOKUP) as usize, Ordering::Relaxed);
            path.starts_with("/v1/groups/").then(|| Response { status: 503, body: Vec::new() })
        }));
        for _ in 0..2 {
            _ = to.sync(0);
            assert_eq!(asked.load(Ordering::Relaxed), 1, "its devices, once");
        }
        for _ in 0..3 {
            _ = to.sync(0);
        }
        *instead.lock().unwrap() = None;
        let wall = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        to.set_clock(Arc::new(move || wall() + 61_000));
    }
    let mut got = Vec::new();
    for _ in 0..4 {
        for event in to.sync(0).unwrap() {
            if let Event::GroupMessage { content: Demo::Text(text), .. } = event {
                got.push(text);
            }
        }
        to.acknowledge_only(|_| true);
    }
    got.sort();
    assert_eq!(got, sent, "{:?}", to.drop_reasons());
}

/// The line under OHTTP while the hub takes no more from this address: `429` before anything is unwrapped.
struct TooMany(Arc<Http>, Arc<AtomicBool>, Arc<AtomicUsize>);

impl Transport for TooMany {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.request_headers(method, path, headers, body).map(|(response, _)| response)
    }

    fn request_headers(
        &self,
        method: &str,
        path: &str,
        headers: &[(String, String)],
        body: &[u8],
    ) -> Result<(Response, Vec<(String, String)>), String> {
        if self.1.load(Ordering::Relaxed) {
            self.2.fetch_add(1, Ordering::Relaxed);
            let named = vec![("retry-after".to_owned(), "2".to_owned())];
            return Ok((Response { status: 429, body: b"ip".to_vec() }, named));
        }
        self.0.request(method, path, headers, body).map(|response| (response, Vec::new()))
    }
}

/// A group on one Wi-Fi past the hub's limit by address: a Yo to it is taken (never "not sent"), waits as long as the
/// hub says, nothing asked meanwhile, and arrives once at each.
#[test]
fn a_group_yo_past_the_address_limit_goes_once_after_it() {
    let (url, zk) = hub(MAX_GROUP);
    let (full, refused) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let limited = Arc::new(TooMany(http(&url), full.clone(), refused.clone()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let ohttp = Arc::new(oy_client::ohttp::Ohttp::new(limited.clone(), limited, vec![pq]));
    let mut from = client_on(ohttp, &zk, "WIFIFROM");
    let mut names: Vec<String> = (0..6).map(|i| format!("WIFIMEMBER{i}")).collect();
    let mut others = each(&mut names, |_, name| client(&url, &zk, name));
    let ids: Vec<String> = others.iter().map(|c| c.user_id().to_owned()).collect();
    // Made by another, so nobody in it was written to from here.
    let mut members = ids[1..].to_vec();
    members.push(from.user_id().to_owned());
    let id = others[0].create_group("WIFI", &members).unwrap().0;
    let everyone = |others: &mut [Client], from: &mut Client| {
        for _ in 0..3 {
            from.sync(0).unwrap();
            each(others, |_, c| (c.sync(0).unwrap(), c.acknowledge_only(|_| true)));
        }
    };
    everyone(&mut others, &mut from);
    from.accept_group(&id).unwrap();
    each(&mut others[1..], |_, c| _ = c.accept_group(&id).unwrap());

    full.store(true, Ordering::Relaxed);
    let began = std::time::Instant::now();
    from.send_group(&id, Demo::Text("one".into())).expect("taken");
    // Those on their way together when the first `429` came (a round's threads), and none after it.
    let asked = refused.load(Ordering::Relaxed);
    assert!((1..=8).contains(&asked), "{asked}");
    from.send_group(&id, Demo::Text("two".into())).expect("taken");
    assert!(from.waiting() >= 2 * others.len());
    for _ in 0..5 {
        assert!(matches!(from.sync(0), Err(Error::Limited(_))));
    }
    assert_eq!(refused.load(Ordering::Relaxed), asked, "nothing goes before the time named");
    full.store(false, Ordering::Relaxed);
    while from.waiting() > 0 {
        assert!(began.elapsed() < Duration::from_secs(20), "{:?}", from.outbox_view());
        std::thread::sleep(Duration::from_millis(100));
        let _ = from.sync(0);
    }
    assert!(began.elapsed() >= Duration::from_secs(2), "not before the time named: {:?}", began.elapsed());
    let mut got: Vec<Vec<String>> = each(&mut others, |_, c| {
        let mut texts = Vec::new();
        for _ in 0..4 {
            for event in c.sync(0).unwrap() {
                if let Event::GroupMessage { content: Demo::Text(text), .. } = event {
                    texts.push(text);
                }
            }
            c.acknowledge_only(|_| true);
        }
        texts
    });
    got.sort();
    assert_eq!(got, vec![vec!["one".to_owned(), "two".to_owned()]; 6], "once each, in order");
}

/// A first Yo past the hub's limit by address, to someone never written to (known by id, as an app has them): taken
/// into the saved outbox before their keys are here, so a restart keeps it, and it goes once. Nothing goes to someone
/// blocked meanwhile (until an unblock) or taken off the list.
#[test]
fn a_first_yo_past_the_address_limit_is_kept_over_a_restart() {
    let (url, zk) = hub(GROUP_SIZE);
    let (full, refused) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicUsize::new(0)));
    let line = || {
        let limited = Arc::new(TooMany(http(&url), full.clone(), refused.clone()));
        let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
        Arc::new(oy_client::ohttp::Ohttp::new(limited.clone(), limited, vec![pq]))
    };
    let mut from = client_on(line(), &zk, "FIRSTFROM");
    let mut others: Vec<Client> =
        ["FIRSTKEPT", "FIRSTBLOCKED", "FIRSTREMOVED"].map(|name| client(&url, &zk, name)).into();
    let ids: Vec<String> = others.iter().map(|c| c.user_id().to_owned()).collect();

    full.store(true, Ordering::Relaxed);
    for id in &ids {
        from.send(id, Demo::Text("one".into())).expect("taken: it waits, it is not lost");
    }
    from.send(&ids[0], Demo::Text("two".into())).expect("taken");
    assert_eq!(refused.load(Ordering::Relaxed), 1, "asked once, nothing before the time named");
    let _ = from.set_blocked(&ids[1], true);
    from.remove_friend(&ids[2]).unwrap();
    // The app ends and starts twice, once with the limit still on.
    let mut saved = from.saved();
    drop(from);
    let mut from = ready(Client::restore(line(), &saved).unwrap(), &zk);
    assert!(matches!(from.sync(0), Err(Error::Limited(_))));
    saved = from.saved();
    drop(from);
    full.store(false, Ordering::Relaxed);
    let mut from = ready(Client::restore(line(), &saved).unwrap(), &zk);
    for _ in 0..3 {
        from.sync(0).unwrap();
        from.after_sync().unwrap();
    }
    assert_eq!(from.waiting(), 0, "{:?}", from.outbox_view());
    let mut got = |i: usize| {
        let mut texts = Vec::new();
        for _ in 0..3 {
            for event in others[i].sync(0).unwrap() {
                if let Event::Message { content: Demo::Text(text), .. } = event {
                    texts.push(text);
                }
            }
            others[i].acknowledge_only(|_| true);
        }
        texts
    };
    assert_eq!(got(0), ["one", "two"], "once each, in order");
    assert_eq!(got(1), [""; 0], "blocked meanwhile");
    assert_eq!(got(2), [""; 0], "taken off the list meanwhile");
    from.set_blocked(&ids[1], false).unwrap();
    from.sync(0).unwrap();
    assert_eq!(got(1), ["one"], "paused until the unblock (spec 3.3)");
}

/// Receipts rare in half of the apps, the other half from before the choice (spec 3.2): every message arrives at every
/// device, whoever answers when. A device that only reads answers a new session once, then nothing for the wait, then
/// each session once more, also when its app ended before; an old one answers every message.
#[test]
fn rare_receipts_beside_old_apps_lose_nothing() {
    const ACCOUNTS: usize = 6;
    const DAY: u64 = 24 * 3600 * 1000;
    let (url, zk) = hub(GROUP_SIZE);
    // What each device delivered since asked last.
    let sent: Vec<Arc<AtomicUsize>> = (0..2 * ACCOUNTS).map(|_| Arc::default()).collect();
    let counted = |i: usize| {
        let n = sent[i].clone();
        let count = move |path: &str, _: &[(String, String)]| {
            let delivery = path.starts_with("/v1/inbox/") && !path.starts_with("/v1/inbox/ack");
            n.fetch_add(usize::from(delivery), Ordering::SeqCst);
            None
        };
        Arc::new(Answering(line(&url), Arc::new(Mutex::new(Some(Box::new(count))))))
    };
    let take = || -> Vec<usize> { sent.iter().map(|n| n.swap(0, Ordering::SeqCst)).collect() };
    let mut devices: Vec<Client> = Vec::new();
    for i in 0..2 * ACCOUNTS {
        let name = format!("RARE{:03}", i % ACCOUNTS);
        let device = match i.checked_sub(ACCOUNTS) {
            None => client_on(counted(i), &zk, &name),
            Some(first) => second_on(counted(i), &zk, &name, &mut devices[first]),
        };
        devices.push(device);
    }
    let new = |i: usize| i.is_multiple_of(2);
    let rare = Receipts::Rare { after: Duration::from_millis(DAY) };
    for (_, c) in devices.iter_mut().enumerate().filter(|(i, _)| new(*i)) {
        c.set_receipts(Receipts::Every, rare).unwrap();
    }
    let ids: Vec<String> = devices[1..ACCOUNTS].iter().map(|c| c.user_id().to_owned()).collect();
    let id = devices[0].create_group("MIXED", &ids).unwrap().0;
    read(&mut devices, |_| false);
    each(&mut devices[1..ACCOUNTS], |_, c| c.accept_group(&id).map(drop)).into_iter().for_each(|r| r.unwrap());
    read(&mut devices, |_| false);
    let all_say = |devices: &mut [Client], what: &str| {
        for c in &mut devices[..ACCOUNTS] {
            c.send_group(&id, Demo::Text(what.into())).unwrap();
        }
        assert_eq!(read(devices, text(what)), ACCOUNTS * 2 * (ACCOUNTS - 1), "{what}: at every device");
    };
    let pass = |devices: &mut [Client], ms: u64| devices.iter_mut().for_each(|c| c.pass_receipt_time_for_tests(ms));

    // The sessions made and answered.
    for what in ["one", "two"] {
        all_say(&mut devices, what);
        pass(&mut devices, 15 * 60 * 1000);
        read(&mut devices, |_| false);
    }
    take();
    for what in ["three", "four", "five"] {
        all_say(&mut devices, what);
        pass(&mut devices, 15 * 60 * 1000);
    }
    read(&mut devices, |_| false);
    let others = ACCOUNTS - 1;
    for (i, n) in take().into_iter().enumerate().skip(ACCOUNTS) {
        assert_eq!(n, if new(i) { 0 } else { 3 * others }, "device {i}, which only reads");
    }

    // A day later: owed, not sent yet; one app ends meanwhile.
    pass(&mut devices, DAY);
    all_say(&mut devices, "six");
    let waiting = take();
    devices[ACCOUNTS] = Client::restore(counted(ACCOUNTS), &devices[ACCOUNTS].saved()).unwrap();
    devices[ACCOUNTS].set_zk_params(&zk).unwrap();
    devices[ACCOUNTS].set_receipts(Receipts::Every, rare).unwrap();
    pass(&mut devices, 15 * 60 * 1000);
    read(&mut devices, |_| false);
    for (i, n) in take().into_iter().enumerate().skip(ACCOUNTS) {
        assert_eq!(waiting[i] + n, others, "device {i}: each session once");
    }
    all_say(&mut devices, "seven");
    pass(&mut devices, 15 * 60 * 1000);
    read(&mut devices, |_| false);
    assert_eq!(take()[ACCOUNTS], 0, "rare still, in the app started again");
}
