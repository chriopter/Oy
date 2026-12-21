//! A group as large as groups get (spec 3.4, issue YoAgain/yo#56): made, grown to the limit, used by every member with
//! two devices each, renamed, left; one more refused by the phone; and beside it a client that knows 20 only.

use oy_client::demo::Demo;
use oy_client::{Error, Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::seal::control::{GROUP_SIZE, MAX_GROUP};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

type Client = oy_client::Client<Demo>;

/// A hub serving `demo` with groups of `size`, on a free port of localhost, in a thread of its own.
fn hub(size: usize) -> (String, Vec<u8>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        tokio::runtime::Runtime::new().unwrap().block_on(async move {
            let mut demo = AppConfig::for_tests("demo");
            demo.group_size = size;
            demo.add_devices = true;
            let zk = demo.zk_params.clone();
            let config = Config { apps: vec![demo], ..Config::for_tests() };
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send((format!("http://{}", listener.local_addr().unwrap()), zk)).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let (url, zk) = rx.recv().unwrap();
    let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(&zk).expect("the app's zk params");
    (url, zkgroup::serialize(&secret.get_public_params()))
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

fn client(url: &str, zk: &[u8], name: &str, account: Option<[u8; 32]>) -> Client {
    client_on(line(url), zk, name, account)
}

fn line(url: &str) -> Arc<dyn Transport> {
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    Arc::new(oy_client::ohttp::Ohttp::new(http(url), http(url), vec![pq]))
}

/// A hub that answers "later" for groups while `1`.
struct GroupsLater(Arc<dyn Transport>, Arc<AtomicBool>);

impl Transport for GroupsLater {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path.starts_with("/v1/groups/") && self.1.load(Ordering::Relaxed) {
            return Ok(Response { status: 503, body: Vec::new() });
        }
        self.0.request(method, path, headers, body)
    }
}

fn client_on(line: Arc<dyn Transport>, zk: &[u8], name: &str, account: Option<[u8; 32]>) -> Client {
    let mut client = Client::register_username(line, name, account, None, Push::none()).unwrap();
    client.set_zk_params(zk).unwrap();
    client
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
    let mut devices = each(&mut names, |_, name| client(&url, &zk, name, None));
    let mut accounts: Vec<(String, [u8; 32])> =
        names[..MAX_GROUP].iter().zip(&devices).map(|(n, c)| (n.clone(), c.account_secret())).collect();
    let extra = devices.pop().unwrap();
    devices.extend(each(&mut accounts, |_, (name, secret)| client(&url, &zk, name, Some(*secret))));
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
/// the receiver last read: all of them show, once each, whether the hub answers for the groups at once or "later" first.
#[test]
fn a_burst_to_changed_groups_loses_nothing() {
    const EACH: usize = 45;
    let (url, zk) = hub(MAX_GROUP);
    let later = Arc::new(AtomicBool::new(false));
    let mut from = client(&url, &zk, "BURSTFROM", None);
    let mut to = client_on(Arc::new(GroupsLater(line(&url), later.clone())), &zk, "BURSTTO", None);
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
    for (round, hub_later) in [false, true].into_iter().enumerate() {
        let mut sent = Vec::new();
        for (g, id) in groups.iter().enumerate() {
            from.rename_group(id, &format!("ROUND{round}")).unwrap();
            for i in 0..EACH {
                sent.push(format!("{round} {g} {i:02}"));
                from.send_group(id, Demo::Text(sent.last().unwrap().clone())).unwrap();
            }
        }
        later.store(hub_later, Ordering::Relaxed);
        let mut got = Vec::new();
        if hub_later {
            for _ in 0..3 {
                got.extend(to.sync(0).map(texts).unwrap_or_default());
                to.acknowledge_only(|_| true);
            }
            assert_eq!(got.len(), 0, "their groups are not known at that revision yet");
            later.store(false, Ordering::Relaxed);
        }
        for _ in 0..3 {
            got.extend(texts(to.sync(0).unwrap()));
            to.acknowledge_only(|_| true);
        }
        got.sort();
        assert_eq!(got, sent, "hub later: {hub_later}");
    }
}
