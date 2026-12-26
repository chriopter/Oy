//! The nearest node fails (spec 4.1 Relay, issue YoAgain/yo#45): a phone in Europe sends what it wraps to the European
//! node of three, which dies. What waited for the phone, what comes after, and what the phone sent as the node died each
//! arrive once, over the shared host; and nothing comes twice when the node is back. Real nodes that name each other,
//! `#[ignore]`d: `OY_BIN` this build's `oy`.

mod mesh_harness;
mod one_node;

use mesh_harness::*;
use one_node::Folder;
use oy_client::demo::Demo;
use oy_client::ohttp::Ohttp;
use oy_client::relay::{Relay, Relayed, HEADER_HOST};
use oy_client::{Event, Response, Transport};
use oyip::net::api;
use std::collections::BTreeMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Where each node is: Frankfurt, Chicago, Tokyo.
const COLOS: [&str; 3] = ["FRA", "ORD", "NRT"];
const SHARED: &str = "https://hub.example.org";

/// The world's end of a phone's line: names and proxy in one. `hub.example.org` leads to the node the proxy picks,
/// `hub-N.example.org` to node N alone; what comes in does so through Amsterdam.
struct World {
    nodes: Vec<String>,
    client: reqwest::blocking::Client,
    /// The node the shared host leads to.
    shared: AtomicUsize,
    /// Node 0 does what it is asked, and its answers are lost.
    mute: AtomicBool,
    /// Each wrapped request: the node it went to.
    went: Mutex<Vec<(usize, bool)>>,
}

impl World {
    fn new(mesh: &Mesh) -> Arc<World> {
        let client = reqwest::blocking::Client::builder().timeout(Duration::from_secs(20)).build().unwrap();
        Arc::new(World {
            nodes: mesh.urls(),
            client,
            shared: AtomicUsize::new(1),
            mute: AtomicBool::new(false),
            went: Mutex::default(),
        })
    }

    /// The nodes asked by name (`true`) or over the shared host since the last look.
    fn went(&self) -> Vec<(usize, bool)> {
        std::mem::take(&mut self.went.lock().unwrap())
    }
}

/// `hub-N.example.org`: N.
fn named(host: &str) -> usize {
    host.strip_prefix("hub-").and_then(|h| h.strip_suffix(".example.org")).unwrap().parse().unwrap()
}

struct Phone(Arc<World>);

impl Transport for Phone {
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
        let world = &self.0;
        let host = headers.iter().find(|(name, _)| name == HEADER_HOST).map(|(_, host)| named(host));
        let node = host.unwrap_or(world.shared.load(Relaxed));
        if path == api::OHTTP {
            world.went.lock().unwrap().push((node, host.is_some()));
        }
        let mut request =
            world.client.request(method.parse().unwrap(), format!("{}{path}", world.nodes[node])).body(body.to_vec());
        for (name, value) in headers.iter().filter(|(name, _)| name != HEADER_HOST) {
            request = request.header(name, value);
        }
        let request = request
            .header(api::HEADER_APP, format!("{APP}/cli/1"))
            .header("CF-Connecting-IP", "192.0.2.7")
            .header("CF-Ray", "8f1e2d3c4b5a6978-AMS");
        let response = request.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        // The node named by its address here, by its name there.
        let relay = response.headers().get(api::HEADER_RELAY).map(|v| format!("http://{}", v.to_str().unwrap()));
        let relay = relay.and_then(|url| world.nodes.iter().position(|node| *node == url));
        let mut answer = Vec::new();
        response.take(64 << 20).read_to_end(&mut answer).map_err(|e| e.to_string())?;
        if node == 0 && world.mute.load(Relaxed) {
            return Err("its answer lost".into());
        }
        let relay = relay.map(|n| (api::HEADER_RELAY.to_owned(), format!("hub-{n}.example.org")));
        Ok((Response { status, body: answer }, relay.into_iter().collect()))
    }
}

/// The section of the app `yo`, its keys in `keys`: a node asks its own relay host naming no app, which the hub answers
/// for this one alone, as on a live network.
fn default_app(keys: &Folder) -> String {
    // Another test app: a certificate of the same trust root, with a key id of its own, and parameters.
    let other = oy_hub::config::AppConfig::for_tests("other");
    let (cert, zk) = (keys.0.join("yo.cert"), keys.0.join("yo.params"));
    std::fs::write(&cert, &other.server_certificate).unwrap();
    std::fs::write(&zk, &other.zk_params).unwrap();
    format!("[apps.yo]\nserver_certificate = {cert:?}\nzk_params = {zk:?}")
}

/// What a client was shown, by text.
type Shown = BTreeMap<String, usize>;

/// Fetches, shows, acknowledges; a node that just lost another may say "later".
fn read(client: &mut Client, shown: &mut Shown) {
    let events = client.sync(0).unwrap_or_default();
    client.acknowledge_only(|_| true);
    for event in events {
        if let Event::Message { content: Demo::Text(text), .. } = event {
            *shown.entry(text).or_default() += 1;
        }
    }
}

/// Reads until each of `texts` came and nothing waits to be sent.
fn until_all(who: &str, clients: &mut [(&mut Client, &mut Shown, &[&str])]) {
    let end = Instant::now() + Duration::from_secs(90);
    loop {
        clients.iter_mut().for_each(|(client, shown, _)| read(client, shown));
        let done =
            clients.iter().all(|(c, shown, texts)| c.waiting() == 0 && texts.iter().all(|t| shown.contains_key(*t)));
        if done {
            return;
        }
        let state: Vec<_> = clients.iter().map(|(c, shown, _)| (c.waiting(), &**shown, c.drop_reasons())).collect();
        assert!(Instant::now() < end, "{who}: {state:?}");
        std::thread::sleep(Duration::from_millis(200));
    }
}

#[test]
#[ignore = "needs OY_BIN"]
fn the_nearest_node_dies_and_each_yo_arrives_once() {
    let limits = "accounts_per_ip_per_day = 100000\nrequests_per_pair = 1000\nrequest_recipients_per_sender = 1000";
    let mut mesh = Mesh::start(&binary(), 3, "", limits, false);
    let keys = Folder::new("nearest-keys");
    let yo = default_app(&keys);
    let scheme = [("YO_TEST_RELAY_SCHEME", "http".to_owned())];
    for (i, colo) in COLOS.iter().enumerate() {
        let host = mesh.nodes[i].url["http://".len()..].to_owned();
        let relay = format!("[relay]\nhost = \"{host}\"\ncolo = \"{colo}\"");
        mesh.nodes[i].configure("", &format!("{limits}\n{relay}\n{yo}"));
        mesh.nodes[i].stop();
        mesh.nodes[i].begin_with(&scheme);
        mesh.nodes[i].ready();
    }

    let world = World::new(&mesh);
    let relay = Arc::new(Relay::new(SHARED, None));
    let line = || Arc::new(Relayed::new(Arc::new(Phone(world.clone())), relay.clone()));
    let pq = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    let mut phone = register(Arc::new(Ohttp::new(line(), line(), vec![pq])), "NEARPHONE", None, &mesh.zk);
    let mut friend = register(Inside::new(&mesh.nodes[2].url, 0), "FARFRIEND", None, &mesh.zk);
    let (me, them) = (phone.user_id().to_owned(), friend.user_id().to_owned());
    let (mut mine, mut theirs) = (Shown::new(), Shown::new());

    // The hubs name the European node to who comes in through Amsterdam: from then on all goes there.
    let end = Instant::now() + Duration::from_secs(90);
    while relay.current(Instant::now()).as_deref() != Some("hub-0.example.org") {
        assert!(Instant::now() < end, "never named: {:?}", relay.named());
        read(&mut phone, &mut mine);
        std::thread::sleep(Duration::from_millis(200));
    }
    friend.send_ping(&me).unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while phone.accept(&them).is_err() {
        assert!(Instant::now() < end, "never asked");
        read(&mut phone, &mut mine);
    }
    phone.send(&them, Demo::Text("hello".into())).unwrap();
    friend.send(&me, Demo::Text("hello back".into())).unwrap();
    until_all("before", &mut [(&mut phone, &mut mine, &["hello back"]), (&mut friend, &mut theirs, &["hello"])]);
    world.went();
    read(&mut phone, &mut mine);
    let went = world.went();
    assert!(!went.is_empty() && went.iter().all(|to| *to == (0, true)), "all of it to the nearest: {went:?}");

    // One waits for the phone. The phone sends one that its node takes, but the answer never comes; then the node dies.
    friend.send(&me, Demo::Text("waits".into())).unwrap();
    world.mute.store(true, Relaxed);
    let _ = phone.send(&them, Demo::Text("as it died".into()));
    assert!(world.went().contains(&(0, true)), "the node had it");
    assert!(phone.waiting() > 0, "no answer: still to be sent");
    mesh.nodes[0].kill();
    world.mute.store(false, Relaxed);
    let _ = friend.send(&me, Demo::Text("after".into()));
    let _ = phone.send(&them, Demo::Text("from the phone after".into()));
    until_all(
        "the nearest node is dead",
        &mut [
            (&mut phone, &mut mine, &["waits", "after"]),
            (&mut friend, &mut theirs, &["as it died", "from the phone after"]),
        ],
    );
    assert!(relay.current(Instant::now()).is_none_or(|host| host != "hub-0.example.org"), "the dead one is left alone");

    // Back, with whatever it took before it died: nothing comes a second time.
    mesh.nodes[0].begin_with(&scheme);
    mesh.nodes[0].ready();
    let quiet = Instant::now() + Duration::from_secs(10);
    while Instant::now() < quiet {
        read(&mut phone, &mut mine);
        read(&mut friend, &mut theirs);
        std::thread::sleep(Duration::from_millis(200));
    }
    let once = |texts: &[&str]| -> Shown { texts.iter().map(|text| ((*text).to_owned(), 1)).collect() };
    assert_eq!(mine, once(&["hello back", "waits", "after"]));
    assert_eq!(theirs, once(&["hello", "as it died", "from the phone after"]));
}
