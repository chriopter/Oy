//! Oy end to end: oy-client (the demo app's content) against a real oy-hub over HTTP on localhost, two apps on it.
//! Registration, sealed 1:1 messages both ways with their receipts, a group, and apps that never see each other.

use oy_client::demo::Demo;
use oy_client::{Event, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

type Client = oy_client::Client<Demo>;

/// A hub serving the apps `demo` and `alpha` on a free port of localhost, in a thread of its own.
fn hub() -> (String, Vec<u8>) {
    let (url, zk, _) = hub_handle();
    (url, zk)
}

/// `hub`, and the hub itself (its clock moved by tests).
fn hub_handle() -> (String, Vec<u8>, Arc<Hub>) {
    hub_with(|_| {})
}

/// `hub_handle` with its configuration changed first.
fn hub_with(change: impl FnOnce(&mut Config) + Send + 'static) -> (String, Vec<u8>, Arc<Hub>) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut config = Config::for_tests();
            change(&mut config);
            let demo = AppConfig::for_tests("demo");
            let zk = demo.zk_params.clone();
            config.apps = vec![demo, AppConfig::for_tests("alpha")];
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

/// HTTP to the hub, every request naming its app (`Yo-App: APP/cli/1`).
struct Http {
    base: String,
    app: &'static str,
    client: reqwest::blocking::Client,
}

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request =
            self.client.request(method.parse().unwrap(), format!("{}{}", self.base, path)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request = request.header(oyip::net::api::HEADER_APP, format!("{}/cli/1", self.app));
        let response = request.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

fn client(url: &str, app: &'static str, name: &str, zk: &[u8]) -> Client {
    client_over(ohttp(url, app), name, zk)
}

/// Straight to the hub: what is served direct (support, `/.well-known/`), and the line under OHTTP.
fn http(url: &str, app: &'static str) -> Arc<Http> {
    Arc::new(Http {
        base: url.to_owned(),
        app,
        client: reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).build().unwrap(),
    })
}

/// Every request wrapped in OHTTP to the hub's ML-KEM-1024 test key, as the apps send them (spec 4.1).
fn ohttp(url: &str, app: &'static str) -> Arc<dyn Transport> {
    Arc::new(oy_client::ohttp::Ohttp::new(http(url, app), http(url, app), vec![pq_config()]))
}

/// The test hubs' ML-KEM-1024 OHTTP key config, as a new app pins it.
fn pq_config() -> Vec<u8> {
    oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY)
}

/// The line under OHTTP for the OHTTP tests: records each wrapped request's key id, size and outer status; while
/// `refuse_pq` it answers `422` to a request for an ML-KEM key itself (an old hub, or someone in between).
struct Recording {
    inner: Arc<Http>,
    seen: std::sync::Mutex<Vec<(u8, usize, u16)>>,
    refuse_pq: std::sync::atomic::AtomicBool,
}

impl Recording {
    fn new(url: &str) -> Arc<Recording> {
        Arc::new(Recording { inner: http(url, "demo"), seen: Default::default(), refuse_pq: Default::default() })
    }

    fn take(&self) -> Vec<(u8, usize, u16)> {
        std::mem::take(&mut self.seen.lock().unwrap())
    }
}

impl Transport for Recording {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path != oyip::net::api::OHTTP {
            return self.inner.request(method, path, headers, body);
        }
        let id = body[0];
        let status = if id == oy_hub::config::TEST_OHTTP_PQ_KEY_ID
            && self.refuse_pq.load(std::sync::atomic::Ordering::Relaxed)
        {
            Response { status: 422, body: Vec::new() }
        } else {
            self.inner.request(method, path, headers, body)?
        };
        self.seen.lock().unwrap().push((id, body.len(), status.status));
        Ok(status)
    }
}

/// A client over OHTTP pinning `configs`, its line recorded.
fn pinned_client(url: &str, name: &str, zk: &[u8], configs: Vec<Vec<u8>>) -> (Client, Arc<Recording>) {
    let line = Recording::new(url);
    let ohttp = oy_client::ohttp::Ohttp::new(line.clone(), line.clone(), configs);
    (client_over(Arc::new(ohttp), name, zk), line)
}

fn client_over(transport: Arc<dyn Transport>, name: &str, zk: &[u8]) -> Client {
    let mut client = Client::register_username(transport, name, None, None, Push::none()).unwrap();
    client.set_zk_params(zk).unwrap();
    client
}

/// Syncs until `found` holds for an event, at most a few rounds.
fn until(c: &mut Client, found: impl Fn(&Event<Demo>) -> bool) -> Vec<Event<Demo>> {
    let mut all = Vec::new();
    for _ in 0..10 {
        let events = c.sync(1).unwrap();
        c.acknowledge_only(|_| true);
        let hit = events.iter().any(&found);
        all.extend(events);
        if hit {
            return all;
        }
    }
    panic!("never came: {all:?}");
}

#[test]
fn two_demo_clients_talk_both_ways_and_in_a_group() {
    let (url, zk) = hub();
    let mut a = client(&url, "demo", "ALICEALICE", &zk);
    let mut b = client(&url, "demo", "BOBBYBOBBY", &zk);
    let (a_id, b_id) = (a.user_id().to_owned(), b.user_id().to_owned());

    a.send("BOBBYBOBBY", Demo::Text("hello from a".into())).unwrap();
    let got = until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "hello from a"));
    assert!(got.iter().any(|e| matches!(e, Event::Message { user, .. } if *user == a_id)));

    b.send(&a_id, Demo::Text("hello back".into())).unwrap();
    until(&mut a, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "hello back"));
    b.send_ping(&a_id).unwrap();
    until(&mut a, |e| matches!(e, Event::Message { content: Demo::Ping, .. }));

    // A group of the two: made at the hub (zkgroup), a message to it arrives as the group's.
    let group = a.create_group("demo group", std::slice::from_ref(&b_id)).unwrap();
    a.send_group(&group.0, Demo::Text("to the group".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::GroupMessage { content: Demo::Text(t), .. } if t == "to the group"));
}

/// A hub whose clock is more than the OHTTP window off from the phone's (Oy#2: a hub's or a phone's clock set wrong):
/// a wrapped request is refused as "later" with the hub's time, never for good; the client dates it by that time and
/// it goes at once. Nothing dropped, ahead or behind, and again once the clocks agree.
#[test]
fn a_yo_through_ohttp_while_the_hub_clock_is_minutes_off_arrives() {
    let (url, zk, hub) = hub_handle();
    let mut a = client(&url, "demo", "ALICEALICE", &zk);
    let mut b = client(&url, "demo", "BOBBYBOBBY", &zk);
    a.send("BOBBYBOBBY", Demo::Text("before".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "before"));
    let off = oyip::net::limits::OHTTP_SKEW_MS as i64 + 60_000;
    for shift in [off, -off, 0] {
        hub.shift_clock(shift);
        let text = format!("while {shift} ms off");
        a.send("BOBBYBOBBY", Demo::Text(text.clone())).unwrap();
        assert_eq!((a.dropped(), a.drop_reasons()), (0, &[][..]), "{shift}: dropped by the sender");
        assert_eq!(a.waiting(), 0, "{shift}: sent at once, dated by the hub's time");
        until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if *t == text));
    }
}

/// Issue #20: the client wraps to ML-KEM-1024 only. Given an X25519 config beside it, it never uses it: every request
/// goes to the ML-KEM key (3 KiB the smallest), Yos go both ways. A hub without the ML-KEM key answers `422` and the
/// client fails rather than falling back to X25519.
#[test]
fn the_client_wraps_to_mlkem_only() {
    let pq = oy_hub::config::TEST_OHTTP_PQ_KEY_ID;
    let classic =
        oy_hub::ohttp::key_config(oy_hub::config::TEST_OHTTP_KEY_ID, &oy_hub::config::TEST_OHTTP_KEY).unwrap();

    let (url, zk, _) = hub_handle();
    let (mut a, a_line) = pinned_client(&url, "MLKEMAAAA", &zk, vec![classic.clone(), pq_config()]);
    let (mut b, b_line) = pinned_client(&url, "MLKEMBBBB", &zk, vec![pq_config()]);
    a.send("MLKEMBBBB", Demo::Text("one".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "one"));
    b.send("MLKEMAAAA", Demo::Text("two".into())).unwrap();
    until(&mut a, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "two"));
    for seen in [a_line.take(), b_line.take()] {
        assert!(seen.iter().all(|(id, len, status)| *id == pq && *len >= 3 * 1024 && *status == 200), "{seen:?}");
        assert!(seen.iter().any(|(_, len, _)| *len == 3 * 1024), "the smallest ML-KEM bucket: {seen:?}");
    }

    // A hub without the ML-KEM key: refused, and nothing ever goes to its X25519 key.
    let (url, _, _) = hub_with(|config| config.ohttp_pq_keys.clear());
    let line = Recording::new(&url);
    let ohttp = oy_client::ohttp::Ohttp::new(line.clone(), line.clone(), vec![classic, pq_config()]);
    assert!(Client::register_username(Arc::new(ohttp), "NOKEYNOKEY", None, None, Push::none()).is_err());
    let seen = line.take();
    assert!(!seen.is_empty() && seen.iter().all(|(id, _, status)| *id == pq && *status == 422), "{seen:?}");
}

/// The line under OHTTP as someone in between (the relay, the edge) may play it: while `forge` holds a status and body
/// it answers every wrapped request with them itself, and while `forge_transfer` holds a status every blob transfer by
/// ticket; the hub sees none of those. While `other_app` it names the other app outside (`Yo-App: alpha/…`).
struct Forging {
    inner: Arc<Http>,
    alpha: Arc<Http>,
    forge: std::sync::Mutex<Option<(u16, Vec<u8>)>>,
    forge_transfer: std::sync::Mutex<Option<u16>>,
    other_app: std::sync::atomic::AtomicBool,
}

impl Forging {
    fn new(url: &str) -> Arc<Forging> {
        Arc::new(Forging {
            inner: http(url, "demo"),
            alpha: http(url, "alpha"),
            forge: Default::default(),
            forge_transfer: Default::default(),
            other_app: Default::default(),
        })
    }
}

impl Transport for Forging {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == oyip::net::api::OHTTP {
            if let Some((status, body)) = self.forge.lock().unwrap().clone() {
                return Ok(Response { status, body });
            }
        }
        if path.starts_with(&format!("{}/t/", oyip::net::api::BLOBS)) {
            if let Some(status) = *self.forge_transfer.lock().unwrap() {
                return Ok(Response { status, body: Vec::new() });
            }
        }
        match self.other_app.load(std::sync::atomic::Ordering::Relaxed) {
            true => self.alpha.request(method, path, headers, body),
            false => self.inner.request(method, path, headers, body),
        }
    }
}

/// An OHTTP transport over `line` that names its app inside (`Ohttp::with_app`), as the apps' do.
fn forged_ohttp(line: &Arc<Forging>) -> oy_client::ohttp::Ohttp {
    oy_client::ohttp::Ohttp::new(line.clone(), line.clone(), vec![pq_config()]).with_app("demo/cli/1")
}

fn forged_client(url: &str, name: &str, zk: &[u8]) -> (Client, Arc<Forging>) {
    let line = Forging::new(url);
    (client_over(Arc::new(forged_ohttp(&line)), name, zk), line)
}

/// The app named outside (`Yo-App`) is the TLS proxy's to change: the app named inside counts (spec 4.1). With
/// another app named outside, a Yo still goes to the contact of this app (none gone, none refused) and a photo is
/// still there.
#[test]
fn a_forged_outer_app_changes_nothing() {
    use oy_client::media;
    let (url, zk) = hub();
    let (mut a, line) = forged_client(&url, "APPAAAAAA", &zk);
    let mut b = client(&url, "demo", "APPBBBBBB", &zk);
    let b_id = b.user_id().to_owned();
    a.send("APPBBBBBB", Demo::Text("before".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "before"));
    let (media, ciphertext) = media::seal(b"a picture", 1, 1).unwrap();

    line.other_app.store(true, std::sync::atomic::Ordering::Relaxed);
    a.send(&b_id, Demo::Text("named alpha outside".into())).unwrap();
    assert_eq!(a.waiting(), 0, "taken by the hub");
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "named alpha outside"));
    assert!(!a.contacts().iter().find(|c| c.user == b_id).unwrap().gone);
    a.upload(&media, 1).unwrap().send(&ciphertext).unwrap();
    let fetcher = forged_ohttp(&line);
    assert_eq!(media::fetch_open(&fetcher, &media).unwrap().as_deref(), Some(&b"a picture"[..]));
}

/// Only the hub's answer inside OHTTP decides (spec 4.1): an outer status someone in between forges is a transport
/// failure, a `429` a short wait. A forged `410` signs nobody out, a `409` with a roster of its own changes no contact's key, a `202` settles
/// no delivery, a `404` or `403` makes no contact gone or forgets no key; each message waits and arrives once the
/// forging stops.
#[test]
fn a_forged_outer_status_changes_nothing() {
    use oy_client::{retryable, Error};
    let (url, zk) = hub();
    let (mut a, line) = forged_client(&url, "FORGEAAAA", &zk);
    let mut b = client(&url, "demo", "FORGEBBBB", &zk);
    let b_id = b.user_id().to_owned();
    a.send("FORGEBBBB", Demo::Text("before".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "before"));
    // An answer: B's profile key is A's now, so A's messages show it (a `403` would forget it).
    b.accept(a.user_id()).unwrap();
    b.send(a.user_id(), Demo::Text("back".into())).unwrap();
    until(&mut a, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "back"));
    // A's own key is out, so only what is sent below waits.
    a.maintenance().unwrap();
    // The contact, its sessions and safety number (its account key), and whether its profile key is held (else what
    // is sent goes as a request).
    let contact = |a: &Client| {
        let info = a.contacts().into_iter().find(|c| c.user == b_id).unwrap();
        (info, a.sessions_with(&b_id), a.safety_number(&b_id).unwrap())
    };
    let keyed = |a: &Client| a.outbox_view().iter().filter(|e| e.user == b_id).all(|e| !e.request);
    let before = contact(&a);

    let roster = oyip::encode(&oyip::net::api::Devices {
        account_key: [7; 32],
        devices: vec![oyip::net::api::Device { key: [8; 32], id: 1 }],
    });
    let forged = [
        (410, Vec::new()),
        (409, roster),
        (202, Vec::new()),
        (404, Vec::new()),
        (403, Vec::new()),
        (401, Vec::new()),
        (429, b"ip 86400".to_vec()),
        (503, Vec::new()),
    ];
    for (status, body) in forged {
        *line.forge.lock().unwrap() = Some((status, body));
        let text = format!("under a forged {status}");
        match a.send(&b_id, Demo::Text(text.clone())) {
            Ok(events) => assert!(!events.iter().any(|e| matches!(e, Event::IdentityChanged { .. })), "{status}"),
            Err(error) => assert!(retryable(&error) && !matches!(error, Error::Replaced), "{status}: {error:?}"),
        }
        assert_eq!(a.waiting(), 1, "{status}: still queued, nothing settled");
        assert!(keyed(&a), "{status}: B's profile key kept");
        let synced = a.sync(1);
        match status {
            // Told as "too many requests": it holds this device for its own few seconds, never the day the body says.
            429 => assert!(matches!(synced, Err(Error::Limited(..=6_250))), "{status}: {synced:?}"),
            _ => assert!(matches!(synced, Err(Error::Network(_))), "{status}: {synced:?}"),
        }
        assert_eq!(contact(&a), before, "{status}: the contact as before");

        *line.forge.lock().unwrap() = None;
        if let Err(Error::Limited(ms)) = synced {
            std::thread::sleep(std::time::Duration::from_millis(ms + 50));
        }
        let mut events = a.sync(1).unwrap();
        for _ in 0..5 {
            if a.waiting() == 0 {
                break;
            }
            events.extend(a.sync(1).unwrap());
        }
        assert_eq!(a.waiting(), 0, "{status}: sent once the forging stopped");
        assert!(!events.iter().any(|e| matches!(e, Event::IdentityChanged { .. })), "{status}: {events:?}");
        assert_eq!(contact(&a), before, "{status}: the contact as before");
        until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if *t == text));
    }
}

/// A blob transfer by ticket goes direct, outside OHTTP: only its success is taken, and an upload's only once the hub
/// says inside that it holds the blob. A forged `410` to an upload signs nobody out, a forged `201` or `409` to one the
/// hub never saw is no upload, a forged `404` to a fetch says nothing of the blob; that a blob is gone only the hub
/// says, inside, when the ticket is asked for (spec 4.1).
#[test]
fn a_forged_blob_transfer_status_is_a_transport_failure() {
    use oy_client::{media, retryable, Error};
    let (url, zk) = hub();
    let (mut a, line) = forged_client(&url, "BLOBAAAAA", &zk);
    let (media, ciphertext) = media::seal(b"a picture", 1, 1).unwrap();

    for forged in [410, 201, 409] {
        *line.forge_transfer.lock().unwrap() = Some(forged);
        let refused = a.upload(&media, 1).unwrap().send(&ciphertext).unwrap_err();
        assert!(matches!(refused, Error::Network(_)) && retryable(&refused), "{forged}: {refused:?}");
    }
    *line.forge_transfer.lock().unwrap() = None;
    a.upload(&media, 1).unwrap().send(&ciphertext).unwrap();
    a.sync(1).unwrap();

    let fetching = Forging::new(&url);
    let fetcher = forged_ohttp(&fetching);
    *fetching.forge_transfer.lock().unwrap() = Some(404);
    let refused = media::fetch(&fetcher, &media).unwrap_err();
    assert!(matches!(refused, Error::Network(_)) && retryable(&refused), "{refused:?}");
    *fetching.forge_transfer.lock().unwrap() = None;
    assert_eq!(media::fetch_open(&fetcher, &media).unwrap().as_deref(), Some(&b"a picture"[..]));
    // Fetched by all it was for and acknowledged: gone, and the hub says so inside.
    media::ack(&fetcher, &media.id).unwrap();
    assert_eq!(media::fetch(&fetcher, &media).unwrap(), None);
}

/// A `422` to the ML-KEM key (from whoever sits in between) never makes the client wrap to an X25519 key.
#[test]
fn a_refused_mlkem_key_is_never_downgraded_to_x25519() {
    let classic =
        oy_hub::ohttp::key_config(oy_hub::config::TEST_OHTTP_KEY_ID, &oy_hub::config::TEST_OHTTP_KEY).unwrap();
    let (url, zk, _) = hub_handle();
    let (mut a, line) = pinned_client(&url, "DOWNDOWN", &zk, vec![classic, pq_config()]);
    a.sync(1).unwrap();
    line.refuse_pq.store(true, std::sync::atomic::Ordering::Relaxed);
    line.take();
    assert!(a.sync(1).is_err(), "refused, not sent to the X25519 key");
    let seen = line.take();
    assert!(!seen.is_empty() && seen.iter().all(|(id, _, _)| *id == oy_hub::config::TEST_OHTTP_PQ_KEY_ID), "{seen:?}");
}

#[test]
fn apps_on_one_hub_never_see_each_other() {
    let (url, zk) = hub();
    // The same name in both apps: two accounts.
    let mut demo = client(&url, "demo", "CAROLCAROL", &zk);
    let alpha = client(&url, "alpha", "CAROLCAROL", &zk);
    assert_ne!(demo.user_id(), alpha.user_id());
    let other = client(&url, "alpha", "DAVIDDAVID", &zk);
    // A name of the other app is no account here; nor is its user id.
    assert!(demo.send("DAVIDDAVID", Demo::Ping).is_err());
    assert!(demo.send(other.user_id(), Demo::Ping).is_err());
}

/// The line under OHTTP with a relay in front of the same hub (spec 4.1 Relay). While `lose` holds a failure, what goes
/// to the relay reaches the hub and its answer is lost with that failure. Records where each request went.
struct Losing {
    inner: Arc<Http>,
    lose: std::sync::Mutex<Option<&'static str>>,
    to_relay: std::sync::Mutex<Vec<(Vec<u8>, bool)>>,
}

impl Transport for Losing {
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
        let relay = headers.iter().any(|(name, _)| name == oy_client::relay::HEADER_HOST);
        self.to_relay.lock().unwrap().push((body.to_vec(), relay));
        let response = self.inner.request(method, path, headers, body)?;
        match *self.lose.lock().unwrap() {
            Some(why) if relay => Err(why.into()),
            _ => Ok((response, vec![(oyip::net::api::HEADER_RELAY.into(), "hub-2.example.org".into())])),
        }
    }
}

impl Losing {
    /// Whether each request went to the relay, in order; no wrapping ever went twice.
    fn went(&self) -> Vec<bool> {
        let sent = self.to_relay.lock().unwrap();
        let wrappings: std::collections::BTreeSet<_> = sent.iter().map(|(body, _)| body).collect();
        assert_eq!(wrappings.len(), sent.len(), "the same wrapping twice");
        sent.iter().map(|(_, relay)| *relay).collect()
    }
}

/// A client whose wrapped requests go to a relay of the hub at `url`, and the line of its signed ones.
fn relayed_client(url: &str, name: &str, zk: &[u8]) -> (Client, Arc<Losing>, Arc<oy_client::relay::Relay>) {
    use oy_client::relay::{Relay, Relayed};
    let line = || Arc::new(Losing { inner: http(url, "demo"), lose: Default::default(), to_relay: Default::default() });
    let relay = Arc::new(Relay::new("https://hub.example.org", None));
    let (signed, anonymous) = (line(), line());
    let to = |line: &Arc<Losing>| Arc::new(Relayed::new(line.clone(), relay.clone()));
    let ohttp = oy_client::ohttp::Ohttp::new(to(&signed), to(&anonymous), vec![pq_config()]);
    (client_over(Arc::new(ohttp), name, zk), signed, relay)
}

/// The relay's answer to an inbox request is lost after the hub had it, and the shared host leads to the same hub: it
/// is asked anew, never with the same wrapping, which that hub refuses as a replay (`400`, a failed receive).
#[test]
fn an_inbox_answer_lost_at_the_relay_is_asked_for_anew() {
    let (url, zk) = hub();
    let mut a = client(&url, "demo", "RELAYSENDER", &zk);
    let (mut b, line, relay) = relayed_client(&url, "RELAYTAKER", &zk);
    b.set_requests_open(true).unwrap();
    a.send("RELAYTAKER", Demo::Ping).unwrap();
    assert!(relay.current(std::time::Instant::now()).is_some(), "the relay is known");
    *line.lose.lock().unwrap() = Some("timed out");
    line.to_relay.lock().unwrap().clear();
    let events = b.sync(1).expect("asked anew at the shared host");
    assert_eq!(line.went()[..2], [true, false]);
    assert!(events.iter().any(|e| matches!(e, Event::Message { .. })), "{events:?}");
}

/// The same for a probe's own long poll: its answer lost at the relay fails no probe.
#[test]
fn a_probe_outlives_an_answer_lost_at_the_relay() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let (url, zk) = hub();
    let mut ping = client(&url, "demo", "PING", &zk);
    let (mut a, line, _) = relayed_client(&url, "RELAYPROBER", &zk);
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let responder = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            ping.sync(1).unwrap();
            for (user, token) in ping.take_probe_requests() {
                ping.echo_probe(&user, token).unwrap();
            }
        }
    });
    let first = a.round_trip_probe("PING", 5000);
    a.sync(0).unwrap(); // nothing left to acknowledge
    *line.lose.lock().unwrap() = Some("timed out");
    line.to_relay.lock().unwrap().clear();
    let second = a.round_trip_probe("PING", 5000);
    stop.store(true, Ordering::Relaxed);
    responder.join().unwrap();
    assert!(first.unwrap().is_some());
    assert!(second.unwrap().is_some());
    let went = line.went();
    assert!(went.contains(&true) && went.contains(&false), "lost at the relay, then at the shared host: {went:?}");
}

/// A wait the app cut off itself (`relay::CUT`) is not asked again and says nothing of the relay.
#[test]
fn a_wait_cut_off_by_the_app_leaves_the_relay_as_it_was() {
    let (url, zk) = hub();
    let (mut b, line, relay) = relayed_client(&url, "RELAYCUT", &zk);
    b.sync(0).unwrap();
    assert!(relay.current(std::time::Instant::now()).is_some(), "the relay is known");
    *line.lose.lock().unwrap() = Some("cut: cancelled");
    line.to_relay.lock().unwrap().clear();
    assert!(matches!(b.sync(1), Err(oy_client::Error::Network(_))));
    assert!(line.went().iter().all(|relay| *relay), "nothing again at the shared host");
    assert!(relay.current(std::time::Instant::now()).is_some(), "the relay is used on");
}

/// A probe begun while another flush has an envelope on its way to PING (the listener's, right after a chat began) goes
/// after it: it was dropped unsent, and "No answer" came after its whole time.
#[test]
fn a_probe_behind_a_delivery_on_its_way_is_sent_after_it() {
    use oy_client::Sent;
    use std::sync::atomic::{AtomicBool, Ordering};
    let (url, zk) = hub();
    let mut ping = client(&url, "demo", "PING", &zk);
    ping.set_requests_open(true).unwrap();
    let id = ping.user_id().to_owned();
    let mut a = client(&url, "demo", "BUSYPROBER", &zk);
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let responder = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            ping.sync(1).unwrap();
            for (user, token) in ping.take_probe_requests() {
                ping.echo_probe(&user, token).unwrap();
            }
        }
    });
    let first = a.round_trip_probe("PING", 5000);
    let mut flush = a.send_begin(&id, Demo::Ping).expect("a session is there");
    let mut probe = a.round_trip_probe_begin("PING", 5000).unwrap();
    let began = probe.began;
    loop {
        let answers = flush.send();
        match a.send_end(&flush, answers) {
            Sent::More(more) => flush = more,
            Sent::Done(done) => break drop(done.unwrap()),
        }
    }
    let answered = loop {
        let Some(mut reply) = probe.receive(5000) else { break false };
        if a.round_trip_probe_poll(&mut reply).unwrap() {
            break true;
        }
        if began.elapsed() > Duration::from_secs(4) {
            break false;
        }
        probe = a.round_trip_probe_wait(&reply, 2000).unwrap();
    };
    stop.store(true, Ordering::Relaxed);
    responder.join().unwrap();
    assert!(first.unwrap().is_some());
    assert!(answered, "PING never had it");
}

/// Over a client's OHTTP: the probe's long poll is refused as seen before (`401`), or the inbox's answers are halves
/// (`206`) whose second one is lost. Records the paths.
struct Halved {
    inner: Arc<dyn Transport>,
    refused: bool,
    half: bool,
    on: std::sync::atomic::AtomicBool,
    paths: std::sync::Mutex<Vec<String>>,
}

impl Transport for Halved {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.paths.lock().unwrap().push(path.to_owned());
        if !path.starts_with("/v1/inbox?wait=") || !self.on.load(std::sync::atomic::Ordering::Relaxed) {
            return self.inner.request(method, path, headers, body);
        }
        if self.refused && !path.contains("wait=0") {
            return Ok(Response { status: 401, body: Vec::new() });
        }
        if path.contains("split=2") {
            return Err("lost".into());
        }
        let mut response = self.inner.request(method, path, headers, body)?;
        if self.half && response.status == 200 {
            response.status = 206;
        }
        Ok(response)
    }
}

/// The last state saved, as a restart finds it.
#[derive(Default)]
struct Kept(std::sync::Mutex<Option<oy_client::Saved<Demo>>>);

impl oy_client::Store<Demo> for Kept {
    fn save_state(
        &self,
        state: &oy_client::state::State<Demo>,
        records: oy_client::signal::Entries,
    ) -> Result<(), String> {
        *self.0.lock().unwrap() = Some(oy_client::Saved::of(state, &records));
        Ok(())
    }
}

/// An ordinary message a probe's poll takes in is saved and then acknowledged, also when the poll was refused and
/// asked anew, or failed after the first half: a restart has it, once.
#[test]
fn a_message_a_probes_poll_took_in_is_there_once_after_a_restart() {
    use std::sync::atomic::Ordering;
    let messages = |events: &[Event<Demo>]| events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
    let mut found = Vec::new();
    for (refused, half) in [(true, false), (true, true), (false, true)] {
        let (url, zk) = hub();
        let _ping = client(&url, "demo", "PING", &zk);
        let mut bob = client(&url, "demo", "PROBEBOB", &zk);
        let inner = ohttp(&url, "demo");
        let line = Arc::new(Halved { inner, refused, half, on: false.into(), paths: Default::default() });
        let mut a = client_over(line.clone(), "PROBETAKER", &zk);
        a.set_requests_open(true).unwrap();
        let store = Arc::new(Kept::default());
        a.persist_to(store.clone(), [7; 32]).unwrap();
        a.sync(0).unwrap();
        line.on.store(true, Ordering::Relaxed);
        let probe = a.round_trip_probe_begin("PING", 3000).unwrap();
        bob.send("PROBETAKER", Demo::Ping).unwrap();
        let mut reply = probe.receive(5000).expect("the poll's answer");
        assert!(!reply.answered(), "its own poll's answer is still to be opened");
        let polled = a.round_trip_probe_poll(&mut reply);
        assert_eq!(polled.is_err(), half, "{polled:?}");
        line.on.store(false, Ordering::Relaxed);

        // The restart: what was saved, before the hub is asked; then with what the hub sends again.
        let mut again = Client::restore(ohttp(&url, "demo"), store.0.lock().unwrap().as_ref().unwrap()).unwrap();
        again.set_zk_params(&zk).unwrap();
        let saved = messages(&again.saved_for_app().unwrap());
        let all = saved + messages(&again.sync(0).unwrap()) + messages(&again.sync(0).unwrap());
        // Without one: the next probe acknowledges it before it waits.
        line.paths.lock().unwrap().clear();
        drop(a.round_trip_probe_begin("PING", 1000).unwrap());
        let acked = line.paths.lock().unwrap().iter().any(|path| path == oyip::net::api::INBOX_ACK);
        found.push((refused, half, saved, all, acked));
    }
    let good = [(true, false, 1, 1, true), (true, true, 1, 1, true), (false, true, 1, 1, true)];
    assert_eq!(found, good, "(refused, half, saved, in all, acknowledged)");
}

/// The probe's own long poll, held for its whole wait: the reply can only come through the listener's.
struct Held(Arc<dyn Transport>);

impl Transport for Held {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == oyip::net::api::inbox_path(3) {
            std::thread::sleep(Duration::from_secs(3));
        }
        self.0.request(method, path, headers, body)
    }
}

/// A Yo-to-Yo probe while the app's listener long-polls on the same client (as the apps' layer runs both, the client
/// held only for each step): when the listener takes PING's answer, the probe ends at once, not after its timeout.
#[test]
fn a_probe_ends_when_the_listener_took_its_answer() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    #[derive(Clone)]
    struct Shared(Arc<Mutex<Client>>);

    impl oy_client::shared::Locked for Shared {
        type Error = oy_client::Error;
        type Content = Demo;

        fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, oy_client::Error> {
            Ok(step(&mut self.0.lock().unwrap()))
        }

        fn forget(&self, deliveries: &oy_client::Deliveries) {
            self.0.lock().unwrap().forget_deliveries(deliveries);
        }
    }

    let (url, zk) = hub();
    let mut prober = client_over(Arc::new(Held(ohttp(&url, "demo"))), "PROBER", &zk);
    prober.set_requests_open(false).unwrap();
    let shared = Shared(Arc::new(Mutex::new(prober)));
    let mut ping = client(&url, "demo", "PING", &zk);
    let stop = Arc::new(AtomicBool::new(false));

    let (listening, stopped) = (shared.clone(), stop.clone());
    let listener = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            let (wait, deliveries) = listening.0.lock().unwrap().sync_begin_shared(5).unwrap();
            if let Some(deliveries) = deliveries {
                oy_client::shared::deliver(&listening, deliveries).unwrap();
            }
            let response = wait.send();
            let events = listening.0.lock().unwrap().sync_end(&wait, response).unwrap();
            assert!(events.is_empty(), "a probe's answer is no app event: {events:?}");
        }
    });
    let stopped = stop.clone();
    let responder = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            ping.sync(1).unwrap();
            for (user, token) in ping.take_probe_requests() {
                ping.echo_probe(&user, token).unwrap();
            }
        }
    });

    for _ in 0..3 {
        let probe = shared.0.lock().unwrap().round_trip_probe_begin("PING", 3000).unwrap();
        let began = probe.began;
        let reply = probe.receive(3000);
        assert!(reply.as_ref().is_some_and(|reply| reply.answered()), "known without the client");
        let done = reply.is_some_and(|mut reply| shared.0.lock().unwrap().round_trip_probe_poll(&mut reply).unwrap());
        let took = began.elapsed();
        assert!(done && took < Duration::from_secs(2), "done {done} after {took:?}");
    }
    stop.store(true, Ordering::Relaxed);
    listener.join().unwrap();
    responder.join().unwrap();
}

/// Every help route (`/v1/help/messages`, `/v1/help/read`, `/v1/help/report`, `/v1/help/crash`, `/v1/help/error`)
/// works over ML-KEM-1024 OHTTP (as the apps send them) and directly.
#[test]
fn help_works_over_ohttp_and_direct() {
    use oy_client::help::{self, Diagnostic};
    use oy_client::Error;
    use oyip::net::api;

    let (url, zk, _) = hub_with(|c| {
        c.admin_token = Some("test-admin-token".into());
    });
    let reported = client(&url, "demo", "REPORTEDUSER", &zk);
    let reported_id: oyip::UserId = oy_client::state::unhex(reported.user_id()).unwrap().try_into().unwrap();
    let other_app_user: oyip::UserId = {
        let ohttp = oy_client::ohttp::Ohttp::new(http(&url, "alpha"), http(&url, "alpha"), vec![pq_config()])
            .with_app("alpha/cli/1");
        let c = Client::register_username(Arc::new(ohttp), "OTHERAPPUSER", None, None, Push::none()).unwrap();
        oy_client::state::unhex(c.user_id()).unwrap().try_into().unwrap()
    };

    let ohttp =
        oy_client::ohttp::Ohttp::new(http(&url, "demo"), http(&url, "demo"), vec![pq_config()]).with_app("demo/cli/1");
    let direct = http(&url, "demo");
    let install = help::new_install_id();

    // POST /v1/help/messages over OHTTP -> 204, then GET /v1/help/messages -> 200 with the stored message.
    help::send_message(&ohttp, &install, "hello over ohttp", "1.0.3 (42)").unwrap();
    let thread = help::thread(&ohttp, &install).unwrap();
    assert_eq!(thread.unread, 0);
    assert_eq!(thread.messages.len(), 1);
    assert_eq!(thread.messages[0].from_team, 0);
    assert_eq!(thread.messages[0].text.as_slice(), b"hello over ohttp");

    // Operator replies; unread becomes 1, then POST /v1/help/read over OHTTP -> 204 marks it read.
    let reply = reqwest::blocking::Client::new()
        .post(format!("{url}/v1/admin/messages/{install}?app=demo"))
        .header("yo-admin-token", "test-admin-token")
        .body("we got it")
        .send()
        .unwrap();
    assert_eq!(reply.status().as_u16(), 204);
    let thread = help::thread(&ohttp, &install).unwrap();
    assert_eq!(thread.unread, 1);
    assert_eq!(thread.messages.len(), 2);
    let reply_id = thread.messages[1].id;
    assert_eq!((thread.messages[1].from_team, thread.messages[1].text.as_slice()), (1, &b"we got it"[..]));

    help::read(&ohttp, &install, reply_id).unwrap();
    let thread = help::thread(&ohttp, &install).unwrap();
    assert_eq!(thread.unread, 0);
    assert!(thread.messages[1].read_at > 0);

    // POST /v1/help/report over OHTTP -> 204 for a user of this app, 404 (NoSuchAccount) for unknown or other app.
    help::report(&ohttp, &install, reported_id, api::REPORT_SPAM).unwrap();
    assert!(matches!(help::report(&ohttp, &install, [9u8; 16], api::REPORT_OTHER), Err(Error::NoSuchAccount)));
    assert!(matches!(help::report(&ohttp, &install, other_app_user, api::REPORT_ABUSE), Err(Error::NoSuchAccount)));

    // Crash and error reports: taken over OHTTP as directly; what is none is refused, not "no such route".
    let error = br#"{"app":"cli/1","os":"o","model":"m","domain":"d","code":"c","place":"p"}"#;
    for line in [&ohttp as &dyn oy_client::Transport, direct.as_ref()] {
        // A crash from the first builds, as text: the client sends it as the same report in JSON.
        let crash = help::send_diagnostic(line, &install, Diagnostic::Crash, "cli/1 · o · m\nE\nf".as_bytes());
        assert_eq!(crash.unwrap(), 204);
        assert_eq!(help::send_diagnostic(line, &install, Diagnostic::Error, error).unwrap(), 204);
        assert_eq!(help::send_diagnostic(line, &install, Diagnostic::Error, b"{}").unwrap(), 400);
    }

    // Direct help routes stay.
    help::send_message(direct.as_ref(), &install, "direct message", "1.0.3 (42)").unwrap();
    let thread = help::thread(direct.as_ref(), &install).unwrap();
    assert_eq!(thread.messages.len(), 3);
    assert_eq!(thread.messages[2].text.as_slice(), b"direct message");
    help::read(direct.as_ref(), &install, reply_id).unwrap();
    help::report(direct.as_ref(), &install, reported_id, api::REPORT_ABUSE).unwrap();
    assert!(matches!(help::report(direct.as_ref(), &install, [8u8; 16], api::REPORT_OTHER), Err(Error::NoSuchAccount)));
}

/// Over a client's OHTTP: an acknowledgement is held until an inbox request begun after it is on its way, or for two
/// seconds, which is noted: whoever waits for its answer before it asks the inbox again.
#[derive(Default)]
struct AckHeld {
    inner: Option<Arc<dyn Transport>>,
    on: std::sync::atomic::AtomicBool,
    polls: std::sync::Mutex<usize>,
    polled: std::sync::Condvar,
    acks: std::sync::atomic::AtomicUsize,
    waited_for: std::sync::atomic::AtomicUsize,
}

impl Transport for AckHeld {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use std::sync::atomic::Ordering::Relaxed;
        if path.starts_with("/v1/inbox?wait=") {
            *self.polls.lock().unwrap() += 1;
            self.polled.notify_all();
        }
        if path == oyip::net::api::INBOX_ACK && self.on.load(Relaxed) {
            self.acks.fetch_add(1, Relaxed);
            let polls = self.polls.lock().unwrap();
            let before = *polls;
            let (_polls, held) =
                self.polled.wait_timeout_while(polls, Duration::from_secs(2), |polls| *polls == before).unwrap();
            if held.timed_out() {
                self.waited_for.fetch_add(1, Relaxed);
            }
        }
        self.inner.as_ref().unwrap().request(method, path, headers, body)
    }
}

/// A probe's poll that brings something else (the answer to the last probe, never acknowledged by a process that ended;
/// a message come meanwhile) is asked again at once, its acknowledgement beside it: on the live mesh that took 270 ms
/// of the time measured, and the reply was there long before. Nothing of it is lost, twice, or left at the hub.
#[test]
fn a_probe_woken_by_other_mail_waits_for_no_acknowledgement() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let messages = |events: &[Event<Demo>]| events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
    let (url, zk) = hub();
    let mut ping = client(&url, "demo", "PING", &zk);
    let mut bob = client(&url, "demo", "ACKBOB", &zk);
    let line = Arc::new(AckHeld { inner: Some(ohttp(&url, "demo")), ..Default::default() });
    let mut a = client_over(line.clone(), "ACKPROBER", &zk);
    a.set_requests_open(true).unwrap();
    let store = Arc::new(Kept::default());
    a.persist_to(store.clone(), [7; 32]).unwrap();
    a.sync(0).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let responder = std::thread::spawn(move || {
        while !stopped.load(Ordering::Relaxed) {
            ping.sync(1).unwrap();
            for (user, token) in ping.take_probe_requests() {
                ping.echo_probe(&user, token).unwrap();
            }
        }
    });
    let first = a.round_trip_probe("PING", 5000);
    bob.send("ACKPROBER", Demo::Ping).unwrap();
    drop(a);
    // Another process on the saved state: it knows of nothing to acknowledge, and the hub hands both out again.
    let mut again = Client::restore(line.clone(), store.0.lock().unwrap().as_ref().unwrap()).unwrap();
    again.set_zk_params(&zk).unwrap();
    line.on.store(true, Ordering::Relaxed);
    let second = again.round_trip_probe("PING", 10_000);
    line.on.store(false, Ordering::Relaxed);
    stop.store(true, Ordering::Relaxed);
    responder.join().unwrap();
    assert!(first.unwrap().is_some());
    assert!(second.unwrap().is_some());
    assert!(line.acks.load(Ordering::Relaxed) > 0, "nothing was left to acknowledge");
    assert_eq!(line.waited_for.load(Ordering::Relaxed), 0, "the probe waited for its acknowledgement");
    let got = messages(&again.sync(0).unwrap()) + messages(&again.sync(0).unwrap());
    assert_eq!(got, 1, "the message that came meanwhile, once");
    // All of it acknowledged: a restart finds nothing at the hub.
    let mut last = Client::restore(line.clone(), store.0.lock().unwrap().as_ref().unwrap()).unwrap();
    last.set_zk_params(&zk).unwrap();
    line.on.store(true, Ordering::Relaxed);
    let _ = last.sync(0).unwrap();
    let acks = line.acks.swap(0, Ordering::Relaxed);
    let _ = (acks, last.sync(0).unwrap());
    assert_eq!(line.acks.load(Ordering::Relaxed), 0, "left at the hub");
}
