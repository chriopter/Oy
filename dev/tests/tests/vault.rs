//! The vault end to end (spec 2.6): oy-client against a real oy-hub over HTTP and OHTTP. An account from before
//! migrates; a new phone comes back through each door (synced keychain, recovery key, passkey); registering on the
//! account key alone is refused; a device let in by a signed-in one, a sibling from before, and a device taken out
//! with a new vault key it never sees. An app without the setting sees none of it.

mod mesh_harness;

use oy_client::demo::Demo;
use oy_client::vault::{BackupStatus, Migrated, VaultScope};
use oy_client::{Error, Event, Memory, Push, Response, Transport};
use oy_hub::config::{AppConfig, Config};
use oy_hub::{push, Hub};
use oyip::net::vault as wire;
use oyip::seal::vault::{self as seal, DoorSecret};
use std::io::Read;
use std::sync::Arc;
use std::time::Duration;

type Client = oy_client::Client<Demo>;

/// A hub serving `demo` (vault on, devices added), `solo` (vault on, one device per account) and `alpha` (vault
/// off) on a free port of localhost; the zk public params by app.
fn hub() -> (String, Zk) {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let rt = tokio::runtime::Runtime::new().unwrap();
        rt.block_on(async move {
            let mut config = Config::for_tests();
            let mut demo = AppConfig::for_tests("demo");
            demo.vault = true;
            demo.vault_enforce = true;
            demo.add_devices = true;
            demo.vault_reset = true;
            let mut solo = AppConfig::for_tests("solo");
            solo.vault = true;
            solo.vault_enforce = true;
            // The dry run: the vault on, the old path the account's; shown to iOS from build 100 on.
            let mut dry = AppConfig::for_tests("dry");
            dry.vault = true;
            dry.add_devices = true;
            dry.vault_min_app = vec![("ios".into(), 100)];
            let alpha = AppConfig::for_tests("alpha");
            let mut duo = AppConfig::for_tests("duo");
            duo.add_devices = true;
            let zk: Vec<(String, Vec<u8>)> =
                [&demo, &solo, &alpha, &duo, &dry].iter().map(|a| (a.name.clone(), a.zk_params.clone())).collect();
            config.apps = vec![demo, solo, alpha, duo, dry];
            let hub = Hub::new(config, Arc::new(push::Recorder::default())).unwrap();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            tx.send(((format!("http://{}", listener.local_addr().unwrap()), zk), hub.clone())).unwrap();
            hub.serve(listener, std::future::pending::<()>()).await
        })
    });
    let ((url, zk), running): (TestHub, Arc<Hub>) = rx.recv().unwrap();
    RUNNING.with(|hub| *hub.borrow_mut() = Some(running));
    let public = |zk: &[u8]| {
        let secret: zkgroup::ServerSecretParams = zkgroup::deserialize(zk).expect("the app's zk params");
        zkgroup::serialize(&secret.get_public_params())
    };
    let zk = Zk(zk.iter().map(|(name, zk)| (name.clone(), public(zk))).collect());
    // For `ready`: which app a client's zk params are of, and where the hub is (each test runs on a thread of its own).
    HUB.with(|hub| *hub.borrow_mut() = Some((url.clone(), zk.0.clone())));
    (url, zk)
}

/// The apps' zk public params.
struct Zk(Vec<(String, Vec<u8>)>);

/// This test's hub: its address and each app's zk params.
type TestHub = (String, Vec<(String, Vec<u8>)>);

thread_local! {
    static HUB: std::cell::RefCell<Option<TestHub>> = const { std::cell::RefCell::new(None) };
    /// This test's hub itself, for what its operator does (`oy vault reset`).
    static RUNNING: std::cell::RefCell<Option<Arc<Hub>>> = const { std::cell::RefCell::new(None) };
}

fn running() -> Arc<Hub> {
    RUNNING.with(|hub| hub.borrow().clone()).expect("a hub of this test")
}

/// `oy vault reset --app APP` on this test's hub.
fn reset(app: &str) -> std::io::Result<String> {
    tokio::runtime::Runtime::new().unwrap().block_on(running().reset_vaults(app))
}

impl Zk {
    fn of(&self, app: &str) -> &[u8] {
        &self.0.iter().find(|(name, _)| name == app).expect("an app of the hub").1
    }
}

struct Http {
    base: String,
    app: &'static str,
    build: &'static str,
    client: reqwest::blocking::Client,
}

impl Transport for Http {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut request =
            self.client.request(method.parse().unwrap(), format!("{}{}", self.base, path)).body(body.to_vec());
        for (name, value) in headers {
            request = request.header(name, value);
        }
        request = request.header(oyip::net::api::HEADER_APP, format!("{}/{}", self.app, self.build));
        let response = request.send().map_err(|e| e.to_string())?;
        let status = response.status().as_u16();
        let mut body = Vec::new();
        response.take(64 << 20).read_to_end(&mut body).map_err(|e| e.to_string())?;
        Ok(Response { status, body })
    }
}

/// Straight to the hub: what is served direct (`/.well-known/`), and the line under OHTTP.
fn http(url: &str, app: &'static str) -> Arc<Http> {
    http_as(url, app, "cli/1")
}

/// As a build of a platform (`Yo-App` `APP/PLATFORM/BUILD`).
fn http_as(url: &str, app: &'static str, build: &'static str) -> Arc<Http> {
    Arc::new(Http {
        base: url.to_owned(),
        app,
        build,
        client: reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).build().unwrap(),
    })
}

/// Every request wrapped in OHTTP to the hub's test key, as the apps send them: the hub password goes only there.
fn ohttp(url: &str, app: &'static str) -> Arc<dyn Transport> {
    ohttp_as(url, app, "cli/1")
}

fn ohttp_as(url: &str, app: &'static str, build: &'static str) -> Arc<dyn Transport> {
    let config = oy_hub::ohttp::pq_key_config(oy_hub::config::TEST_OHTTP_PQ_KEY_ID, &oy_hub::config::TEST_OHTTP_PQ_KEY);
    Arc::new(oy_client::ohttp::Ohttp::new(http_as(url, app, build), http_as(url, app, build), vec![config]))
}

/// The test network's name, and the app of these zk params (`[apps.NAME]` of this test's hub): what an app pins.
fn scope(zk: &[u8]) -> VaultScope {
    let (_, apps) = HUB.with(|hub| hub.borrow().clone()).expect("a hub of this test");
    let app = apps.iter().find(|(_, params)| params.as_slice() == zk).map(|(name, _)| name.clone()).expect("its app");
    VaultScope::new("test.example", &app).unwrap()
}

fn ready(client: Client, zk: &[u8]) -> Client {
    started(client, zk).unwrap()
}

/// `ready`, or why not: the disk is full.
fn started(mut client: Client, zk: &[u8]) -> Result<Client, Error> {
    client.set_zk_params(zk)?;
    client.set_vault_scope(scope(zk));
    // The hub's mode, as an app takes it at each start (`/.well-known/yo-hub` direct, with its `Yo-App`): the old
    // path off for `demo` and `solo`, a dry run for `dry`.
    let (url, apps) = HUB.with(|hub| hub.borrow().clone()).expect("a hub of this test");
    let app = apps.iter().find(|(_, params)| params.as_slice() == zk).map(|(name, _)| name.clone()).expect("its app");
    let app: &'static str = Box::leak(app.into_boxed_str());
    if let Some(enforce) = Client::vault_mode(http(&url, app).as_ref()).unwrap() {
        client.set_vault_enforced(enforce)?;
    }
    Ok(client)
}

fn register(transport: Arc<dyn Transport>, name: &str, secret: Option<[u8; 32]>, zk: &[u8]) -> Client {
    ready(Client::register_username(transport, name, secret, None, Push::none()).unwrap(), zk)
}

/// A new phone through a door: opened, registered, saved to memory.
fn through(transport: Arc<dyn Transport>, door: &DoorSecret, zk: &[u8]) -> Client {
    let opened = Client::open_door(transport.as_ref(), &scope(zk), door).unwrap();
    let store = Arc::new(Memory::<Demo>::default());
    let client = Client::register_through_door(transport, store, [9; 32], opened, door, None, Push::none()).unwrap();
    ready(client, zk)
}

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

/// A contact asks the hub about a user's devices once a minute (spec 3.2): its clock that many minutes on, so a
/// device that replaced the one it asked about just now is asked about again.
fn minutes_later(c: &mut Client, minutes: u64) {
    let wall = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    c.set_clock(Arc::new(move || wall() + minutes * 61_000));
}

fn text(c: &mut Client, wanted: &str) {
    until(c, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == wanted));
}

/// The hub's vault of an account, read as a device of it.
/// How a lying hub rewrites an account's devices in a lookup.
type Rewrite = Box<dyn Fn(&mut Vec<oyip::net::api::Device>) + Send + Sync>;

/// A hub that lies to one device as a taken-over node could: the lookups of `user` list its devices as `devices`
/// rewrites them (one added, numbers swapped), and the vault state carries the offers in `pending` besides its own.
struct Lying {
    inner: Arc<dyn Transport>,
    user: [u8; 16],
    devices: Rewrite,
    pending: Vec<wire::PendingMailbox>,
}

impl Transport for Lying {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut response = self.inner.request(method, path, headers, body)?;
        if response.status == 200 && path == oyip::net::api::LOOKUP {
            let mut answer = oyip::net::api::LookupRemoved::read(&response.body).unwrap();
            if answer.identity.bot.named.found.user_id == self.user {
                (self.devices)(&mut answer.identity.bot.named.found.devices);
                response.body = oyip::encode(&answer);
            }
        }
        if response.status == 200 && method == "GET" && path == wire::VAULT {
            let mut state: wire::VaultState = oyip::decode(&response.body).unwrap();
            state.pending.extend(self.pending.iter().cloned());
            response.body = oyip::encode(&state);
        }
        Ok(response)
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// Once the vault is enforced the signed roster says who the account's devices are, not the hub's lookup: a device
/// the hub adds is not taken in, a removal takes out the device the roster numbers so (whatever numbers the hub
/// gives), and a removed device the hub lists again, with its old offer, gets nothing.
#[test]
fn the_roster_not_the_hub_names_the_accounts_devices() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "NINANINA", None, &zk);
    let mut b = register(transport.clone(), "NINANINA", Some(a.account_secret()), &zk);
    let mut c = register(transport.clone(), "NINANINA", Some(a.account_secret()), &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    for sibling in [&mut b, &mut c] {
        assert_eq!(sibling.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    }
    let b_offer =
        vault_at_hub(&mut a).pending.into_iter().find(|p| p.device_key == b.saved().state.device_key).unwrap();
    a.vault_sync().unwrap();
    for sibling in [&mut b, &mut c] {
        sibling.vault_sync().unwrap();
        assert!(sibling.has_vault());
        sibling.set_vault_enforced(true).unwrap();
    }
    a.set_vault_enforced(true).unwrap();
    let user = hex_user(a.user_id());
    let lying = |devices: Rewrite, pending: Vec<wire::PendingMailbox>| {
        Arc::new(Lying { inner: transport.clone(), user, devices, pending })
    };
    let roster_keys = |a: &mut Client| {
        let state = vault_at_hub(a);
        let identity = seal::verify_binding(&state.identity).unwrap().identity_key;
        let roster = seal::verify_roster(identity.as_slice(), &state.roster).unwrap();
        roster.devices.iter().map(|d| (d.device_key, d.slot)).collect::<Vec<_>>()
    };
    // 1. A device of the hub's own in the lookup: the write goes through without it.
    let added = lying(Box::new(|devices| devices.push(oyip::net::api::Device { key: [0xF0; 32], id: 99 })), vec![]);
    let mut fooled = Client::restore(added, &a.saved()).unwrap();
    fooled.set_vault_scope(scope(&zk));
    fooled.set_device_name("phone").unwrap();
    assert!(!roster_keys(&mut a).iter().any(|(key, _)| *key == [0xF0; 32]), "the hub's device is not taken in");
    a.vault_sync().unwrap();
    // 2. b's and c's numbers swapped in the lookup: taking out b's number takes out b, by the roster's numbers.
    let (b_key, b_number, c_key, c_number) =
        (b.saved().state.device_key, b.device_number(), c.saved().state.device_key, c.device_number());
    let swapped = lying(
        Box::new(move |devices| {
            for device in devices.iter_mut() {
                device.id = match device.key {
                    key if key == b_key => c_number,
                    key if key == c_key => b_number,
                    _ => device.id,
                };
            }
        }),
        vec![],
    );
    let mut fooled = Client::restore(swapped, &a.saved()).unwrap();
    fooled.set_vault_scope(scope(&zk));
    fooled.remove_device(b_number).unwrap();
    let listed = roster_keys(&mut a);
    assert!(!listed.iter().any(|(key, _)| *key == b_key), "b is out");
    assert!(listed.contains(&(c_key, c_number)), "c stays, with its number");
    assert!(matches!(b.sync(0), Err(Error::Replaced)));
    a.vault_sync().unwrap();
    // 3. b listed again with its old offer: nothing for it.
    let again = lying(
        Box::new(move |devices| devices.push(oyip::net::api::Device { key: b_key, id: b_number })),
        vec![b_offer],
    );
    let mut fooled = Client::restore(again, &a.saved()).unwrap();
    fooled.set_vault_scope(scope(&zk));
    fooled.vault_sync().unwrap();
    fooled.set_device_name("phone 2").unwrap();
    let state = vault_at_hub(&mut a);
    assert!(!state.mailboxes.iter().any(|m| m.id.as_slice() == b_key), "no mailbox for the removed b");
    assert!(!roster_keys(&mut a).iter().any(|(key, _)| *key == b_key));
    assert!(c.sync(0).is_ok() && c.vault_sync().is_ok(), "c goes on");
}

/// A device registered with an admit token that has not offered its mailbox yet blocks no write of the vault, and can
/// be taken out by its number though the roster does not list it. A write's own roster is this device's at once, and
/// a device taken out (or dropped) writes nothing over the vault after.
#[test]
fn a_device_not_let_in_yet_blocks_nothing_and_one_out_writes_nothing() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "OLGAOLGA", None, &zk);
    let mut b = register(transport.clone(), "OLGAOLGA", Some(a.account_secret()), &zk);
    let keychain = match a.migrate_to_vault(None).unwrap() {
        Migrated::Made { keychain } => keychain,
        other => panic!("{other:?}"),
    };
    let b_key = b.saved().state.device_key;
    let first: Vec<_> = a.saved().state.roster_devices.iter().map(|(key, _)| *key).collect();
    assert!(first.contains(&b_key), "the first roster's devices, as signed, right after the migration");
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault());
    for device in [&mut a, &mut b] {
        device.set_vault_enforced(true).unwrap();
    }
    assert!(a.saved().state.roster_devices.iter().any(|(key, _)| *key == b_key), "the roster a wrote, at once");
    // A device registers with an admit token but has not offered yet (its offer is cut off here).
    let admit = a.admit_device().unwrap();
    let silent = Arc::new(NoOffer(transport.clone()));
    let stuck = Client::register_admitted(
        silent,
        Arc::new(Memory::default()),
        [8; 32],
        "OLGAOLGA",
        a.account_secret(),
        admit,
        None,
        Push::none(),
        scope(&zk),
    );
    assert!(stuck.is_err(), "its offer did not go out");
    a.set_device_name("phone a").unwrap();
    assert_eq!(a.device_name(a.device_number()).as_deref(), Some("phone a"), "written beside the device not let in");
    // Taken out by its number, though the roster does not list it.
    let pending = a
        .own_devices()
        .unwrap()
        .into_iter()
        .map(|d| d.number)
        .find(|n| *n != a.device_number() && *n != b.device_number())
        .unwrap();
    a.remove_device(pending).unwrap();
    assert!(!a.own_devices().unwrap().iter().any(|d| d.number == pending));
    // b taken out: it writes nothing over the vault any more.
    a.remove_device(b.device_number()).unwrap();
    let serial = vault_at_hub(&mut a).vault.serial;
    assert!(b.set_device_name("still here").is_err());
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "nothing written by b");
    // A new phone opens the keychain door, a sibling writes meanwhile, then the phone registers through the door: it
    // joins (it is not out, it was never in).
    let door = DoorSecret::keychain(&keychain);
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &door).unwrap();
    a.set_device_name("phone a, again").unwrap();
    let store = Arc::new(Memory::<Demo>::default());
    let mut phone =
        Client::register_through_door(transport.clone(), store, [9; 32], opened, &door, None, Push::none()).unwrap();
    phone.set_vault_enforced(true).unwrap();
    phone.vault_sync().unwrap();
    assert!(phone.has_vault());
    let phone_key = phone.saved().state.device_key;
    assert!(vault_at_hub(&mut a).mailboxes.iter().any(|m| m.id.as_slice() == phone_key), "in the vault");
}

/// Content only from a device the account's signed roster lists (spec 2.6), whatever the hub's lookup says: a device
/// registered with an admit token and never let into the vault is listed by the hub, not by the roster, and what it
/// sends is not taken; the roster's device's is.
#[test]
fn content_only_from_devices_the_signed_roster_lists() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "PIAPIAPIA", None, &zk);
    let mut b = register(transport.clone(), "BENBENBEN", None, &zk);
    for c in [&mut a, &mut b] {
        assert!(matches!(c.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
        c.set_vault_enforced(true).unwrap();
    }
    b.send(a.user_id(), Demo::Text("from b".into())).unwrap();
    text(&mut a, "from b");
    // A device of b's with an admit token, its mailbox offer cut off: registered (the hub lists it), never let in.
    let admit = b.admit_device().unwrap();
    let store = Arc::new(Memory::<Demo>::default());
    let silent = Arc::new(NoOffer(transport.clone()));
    let cut = Client::register_admitted(
        silent,
        store.clone(),
        [8; 32],
        "BENBENBEN",
        b.account_secret(),
        admit,
        None,
        Push::none(),
        scope(&zk),
    );
    assert!(cut.is_err(), "its offer did not go out");
    let mut rogue = ready(Client::restore(transport.clone(), &store.last().unwrap()).unwrap(), &zk);
    rogue.send(a.user_id(), Demo::Text("from the device not let in".into())).unwrap();
    b.send(a.user_id(), Demo::Text("again from b".into())).unwrap();
    let events = until(&mut a, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "again from b"));
    let rogue_text =
        |e: &Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t.contains("not let in"));
    assert!(!events.iter().any(rogue_text), "nothing from a device the roster does not list");
    for _ in 0..3 {
        assert!(!a.sync(0).unwrap().iter().any(rogue_text));
    }
}

/// The friends an account keeps in its storage come along to every new device of it, whichever way it came in (each
/// door, a link v2), as a watch opens an account: the registration, then `vault_sync`, nothing else (found on dev: a
/// watch linked into an account the CLI made showed "No friends yet"). In the old path's dry run and enforced; the
/// friend added before the vault (the CLI's `yo add`, then `yo vault migrate`) or after it.
#[test]
fn a_new_device_has_the_accounts_friends_whichever_way_it_came_in() {
    let (url, zk_all) = hub();
    for (n, (app, before)) in [("demo", false), ("demo", true), ("dry", false), ("dry", true)].into_iter().enumerate() {
        let zk = zk_all.of(app).to_vec();
        let transport = ohttp(&url, app);
        let name = format!("FRIENDS{n}AA");
        let mut a = register(transport.clone(), &name, None, &zk);
        let bob = register(transport.clone(), &format!("FRIENDS{n}BB"), None, &zk);
        // A friend added as the apps and the CLI do: kept, then the storage written.
        let add = |a: &mut Client| {
            a.set_friend(bob.user_id(), bob.username().map(str::to_owned), None).unwrap();
            a.write_storage().unwrap();
        };
        if before {
            add(&mut a);
        }
        let recovery = oy_client::backup::new_recovery_key().to_string();
        let Migrated::Made { keychain } = a.migrate_to_vault(Some(&recovery)).unwrap() else { panic!("not made") };
        a.keychain_door_saved().unwrap();
        let prf = [40 + n as u8; 32];
        a.add_passkey_door(&prf, b"cred", "Spare").unwrap();
        if !before {
            add(&mut a);
        }
        let app = format!("{app}, the friend added {}", if before { "before the vault" } else { "with it" });
        let friends_of = |c: &Client| c.friends().into_iter().map(|f| f.user).collect::<Vec<_>>();
        assert_eq!(friends_of(&a), vec![bob.user_id().to_owned()]);
        let pool = oyip::seal::backup::parse_recovery_key(&recovery).unwrap();
        let doors = [
            ("keychain", DoorSecret::keychain(&keychain)),
            ("recovery key", DoorSecret::recovery_key(&pool)),
            ("passkey", DoorSecret::passkey(&prf)),
        ];
        for (kind, door) in doors {
            let mut phone = through(transport.clone(), &door, &zk);
            phone.vault_sync().unwrap();
            assert_eq!(friends_of(&phone), vec![bob.user_id().to_owned()], "{app}: in through the {kind} door");
            // The door's own device is now in the vault; the old one follows it.
            a.vault_sync().unwrap();
        }
        // Linked (v2) by a device of the account.
        let request = oy_client::link::start(transport.as_ref()).unwrap();
        let offer = oy_client::link::offer(&request.text).unwrap();
        a.link_approve(&offer).unwrap();
        let linked = oy_client::link::wait(transport.as_ref(), &request, 5).unwrap().expect("the bundle");
        let store = Arc::new(Memory::<Demo>::default());
        let mut w = ready(
            Client::register_linked(transport.clone(), store, [6; 32], &linked, None, Push::none(), Some(scope(&zk)))
                .unwrap(),
            &zk,
        );
        w.vault_sync().unwrap();
        assert_eq!(friends_of(&w), vec![bob.user_id().to_owned()], "{app}: linked");
        assert!(!w.saved().state.storage_locked, "{app}: the storage opened on the linked device");
        // And the account's storage still holds them: a new phone after the link sees them too.
        let after = through(transport.clone(), &DoorSecret::keychain(&keychain), &zk);
        assert_eq!(friends_of(&after), vec![bob.user_id().to_owned()], "{app}: after the link");
    }
}

/// A migration cut off after the hub took its vault; meanwhile a phone comes in through the keychain door (a new vault
/// key, the storage sealed under it) and the cut-off device reads the storage it cannot open. Taken up again, it
/// finishes with the vault of now and reads the storage under it: the account's friends are there.
#[test]
fn a_migration_taken_up_reads_the_storage_it_could_not_open() {
    struct NoDoor(Arc<dyn Transport>);
    impl Transport for NoDoor {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match path.contains("/door/") {
                true => Err("cut off".into()),
                false => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "LOCKEDLOCK", None, &zk);
    let bob = register(transport.clone(), "LOCKEDBOBB", None, &zk);
    a.set_friend(bob.user_id(), bob.username().map(str::to_owned), None).unwrap();
    a.write_storage().unwrap();
    let mut cut = ready(Client::restore(Arc::new(NoDoor(transport.clone())), &a.saved()).unwrap(), &zk);
    assert!(cut.migrate_to_vault(None).is_err(), "cut off after the hub took the vault");
    let keychain = DoorSecret::keychain(&cut.migrating_keychain_for_tests().unwrap());
    // A phone in through the keychain door: a new vault key, the storage written under it.
    let mut phone = through(transport.clone(), &keychain, &zk);
    phone.set_app_icon(Some("red".into())).unwrap();
    phone.write_storage().unwrap();
    // The cut-off device reads it (as one that had not read the storage since), without the key.
    let mut saved = serde_json::to_value(cut.saved()).unwrap();
    saved["state"]["storage_fetched"] = serde_json::Value::Bool(false);
    let saved: oy_client::Saved<Demo> = serde_json::from_value(saved).unwrap();
    let mut resumed = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    resumed.write_storage().unwrap();
    assert!(resumed.saved().state.storage_locked, "not opened before the migration finished");
    assert!(matches!(resumed.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    resumed.sync(0).unwrap();
    assert!(!resumed.saved().state.storage_locked, "opened under the vault of now");
    let friends: Vec<String> = resumed.friends().into_iter().map(|f| f.user).collect();
    assert_eq!(friends, vec![bob.user_id().to_owned()]);
    assert_eq!(resumed.app_icon(), Some("red".into()));
}

/// Day X sealed into the vault (spec 2.6): a device with the old path off and its storage under the vault's key writes
/// it into the vault; a new phone through a door takes it over whatever the hub's well-known says (here: dry run), and
/// refuses storage put under the account key (the hub with a removed device), which a device of before took.
#[test]
fn day_x_is_sealed_in_the_vault_and_the_storage_takes_no_other_key() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp(&url, "dry");
    let mut a = register(transport.clone(), "VERAVERAVE", None, &zk);
    let code = oy_client::backup::new_recovery_key();
    assert!(matches!(a.migrate_to_vault(Some(&code.to_string())).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    // Day X as this device heard it (this hub still says dry run): the storage goes under the vault's key, then the
    // vault says so.
    a.set_vault_enforced(true).unwrap();
    a.set_app_icon(Some("red".into())).unwrap();
    a.write_storage().unwrap();
    assert!(a.saved().state.storage_vault_only, "the storage written under the vault's key");
    a.vault_sync().unwrap();
    assert!(a.saved().state.vault.as_ref().unwrap().contents.enforced, "and day X into the vault");
    // A new phone through the recovery key's door, its `ready` hearing "dry run" from the hub: enforced all the same.
    let pool = oyip::seal::backup::parse_recovery_key(&code.to_string()).unwrap();
    let door = DoorSecret::recovery_key(&pool);
    let mut b = through(transport.clone(), &door, &zk);
    assert!(b.vault_enforced(), "the vault says day X, whatever the hub's well-known");
    b.set_vault_enforced(false).unwrap();
    assert!(b.vault_enforced(), "and it stays");
    b.sync(0).unwrap();
    assert_eq!(b.app_icon(), Some("red".into()), "the storage under the vault's key");
    // Storage put under the account key, as the hub with a removed device could: a new phone does not take it.
    let current: oyip::net::api::Storage =
        oyip::decode(&a.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap().body).unwrap();
    let mut forged = oyip::seal::storage::Storage { version: current.version + 1, ..Default::default() };
    forged.icon.set(Some("blue".into()), u64::MAX / 2);
    let sealed = oy_client::storage::seal(&a.account_secret(), &hex_user(a.user_id()), &forged).unwrap();
    let put = oyip::net::api::Storage { version: current.version, data: sealed.into() };
    let put = a.signed_for_tests("PUT", oyip::net::api::STORAGE, &oyip::encode(&put)).unwrap();
    assert_eq!(put.status, 204);
    let mut c = through(transport.clone(), &door, &zk);
    c.sync(0).unwrap();
    assert_ne!(c.app_icon(), Some("blue".into()), "nothing taken from storage under the account key after day X");
}

/// A device taken out draws a new vault key, sealed to the recovery key's door by its public half alone: no device
/// holds the recovery key (K1), and the door still opens the vault of now, not the one before. A new recovery key
/// is shown once and kept nowhere either; the one before opens nothing after it.
#[test]
fn a_removal_rekeys_without_the_recovery_key_and_its_door_still_opens() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "RIARIARIA", None, &zk);
    let mut b = register(transport.clone(), "RIARIARIA", Some(a.account_secret()), &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    for c in [&mut a, &mut b] {
        assert!(c.has_vault());
        assert_no_recovery_key(c, &recovery);
    }
    let before = a.vault_key_for_tests().unwrap();
    a.remove_device(b.device_number()).unwrap();
    let now = a.vault_key_for_tests().unwrap();
    assert_ne!(now, before, "a new vault key with the device out");
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &door).unwrap();
    assert_eq!(opened.key_for_tests(), now, "the recovery door opens the vault of now");
    assert_no_recovery_key(&mut a, &recovery);
    // A new recovery key: shown once (returned), kept nowhere; the one before opens nothing any more.
    let fresh = a.new_recovery_key().unwrap();
    assert_ne!(fresh, recovery);
    assert_no_recovery_key(&mut a, &fresh);
    let fresh_door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&fresh).unwrap());
    assert_eq!(
        Client::open_door(transport.as_ref(), &scope(&zk), &fresh_door).unwrap().key_for_tests(),
        a.vault_key_for_tests().unwrap()
    );
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &door).is_err(), "the recovery key before is gone");
}

/// A device of an older build kept the recovery key in the vault and so in its state: its next vault step writes it out
/// of both, and the recovery key's door still opens the vault (its public half is all the write needs).
#[test]
fn a_recovery_key_kept_before_goes_with_the_next_vault_step() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "OSKAROSKAR", None, &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    // The state as a device of an older build kept it.
    let mut saved = a.saved();
    saved.state.vault.as_mut().unwrap().contents.recovery_key = Some(recovery.clone());
    let mut old = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    old.vault_sync().unwrap();
    assert_no_recovery_key(&mut old, &recovery);
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &door).unwrap();
    assert_eq!(opened.key_for_tests(), old.vault_key_for_tests().unwrap());
}

/// A migration cut off before the hub took its vault keeps the recovery key's door by its public parts alone (K1); one
/// an older build saved (the recovery key in its contents) finishes with the recovery key in nothing written, and its
/// door bound in the roster (K3a).
#[test]
fn a_cut_off_migration_keeps_no_recovery_key_and_one_saved_before_finishes() {
    struct NoVaultWrite(Arc<dyn Transport>);
    impl Transport for NoVaultWrite {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match vault_write(method, path) {
                true => Err("cut off".into()),
                false => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let a = register(transport.clone(), "CUTCUTCUTC", None, &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    let mut cut = ready(Client::restore(Arc::new(NoVaultWrite(transport.clone())), &a.saved()).unwrap(), &zk);
    assert!(cut.migrate_to_vault(Some(&recovery)).is_err(), "cut off");
    assert!(cut.migrating_keychain_for_tests().is_some(), "the migration kept to try again");
    assert_no_recovery_key(&mut cut, &recovery);
    // The same migration as an older build saved it.
    let mut saved = serde_json::to_value(cut.saved()).unwrap();
    let migrating = &mut saved["state"]["vault_migrating"];
    migrating.as_object_mut().unwrap().remove("recovery_door").expect("the recovery door's parts");
    migrating["held"]["contents"]["recovery_key"] = serde_json::Value::String(recovery.clone());
    let saved: oy_client::Saved<Demo> = serde_json::from_value(saved).unwrap();
    let mut old = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    assert!(matches!(old.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    assert_no_recovery_key(&mut old, &recovery);
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &door).unwrap();
    assert_eq!(opened.key_for_tests(), old.vault_key_for_tests().unwrap());
}

/// The hub's state for `c` with a vault key of the hub's own sealed to `kind`/`id`'s mailbox (its public half is the
/// hub's): `ciphertext` the vault re-sealed under that key too (the genuine contents), else the genuine vault.
fn substituted(c: &mut Client, kind: u8, id: &[u8], ciphertext: bool) -> wire::VaultState {
    let held = c.saved().state.vault.clone().unwrap();
    let mut state = vault_at_hub(c);
    let evil = [9; 32];
    if ciphertext {
        state.vault = seal::seal_vault(&evil, &state.user_id, state.vault.serial, &held.contents, [3; 12]).unwrap();
    }
    let mailbox = state.mailboxes.iter_mut().find(|m| m.kind == kind && m.id.as_slice() == id).unwrap();
    let sealed = seal::seal_key(mailbox.public_key.as_slice(), &state.user_id, id, &evil, [1; 32], [2; 12]).unwrap();
    mailbox.sealed_key = sealed.into();
    state
}

/// A hub alone seals a vault key of its own to a signed-in device's mailbox (issue #20, K2), with the genuine vault or
/// one under its key: the device takes neither (the roster commits to the vault key and the vault), keeps the key it
/// holds, and its storage stays under it.
#[test]
fn a_vault_key_or_vault_the_hub_put_in_is_refused_on_the_mailbox() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "SWAPSWAPSW", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    let held = a.vault_key_for_tests().unwrap();
    let me = a.saved().state.device_key;
    for (ciphertext, refused) in [(false, "vault key"), (true, "vault")] {
        let state = substituted(&mut a, wire::MAILBOX_DEVICE, &me, ciphertext);
        let body = oyip::encode(&state);
        let lying = Arc::new(ForgedDoor { inner: transport.clone(), path: wire::VAULT.into(), body });
        let mut fooled = ready(Client::restore(lying, &a.saved()).unwrap(), &zk);
        let taken = fooled.vault_sync();
        assert!(matches!(taken, Err(Error::Protocol(p)) if p == refused), "{ciphertext}: {taken:?}");
        assert_eq!(fooled.vault_key_for_tests(), Some(held), "the key held stays");
    }
    // The genuine one goes on.
    a.vault_sync().unwrap();
}

/// The same on a new phone through a door (issue #20, K2): a vault key the hub sealed to the door's public half, with
/// the genuine vault or one under its key, opens nothing; the genuine door opens.
#[test]
fn a_vault_key_or_vault_the_hub_put_in_is_refused_on_a_door() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "DOORSWAPDS", None, &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    for (ciphertext, refused) in [(false, "vault key"), (true, "vault")] {
        let state = substituted(&mut a, door.kind, &door.id(), ciphertext);
        let forged = oyip::encode(&wire::DoorOpen { username: b"DOORSWAPDS".to_vec().into(), state });
        let lying = Arc::new(ForgedDoor { inner: transport.clone(), path: wire::door_path(&door.id()), body: forged });
        let restored = Client::open_door(lying.as_ref(), &scope(&zk), &door);
        assert!(matches!(restored, Err(Error::Protocol(p)) if p == refused), "{ciphertext}: {:?}", restored.err());
    }
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &door).unwrap();
    assert_eq!(opened.key_for_tests(), a.vault_key_for_tests().unwrap());
}

/// A migration taken up again after a newer vault was checked here (a new phone came in through the keychain door and
/// drew a new vault key): a hub replaying the door's answer of before (the migration's own vault, an older roster) is
/// refused, and the newest roster this device saw stays its mark.
#[test]
fn a_migration_taken_up_refuses_a_door_answer_older_than_seen() {
    struct NoDoor(Arc<dyn Transport>);
    impl Transport for NoDoor {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match path.contains("/door/") {
                true => Err("cut off".into()),
                false => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let a = register(transport.clone(), "REPLAYREPL", None, &zk);
    let mut cut = ready(Client::restore(Arc::new(NoDoor(transport.clone())), &a.saved()).unwrap(), &zk);
    assert!(cut.migrate_to_vault(None).is_err(), "cut off after the hub took the vault");
    let keychain = DoorSecret::keychain(&cut.migrating_keychain_for_tests().unwrap());
    // The door's answer of now (roster M), kept by the hub to replay.
    let headers = [(wire::HEADER_DOOR_TOKEN.to_owned(), oyip::b64(&*keychain.token()))];
    let before = transport.request("GET", &wire::door_path(&keychain.id()), &headers, &[]).unwrap();
    assert_eq!(before.status, 200);
    // A new phone through the keychain door: a newer roster N under a new vault key.
    let _phone = through(transport.clone(), &keychain, &zk);
    let replay =
        Arc::new(ForgedDoor { inner: transport.clone(), path: wire::door_path(&keychain.id()), body: before.body });
    let mut resumed = ready(Client::restore(replay, &cut.saved()).unwrap(), &zk);
    let taken = resumed.migrate_to_vault(None);
    assert!(taken.is_err(), "the door's answer of before: {taken:?}");
    let newest = vault_at_hub(&mut resumed).vault.serial;
    assert_eq!(resumed.saved().state.roster_serial, newest, "the mark stays at the newest roster seen");
}

/// A roster of the format before (2: no commitments, no door bindings) is read no more (issue #20): a device takes
/// nothing from it and keeps the vault it holds; a test network makes its vaults again (`oy vault reset`, see
/// `a_reset_vault_is_made_again_with_the_same_identity`).
#[test]
fn a_roster_of_the_format_before_is_read_no_more() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "OLDFORMATA", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    let held = a.saved().state.vault.clone().unwrap();
    let seed: [u8; 32] = held.contents.identity_seed.as_slice().try_into().unwrap();
    let identity = oy_client::vault::Identity::from_seed(&seed);
    let mut state = vault_at_hub(&mut a);
    let roster = seal::verify_roster(&identity.public(), &state.roster).unwrap();
    let mut bytes = oyip::encode(&seal::Roster { serial: roster.serial + 1, ..roster });
    bytes[0] = 2;
    let signature = identity.sign(&seal::roster_to_be_signed(&bytes));
    state.roster = wire::SignedRoster { roster: bytes.into(), signature: signature.into() };
    let older = Arc::new(ForgedDoor { inner: transport.clone(), path: wire::VAULT.into(), body: oyip::encode(&state) });
    let mut b = ready(Client::restore(older, &a.saved()).unwrap(), &zk);
    assert!(b.vault_sync().is_err(), "refused");
    assert_eq!(b.vault_key_for_tests(), Some(held.key), "the vault held stays");
}

/// The rosters chain (issue #20; what a transparency log takes, #9): a write whose roster names another roster before
/// it than the hub's is refused, signed by the identity or not.
#[test]
fn a_roster_naming_another_before_it_is_refused() {
    struct OtherPrevious {
        inner: Arc<dyn Transport>,
        seed: [u8; 32],
    }
    impl Transport for OtherPrevious {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            if !vault_write(method, path) {
                return self.inner.request(method, path, h, body);
            }
            let mut write: wire::VaultWrite = oyip::decode(body).unwrap();
            let identity = oy_client::vault::Identity::from_seed(&self.seed);
            let mut roster = seal::verify_roster(&identity.public(), &write.roster).unwrap();
            roster.previous = [9; 32];
            let bytes = oyip::encode(&roster);
            let signature = identity.sign(&seal::roster_to_be_signed(&bytes));
            write.roster = wire::SignedRoster { roster: bytes.into(), signature: signature.into() };
            self.inner.request(method, path, h, &oyip::encode(&write))
        }
        fn authenticated(&self) -> bool {
            self.inner.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "CHAINCHAIN", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    let held = a.saved().state.vault.clone().unwrap();
    let seed: [u8; 32] = held.contents.identity_seed.as_slice().try_into().unwrap();
    let serial = vault_at_hub(&mut a).vault.serial;
    let other = Arc::new(OtherPrevious { inner: transport.clone(), seed });
    let mut b = ready(Client::restore(other, &a.saved()).unwrap(), &zk);
    assert!(b.add_passkey_door(&[3; 32], b"cred", "Spare").is_err(), "refused");
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "nothing written");
    // As it should be, it is taken.
    a.add_passkey_door(&[3; 32], b"cred", "Spare").unwrap();
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial + 1);
}

/// A hub that hands a restoring phone a vault of its own for the phone's door (issue #20, K3a): consistent in itself,
/// under an identity and account the hub made (here another account's, whose secrets it holds), the door's mailbox
/// sealed to the door's public half, which the hub knows. The door's binding to the account's identity, made with
/// the door's secret, is what it cannot make: the restore fails. The genuine vault opens.
#[test]
fn a_restore_with_a_foreign_identitys_vault_fails() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut victim = register(transport.clone(), "VICTIMVICT", None, &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(victim.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &door).is_ok(), "the genuine vault opens");
    // The hub's own account and identity (an account it runs, all of whose secrets it has).
    let mut hubs = register(transport.clone(), "HUBSOWNACC", None, &zk);
    assert!(matches!(hubs.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let held = hubs.saved().state.vault.clone().unwrap();
    let mut state = vault_at_hub(&mut hubs);
    let seed: [u8; 32] = held.contents.identity_seed.as_slice().try_into().unwrap();
    let identity = oy_client::vault::Identity::from_seed(&seed);
    let public = door.mailbox().public();
    // Its vault notes the victim's door; its roster names it, committed to its vault and signed by its identity,
    // without (it cannot make one) the door's binding; the mailbox sealed to the door's public half.
    let mut contents = held.contents.clone();
    contents.doors.push(seal::DoorNote { kind: door.kind, id: door.id().to_vec(), created_ms: 1, confirmed: false });
    state.vault = seal::seal_vault(&held.key, &state.user_id, state.vault.serial, &contents, [3; 12]).unwrap();
    let mut roster = seal::verify_roster(&identity.public(), &state.roster).unwrap();
    roster.vault_hash = oyip::sha256(state.vault.data.as_slice());
    roster.doors.push(seal::RosterDoor {
        kind: door.kind,
        id: door.id(),
        mailbox: oyip::sha256(&public),
        binding: [0; 32],
    });
    let bytes = oyip::encode(&roster);
    let signature = identity.sign(&seal::roster_to_be_signed(&bytes));
    state.roster = wire::SignedRoster { roster: bytes.into(), signature: signature.into() };
    let sealed = seal::seal_key(&public, &state.user_id, &door.id(), &held.key, [1; 32], [2; 12]).unwrap();
    state.mailboxes.push(wire::Mailbox {
        kind: door.kind,
        id: door.id().to_vec().into(),
        public_key: public.clone().into(),
        sealed_key: sealed.into(),
        verifier: door.verifier().to_vec().into(),
    });
    let forged = oyip::encode(&wire::DoorOpen { username: b"VICTIMVICT".to_vec().into(), state });
    let lying = Arc::new(ForgedDoor { inner: transport.clone(), path: wire::door_path(&door.id()), body: forged });
    let restored = Client::open_door(lying.as_ref(), &scope(&zk), &door);
    assert!(matches!(restored, Err(Error::Protocol("door binding"))), "{:?}", restored.err());
}

/// A hub answering a door's fetch with a vault of its own making.
struct ForgedDoor {
    inner: Arc<dyn Transport>,
    path: String,
    body: Vec<u8>,
}

impl Transport for ForgedDoor {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == self.path {
            return Ok(Response { status: 200, body: self.body.clone() });
        }
        self.inner.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// A transport that drops a device's mailbox offer (as a device cut off right after it registered).
struct NoOffer(Arc<dyn Transport>);

impl Transport for NoOffer {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == wire::VAULT_MAILBOX {
            return Err("cut off".into());
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// The recovery key (and its words in any spelling) nowhere on the device nor in the vault (issue #20, K1).
fn assert_no_recovery_key(c: &mut Client, recovery: &str) {
    let compact: String = recovery.chars().filter(char::is_ascii_alphanumeric).collect();
    let saved = serde_json::to_string(&c.saved()).unwrap();
    assert!(!saved.contains(&compact) && !saved.contains(recovery), "not in the device's state");
    if let Some(held) = c.saved().state.vault.as_ref() {
        assert!(held.contents.recovery_key.is_none(), "not in the vault this device holds");
        let at_hub = vault_at_hub(c);
        let opened = seal::open_vault(&held.key, &at_hub.user_id, &at_hub.vault).unwrap();
        assert!(opened.recovery_key.is_none(), "not in the vault at the hub");
    }
}

fn vault_at_hub(c: &mut Client) -> wire::VaultState {
    let found = c.vault_state_for_tests().unwrap();
    found.expect("a vault at the hub")
}

#[test]
fn an_app_without_the_setting_sees_nothing_of_the_vault() {
    let (url, zk) = hub();
    let zk = zk.of("alpha").to_vec();
    let transport = ohttp(&url, "alpha");
    let mut a = register(transport.clone(), "ERINERIN", None, &zk);
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::NotOffered);
    assert!(!a.has_vault());
    let door = DoorSecret::keychain(&[1; 32]);
    assert!(matches!(Client::open_door(transport.as_ref(), &scope(&zk), &door), Err(Error::NoSuchAccount)));
    // Restoring on the account key goes on as before.
    let again = register(transport, "ERINERIN", Some(a.account_secret()), &zk);
    assert_eq!(again.user_id(), a.user_id());
    // Discovery goes direct (spec 4.1), as the apps ask it.
    assert!(Client::vault_offered(http(&url, "demo").as_ref()).unwrap());
    assert!(!Client::vault_offered(http(&url, "alpha").as_ref()).unwrap());
}

/// An account from before migrates (spec 2.6); a new phone comes back through the keychain door, then the
/// recovery key's, then a passkey's; each replaces the one before, takes a new vault key, keeps the contacts and
/// talks to them. The account key alone no longer registers.
#[test]
fn an_account_from_before_migrates_and_comes_back_through_each_door() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let transport = ohttp(&url, "solo");
    let mut a = register(transport.clone(), "ALICEALICE", None, &zk);
    let mut b = register(transport.clone(), "BOBBYBOBBY", None, &zk);
    a.send("BOBBYBOBBY", Demo::Text("before".into())).unwrap();
    text(&mut b, "before");
    let friends_before: Vec<_> = a.friends().into_iter().map(|f| f.user).collect();

    let recovery = oy_client::backup::new_recovery_key().to_string();
    let Migrated::Made { keychain } = a.migrate_to_vault(Some(&recovery)).unwrap() else { panic!("not made") };
    assert!(a.has_vault());
    // The keychain door's secret again at every start until the app saved it, then done.
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Made { keychain });
    a.keychain_door_saved().unwrap();
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Done, "once only");
    // The recovery key is kept nowhere (K1): not in this device's state, not in the vault at the hub.
    assert_no_recovery_key(&mut a, &recovery);
    // A recovery key never typed back: the keychain is all that counts, with a cloud account signed in.
    assert_eq!(a.backup_status(true), BackupStatus::KeychainOnly);
    assert_eq!(a.backup_status(false), BackupStatus::OnlyThisDevice);
    // Saved and opened again: the vault and the password with it; it still sends, through OHTTP by password.
    let mut a = ready(Client::restore(transport.clone(), &a.saved()).unwrap(), &zk);
    assert!(a.has_vault());
    a.send("BOBBYBOBBY", Demo::Text("migrated".into())).unwrap();
    text(&mut b, "migrated");

    // The account key alone: refused, the device stays.
    let alone =
        Client::register_username(transport.clone(), "ALICEALICE", Some(a.account_secret()), None, Push::none());
    assert!(matches!(alone, Err(Error::Refused(403))), "{:?}", alone.err());
    a.sync(0).unwrap();

    // A new phone through the keychain door: the old one is replaced, the vault key new.
    let first_key = a.vault_key_for_tests().unwrap();
    let mut c = through(transport.clone(), &DoorSecret::keychain(&keychain), &zk);
    assert_eq!(c.user_id(), a.user_id());
    assert!(matches!(a.sync(0), Err(Error::Replaced)));
    assert_ne!(c.vault_key_for_tests().unwrap(), first_key, "a new vault key with the new phone");
    let state = vault_at_hub(&mut c);
    assert!(seal::open_vault(&first_key, &state.user_id, &state.vault).is_err(), "the old key opens nothing new");
    assert!(c.vault_doors().iter().any(|d| d.kind == wire::DOOR_KEYCHAIN && d.confirmed), "it opened, so it holds");
    let friends: Vec<_> = c.friends().into_iter().map(|f| f.user).collect();
    assert_eq!(friends, friends_before, "the contacts from the storage, under the vault's key");
    c.send(b.user_id(), Demo::Text("from c".into())).unwrap();
    text(&mut b, "from c");

    // Through the recovery key: the person typed it, so it counts as confirmed from now on.
    let pool = oyip::seal::backup::parse_recovery_key(&recovery).unwrap();
    let mut d = through(transport.clone(), &DoorSecret::recovery_key(&pool), &zk);
    assert!(matches!(c.sync(0), Err(Error::Replaced)));
    assert_eq!(d.backup_status(false), BackupStatus::Safe);
    d.send(b.user_id(), Demo::Text("from d".into())).unwrap();
    minutes_later(&mut b, 1);
    text(&mut b, "from d");
    // A passkey's door added, then a phone through it.
    d.add_passkey_door(&[42; 32], &[], "").unwrap();
    let mut e = through(transport.clone(), &DoorSecret::passkey(&[42; 32]), &zk);
    assert!(matches!(d.sync(0), Err(Error::Replaced)));
    e.send(b.user_id(), Demo::Text("from e".into())).unwrap();
    minutes_later(&mut b, 2);
    text(&mut b, "from e");
    // A wrong secret opens nothing, and says nothing more than "no such account".
    let wrong = Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::passkey(&[43; 32]));
    assert!(matches!(wrong, Err(Error::NoSuchAccount)));
    // A new recovery key replaces the old one's door, under a new vault key.
    let key = e.vault_key_for_tests().unwrap();
    let new_recovery = oy_client::backup::new_recovery_key().to_string();
    e.set_recovery_key_door(&new_recovery).unwrap();
    assert_ne!(e.vault_key_for_tests().unwrap(), key);
    assert!(matches!(
        Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::recovery_key(&pool)),
        Err(Error::NoSuchAccount)
    ));
    let new_pool = oyip::seal::backup::parse_recovery_key(&new_recovery).unwrap();
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::recovery_key(&new_pool)).is_ok());
}

/// A sibling from before the vault gets the key once it offers its mailbox; a device a signed-in one lets in
/// (linking) gets it too; a device taken out gets a new vault key it never sees, and the roster drops it.
#[test]
fn siblings_join_the_vault_and_a_device_taken_out_never_sees_the_new_key() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "CAROLCAROL", None, &zk);
    // A second device of the account from before the vault (a hub that adds devices).
    let mut old = register(transport.clone(), "CAROLCAROL", Some(a.account_secret()), &zk);
    assert_eq!(old.user_id(), a.user_id());
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    // The sibling's own migration finds the vault made: it offers its mailbox and waits.
    assert_eq!(old.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    assert!(!old.has_vault());
    a.vault_sync().unwrap();
    old.vault_sync().unwrap();
    assert!(old.has_vault(), "let in by the device that made the vault");
    assert_eq!(old.vault_key_for_tests(), a.vault_key_for_tests());

    // Linking: a admits a new device, which registers with the token and gets the key from a.
    let admit = a.admit_device().unwrap();
    let store = Arc::new(Memory::<Demo>::default());
    let mut linked = Client::register_admitted(
        transport.clone(),
        store,
        [8; 32],
        "CAROLCAROL",
        a.account_secret(),
        admit,
        None,
        Push::none(),
        scope(&zk),
    )
    .unwrap();
    // The token is spent: the same token lets nobody else in.
    let again = Client::register_admitted(
        transport.clone(),
        Arc::new(Memory::<Demo>::default()),
        [7; 32],
        "CAROLCAROL",
        a.account_secret(),
        admit,
        None,
        Push::none(),
        scope(&zk),
    );
    assert!(matches!(again, Err(Error::Refused(403))), "{:?}", again.err());
    a.vault_sync().unwrap();
    linked.vault_sync().unwrap();
    assert!(linked.has_vault());
    let state = vault_at_hub(&mut a);
    assert_eq!(state.mailboxes.iter().filter(|m| m.kind == wire::MAILBOX_DEVICE).count(), 3);

    // The old sibling taken out: a new vault key, the roster and mailboxes without it, `410` for it.
    let number = old.device_number();
    let before = a.vault_key_for_tests().unwrap();
    a.remove_device(number).unwrap();
    assert_ne!(a.vault_key_for_tests().unwrap(), before);
    assert!(matches!(old.sync(0), Err(Error::Replaced)));
    let state = vault_at_hub(&mut a);
    assert_eq!(state.mailboxes.iter().filter(|m| m.kind == wire::MAILBOX_DEVICE).count(), 2);
    assert!(
        seal::open_vault(&before, &state.user_id, &state.vault).is_err(),
        "what the removed device held opens nothing"
    );
    // The linked device follows the new key from its mailbox.
    linked.vault_sync().unwrap();
    assert_eq!(linked.vault_key_for_tests(), a.vault_key_for_tests());
    // Plain removal (without a new vault key) is refused for an account with a vault.
    let plain = linked.signed_for_tests("DELETE", &oyip::net::api::device_path(a.device_number()), &[]).unwrap();
    assert_eq!(plain.status, 409);
}

/// A sibling that read the storage before it held the vault key (sealed under it by the device that made the vault)
/// left it unread and stopped writing; once the key comes it reads the storage again and writes as before.
#[test]
fn a_sibling_writes_the_storage_again_once_it_holds_the_vault_key() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "ERINERIN", None, &zk);
    let mut b = register(transport.clone(), "ERINERIN", Some(a.account_secret()), &zk);
    a.sync(0).unwrap();
    b.sync(0).unwrap();
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.set_app_icon(Some("red".into())).unwrap();
    a.set_left_handed(true).unwrap();
    a.sync(0).unwrap();
    // The sibling hears of the change and reads a storage it cannot open yet: it holds back its own writes.
    b.sync(0).unwrap();
    b.sync(0).unwrap();
    assert_eq!(b.storage_saved_at(), None, "nothing written over a storage it cannot read");
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault());
    b.set_app_icon(Some("blue".into())).unwrap();
    b.sync(0).unwrap();
    assert!(b.storage_saved_at().is_some(), "read with the vault key and written again");
    assert_eq!((b.app_icon(), b.left_handed()), (Some("blue".into()), Some(true)), "merged, nothing of a's lost");
    for _ in 0..5 {
        a.sync(0).unwrap();
        if a.app_icon() == Some("blue".into()) {
            assert_eq!(a.left_handed(), Some(true));
            return;
        }
    }
    panic!("the sibling's change never reached the device that made the vault");
}

/// A request as sent: path, headers, body.
type Sent = (String, Vec<(String, String)>, Vec<u8>);

/// A transport that keeps the last registration it sent, to send it again.
struct Recorder {
    inner: Arc<dyn Transport>,
    register: std::sync::Mutex<Option<Sent>>,
}

impl Transport for Recorder {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path == oyip::net::api::REGISTER {
            *self.register.lock().unwrap() = Some((path.to_owned(), headers.to_vec(), body.to_vec()));
        }
        self.inner.request(method, path, headers, body)
    }
}

/// A device let in past the account's last place (`409 device_limit`) keeps its admit token: the registration that
/// names the device to go gets in with it. The token is spent only then, with the device it let in.
#[test]
fn an_admit_token_outlives_the_device_limit() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "DORADORA", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let admitted = |a: &mut Client, store: Arc<Memory<Demo>>, admit: [u8; 32]| {
        let secret = a.account_secret();
        Client::register_admitted(
            transport.clone(),
            store,
            [8; 32],
            "DORADORA",
            secret,
            admit,
            None,
            Push::none(),
            scope(&zk),
        )
    };
    for _ in 1..oyip::net::limits::MAX_DEVICES {
        let admit = a.admit_device().unwrap();
        admitted(&mut a, Arc::new(Memory::default()), admit).unwrap();
    }
    let admit = a.admit_device().unwrap();
    let store = Arc::new(Memory::<Demo>::default());
    let Err(Error::DeviceLimit(devices)) = admitted(&mut a, store.clone(), admit) else {
        panic!("the account is full")
    };
    // The owner chooses one to go; the registration is sent again with the same token.
    let gone = devices.iter().map(|d| d.number).find(|&n| n != a.device_number()).unwrap();
    let recorder = Arc::new(Recorder { inner: transport.clone(), register: Default::default() });
    let mut new = Client::restore(recorder.clone(), &store.last().unwrap()).unwrap();
    new.replace_on_register(gone).unwrap();
    new.finish_registration().unwrap();
    assert!(!new.is_registering());
    assert!(new.device_number() > 0);
    // The same request again, naming another hub password: the token is spent, `403`; the device keeps its own.
    let (path, mut headers, body) = recorder.register.lock().unwrap().clone().unwrap();
    for (name, value) in headers.iter_mut() {
        if name == wire::HEADER_PASSWORD {
            *value = oyip::b64(&[0x77; 32]);
        }
    }
    assert_eq!(transport.request("POST", &path, &headers, &body).unwrap().status, 403);
    new.sync(0).unwrap();
    // Spent now: it lets nobody else in.
    let again = admitted(&mut a, Arc::new(Memory::default()), admit);
    assert!(matches!(again, Err(Error::Refused(403))), "{:?}", again.err());
}

/// The dry run (`vault_enforce` off, issue #20): a device migrates, but the old path stays the account's: the backup of
/// before is kept and written, the storage stays readable by a device from before the vault, the account key alone
/// still registers a device (let into the vault by the one that holds it), a device goes without a new vault key (the
/// holder rotates it and drops it from the roster), and links stay v1, approved also by a device that holds the vault.
#[test]
fn the_dry_run_keeps_the_old_path() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp(&url, "dry");
    let mut a = register(transport.clone(), "LENALENALE", None, &zk);
    // A sibling from before (an app of before: it never migrates).
    let mut old = register(transport.clone(), "LENALENALE", Some(a.account_secret()), &zk);
    a.sync(0).unwrap();
    old.sync(0).unwrap();
    let code = oy_client::backup::new_recovery_key();
    let backup =
        oy_client::backup::make(&oy_client::backup::new_k(), b"sealed", &code, oyip::seal::backup::PasskeyDoor::None)
            .unwrap();
    a.put_backup(&backup).unwrap();
    assert_eq!(Client::vault_mode(http(&url, "dry").as_ref()).unwrap(), Some(false), "offered, a dry run");
    assert!(matches!(a.migrate_to_vault(Some(&code.to_string())).unwrap(), Migrated::Made { .. }));
    // Asked for a keychain door before the first was saved: the same one, until the app has it.
    let door = a.keychain_door(&[]).unwrap();
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::keychain(&door)).is_ok());
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Made { keychain: door });
    a.keychain_door_saved().unwrap();
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Done);
    let (locator, door) = (oyip::seal::backup::locator(&code), oyip::seal::backup::Door::Code(&code));
    assert!(Client::fetch_backup(transport.as_ref(), &locator, &door).unwrap().is_some(), "kept");
    a.put_backup(&backup).unwrap();
    let deleted = a.signed_for_tests("DELETE", oyip::net::api::BACKUP, &[]).unwrap();
    assert_eq!(deleted.status, 409, "the hub deletes nothing of the old path in the dry run");
    // The storage stays under the account key: the sibling from before reads what the holder wrote.
    a.set_app_icon(Some("red".into())).unwrap();
    a.sync(0).unwrap();
    for _ in 0..5 {
        old.sync(0).unwrap();
        if old.app_icon() == Some("red".into()) {
            break;
        }
    }
    assert_eq!(old.app_icon(), Some("red".into()), "the sibling from before reads the storage");
    // The account key alone still brings a device in; the holder lets it into the vault.
    let mut b = register(transport.clone(), "LENALENALE", Some(a.account_secret()), &zk);
    assert_eq!(b.user_id(), a.user_id());
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault(), "let in by the holder in the dry run");
    // A device goes without a new vault key; the holder then rotates it and drops the device from the roster.
    let before = a.vault_key_for_tests().unwrap();
    let plain = b.signed_for_tests("DELETE", &oyip::net::api::device_path(old.device_number()), &[]).unwrap();
    assert_eq!(plain.status, 204);
    a.vault_sync().unwrap();
    assert_ne!(a.vault_key_for_tests().unwrap(), before, "rotated once a device went by the old path");
    let state = vault_at_hub(&mut a);
    assert_eq!(state.mailboxes.iter().filter(|m| m.kind == wire::MAILBOX_DEVICE).count(), 2);
    b.vault_sync().unwrap();
    assert_eq!(b.vault_key_for_tests(), a.vault_key_for_tests());
    // Nothing more to do once the roster is the account's.
    let serial = vault_at_hub(&mut a).vault.serial;
    a.vault_sync().unwrap();
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "no write without a change");
    // Links stay v1 (every app reads them), and a device that holds the vault approves one.
    let mut c = register(transport.clone(), "MIRAMIRAMI", None, &zk);
    assert!(matches!(c.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let request = oy_client::link::start(transport.as_ref()).unwrap();
    assert!(!request.pq, "v1 in the dry run");
    c.link_approve(&oy_client::link::offer(&request.text).unwrap()).unwrap();
    // A mailbox is offered only signed by the account key for the offering device: an old plain key, or one signed
    // for another device, the hub refuses (and a holder would not seal to it).
    let mut d = register(transport.clone(), "MIRAMIRAMI", Some(c.account_secret()), &zk);
    let public = seal::MailboxKey::from_seed(&[7; 64]).public();
    let plain = d.signed_for_tests("PUT", wire::VAULT_MAILBOX, &public).unwrap();
    assert_eq!(plain.status, 400, "unsigned");
    let user: [u8; 16] = hex_user(d.user_id());
    let account = oy_client::identity::account_pair(&d.account_secret()).unwrap();
    let message = seal::mailbox_to_be_signed(&user, &[9; 32], 0, &[0; 32], &public);
    let offered = seal::OfferedMailbox {
        public_key: public.clone().into(),
        serial: 0,
        admit: [0; 32],
        by_account_key: oy_client::identity::sign(&account, &message).to_vec().into(),
    };
    let other = d.signed_for_tests("PUT", wire::VAULT_MAILBOX, &oyip::encode(&offered)).unwrap();
    assert_eq!(other.status, 400, "signed for another device");
    // Day X is one way here: a later dry run changes nothing.
    d.set_vault_enforced(true).unwrap();
    d.set_vault_enforced(false).unwrap();
    assert!(d.vault_enforced());
}

/// The vault offered only (the dry run): a device linked just now, which no vault write has listed yet, is taken out at
/// the first try, one of an app of before (no vault for it) and one of this app, by number and by key; and by a device
/// whose vault is behind. The account's others stay, and nothing else about the vault needs a look first either.
#[test]
fn a_device_no_vault_write_listed_yet_is_taken_out_in_the_dry_run() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let (app, before) = (ohttp_as(&url, "dry", "ios/100"), ohttp_as(&url, "dry", "ios/99"));
    let mut a = register(app.clone(), "OUTATONCE", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let secret = a.account_secret();
    let mut b = register(app.clone(), "OUTATONCE", Some(secret), &zk);
    b.migrate_to_vault(None).unwrap();
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault());
    let mut old = register(before.clone(), "OUTATONCE", Some(secret), &zk);
    let numbers = |c: &mut Client| c.own_devices().unwrap().into_iter().map(|d| d.number).collect::<Vec<_>>();
    for (transport, by_key) in [(&before, false), (&app, false), (&before, true), (&app, true)] {
        let mut gone = register(transport.clone(), "OUTATONCE", Some(secret), &zk);
        let (number, key, held) = (gone.device_number(), gone.device_key(), a.vault_key_for_tests());
        match by_key {
            false => a.remove_device(number).unwrap(),
            true => assert!(a.remove_device_by_key(&key).unwrap()),
        }
        assert!(!numbers(&mut a).contains(&number), "gone at the hub, by key {by_key}");
        assert!(matches!(gone.sync(0), Err(Error::Replaced)), "and it hears so");
        assert_ne!(a.vault_key_for_tests(), held, "a new vault key");
        let roster: seal::Roster = oyip::decode(vault_at_hub(&mut a).roster.roster.as_slice()).unwrap();
        let mut listed: Vec<u8> = roster.devices.iter().map(|d| d.slot).collect();
        listed.sort();
        assert_eq!(listed, [a.device_number(), b.device_number(), old.device_number()], "the others stay");
    }
    // By one whose vault is behind: b missed all of it.
    let gone = register(app.clone(), "OUTATONCE", Some(secret), &zk);
    b.remove_device(gone.device_number()).unwrap();
    assert!(!numbers(&mut b).contains(&gone.device_number()));
    // Beside one not listed yet: a name, a door, its confirmation, a new key.
    let late = register(before.clone(), "OUTATONCE", Some(secret), &zk);
    a.set_device_name("phone a").unwrap();
    let recovery = a.new_recovery_key().unwrap();
    a.confirm_door(wire::DOOR_RECOVERY_KEY).unwrap();
    a.rekey_vault().unwrap();
    // The app of before takes one out itself, by the old path; the vault follows, and so does the next removal.
    let plain = old.signed_for_tests("DELETE", &oyip::net::api::device_path(late.device_number()), &[]).unwrap();
    assert_eq!(plain.status, 204);
    a.remove_device(old.device_number()).unwrap();
    assert_eq!(numbers(&mut a), [a.device_number(), b.device_number()]);
    b.vault_sync().unwrap();
    assert_eq!(b.vault_key_for_tests(), a.vault_key_for_tests());
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&recovery).unwrap());
    assert!(Client::open_door(app.as_ref(), &scope(&zk), &door).is_ok(), "the door still opens");
}

/// A line that breaks off: after so many requests every one fails, the first of them before it reached the hub or
/// (`true`) with only its answer lost.
#[derive(Clone)]
struct BreaksOff(Arc<dyn Transport>, Arc<std::sync::Mutex<Option<(usize, bool)>>>);

impl Transport for BreaksOff {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let now = {
            let mut left = self.1.lock().unwrap();
            let now = *left;
            *left = now.map(|(n, answer)| (n.saturating_sub(1), answer));
            now
        };
        match now {
            Some((0, _)) => Err("cut off".into()),
            Some((1, true)) => self.0.request(method, path, headers, body).and_then(|_| Err("answer lost".into())),
            _ => self.0.request(method, path, headers, body),
        }
    }
}

/// The devices of the account by number, at the hub and in the signed roster.
fn devices_twice(c: &mut Client) -> (Vec<u8>, Vec<u8>) {
    let mut hub: Vec<u8> = c.own_devices().unwrap().into_iter().map(|d| d.number).collect();
    let roster: seal::Roster = oyip::decode(vault_at_hub(c).roster.roster.as_slice()).unwrap();
    let mut signed: Vec<u8> = roster.devices.iter().map(|d| d.slot).collect();
    hub.sort();
    signed.sort();
    (hub, signed)
}

/// A device taken out while the line breaks off at any request, the app then ended or still open: it is gone, or the
/// app hears an error and has it still. Taken out once more, at once or after the vault's step, it is gone at the hub
/// and in the roster, and the others stay: one the vault has let in, and one linked just now.
#[test]
fn a_removal_broken_off_anywhere_is_done_by_the_next_one() {
    let (url, zk) = hub();
    for (app, in_vault) in [("dry", true), ("dry", false), ("demo", true)] {
        let zk = zk.of(app).to_vec();
        let transport = ohttp_as(&url, app, "ios/100");
        let mut whole = false;
        for step in 0..60 {
            let (after, answer_lost, ended, step_first) = (step / 2, step % 2 == 1, step % 4 < 2, step % 3 == 0);
            let what =
                format!("{app}, in the vault {in_vault}, after {after}, answer lost {answer_lost}, ended {ended}");
            let line = BreaksOff(transport.clone(), Default::default());
            let own: Arc<dyn Transport> = Arc::new(line.clone());
            let name = format!("OFF{}{}{step:03}", app.to_uppercase(), if in_vault { "IN" } else { "NEW" });
            let mut a = register(own.clone(), &name, None, &zk);
            let store = Arc::new(Memory::<Demo>::default());
            a.persist_to(store.clone(), [9; 32]).unwrap();
            let Migrated::Made { .. } = a.migrate_to_vault(None).unwrap() else { panic!("no vault") };
            let door = DoorSecret::recovery_key(
                &oyip::seal::backup::parse_recovery_key(&a.new_recovery_key().unwrap()).unwrap(),
            );
            let secret = a.account_secret();
            let join = |a: &mut Client, let_in: bool| {
                if app == "demo" {
                    let c = through(transport.clone(), &door, &zk);
                    a.vault_sync().unwrap();
                    return c;
                }
                let mut c = register(transport.clone(), &name, Some(secret), &zk);
                if let_in {
                    c.migrate_to_vault(None).unwrap();
                    a.vault_sync().unwrap();
                    c.vault_sync().unwrap();
                    assert!(c.has_vault());
                }
                c
            };
            let mut b = join(&mut a, true);
            let mut gone = join(&mut a, in_vault);
            let number = gone.device_number();
            *line.1.lock().unwrap() = Some((after, answer_lost));
            let went = a.remove_device(number);
            let cut = line.1.lock().unwrap().take().unwrap().0 == 0;
            if ended {
                drop(a);
                a = ready(Client::restore(own.clone(), &store.last().unwrap()).unwrap(), &zk);
                a.persist_to(store.clone(), [9; 32]).unwrap();
            }
            let there = devices_twice(&mut a).0.contains(&number);
            assert!(went.is_err() || !there, "{what}: said to be gone");
            assert!(matches!(a.remove_device(a.device_number()), Err(Error::Refused(400))), "never itself");
            if step_first {
                a.vault_sync().unwrap();
                b.vault_sync().unwrap();
            }
            match a.remove_device(number) {
                Ok(()) => assert!(there, "{what}"),
                Err(Error::Refused(404)) => assert!(!there, "{what}: none such, and it is there"),
                Err(error) => panic!("{what}: once more: {error}"),
            }
            let left = vec![a.device_number(), b.device_number()];
            assert_eq!(devices_twice(&mut a), (left.clone(), left), "{what}");
            assert!(matches!(gone.sync(0), Err(Error::Replaced)), "{what}: it hears so");
            // Open still, and the answer lost: it has the vault as it wrote it from here on.
            a.vault_sync().unwrap();
            b.vault_sync().unwrap();
            assert_eq!(b.vault_key_for_tests(), a.vault_key_for_tests(), "{what}");
            assert_ne!(gone.vault_key_for_tests(), a.vault_key_for_tests(), "{what}: the key is new to it");
            let serial = vault_at_hub(&mut a).vault.serial;
            a.vault_sync().unwrap();
            assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "{what}: nothing left to write");
            assert!(Client::open_door(transport.as_ref(), &scope(&zk), &door).is_ok(), "{what}: the door");
            if !cut {
                whole = true;
                break;
            }
        }
        assert!(whole, "{app}: cut off each time");
    }
}

/// The hub wrote the vault without the device and ended before it took the device out: the next removal does, also where
/// the vault's step of another device was first, which in the dry run puts the device back into the roster.
#[test]
fn a_removal_the_hub_left_half_done_is_done_by_the_next_one() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    for others_first in [false, true] {
        let name = format!("HALFDONE{others_first}").to_uppercase();
        let mut a = register(transport.clone(), &name, None, &zk);
        a.migrate_to_vault(None).unwrap();
        let join = |a: &mut Client| {
            let mut c = register(transport.clone(), &name, Some(a.account_secret()), &zk);
            c.migrate_to_vault(None).unwrap();
            a.vault_sync().unwrap();
            c.vault_sync().unwrap();
            assert!(c.has_vault());
            c
        };
        let (mut b, mut gone) = (join(&mut a), join(&mut a));
        let number = gone.device_number();
        // The write as `a` makes it, but the hub not told whom to take out after it.
        let state = vault_at_hub(&mut a);
        let user = hex_user(a.user_id());
        let before: seal::Roster = oyip::decode(state.roster.roster.as_slice()).unwrap();
        let contents = seal::open_vault(&a.vault_key_for_tests().unwrap(), &user, &state.vault).unwrap();
        let identity = oy_client::vault::Identity::from_seed(contents.identity_seed.as_slice().try_into().unwrap());
        let (key, serial) = ([77; 32], state.vault.serial + 1);
        let vault = seal::seal_vault(&key, &user, serial, &contents, [1; 12]).unwrap();
        let mut mailboxes: Vec<_> = state.mailboxes.to_vec();
        mailboxes.retain(|m| m.kind != wire::MAILBOX_DEVICE || m.id.as_slice() != gone.device_key());
        for m in &mut mailboxes {
            let sealed = seal::seal_key(m.public_key.as_slice(), &user, m.id.as_slice(), &key, [2; 32], [3; 12]);
            m.sealed_key = sealed.unwrap().into();
        }
        let mut roster = before.clone();
        roster.devices.retain(|d| d.slot != number);
        (roster.serial, roster.previous) = (serial, oyip::sha256(state.roster.roster.as_slice()));
        (roster.vault_commit, roster.vault_hash) = (seal::vault_commit(&key), oyip::sha256(vault.data.as_slice()));
        let roster = oyip::encode(&roster);
        let signature = identity.sign(&seal::roster_to_be_signed(&roster));
        let write = wire::VaultWrite {
            replaces: state.vault.serial,
            vault,
            roster: wire::SignedRoster { roster: roster.into(), signature: signature.into() },
            identity: None,
            mailboxes,
            remove: None,
        };
        assert_eq!(a.signed_for_tests("PUT", wire::VAULT, &oyip::encode(&write)).unwrap().status, 204);
        let left = vec![a.device_number(), b.device_number()];
        let (hub, signed) = devices_twice(&mut a);
        assert!(hub.contains(&number) && signed == left, "half done");
        if others_first {
            let own = b.user_id().to_owned();
            b.whois_for_tests(&own);
            b.sync(0).unwrap();
            b.vault_sync().unwrap();
            assert!(devices_twice(&mut b).1.contains(&number), "back in the roster");
            let _ = gone.vault_sync();
        }
        a.remove_device(number).unwrap();
        assert_eq!(devices_twice(&mut a), (left.clone(), left), "others first {others_first}");
        assert!(matches!(gone.sync(0), Err(Error::Replaced)));
        b.vault_sync().unwrap();
        assert_eq!(b.vault_key_for_tests(), a.vault_key_for_tests());
        assert_ne!(gone.vault_key_for_tests(), a.vault_key_for_tests());
    }
}

/// Three devices of `name`, all in the vault, and the line of the first one with `devices` its hub's lie (`Lying`).
fn three_in_a_vault(url: &str, zk: &[u8], app: &'static str, name: &str, devices: Rewrite) -> [Client; 3] {
    let transport = ohttp_as(url, app, "ios/100");
    let mut a = register(transport.clone(), name, None, zk);
    let user = hex_user(a.user_id());
    let store = Arc::new(Memory::<Demo>::default());
    a.persist_to(store.clone(), [9; 32]).unwrap();
    let mut others = [0, 1].map(|_| register(transport.clone(), name, Some(a.account_secret()), zk));
    a.migrate_to_vault(None).unwrap();
    for other in &mut others {
        other.migrate_to_vault(None).unwrap();
    }
    a.vault_sync().unwrap();
    for other in &mut others {
        other.vault_sync().unwrap();
        assert!(other.has_vault());
    }
    drop(a);
    let lying = Arc::new(Lying { inner: transport, user, devices, pending: vec![] });
    let mut a = ready(Client::restore(lying, &store.last().unwrap()).unwrap(), zk);
    a.persist_to(store, [9; 32]).unwrap();
    let [b, c] = others;
    [a, b, c]
}

/// A hub that names a number the roster gives nobody for a device: taken out by its key it goes, by the number the roster
/// has. By the hub's number nothing is written, and nobody is told that it is gone; nor where the hub does not name it at
/// all, and it is in the roster.
#[test]
fn a_hub_that_numbers_a_device_wrongly_keeps_it_for_nobody() {
    let (url, zk) = hub();
    for app in ["dry", "demo"] {
        let zk = zk.of(app).to_vec();
        for hidden in [false, true] {
            let wrong: Rewrite = Box::new(move |devices| {
                devices.retain(|d| !(hidden && d.id == 2));
                devices.iter_mut().filter(|d| d.id == 2).for_each(|d| d.id = 9);
            });
            let name = format!("WRONG{app}{hidden}").to_uppercase();
            let [mut a, mut b, mut c] = three_in_a_vault(&url, &zk, app, &name, wrong);
            let held = a.vault_key_for_tests();
            let went = a.remove_device(9);
            assert!(went.is_err(), "{app}: no device of that number, {went:?}");
            assert!(hidden || !matches!(went, Err(Error::Refused(404))), "{app}: the hub does name one: not \"gone\"");
            // Hidden, nobody has the number: a new key all the same, and the one the hub hides is out with it.
            assert_eq!(a.vault_key_for_tests() == held, !hidden, "{app}, hidden {hidden}: nothing written");
            assert_eq!(devices_twice(&mut a).1, if hidden { vec![1, 3] } else { vec![1, 2, 3] });
            assert!(a.remove_device_by_key(&b.device_key()).unwrap(), "{app}, hidden {hidden}: taken out");
            let (at_hub, signed) = devices_twice(&mut a);
            assert_eq!(signed, [1, 3], "{app}, hidden {hidden}: out of the roster");
            assert!(hidden || at_hub == [1, 3], "{app}: and gone at the hub");
            assert_ne!(a.vault_key_for_tests(), held);
            let _ = b.vault_sync();
            assert_eq!(b.vault_key_for_tests(), held, "{app}, hidden {hidden}: no new key for it");
            c.vault_sync().unwrap();
            assert_eq!(c.vault_key_for_tests(), a.vault_key_for_tests());
        }
    }
}

/// A vault write, with the key of the device it takes out in its query or without.
fn vault_write(method: &str, path: &str) -> bool {
    method == "PUT" && path.split('?').next() == Some(wire::VAULT)
}

/// What another device does meanwhile.
type Meanwhile = std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>;

/// Does something else just before this device's lookup of that number reaches the hub, and something just before its
/// next vault write.
struct Before {
    inner: Arc<dyn Transport>,
    lookups: std::sync::atomic::AtomicUsize,
    lookup: Meanwhile,
    write: Meanwhile,
}

impl Transport for Before {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use std::sync::atomic::Ordering::SeqCst;
        let due = match path {
            oyip::net::api::LOOKUP if self.lookups.fetch_sub(1, SeqCst) == 0 => self.lookup.lock().unwrap().take(),
            _ if vault_write(method, path) => self.write.lock().unwrap().take(),
            _ => None,
        };
        if let Some(what) = due {
            what();
        }
        self.inner.request(method, path, headers, body)
    }
}

/// What the account's devices do while one takes `b` out.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Meantime {
    Nothing,
    /// `b` goes by the old path (an app of before, its own sign-out, the hub's sweep) before the look or the write.
    GoneBeforeLook,
    GoneBeforeWrite,
    /// As the first, and its number is another device's by the look.
    Reused,
    /// Another device with the vault takes `b` out before the write.
    TakenBeforeWrite,
}

/// Every way through a removal: the device in the signed roster or not, at the hub or not, by its number or its key, and
/// what happens meanwhile. After it the device is out of both and noted, the others have the new vault key, a device
/// that came to its number stays; "none such" is said only of a number neither had.
#[test]
fn a_removal_whatever_happens_meanwhile() {
    use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let mut case = 0;
    for in_roster in [true, false] {
        for at_hub in [true, false] {
            for by_key in [true, false] {
                for meantime in [
                    Meantime::Nothing,
                    Meantime::GoneBeforeLook,
                    Meantime::GoneBeforeWrite,
                    Meantime::Reused,
                    Meantime::TakenBeforeWrite,
                ] {
                    // Nothing can go that is not there; and by its number a device is another's by then.
                    if !at_hub && meantime != Meantime::Nothing || !by_key && meantime == Meantime::Reused {
                        continue;
                    }
                    case += 1;
                    let what = format!("roster {in_roster}, hub {at_hub}, by key {by_key}, {meantime:?}");
                    let name = format!("PATHS{case:03}");
                    let (lookups, lookup, write) = Default::default();
                    let line = Arc::new(Before { inner: transport.clone(), lookups, lookup, write });
                    let mut a = register(line.clone(), &name, None, &zk);
                    let store = Arc::new(Memory::<Demo>::default());
                    a.persist_to(store.clone(), [9; 32]).unwrap();
                    a.migrate_to_vault(None).unwrap();
                    let secret = a.account_secret();
                    let mut c = register(transport.clone(), &name, Some(secret), &zk);
                    c.migrate_to_vault(None).unwrap();
                    a.vault_sync().unwrap();
                    c.vault_sync().unwrap();
                    let mut old = register(ohttp_as(&url, "dry", "ios/99"), &name, Some(secret), &zk);
                    a.vault_sync().unwrap();
                    let mut b = register(transport.clone(), &name, Some(secret), &zk);
                    if in_roster {
                        b.migrate_to_vault(None).unwrap();
                        a.vault_sync().unwrap();
                        b.vault_sync().unwrap();
                        assert!(b.has_vault());
                    }
                    assert_eq!(devices_twice(&mut a).1.contains(&b.device_number()), in_roster, "{what}");
                    let (number, key) = (b.device_number(), b.device_key());
                    let mut goes = move || {
                        let path = oyip::net::api::device_path(number);
                        assert_eq!(old.signed_for_tests("DELETE", &path, &[]).unwrap().status, 204);
                    };
                    let (ran, new) = (Arc::new(AtomicBool::new(false)), Arc::new(std::sync::Mutex::new(None)));
                    let (did, kept) = (ran.clone(), new.clone());
                    let (own, its_name, hub) = (transport.clone(), name.clone(), running());
                    let taker = Arc::new(std::sync::Mutex::new(c));
                    let other = taker.clone();
                    let step: Box<dyn FnOnce() + Send> = Box::new(move || {
                        match meantime {
                            Meantime::TakenBeforeWrite => other.lock().unwrap().remove_device(number).unwrap(),
                            _ => goes(),
                        }
                        if meantime == Meantime::Reused {
                            hub.numbers_rested();
                            let new = Client::register_username(own, &its_name, Some(secret), None, Push::none());
                            *kept.lock().unwrap() = Some(new.unwrap());
                        }
                        did.store(true, SeqCst);
                    });
                    let meanwhile = at_hub && meantime != Meantime::Nothing;
                    match meantime {
                        _ if !at_hub => step(),
                        Meantime::Nothing => {}
                        Meantime::GoneBeforeLook | Meantime::Reused => *line.lookup.lock().unwrap() = Some(step),
                        _ => *line.write.lock().unwrap() = Some(step),
                    }
                    line.lookups.store(0, SeqCst);
                    let held = a.vault_key_for_tests();
                    let went = match by_key {
                        true => a.remove_device_by_key(&key).map(|there| there.then_some(())),
                        false => match a.remove_device(number) {
                            Err(Error::Refused(404)) => Ok(None),
                            went => went.map(Some),
                        },
                    };
                    assert_eq!(ran.load(SeqCst), meanwhile || !at_hub, "{what}: the step ran");
                    // There as this device looked, or in the roster still, or named by its key: it took it out.
                    let seen = by_key
                        || in_roster
                        || at_hub && !matches!(meantime, Meantime::GoneBeforeLook | Meantime::Reused);
                    assert_eq!(went.unwrap(), seen.then_some(()), "{what}");
                    let roster: seal::Roster = oyip::decode(vault_at_hub(&mut a).roster.roster.as_slice()).unwrap();
                    assert!(roster.devices.iter().all(|d| d.device_key != key), "{what}: out of the roster");
                    assert!(matches!(b.sync(0), Err(Error::Replaced)), "{what}: out at the hub");
                    let retired = store.last().unwrap().state.siblings_retired.clone();
                    assert!(!seen || retired.contains(&key), "{what}: noted");
                    let new = new.lock().unwrap().take();
                    assert_eq!(new.is_some(), meantime == Meantime::Reused, "{what}");
                    if let Some(mut new) = new {
                        assert_eq!(new.device_number(), number, "{what}: the same number");
                        assert!(new.sync(0).is_ok(), "{what}: the new one stays");
                        assert!(!retired.contains(&new.device_key()), "{what}");
                    }
                    a.vault_sync().unwrap();
                    let mut c = taker.lock().unwrap();
                    c.vault_sync().unwrap();
                    assert_ne!(a.vault_key_for_tests(), held, "{what}: a new key");
                    assert_eq!(a.vault_key_for_tests(), c.vault_key_for_tests(), "{what}");
                    assert!(c.sync(0).is_ok() && !retired.contains(&c.device_key()), "{what}: the others stay");
                }
            }
        }
    }
    assert_eq!(case, 22);
}

/// A hub that says of each write that it knows no such device: an error, by number and by key, never "gone" (the
/// device is in the roster still and has the vault key), and not asked for ever.
#[test]
fn a_hub_that_denies_a_device_at_each_write_is_an_error() {
    struct Denies(Arc<dyn Transport>, std::sync::atomic::AtomicUsize, &'static str);
    impl Transport for Denies {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            if vault_write(method, path) || path == self.2 {
                self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                return Ok(Response { status: 404, body: vec![] });
            }
            self.0.request(method, path, h, body)
        }
    }
    let (url, zk) = hub();
    for app in ["dry", "demo"] {
        let zk = zk.of(app).to_vec();
        for (what, path) in [("write", ""), ("look", oyip::net::api::LOOKUP)] {
            let name = format!("DENY{app}{what}").to_uppercase();
            let transport = ohttp_as(&url, app, "ios/100");
            let mut a = register(transport.clone(), &name, None, &zk);
            let store = Arc::new(Memory::<Demo>::default());
            a.persist_to(store.clone(), [9; 32]).unwrap();
            let b = register(transport.clone(), &name, Some(a.account_secret()), &zk);
            a.migrate_to_vault(None).unwrap();
            drop(a);
            let line = Arc::new(Denies(transport, Default::default(), path));
            let mut a = ready(Client::restore(line.clone(), &store.last().unwrap()).unwrap(), &zk);
            let held = a.vault_key_for_tests();
            for by_key in [false, true] {
                let before = line.1.load(std::sync::atomic::Ordering::SeqCst);
                let went = match by_key {
                    true => a.remove_device_by_key(&b.device_key()).map(drop),
                    false => a.remove_device(b.device_number()),
                };
                assert!(went.is_err(), "{app}, {what}, by key {by_key}: said to be gone");
                assert!(!matches!(went, Err(Error::Refused(404))), "{app}, {what}, by key {by_key}: \"none such\"");
                let asked = line.1.load(std::sync::atomic::Ordering::SeqCst) - before;
                assert!((1..=4).contains(&asked), "{app}, {what}: {asked}");
                assert_eq!(devices_twice(&mut a).1, [1, 2], "{app}, {what}: there still");
                assert_eq!(a.vault_key_for_tests(), held);
            }
        }
    }
}

/// Enforced, a device goes at the hub without a vault write only by the sweep of those long unused: gone between the
/// look and the write (`404`, and not listed after it), it goes from the roster with the next one.
#[test]
fn a_device_swept_away_during_its_removal_goes_from_the_roster() {
    struct Sweeps(Arc<dyn Transport>, Arc<std::sync::atomic::AtomicBool>);
    impl Transport for Sweeps {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match vault_write(method, path) && !self.1.swap(true, std::sync::atomic::Ordering::SeqCst) {
                true => Ok(Response { status: 404, body: vec![] }),
                false => self.0.request(method, path, h, body),
            }
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    for by_key in [false, true] {
        let swept = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let name = format!("SWEPT{by_key}").to_uppercase();
        let [mut a, b, mut c] = three_in_a_vault(&url, &zk, "demo", &name, Box::new(|_| {}));
        let store = Arc::new(Memory::<Demo>::default());
        a.persist_to(store.clone(), [9; 32]).unwrap();
        let user = hex_user(a.user_id());
        let held = a.vault_key_for_tests();
        drop(a);
        let hidden = swept.clone();
        let lists: Rewrite =
            Box::new(move |devices| devices.retain(|d| d.id != 2 || !hidden.load(std::sync::atomic::Ordering::SeqCst)));
        let line = Lying { inner: ohttp_as(&url, "demo", "ios/100"), user, devices: lists, pending: vec![] };
        let line = Arc::new(Sweeps(Arc::new(line), swept.clone()));
        let mut a = ready(Client::restore(line, &store.last().unwrap()).unwrap(), &zk);
        a.persist_to(store.clone(), [9; 32]).unwrap();
        match by_key {
            true => assert!(a.remove_device_by_key(&b.device_key()).unwrap()),
            false => a.remove_device(2).unwrap(),
        }
        assert!(swept.load(std::sync::atomic::Ordering::SeqCst), "the write that found it gone");
        assert_eq!(devices_twice(&mut a).1, [1, 3], "by key {by_key}: out of the roster");
        assert_ne!(a.vault_key_for_tests(), held);
        assert_eq!(store.last().unwrap().state.siblings_retired, [b.device_key()]);
        c.vault_sync().unwrap();
        assert_eq!(c.vault_key_for_tests(), a.vault_key_for_tests());
    }
}

/// Without the vault here a device goes by the old path, by its key as well: whoever has its number meanwhile stays, one
/// that is gone is noted, and a hub that does not find the account says nothing about the device.
#[test]
fn a_removal_by_the_old_path_goes_by_key_too() {
    struct Lost(Arc<dyn Transport>);
    impl Transport for Lost {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match path == oyip::net::api::LOOKUP {
                true => Ok(Response { status: 404, body: vec![] }),
                false => self.0.request(method, path, h, body),
            }
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/99");
    /// When the device is gone and its number another's.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Reused {
        Never,
        BeforeLook,
        BeforeDelete,
    }
    for by_key in [false, true] {
        for reused in [Reused::Never, Reused::BeforeLook, Reused::BeforeDelete] {
            // By its number the new device is meant once the look finds it there.
            if !by_key && reused == Reused::BeforeLook {
                continue;
            }
            let what = format!("by key {by_key}, {reused:?}");
            let name = format!("OLDPATH{}{}", by_key as u8, reused as u8);
            let mut a = register(transport.clone(), &name, None, &zk);
            let store = Arc::new(Memory::<Demo>::default());
            a.persist_to(store.clone(), [9; 32]).unwrap();
            let secret = a.account_secret();
            let mut b = register(transport.clone(), &name, Some(secret), &zk);
            let mut old = register(transport.clone(), &name, Some(secret), &zk);
            minutes_later(&mut a, 25 * 60);
            a.sync(0).unwrap();
            let known = store.last().unwrap().state.siblings.clone();
            assert!(known.iter().any(|d| d.key == b.device_key()), "{what}: known here");
            let mut lost = Client::restore(Arc::new(Lost(transport.clone())), &store.last().unwrap()).unwrap();
            for went in [lost.remove_device(2), lost.remove_device_by_key(&b.device_key()).map(drop)] {
                assert!(!matches!(went, Ok(()) | Err(Error::Refused(404))), "{what}: {went:?}");
            }
            let line = Meddles::new(transport.clone(), hex_user(a.user_id()), Gone::default());
            let mut a = ready(Client::restore(line.clone(), &store.last().unwrap()).unwrap(), &zk);
            a.persist_to(store.clone(), [9; 32]).unwrap();
            assert!(matches!(a.remove_device(1), Err(Error::Refused(400))), "never itself");
            assert!(matches!(a.remove_device(9), Err(Error::Refused(404))));
            let new = Arc::new(std::sync::Mutex::new(None));
            let (made, own, its_name, hub) = (new.clone(), transport.clone(), name.clone(), running());
            let step: Step = Box::new(move || {
                let path = oyip::net::api::device_path(2);
                assert_eq!(old.signed_for_tests("DELETE", &path, &[]).unwrap().status, 204);
                hub.numbers_rested();
                let new = Client::register_username(own, &its_name, Some(secret), None, Push::none()).unwrap();
                assert_eq!(new.device_number(), 2);
                *made.lock().unwrap() = Some(new);
                true
            });
            // A removal is a lookup, then the `DELETE`.
            match reused {
                Reused::Never => {}
                Reused::BeforeLook => line.steps.lock().unwrap().push((0, step)),
                Reused::BeforeDelete => line.steps.lock().unwrap().push((1, step)),
            }
            let went = match by_key {
                true => a.remove_device_by_key(&b.device_key()),
                false => match a.remove_device(2) {
                    Err(Error::Refused(404)) => Ok(false),
                    went => went.map(|()| true),
                },
            };
            assert_eq!(went.unwrap(), reused == Reused::Never, "{what}");
            assert!(matches!(b.sync(0), Err(Error::Replaced)), "{what}");
            let saved = store.last().unwrap().state.clone();
            assert_eq!(saved.siblings_retired, [b.device_key()], "{what}: noted, and it alone");
            assert!(saved.siblings.iter().all(|d| d.key != b.device_key()), "{what}: known no more");
            let mut new = new.lock().unwrap();
            assert_eq!(new.is_some(), reused != Reused::Never, "{what}: its number was given again");
            assert!(new.as_mut().is_none_or(|new| new.sync(0).is_ok()), "{what}: the new one stays");
        }
    }
}

/// The hub as one removal's test has it: something happens before the request of that number, devices are gone at it
/// without a vault write (`gone`, where the hub of these tests takes none out so), an answer is lost.
struct Meddles {
    inner: Arc<dyn Transport>,
    user: [u8; 16],
    gone: Gone,
    /// What happens before which request, from here on.
    steps: std::sync::Mutex<Vec<(usize, Step)>>,
    /// And just before the next vault write.
    write: std::sync::Mutex<Vec<Step>>,
}

/// Key and number.
type Gone = Arc<std::sync::Mutex<Vec<([u8; 32], u8)>>>;
type Step = Box<dyn FnOnce() -> bool + Send>;

impl Meddles {
    fn new(inner: Arc<dyn Transport>, user: [u8; 16], gone: Gone) -> Arc<Meddles> {
        Arc::new(Meddles { inner, user, gone, steps: Default::default(), write: Default::default() })
    }
}

impl Transport for Meddles {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut due: Vec<Step> = {
            let mut steps = self.steps.lock().unwrap();
            steps.iter_mut().for_each(|(at, _)| *at = at.wrapping_sub(1));
            let (now, later) = steps.drain(..).partition(|(at, _)| *at == usize::MAX);
            *steps = later;
            let now: Vec<(usize, Step)> = now;
            now.into_iter().map(|(_, step)| step).collect()
        };
        if vault_write(method, path) {
            due.append(&mut self.write.lock().unwrap());
        }
        // `false`: this request's answer is lost.
        let answered = due.into_iter().map(|step| step()).fold(true, |all, one| all & one);
        let gone = self.gone.lock().unwrap().clone();
        if vault_write(method, path) && !gone.is_empty() {
            let write: wire::VaultWrite = oyip::decode(body).unwrap();
            if write.remove.is_some_and(|n| gone.iter().any(|(_, number)| *number == n)) {
                return Ok(Response { status: 404, body: vec![] });
            }
        }
        let mut response = self.inner.request(method, path, headers, body)?;
        if response.status == 200 && path == oyip::net::api::LOOKUP && !gone.is_empty() {
            let mut answer = oyip::net::api::LookupRemoved::read(&response.body).unwrap();
            if answer.identity.bot.named.found.user_id == self.user {
                answer.identity.bot.named.found.devices.retain(|d| !gone.contains(&(d.key, d.id)));
                response.body = oyip::encode(&answer);
            }
        }
        match answered {
            true => Ok(response),
            false => Err("answer lost".into()),
        }
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// By a number that was a device's of the roster and is another's now, both gone at the hub before the write: both are
/// out, and the one that held the vault key does not hold the new one.
#[test]
fn a_removal_by_a_number_two_devices_had_takes_out_both() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let mut a = register(transport.clone(), "TWOHADIT", None, &zk);
    let store = Arc::new(Memory::<Demo>::default());
    a.persist_to(store.clone(), [9; 32]).unwrap();
    a.migrate_to_vault(None).unwrap();
    let secret = a.account_secret();
    let mut b = register(transport.clone(), "TWOHADIT", Some(secret), &zk);
    b.migrate_to_vault(None).unwrap();
    let mut old = register(ohttp_as(&url, "dry", "ios/99"), "TWOHADIT", Some(secret), &zk);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    let held = a.vault_key_for_tests();
    assert_eq!(b.vault_key_for_tests(), held);
    let path = oyip::net::api::device_path(2);
    assert_eq!(old.signed_for_tests("DELETE", &path, &[]).unwrap().status, 204);
    running().numbers_rested();
    let d = register(transport.clone(), "TWOHADIT", Some(secret), &zk);
    assert_eq!(d.device_number(), 2);
    let line = Arc::new(Before {
        inner: transport.clone(),
        lookups: Default::default(),
        lookup: Default::default(),
        write: std::sync::Mutex::new(Some(Box::new(move || {
            assert_eq!(old.signed_for_tests("DELETE", &path, &[]).unwrap().status, 204);
        }))),
    });
    drop(a);
    let mut a = ready(Client::restore(line.clone(), &store.last().unwrap()).unwrap(), &zk);
    a.persist_to(store.clone(), [9; 32]).unwrap();
    a.remove_device(2).unwrap();
    assert!(line.write.lock().unwrap().is_none(), "gone just before the write");
    assert_eq!(devices_twice(&mut a), (vec![1, 3], vec![1, 3]));
    assert_ne!(a.vault_key_for_tests(), held, "a new key");
    let retired = store.last().unwrap().state.siblings_retired.clone();
    assert!(retired.contains(&b.device_key()) && retired.contains(&d.device_key()), "both noted");
}

/// The rule of a removal, over every kind of device to take out and whatever happens meanwhile: said to be gone (or to
/// be none), a new vault key was written since it began, one the device never held, and the roster has neither the
/// device nor another the hub no longer has. An error says nothing, and the next try, undisturbed, does it.
#[test]
fn a_removal_said_to_be_done_has_a_new_vault_key_without_the_device() {
    let given = std::env::var("REMOVE_SEEDS").ok().and_then(|s| {
        let (from, to) = s.split_once("..")?;
        Some(from.parse().ok()?..to.parse().ok()?)
    });
    let (url, zk) = hub();
    let mut said = std::collections::BTreeMap::new();
    let by_hand = given.is_some();
    for seed in given.unwrap_or(0..64u64) {
        *said.entry(one_removal(&url, &zk, seed)).or_insert(0) += 1;
    }
    println!("{said:?}");
    for outcome in ["removed", "none such", "error first"] {
        assert!(by_hand || said.contains_key(outcome), "{outcome} never: {said:?}");
    }
}

/// One account and one removal, the kind of device by the seed's lowest bits, the rest by chance.
fn one_removal(url: &str, zks: &Zk, seed: u64) -> &'static str {
    let bit = |n: u32| seed >> n & 1 == 1;
    let (enforced, in_roster, at_hub, knows, another_gone, by_key) = (bit(0), bit(1), bit(2), bit(3), bit(4), bit(5));
    // Enforced, one comes in only through a door: with the vault's key.
    let knows = knows || enforced;
    let mut state = (seed + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    let mut chance = move |of: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % of
    };
    let app = if enforced { "demo" } else { "dry" };
    let zk = zks.of(app).to_vec();
    let mut what = format!(
        "seed {seed}: {app}, in the roster {in_roster}, at the hub {at_hub}, knows the key {knows}, another gone \
         {another_gone}, by key {by_key}"
    );
    let name = format!("RULE{seed}");
    let direct = ohttp_as(url, app, "ios/100");
    let store = Arc::new(Memory::<Demo>::default());
    let mut a = register(direct.clone(), &name, None, &zk);
    a.persist_to(store.clone(), [9; 32]).unwrap();
    let Migrated::Made { .. } = a.migrate_to_vault(None).unwrap() else { panic!("no vault") };
    let words = a.new_recovery_key().unwrap();
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&words).unwrap());
    let (user, secret) = (hex_user(a.user_id()), a.account_secret());
    let gone = Gone::default();
    let line = Meddles::new(direct.clone(), user, gone.clone());
    let mut c = through(Meddles::new(direct.clone(), user, gone.clone()), &door, &zk);
    let old = (!enforced).then(|| register(ohttp_as(url, app, "ios/99"), &name, Some(secret), &zk));
    let old = Arc::new(std::sync::Mutex::new(old));
    let another = another_gone.then(|| through(direct.clone(), &door, &zk));
    // The device to take out; one that is in the roster and knows no key is from before the vault.
    let make = |knows: bool| match knows {
        true => through(direct.clone(), &door, &zk),
        false => register(ohttp_as(url, app, "ios/99"), &name, Some(secret), &zk),
    };
    let mut b = in_roster.then(|| make(knows));
    a.vault_sync().unwrap();
    c.vault_sync().unwrap();
    a.vault_sync().unwrap();
    if b.is_none() && knows {
        // In through the door with the key, and its app ended before it wrote itself in.
        struct NoWrite(Arc<dyn Transport>);
        impl Transport for NoWrite {
            fn request(&self, m: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
                match vault_write(m, path) {
                    true => Err("ended".into()),
                    false => self.0.request(m, path, h, body),
                }
            }
        }
        let kept = Arc::new(Memory::<Demo>::default());
        let opened = Client::open_door(direct.as_ref(), &scope(&zk), &door).unwrap();
        let line = Arc::new(NoWrite(direct.clone()));
        let _ = Client::register_through_door(line, kept.clone(), [9; 32], opened, &door, None, Push::none());
        b = Some(ready(Client::restore(direct.clone(), &kept.last().unwrap()).unwrap(), &zk));
    }
    let mut b = b.unwrap_or_else(|| make(false));
    let (key, number) = (b.device_key(), b.device_number());
    let goes = |key: [u8; 32], number: u8| {
        let (old, gone) = (old.clone(), gone.clone());
        move || {
            match old.lock().unwrap().as_mut() {
                Some(old) => {
                    let path = format!("{}?key={}", oyip::net::api::device_path(number), oyip::b64(&key));
                    drop(old.signed_for_tests("DELETE", &path, &[]).unwrap());
                }
                None => gone.lock().unwrap().push((key, number)),
            }
            true
        }
    };
    drop(a);
    let mut a = ready(Client::restore(line.clone(), &store.last().unwrap()).unwrap(), &zk);
    a.persist_to(store.clone(), [9; 32]).unwrap();
    // As the removal finds it.
    if let Some(another) = &another {
        goes(another.device_key(), another.device_number())();
    }
    if !at_hub {
        goes(key, number)();
    }
    let roster = |c: &mut Client| -> seal::Roster { oyip::decode(vault_at_hub(c).roster.roster.as_slice()).unwrap() };
    let has = |roster: &seal::Roster, key: [u8; 32]| roster.devices.iter().any(|d| d.device_key == key);
    let before = roster(&mut c);
    assert_eq!(has(&before, key), in_roster, "{what}");
    assert!(another.as_ref().is_none_or(|x| has(&before, x.device_key())), "{what}: the other in the roster");
    let holds = b.vault_key_for_tests().is_some_and(|key| seal::vault_commit(&key) == before.vault_commit);
    assert_eq!(holds, knows, "{what}: whether it holds the key");
    // And what happens meanwhile.
    let c = Arc::new(std::sync::Mutex::new(c));
    let new = Arc::new(std::sync::Mutex::new(Vec::<Client>::new()));
    let nobody = !in_roster && !at_hub;
    for _ in 0..chance(4) {
        // Before that request, or just before the vault is written, between the look and the write.
        let (mut at, mut kind) = ((chance(3) > 0).then(|| chance(9)), chance(6));
        // Often: a new device gets the number between the look and the write.
        if !enforced && chance(4) == 0 {
            (at, kind) = (None, 5);
        }
        what += &format!(", {kind} before {}", at.map_or("the write".into(), |at| at.to_string()));
        let sibling = c.clone();
        let step: Step = match kind {
            0 | 1 => Box::new(goes(key, number)),
            2 => Box::new(move || sibling.lock().unwrap().remove_device_by_key(&key).is_ok() | true),
            3 => Box::new(move || sibling.lock().unwrap().rekey_vault().is_ok() | true),
            4 => Box::new(|| false),
            // Its number another's, or nobody's before; that one stays, by its number too once it was looked for. Half of
            // the times it is in the vault at once, the write after the look a `409`.
            _ if !enforced && (by_key || at.is_none()) => {
                let (own, its_name, new, goes) = (direct.clone(), name.clone(), new.clone(), goes(key, number));
                let (written, hub) = (nobody || chance(2) == 0, running());
                Box::new(move || {
                    goes();
                    hub.numbers_rested();
                    // Lower numbers may be free too.
                    for _ in 0..4 {
                        let made = Client::register_username(own.clone(), &its_name, Some(secret), None, Push::none());
                        let made = made.unwrap();
                        let its = made.device_number();
                        new.lock().unwrap().push(made);
                        if its >= number {
                            break;
                        }
                    }
                    if written {
                        let _ = sibling.lock().unwrap().rekey_vault();
                    }
                    true
                })
            }
            _ => continue,
        };
        match at {
            Some(at) => line.steps.lock().unwrap().push((at, step)),
            None => line.write.lock().unwrap().push(step),
        }
    }
    // A copy for the account's devices that waits as the removal begins.
    a.queue_own_for_tests(vec![key, c.lock().unwrap().device_key()], Demo::Text("waits".into())).unwrap();
    let take = |a: &mut Client| match by_key {
        true => a.remove_device_by_key(&key),
        false => match a.remove_device(number) {
            Err(Error::Refused(404)) => Ok(false),
            went => went.map(|()| true),
        },
    };
    let went = take(&mut a);
    line.steps.lock().unwrap().clear();
    line.write.lock().unwrap().clear();
    let began = roster(&mut c.lock().unwrap());
    let (went, since, outcome) = match went {
        Ok(true) => (true, before, "removed"),
        Ok(false) => (false, before, "none such"),
        Err(error) => {
            what += &format!(", first {error:?}");
            // Its number is another's by now: said once more by that, the other one would be meant.
            let another = !new.lock().unwrap().is_empty();
            let take = |a: &mut Client| if another { a.remove_device_by_key(&key) } else { take(a) };
            (take(&mut a).unwrap_or_else(|error| panic!("{what}: once more: {error:?}")), began, "error first")
        }
    };
    let mut c = c.lock().unwrap();
    let now = roster(&mut c);
    assert_ne!(now.vault_commit, since.vault_commit, "{what}: a new key since it began");
    assert!(!has(&now, key), "{what}: out of the roster");
    assert!(another.as_ref().is_none_or(|x| !has(&now, x.device_key())), "{what}: the other gone one too");
    if let Some(its) = b.vault_key_for_tests() {
        assert_ne!(seal::vault_commit(&its), now.vault_commit, "{what}: it holds the key");
    }
    let _ = b.vault_sync();
    a.vault_sync().unwrap();
    c.vault_sync().unwrap();
    assert_eq!(a.vault_key_for_tests(), c.vault_key_for_tests(), "{what}");
    assert_ne!(a.vault_key_for_tests(), b.vault_key_for_tests(), "{what}: it got the key");
    assert!(has(&now, a.device_key()) && has(&now, c.device_key()) && c.sync(0).is_ok(), "{what}: the others stay");
    let retired = store.last().unwrap().state.siblings_retired.clone();
    assert!(retired.contains(&key) || !(went || by_key), "{what}: noted");
    assert!(!retired.contains(&c.device_key()), "{what}");
    for new in new.lock().unwrap().iter_mut() {
        assert!(new.sync(0).is_ok() && !retired.contains(&new.device_key()), "{what}: the new one stays");
    }
    let waits = &store.last().unwrap().state.outbox;
    let named = |key: [u8; 32]| waits.iter().any(|item| item.audience.contains(&key));
    assert!(!named(key) || !(went || by_key), "{what}: a copy waits for it");
    outcome
}

/// A removal by number where the siblings known here have other numbers than the roster: the device before at that
/// number is noted as gone with the one that has it now, and a device in use whose number a hub swapped stays known.
#[test]
fn a_removal_drops_siblings_by_key_never_by_number() {
    let (url, its_zk) = hub();
    let zk = its_zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let store = Arc::new(Memory::<Demo>::default());
    let known = |store: &Memory<Demo>| -> Vec<(u8, [u8; 32])> {
        let mut known: Vec<_> = store.last().unwrap().state.siblings.iter().map(|d| (d.slot, d.key)).collect();
        known.sort();
        known
    };
    // Its number another's: both go, both are noted.
    let mut a = register(transport.clone(), "BYKEYONE", None, &zk);
    a.persist_to(store.clone(), [9; 32]).unwrap();
    let secret = a.account_secret();
    let b = register(transport.clone(), "BYKEYONE", Some(secret), &zk);
    let mut old = register(ohttp_as(&url, "dry", "ios/99"), "BYKEYONE", Some(secret), &zk);
    a.migrate_to_vault(None).unwrap();
    minutes_later(&mut a, 25 * 60);
    a.sync(0).unwrap();
    assert_eq!(known(&store), [(2, b.device_key()), (3, old.device_key())], "known here");
    let path = oyip::net::api::device_path(2);
    assert_eq!(old.signed_for_tests("DELETE", &path, &[]).unwrap().status, 204);
    running().numbers_rested();
    let d = register(transport.clone(), "BYKEYONE", Some(secret), &zk);
    assert_eq!(d.device_number(), 2);
    a.remove_device(2).unwrap();
    let mut retired = store.last().unwrap().state.siblings_retired.clone();
    let mut both = vec![b.device_key(), d.device_key()];
    retired.sort();
    both.sort();
    assert_eq!(retired, both, "both noted");
    assert_eq!(known(&store), [(3, old.device_key())]);
    // The hub swapped two numbers (once, or once enforced for good): the one that stays is known still.
    for app in ["dry", "demo"] {
        let zk = its_zk.of(app).to_vec();
        let lies = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let still = lies.clone();
        let swapped: Rewrite = Box::new(move |devices| {
            if still.load(std::sync::atomic::Ordering::SeqCst) {
                devices.iter_mut().filter(|d| d.id > 1).for_each(|d| d.id = 5 - d.id);
            }
        });
        let [mut a, b, mut c] = three_in_a_vault(&url, &zk, app, &format!("SWAP{app}").to_uppercase(), swapped);
        let store = Arc::new(Memory::<Demo>::default());
        a.persist_to(store.clone(), [9; 32]).unwrap();
        minutes_later(&mut a, 25 * 60);
        a.sync(0).unwrap();
        assert_eq!(known(&store), [(2, c.device_key()), (3, b.device_key())], "{app}: swapped here");
        lies.store(app == "demo", std::sync::atomic::Ordering::SeqCst);
        a.remove_device(2).unwrap();
        assert_eq!(store.last().unwrap().state.siblings_retired, [b.device_key()], "{app}");
        assert_eq!(known(&store), [(2, c.device_key())], "{app}: in use still");
        assert!(c.sync(0).is_ok());
    }
}

/// Posts nothing to an inbox while it is on.
struct NoPost(Arc<dyn Transport>, std::sync::atomic::AtomicBool);

impl Transport for NoPost {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        match self.1.load(std::sync::atomic::Ordering::SeqCst) && method == "POST" && path.starts_with("/v1/inbox/") {
            true => Err("away".into()),
            false => self.0.request(method, path, headers, body),
        }
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// A device taken out that an older answer of the hub (or one that lies) lists again: noted as gone with the write that
/// took it out, it gets no copy of what goes to the account's devices. In the vault, linked just now, by number, by key.
#[test]
fn a_device_taken_out_and_listed_again_gets_nothing() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    for (in_vault, by_key) in [(true, false), (true, true), (false, false), (false, true)] {
        let what = format!("in the vault {in_vault}, by key {by_key}");
        let name = format!("AGAIN{in_vault}{by_key}").to_uppercase();
        let again: Arc<std::sync::Mutex<Option<oyip::net::api::Device>>> = Default::default();
        let (seen, take) = (again.clone(), Arc::new(std::sync::atomic::AtomicBool::new(false)));
        let taking = take.clone();
        let listed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let lists = listed.clone();
        let old_answer: Rewrite = Box::new(move |devices| {
            if taking.load(std::sync::atomic::Ordering::SeqCst) {
                *seen.lock().unwrap() = devices.iter().find(|d| d.id == 2).cloned();
            } else if let Some(gone) = *seen.lock().unwrap() {
                lists.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                devices.push(gone);
            }
        });
        let mut a = register(transport.clone(), &name, None, &zk);
        let store = Arc::new(Memory::<Demo>::default());
        a.persist_to(store.clone(), [9; 32]).unwrap();
        a.migrate_to_vault(None).unwrap();
        let mut b = register(transport.clone(), &name, Some(a.account_secret()), &zk);
        let post = Arc::new(NoPost(transport.clone(), Default::default()));
        if in_vault {
            b.migrate_to_vault(None).unwrap();
            a.vault_sync().unwrap();
        }
        let c = register(transport.clone(), &name, Some(a.account_secret()), &zk);
        let user = hex_user(a.user_id());
        drop(a);
        let line = Arc::new(Lying { inner: post.clone(), user, devices: old_answer, pending: vec![] });
        let mut a = ready(Client::restore(line, &store.last().unwrap()).unwrap(), &zk);
        a.persist_to(store.clone(), [9; 32]).unwrap();
        // Copies that wait as it goes: for it and the other one, and for it alone.
        a.queue_own_for_tests(vec![b.device_key(), c.device_key()], Demo::Text("both".into())).unwrap();
        a.queue_own_for_tests(vec![b.device_key()], Demo::Text("alone".into())).unwrap();
        take.store(true, std::sync::atomic::Ordering::SeqCst);
        match by_key {
            false => a.remove_device(b.device_number()).unwrap(),
            true => assert!(a.remove_device_by_key(&b.device_key()).unwrap()),
        }
        assert!(again.lock().unwrap().is_some(), "{what}: seen before it went");
        take.store(false, std::sync::atomic::Ordering::SeqCst);
        let saved = store.last().unwrap().state.clone();
        assert_eq!(saved.siblings_retired, [b.device_key()], "{what}: noted as gone");
        assert!(matches!(b.sync(0), Err(Error::Replaced)), "{what}");
        let own: Vec<_> = saved.outbox.iter().filter(|i| i.user == a.user_id()).map(|i| i.audience.clone()).collect();
        assert_eq!(own, [vec![c.device_key()]], "{what}: what waits is for the other one alone");
        // One that names it still (saved by a build of before): it comes to the other one, and to it not.
        a.queue_own_for_tests(vec![b.device_key(), c.device_key()], Demo::Text("late".into())).unwrap();
        // Listed again, and taken in as one of the account's: a copy for them is for the other one alone. (What is
        // posted waits: the hub answers it with the devices as they are.)
        post.1.store(true, std::sync::atomic::Ordering::SeqCst);
        minutes_later(&mut a, 25 * 60);
        a.sync(0).unwrap();
        assert!(listed.load(std::sync::atomic::Ordering::SeqCst) > 0, "{what}: listed again");
        let known: Vec<_> = store.last().unwrap().state.siblings.iter().map(|d| d.key).collect();
        assert!(known.contains(&b.device_key()) && known.contains(&c.device_key()), "{what}: known again");
        let to = a.own_audience_for_tests();
        assert_eq!(to, [c.device_key()], "{what}: no copy for it");
        let saved = store.last().unwrap().state.clone();
        let made = |text: &str| -> Vec<u8> {
            let with = saved.outbox.iter().filter(|i| i.plain.ends_with(text.as_bytes()));
            with.flat_map(|i| i.payloads.iter().map(|p| p.device)).collect()
        };
        assert_eq!(
            (made("both"), made("late")),
            (vec![c.device_number()], vec![c.device_number()]),
            "{what}: one each"
        );
        // Word of the storage too, which it wrote as it learned of the other one.
        assert!(made("").iter().all(|to| *to == c.device_number()), "{what}: encrypted for the other one alone");
        post.1.store(false, std::sync::atomic::Ordering::SeqCst);
        // The account's first profile key and the note that it is given out: two writes, each told once, then rest.
        let mut written = vec![];
        for _ in 0..8 {
            minutes_later(&mut a, 60);
            a.after_sync().unwrap();
            a.sync(0).unwrap();
            written.push(saved_field(&a, "storage_version").as_u64().unwrap());
        }
        assert_eq!(written, [2; 8], "{what}: the storage comes to rest");
        assert_eq!(store.last().unwrap().state.outbox.len(), 0, "{what}: {:?}", a.outbox_view());
        assert_eq!(a.dropped(), 0, "{what}: {:?}", a.drop_reasons());
    }
}

/// A transport whose first storage read is lost.
struct NoStorageOnce {
    inner: Arc<dyn Transport>,
    armed: std::sync::atomic::AtomicBool,
}

impl Transport for NoStorageOnce {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if method == "GET"
            && path.starts_with(oyip::net::api::STORAGE)
            && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err("cut off".into());
        }
        self.inner.request(method, path, headers, body)
    }
}

/// A storage read only reads the vault (issue #20): in the dry run the storage stays under the account key, so a
/// holder that has not read it yet asks for the vault from within the read. A device gone by the old path and one
/// waiting for the key are written by the next `vault_sync`, not there (that write reads the storage first again).
#[test]
fn a_storage_read_writes_no_vault() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp(&url, "dry");
    let mut a = register(transport.clone(), "RUTHRUTHRU", None, &zk);
    let old = register(transport.clone(), "RUTHRUTHRU", Some(a.account_secret()), &zk);
    a.sync(0).unwrap();
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    a.set_app_icon(Some("red".into())).unwrap();
    a.sync(0).unwrap();
    // A device of the account key, let in, that has not read the storage yet (its read at registration lost).
    let lost = Arc::new(NoStorageOnce { inner: transport.clone(), armed: true.into() });
    let mut b = register(lost, "RUTHRUTHRU", Some(a.account_secret()), &zk);
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault());
    // The listed sibling goes by the old path, and another device waits for the key.
    let gone = a.signed_for_tests("DELETE", &oyip::net::api::device_path(old.device_number()), &[]).unwrap();
    assert_eq!(gone.status, 204);
    let mut c = register(transport.clone(), "RUTHRUTHRU", Some(a.account_secret()), &zk);
    assert_eq!(c.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    let serial = vault_at_hub(&mut a).vault.serial;
    // The read: no loop, the storage taken in, the vault untouched.
    for _ in 0..5 {
        b.sync(0).unwrap();
        if b.app_icon() == Some("red".into()) {
            break;
        }
    }
    assert_eq!(b.app_icon(), Some("red".into()));
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "no vault write from within a storage read");
    // The next vault step does it: a new key without the one gone, the waiting device let in.
    b.vault_sync().unwrap();
    c.vault_sync().unwrap();
    assert!(c.has_vault());
    assert_eq!(c.vault_key_for_tests(), b.vault_key_for_tests());
}

fn hex_user(user: &str) -> [u8; 16] {
    let bytes: Vec<u8> = (0..user.len()).step_by(2).map(|i| u8::from_str_radix(&user[i..i + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

/// The vault is shown only from the app's first build per platform (`vault_min_build`): an older one is offered
/// nothing; a platform not listed sees it. No identity proofs in the dry run (its devices come and go outside the
/// roster), so no contact holds a device back.
#[test]
fn the_vault_is_shown_only_from_the_first_build() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    assert_eq!(Client::vault_mode(http_as(&url, "dry", "ios/99").as_ref()).unwrap(), None);
    assert_eq!(Client::vault_mode(http_as(&url, "dry", "ios/100").as_ref()).unwrap(), Some(false));
    assert_eq!(Client::vault_mode(http(&url, "demo").as_ref()).unwrap(), Some(true), "the old path off");
    let mut old = register(ohttp_as(&url, "dry", "ios/99"), "NINANINANI", None, &zk);
    assert_eq!(old.migrate_to_vault(None).unwrap(), Migrated::NotOffered);
    let mut new = register(ohttp_as(&url, "dry", "ios/100"), "OLGAOLGAOL", None, &zk);
    assert!(matches!(new.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let mut cli = register(ohttp(&url, "dry"), "PAULPAULPA", None, &zk);
    assert!(matches!(cli.migrate_to_vault(None).unwrap(), Migrated::Made { .. }), "a platform not listed sees it");
    let user = new.user_id().to_owned();
    old.refresh_contact_identity(&user).unwrap();
    assert!(!old.identity_pinned_for_tests(&user), "no identity proof for an older build");
    cli.refresh_contact_identity(&user).unwrap();
    assert!(!cli.identity_pinned_for_tests(&user), "no identity proof in the dry run");
    old.send(&user, Demo::Text("still".into())).unwrap();
    text(&mut new, "still");
}

/// A transport whose answer to the first vault write is lost (the hub took it), as when the app is killed then.
struct LostAnswer {
    inner: Arc<dyn Transport>,
    armed: std::sync::atomic::AtomicBool,
}

impl Transport for LostAnswer {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let response = self.inner.request(method, path, headers, body)?;
        if vault_write(method, path) && self.armed.swap(false, std::sync::atomic::Ordering::SeqCst) {
            return Err("cut off".into());
        }
        Ok(response)
    }
}

/// A migration cut off after the hub took the vault (spec 2.6, issue #20): the next start opens that vault with the
/// secrets saved before the write and finishes; the keychain door's secret is the one written into the vault.
#[test]
fn a_migration_cut_off_after_the_write_is_taken_up_at_the_next_start() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let transport = ohttp(&url, "solo");
    let lost = Arc::new(LostAnswer { inner: transport.clone(), armed: true.into() });
    let mut a = register(lost.clone(), "KARLKARLKA", None, &zk);
    assert!(matches!(a.migrate_to_vault(None), Err(Error::Network(_))));
    assert!(!a.has_vault());
    // What the app had saved when it was killed (saved before the write; nothing since): the hub holds the vault.
    let saved = a.saved();
    drop(a);
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    a.vault_sync().unwrap();
    assert!(!a.has_vault(), "vault_sync leaves the migration to migrate_to_vault");
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("not taken up") };
    assert!(a.has_vault());
    let opened = Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::keychain(&keychain)).unwrap();
    assert_eq!(opened.account_secret(), a.account_secret());
    assert_eq!(vault_at_hub(&mut a).vault.serial, 1, "the vault of the first write, not a new one");
    assert!(a.hub_password_for_tests().is_some());
    // Handed out again until saved; and a restart before that hands out the same secret.
    let mut b = ready(Client::restore(transport.clone(), &a.saved()).unwrap(), &zk);
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Made { keychain });
    b.keychain_door_saved().unwrap();
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Done);
}

/// The hub password signs a device in inside OHTTP; a direct request with it is refused as any other.
#[test]
fn the_hub_password_counts_only_inside_ohttp() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let mut a = register(ohttp(&url, "solo"), "DORADORA", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let password = a.hub_password_for_tests().unwrap();
    let direct = http(&url, "solo");
    let headers = [
        (oyip::net::request::HEADER_DEVICE.to_owned(), oyip::b64(&a.device_id())),
        (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&password)),
    ];
    let answer = direct.request("GET", wire::VAULT, &headers, &[]).unwrap();
    assert_eq!(answer.status, 426, "never outside OHTTP");
    let inside = ohttp(&url, "solo");
    let answer = inside.request("GET", wire::VAULT, &headers, &[]).unwrap();
    assert_eq!(answer.status, 200);
    let wrong = [headers[0].clone(), (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&[0; 32]))];
    assert_eq!(inside.request("GET", wire::VAULT, &wrong, &[]).unwrap().status, 401);
}

/// ML-DSA-87 of the core (pure Rust) and of aws-lc-rs agree both ways: the same FIPS 204, two implementations.
#[test]
fn the_identity_signature_is_fips_204_on_both_sides() {
    use aws_lc_rs::signature::{KeyPair, PqdsaKeyPair, UnparsedPublicKey, ML_DSA_87, ML_DSA_87_SIGNING};
    let ours = oy_client::vault::Identity::from_seed(&[3; 32]);
    let signature = ours.sign(b"yo roster v1 test");
    UnparsedPublicKey::new(&ML_DSA_87, ours.public()).verify(b"yo roster v1 test", &signature).unwrap();
    let theirs = PqdsaKeyPair::from_seed(&ML_DSA_87_SIGNING, &[3; 32]).unwrap();
    assert_eq!(theirs.public_key().as_ref(), ours.public().as_slice(), "the same key from the same seed");
    let mut signature = vec![0; seal::IDENTITY_SIGNATURE_LEN];
    theirs.sign(b"message", &mut signature).unwrap();
    assert!(seal::identity_verify(&ours.public(), b"message", &signature));
}

/// Contacts check the identity (spec 2.6): pinned on the first lookup after it is there; both migrated, the safety
/// number becomes version 3 (it names both identities), the same on both sides and another than before.
#[test]
fn contacts_pin_the_identity_and_the_safety_number_names_it() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let transport = ohttp(&url, "solo");
    let mut a = register(transport.clone(), "FRANKFRANK", None, &zk);
    let mut b = register(transport.clone(), "GRACEGRACE", None, &zk);
    a.send("GRACEGRACE", Demo::Text("hi".into())).unwrap();
    text(&mut b, "hi");
    b.send(a.user_id(), Demo::Text("hi back".into())).unwrap();
    text(&mut a, "hi back");
    let (ua, ub) = (a.user_id().to_owned(), b.user_id().to_owned());
    let before = a.safety_number(&ub).unwrap();
    assert_eq!(before, b.safety_number(&ua).unwrap());
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    assert!(matches!(b.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    // Each looks the other up before showing the number (as the apps do): pinned.
    a.refresh_contact_identity(&ub).unwrap();
    b.refresh_contact_identity(&ua).unwrap();
    assert!(a.identity_pinned_for_tests(&ub) && b.identity_pinned_for_tests(&ua));
    let after = a.safety_number(&ub).unwrap();
    assert_eq!(after, b.safety_number(&ua).unwrap(), "the same on both sides");
    assert_ne!(after, before, "version 3 names the identities");
    let code = b.safety_code(&ua).unwrap();
    assert!(a.safety_code_matches(&ub, &code).unwrap());
    // Messages go on both ways, to the devices the identities vouch for.
    a.send(&ub, Demo::Text("after".into())).unwrap();
    text(&mut b, "after");
}

/// A hub that answers no lookup (`key`: none), or names this account key for `user`.
struct Naming {
    inner: Arc<dyn Transport>,
    user: [u8; 16],
    key: Option<[u8; 32]>,
}

impl Transport for Naming {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path != oyip::net::api::LOOKUP {
            return self.inner.request(method, path, headers, body);
        }
        let key = self.key.ok_or("no lookup now")?;
        let mut response = self.inner.request(method, path, headers, body)?;
        if response.status == 200 {
            let mut answer = oyip::net::api::LookupRemoved::read(&response.body).unwrap();
            if answer.identity.bot.named.found.user_id == self.user {
                answer.identity.bot.named.found.account_key = key;
                response.body = oyip::encode(&answer);
            }
        }
        Ok(response)
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// Two friends who wrote each other, and a new device of the first one's account that read its storage and has no
/// message of the friend yet. `identities`: the friend has a vault too. The friend, their user id, the new device.
fn friend_and_new_device(url: &str, zk: &[u8], names: [&str; 2], identities: bool) -> (Client, String, Client) {
    let transport = ohttp(url, "demo");
    let mut a = register(transport.clone(), names[0], None, zk);
    let mut friend = register(transport.clone(), names[1], None, zk);
    a.send(names[1], Demo::Text("hi".into())).unwrap();
    text(&mut friend, "hi");
    friend.send(a.user_id(), Demo::Text("hi back".into())).unwrap();
    text(&mut a, "hi back");
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("not made") };
    a.keychain_door_saved().unwrap();
    if identities {
        assert!(matches!(friend.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    }
    a.write_storage().unwrap();
    let mut new = through(transport, &DoorSecret::keychain(&keychain), zk);
    new.sync(0).unwrap();
    let user = friend.user_id().to_owned();
    assert!(new.contact_info(&user).is_some_and(|c| c.accepted), "the friend from the storage");
    (friend, user, new)
}

/// The same device with another way to the hub.
fn by_way_of(client: &Client, transport: Arc<dyn Transport>, zk: &[u8]) -> Client {
    let mut again = Client::restore(transport, &client.saved()).unwrap();
    again.set_zk_params(zk).unwrap();
    again.set_vault_scope(scope(zk));
    again
}

fn key_changes(events: &[Event<Demo>]) -> usize {
    events.iter().filter(|e| matches!(e, Event::IdentityChanged { .. })).count()
}

/// A new device knows a friend from the storage before it has their key (spec 2.3): the safety code waits for it. Looked
/// up as it is opened, it is the friend's own; the next message goes with that very key and tells of no change.
#[test]
fn the_safety_code_waits_for_the_friends_key() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    for (identities, names) in [(false, ["CODEWAITSA", "CODEWAITSB"]), (true, ["CODEWAITSC", "CODEWAITSD"])] {
        let (mut friend, user, new) = friend_and_new_device(&url, &zk, names, identities);
        let me = new.user_id().to_owned();
        let shown = friend.safety_code(&me).unwrap();
        // The hub not to be reached: no code, nothing to compare, nothing marked.
        let away = Naming { inner: ohttp(&url, "demo"), user: hex_user(&user), key: None };
        let mut offline = by_way_of(&new, Arc::new(away), &zk);
        assert!(offline.refresh_contact_identity(&user).is_err());
        assert!(offline.safety_number(&user).is_err(), "no number before the key");
        assert!(offline.safety_code(&user).is_err(), "no code before the key");
        assert!(offline.safety_code_matches(&user, &shown).is_err(), "no match and no mismatch before the key");
        assert!(offline.set_verified(&user, true).is_err(), "nothing to mark before the key");
        assert!(offline.account_key_of(&user).is_none());
        assert!(!offline.contact_info(&user).unwrap().verified);
        // Opened with the hub there.
        let mut new = by_way_of(&offline, ohttp(&url, "demo"), &zk);
        new.refresh_contact_identity(&user).unwrap();
        friend.refresh_contact_identity(&me).unwrap();
        assert_eq!(new.safety_number(&user).unwrap(), friend.safety_number(&me).unwrap(), "the same on both sides");
        assert!(new.safety_code_matches(&user, &friend.safety_code(&me).unwrap()).unwrap());
        assert!(friend.safety_code_matches(&me, &new.safety_code(&user).unwrap()).unwrap());
        // Kept, and the key the next message goes with: marked now, it stays so.
        let mut new = by_way_of(&new, ohttp(&url, "demo"), &zk);
        let number = new.safety_number(&user).unwrap();
        new.set_verified(&user, true).unwrap();
        let sent = new.send(&user, Demo::Text("from the new one".into())).unwrap();
        assert_eq!(key_changes(&sent), 0, "no change to tell of");
        text(&mut friend, "from the new one");
        friend.send(&me, Demo::Text("to the new one".into())).unwrap();
        let came =
            |e: &Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "to the new one");
        assert_eq!(key_changes(&until(&mut new, came)), 0, "no change to tell of");
        let contact = new.contact_info(&user).unwrap();
        assert!(contact.verified && !contact.unconfirmed);
        assert_eq!(new.safety_number(&user).unwrap(), number);
    }
}

/// A friend's key that is another one after the code was opened is told, and held if they were marked verified.
#[test]
fn a_key_that_changes_after_the_code_was_opened_is_told() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    for (verified, names) in [(false, ["CODETELLSA", "CODETELLSB"]), (true, ["CODETELLSC", "CODETELLSD"])] {
        let (_friend, user, new) = friend_and_new_device(&url, &zk, names, false);
        let before = Naming { inner: ohttp(&url, "demo"), user: hex_user(&user), key: Some([7; 32]) };
        let mut new = by_way_of(&new, Arc::new(before), &zk);
        new.refresh_contact_identity(&user).unwrap();
        assert_eq!(new.account_key_of(&user), Some("07".repeat(32)));
        if verified {
            new.set_verified(&user, true).unwrap();
        }
        let mut new = by_way_of(&new, ohttp(&url, "demo"), &zk);
        // Told with the send itself, or with the next sync where that one is held.
        let mut events = new.send(&user, Demo::Text("hello".into())).unwrap_or_default();
        events.extend(new.sync(0).unwrap());
        assert_eq!(key_changes(&events), 1, "told once: {events:?}");
        let contact = new.contact_info(&user).unwrap();
        assert_eq!((contact.verified, contact.unconfirmed), (false, verified), "held only if it was marked");
    }
}

/// Verified is only ever said of a key that is here. The first key is no change: nothing is told and nothing held. The
/// code is there to compare.
#[test]
fn a_mark_counts_only_with_the_friends_key() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    for (opened, names) in [(true, ["MARKBEFORA", "MARKBEFORB"]), (false, ["MARKBEFORC", "MARKBEFORD"])] {
        let (mut friend, user, new) = friend_and_new_device(&url, &zk, names, true);
        let mut saved = new.saved();
        let contact = saved.state.contacts.get_mut(&user).unwrap();
        assert_eq!(contact.account_key, [0; 32], "as the storage has a friend");
        contact.verified = true;
        let mut new = Client::restore(ohttp(&url, "demo"), &saved).unwrap();
        new.set_zk_params(&zk).unwrap();
        new.set_vault_scope(scope(&zk));
        assert!(!new.contact_info(&user).unwrap().verified, "not before the key");
        assert!(!new.contacts().iter().any(|c| c.verified));
        assert_eq!(new.security_status().verified, 0);
        if opened {
            new.refresh_contact_identity(&user).unwrap();
        }
        let sent = new.send(&user, Demo::Text("goes".into())).unwrap();
        assert_eq!(key_changes(&sent), 0);
        text(&mut friend, "goes");
        assert_eq!(key_changes(&new.sync(0).unwrap()), 0);
        let contact = new.contact_info(&user).unwrap();
        assert!(!contact.verified && !contact.unconfirmed, "to be compared, and nothing held");
        new.set_verified(&user, true).unwrap();
        assert!(new.contact_info(&user).unwrap().verified);
    }
}

/// Linking v2 (spec 2.5): the code holds the hash of the new device's ML-KEM-1024 key, the bundle the vault key and an
/// admit token; the new device registers with it, takes its place in the vault by itself, and the old device follows
/// the new vault key. A link v1 is refused for an account with a vault. Device names live in the vault.
#[test]
fn a_device_linked_by_ml_kem_takes_its_place_in_the_vault() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "HEIDIHEIDI", None, &zk);
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("not made") };
    // Another device comes in through a door meanwhile: a new vault key a does not hold yet (found on dev).
    let _c = through(transport.clone(), &DoorSecret::keychain(&keychain), &zk);
    let request = oy_client::link::start(transport.as_ref()).unwrap();
    assert!(request.text.starts_with(oy_client::link::PREFIX_PQ));
    assert!(request.text.len() < 80, "the code stays small: {}", request.text);
    let offer = oy_client::link::offer(&request.text).unwrap();
    a.link_approve(&offer).unwrap();
    let linked = oy_client::link::wait(transport.as_ref(), &request, 5).unwrap().expect("the bundle");
    assert!(linked.vault_key.is_some() && linked.admit.is_some());
    let store = Arc::new(Memory::<Demo>::default());
    let mut b = ready(
        Client::register_linked(transport.clone(), store, [6; 32], &linked, None, Push::none(), Some(scope(&zk)))
            .unwrap(),
        &zk,
    );
    assert_eq!(b.user_id(), a.user_id());
    assert!(b.has_vault());
    a.vault_sync().unwrap();
    assert_eq!(a.vault_key_for_tests(), b.vault_key_for_tests(), "the old device follows the new key");
    assert_eq!(a.profile_key_for_tests(), b.profile_key_for_tests(), "the profile key from the vault");
    // Names: set on one device, read on the other (the hub sees only the sealed vault).
    a.set_device_name("Kitchen iPad").unwrap();
    b.vault_sync().unwrap();
    b.sync(0).unwrap();
    assert_eq!(b.device_name(a.device_number()).as_deref(), Some("Kitchen iPad"));
    // A link v1 cannot carry an admit token: refused for an account with a vault.
    let offer = oy_client::link::Offer { id: offer.id, key: [1; 32], pq: false };
    assert!(a.link_approve(&offer).is_err());
}

/// A link bundle whose vault key the roster does not commit to (issue #20, K2) is not taken: the new device offers
/// its mailbox and gets the key of now from the device that let it in.
#[test]
fn a_linked_vault_key_the_roster_does_not_commit_to_is_not_taken() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "LINKCOMMIT", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    a.maintenance().unwrap();
    let request = oy_client::link::start(transport.as_ref()).unwrap();
    let offer = oy_client::link::offer(&request.text).unwrap();
    a.link_approve(&offer).unwrap();
    let mut linked = oy_client::link::wait(transport.as_ref(), &request, 5).unwrap().expect("the bundle");
    linked.vault_key = Some([7; 32]);
    let store = Arc::new(Memory::<Demo>::default());
    let mut b = ready(
        Client::register_linked(transport.clone(), store, [6; 32], &linked, None, Push::none(), Some(scope(&zk)))
            .unwrap(),
        &zk,
    );
    assert!(!b.has_vault(), "the key not taken");
    b.maintenance().unwrap();
    assert_eq!(b.profile_key_for_tests().0, None, "no profile key of its own while it cannot read the account's");
    a.vault_sync().unwrap();
    b.vault_sync().unwrap();
    assert!(b.has_vault());
    assert_eq!(a.vault_key_for_tests(), b.vault_key_for_tests());
    assert_eq!(a.profile_key_for_tests(), b.profile_key_for_tests());
}

/// After the migration the backup v3 record goes at the hub; one written later is not.
#[test]
fn the_backup_of_before_goes_with_the_migration() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let transport = ohttp(&url, "solo");
    let mut a = register(transport.clone(), "IVANIVANIV", None, &zk);
    let code = oy_client::backup::new_recovery_key();
    let k = oy_client::backup::new_k();
    let backup = oy_client::backup::make(&k, b"sealed", &code, oyip::seal::backup::PasskeyDoor::None).unwrap();
    a.put_backup(&backup).unwrap();
    let locator = oyip::seal::backup::locator(&code);
    let door = oyip::seal::backup::Door::Code(&code);
    assert!(Client::fetch_backup(transport.as_ref(), &locator, &door).unwrap().is_some());
    assert!(matches!(a.migrate_to_vault(Some(&code.to_string())).unwrap(), Migrated::Made { .. }));
    // Kept until the keychain door is saved: until then the backup of before is the account's way back too.
    assert!(Client::fetch_backup(transport.as_ref(), &locator, &door).unwrap().is_some(), "not yet");
    a.keychain_door_saved().unwrap();
    assert!(Client::fetch_backup(transport.as_ref(), &locator, &door).unwrap().is_none(), "gone");
    a.put_backup(&backup).unwrap();
    assert!(Client::fetch_backup(transport.as_ref(), &locator, &door).unwrap().is_none(), "never again");
    // Nor by an app that would write one anyway: the hub refuses it once the old path is off.
    let put = a.signed_for_tests("PUT", oyip::net::api::BACKUP, &oyip::encode(&backup)).unwrap();
    assert_eq!(put.status, 409);
    // The recovery key's door opens the vault instead.
    let pool = oyip::seal::backup::parse_recovery_key(&code.to_string()).unwrap();
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::recovery_key(&pool)).is_ok());
}

/// Without the vault a link stays v1 (the hub ignores the ML-KEM key the new device sends along) and works as before.
#[test]
fn without_the_vault_a_link_stays_v1() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "JUDYJUDYJU", None, &zk);
    let request = oy_client::link::start(transport.as_ref()).unwrap();
    assert!(request.text.starts_with(oy_client::link::PREFIX) && !request.pq);
    a.link_approve(&oy_client::link::offer(&request.text).unwrap()).unwrap();
    let linked = oy_client::link::wait(transport.as_ref(), &request, 5).unwrap().expect("the bundle");
    assert!(linked.vault_key.is_none());
    let b = register(transport, &linked.username, Some(linked.account_secret), &zk);
    assert_eq!(b.user_id(), a.user_id());
}

/// Several passkeys, each its own door, one removed: adding keeps the vault key, removing draws a new one.
#[test]
fn several_passkeys_each_its_own_door_one_removed() {
    let (url, zk) = hub();
    let zk = zk.of("solo").to_vec();
    let transport = ohttp(&url, "solo");
    let mut a = register(transport.clone(), "KATEKATEKA", None, &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    let pool = oyip::seal::backup::parse_recovery_key(&recovery).unwrap();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));

    // A non-32-byte PRF is refused; removing an unknown or non-passkey door id is refused.
    assert!(matches!(a.add_passkey_door(&[1; 31], b"bad", "Short"), Err(Error::Protocol("passkey"))));
    assert!(matches!(a.add_passkey_door(&[], b"bad", "Empty"), Err(Error::Protocol("passkey"))));
    assert!(matches!(a.remove_passkey_door(&[99; 16]), Err(Error::Protocol("door"))));
    assert!(matches!(a.remove_passkey_door(&DoorSecret::recovery_key(&pool).id()), Err(Error::Protocol("door"))));

    // Two passkeys added: vault key unchanged, each opens the vault.
    let key_before = a.vault_key_for_tests().unwrap();
    let (prf1, prf2) = ([11; 32], [22; 32]);
    let id1 = a.add_passkey_door(&prf1, b"cred-1", "YubiKey 1").unwrap();
    let id2 = a.add_passkey_door(&prf2, b"cred-2", "YubiKey 2").unwrap();
    assert_ne!(id1, id2);
    assert_eq!(a.vault_key_for_tests().unwrap(), key_before, "adding passkeys keeps the vault key");
    assert_eq!(a.vault_doors().iter().filter(|d| d.kind == wire::DOOR_PASSKEY).count(), 2);
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::passkey(&prf1)).is_ok());
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::passkey(&prf2)).is_ok());

    // The same passkey again does not add a third door; it updates its note and keeps when it was made.
    let made1 = a.vault_doors().iter().find(|d| d.id == id1).unwrap().created_ms;
    let id1_again = a.add_passkey_door(&prf1, b"cred-1", "YubiKey Primary").unwrap();
    assert_eq!(id1_again, id1);
    assert_eq!(a.vault_doors().iter().filter(|d| d.kind == wire::DOOR_PASSKEY).count(), 2);
    let note1 = a.passkey_notes().remove(&oy_client::state::hex(&id1)).expect("first passkey note");
    assert_eq!(note1.name, "YubiKey Primary");
    assert_eq!(note1.credential, b"cred-1");
    assert_eq!(a.vault_doors().iter().find(|d| d.id == id1).unwrap().created_ms, made1);

    // Rename shows in the notes and keeps the vault key and credential.
    a.rename_passkey_door(&id2, "Spare Key").unwrap();
    assert_eq!(a.vault_key_for_tests().unwrap(), key_before, "renaming keeps the vault key");
    let note2 = a.passkey_notes().remove(&oy_client::state::hex(&id2)).expect("second passkey note");
    assert_eq!(note2.name, "Spare Key");
    assert_eq!(note2.credential, b"cred-2");

    // Removing one draws a new vault key; the removed one gives NoSuchAccount, the old key opens nothing new,
    // the other passkey and the recovery key door still open it, and backup_status stays Safe.
    a.remove_passkey_door(&id1).unwrap();
    assert_ne!(a.vault_key_for_tests().unwrap(), key_before, "removing draws a new vault key");
    assert_eq!(a.vault_doors().iter().filter(|d| d.kind == wire::DOOR_PASSKEY).count(), 1);
    assert!(!a.passkey_notes().contains_key(&oy_client::state::hex(&id1)), "removed note is gone");
    assert!(matches!(
        Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::passkey(&prf1)),
        Err(Error::NoSuchAccount)
    ));
    let state = vault_at_hub(&mut a);
    assert!(
        seal::open_vault(&key_before, &state.user_id, &state.vault).is_err(),
        "the old key opens the current vault"
    );
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::passkey(&prf2)).is_ok());
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::recovery_key(&pool)).is_ok());
    assert_eq!(a.backup_status(false), BackupStatus::Safe);
    // A later write (a rename) keeps the new key: what the removed passkey could open stays the old vault.
    a.rename_passkey_door(&id2, "Spare").unwrap();
    let state = vault_at_hub(&mut a);
    assert!(seal::open_vault(&key_before, &state.user_id, &state.vault).is_err(), "nor any vault after it");

    // Up to MAX_PASSKEYS passkeys, room left for the recovery key and keychain doors; one more is refused.
    for n in 1..oy_client::vault::MAX_PASSKEYS {
        a.add_passkey_door(&[n as u8 + 100; 32], &[], "").unwrap();
    }
    assert_eq!(a.vault_doors().iter().filter(|d| d.kind == wire::DOOR_PASSKEY).count(), oy_client::vault::MAX_PASSKEYS);
    assert!(matches!(a.add_passkey_door(&[250; 32], &[], ""), Err(Error::Protocol("passkeys"))));
    // The same passkey again at the cap only updates its note.
    a.add_passkey_door(&prf2, b"cred-2", "Spare again").unwrap();
}

/// A test network's vaults reset (`oy vault reset`, only for an app with `vault_reset`): on a test network's build
/// (`allow_vault_remake`) each account's vault is made again by its devices with the same identity, so a contact's pin
/// of it holds; the storage comes along under the new key; the new keychain door opens it, the recovery key's door
/// does not come again (no device keeps the recovery key, K1: a new one is made); a sibling keeps the vault before
/// until it is let in again. A build that does not allow it changes nothing.
#[test]
fn a_reset_vault_is_made_again_with_the_same_identity() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let remaking = |mut c: Client| {
        c.allow_vault_remake(true);
        c
    };
    let mut b = register(transport.clone(), "RHEARHEA", None, &zk);
    let mut a = remaking(register(transport.clone(), "RESETRESET", None, &zk));
    let mut sibling = remaking(register(transport.clone(), "RESETRESET", Some(a.account_secret()), &zk));
    let mut other = register(transport.clone(), "CORACORA", None, &zk);
    assert!(matches!(other.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    other.keychain_door_saved().unwrap();
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    assert_eq!(sibling.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    sibling.vault_sync().unwrap();
    assert!(sibling.has_vault());
    // The contact pins a's identity and its roster's serial; a keeps b in its storage.
    b.send(a.user_id(), Demo::Text("before".into())).unwrap();
    text(&mut a, "before");
    a.send(b.user_id(), Demo::Text("hi".into())).unwrap();
    text(&mut b, "hi");
    // The storage: a writes a friend in, then the sibling one more, newer than what a read.
    a.set_friend(b.user_id(), Some("Rhea".into()), None).unwrap();
    a.sync(0).unwrap();
    let dina = register(transport.clone(), "DINADINA", None, &zk);
    sibling.sync(0).unwrap();
    sibling.set_friend(dina.user_id(), Some("Dina".into()), None).unwrap();
    sibling.sync(0).unwrap();
    let friends_before: Vec<_> = sibling.friends().into_iter().map(|f| f.user).collect();
    assert!(friends_before.iter().any(|u| u == dina.user_id()) && friends_before.iter().any(|u| u == b.user_id()));
    let before = vault_at_hub(&mut a);
    let identity = seal::verify_binding(&before.identity).unwrap().identity_key;
    let old_key = a.vault_key_for_tests();

    assert!(reset("solo").is_err(), "an app without vault_reset keeps its vaults");
    assert!(reset("demo").unwrap().starts_with("2 vaults of demo deleted"));
    // A build that does not allow it: the hub withholding the vault, nothing changes.
    other.vault_sync().unwrap();
    assert!(other.has_vault());
    assert_eq!(other.migrate_to_vault(None).unwrap(), Migrated::Done);
    assert!(other.vault_state_for_tests().unwrap().is_none(), "nothing written");
    // The next sync finds none at the hub: the vault before stays held until the next start makes the new one and
    // hands out its keychain door. Its devices are the last roster's: one the hub adds to the lookup now is not taken in.
    a.vault_sync().unwrap();
    assert_eq!(a.vault_key_for_tests(), old_key, "still the vault before (its storage key, its roster)");
    // Meanwhile the sibling writes the storage under the key before: a takes it in when it writes under the new one.
    let ezra = register(transport.clone(), "EZRAEZRA", None, &zk);
    sibling.set_friend(ezra.user_id(), Some("Ezra".into()), None).unwrap();
    sibling.sync(0).unwrap();
    let friends_before: Vec<_> = sibling.friends().into_iter().map(|f| f.user).collect();
    assert!(friends_before.iter().any(|u| u == ezra.user_id()));
    let devices: Rewrite = Box::new(|devices| devices.push(oyip::net::api::Device { key: [0xF0; 32], id: 99 }));
    let added = Arc::new(Lying { inner: transport.clone(), user: hex_user(a.user_id()), devices, pending: vec![] });
    let mut fooled = remaking(ready(Client::restore(added, &a.saved()).unwrap(), &zk));
    let Migrated::Made { keychain } = fooled.migrate_to_vault(None).unwrap() else { panic!("made again") };
    fooled.keychain_door_saved().unwrap();
    let mut a = remaking(ready(Client::restore(transport.clone(), &fooled.saved()).unwrap(), &zk));
    assert_ne!(a.vault_key_for_tests(), old_key);
    let after = vault_at_hub(&mut a);
    let binding = seal::verify_binding_in(&after.identity, "test.example", "demo").unwrap();
    assert_eq!(binding.identity_key, identity, "the same identity");
    assert!(after.vault.serial > before.vault.serial, "above the serial contacts saw");
    let roster = seal::verify_roster(identity.as_slice(), &after.roster).unwrap();
    let keys: Vec<_> = roster.devices.iter().map(|d| d.device_key).collect();
    assert_eq!(keys.len(), 2, "a and its sibling, not the hub's device: {keys:?}");
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::keychain(&keychain)).is_ok());
    let elsewhere = VaultScope::new("other.example", "demo").unwrap();
    assert!(matches!(
        Client::open_door(transport.as_ref(), &elsewhere, &DoorSecret::keychain(&keychain)),
        Err(Error::Protocol(_))
    ));
    // The sibling finds itself listed without a mailbox: it keeps the vault before, offers, and is let in again.
    sibling.vault_sync().unwrap();
    assert_eq!(sibling.vault_key_for_tests(), old_key);
    a.vault_sync().unwrap();
    sibling.vault_sync().unwrap();
    assert_eq!(sibling.vault_key_for_tests(), a.vault_key_for_tests());
    // The contact looks a up again: the same identity, a newer roster.
    minutes_later(&mut b, 2);
    b.send(a.user_id(), Demo::Text("after".into())).unwrap();
    text(&mut a, "after");
    // The recovery key before opens nothing; a new one is made, and a new phone through it reads the storage under the
    // new key: the contacts are there.
    let pool = oyip::seal::backup::parse_recovery_key(&recovery).unwrap();
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::recovery_key(&pool)).is_err());
    let fresh = a.new_recovery_key().unwrap();
    let pool = oyip::seal::backup::parse_recovery_key(&fresh).unwrap();
    let phone = through(transport.clone(), &DoorSecret::recovery_key(&pool), &zk);
    let friends: Vec<_> = phone.friends().into_iter().map(|f| f.user).collect();
    let mut friends = friends;
    friends.sort();
    let mut friends_before = friends_before;
    friends_before.sort();
    assert_eq!(friends, friends_before, "the storage, the sibling's newer one too, under the vault made again");
}

/// The hub answers once that it has no vault (on a test network's build: a vault made again begins), then has it again:
/// the remake is given up, the vault held stays, and its keychain door, not yet saved by the app, is handed out still.
#[test]
fn a_remake_given_up_keeps_the_keychain_door_handed_out() {
    struct NoVault(Arc<dyn Transport>);
    impl Transport for NoVault {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match (method, path) {
                ("GET", wire::VAULT) => Ok(Response { status: 204, body: vec![] }),
                _ => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "IVOIVOIVO", None, &zk);
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("made") };
    let key = a.vault_key_for_tests();
    let mut withheld = ready(Client::restore(Arc::new(NoVault(transport.clone())), &a.saved()).unwrap(), &zk);
    withheld.allow_vault_remake(true);
    withheld.vault_sync().unwrap();
    let mut a = ready(Client::restore(transport.clone(), &withheld.saved()).unwrap(), &zk);
    a.allow_vault_remake(true);
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Made { keychain }, "the same door, still due");
    assert_eq!(a.vault_key_for_tests(), key);
    a.keychain_door_saved().unwrap();
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Done);
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::keychain(&keychain)).is_ok());
}

/// A sibling makes the vault again first: a device that still owes its app the keychain door of the vault before hands
/// it out no more (the vault of now has another), and comes in again by its mailbox.
#[test]
fn a_sibling_remade_vault_never_hands_out_a_dead_keychain_door() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "JUNOJUNO", None, &zk);
    a.allow_vault_remake(true);
    let mut sibling = register(transport.clone(), "JUNOJUNO", Some(a.account_secret()), &zk);
    sibling.allow_vault_remake(true);
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("made") };
    assert_eq!(sibling.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    sibling.vault_sync().unwrap();
    reset("demo").unwrap();
    sibling.vault_sync().unwrap();
    assert!(matches!(sibling.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    sibling.keychain_door_saved().unwrap();
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Done, "not the dead keychain door");
    assert!(matches!(
        Client::open_door(transport.as_ref(), &scope(&zk), &DoorSecret::keychain(&keychain)),
        Err(Error::NoSuchAccount)
    ));
    a.vault_sync().unwrap();
    sibling.vault_sync().unwrap();
    a.vault_sync().unwrap();
    assert_eq!(a.vault_key_for_tests(), sibling.vault_key_for_tests());
}

/// A vault made again whose finish is cut off after the hub took it, then a new phone through its keychain door draws a
/// new vault key: taken up again, the device keeps the storage key before until it wrote the storage anew, so the
/// contacts come along.
#[test]
fn a_remake_taken_up_after_a_new_key_keeps_the_storage() {
    struct NoDoor(Arc<dyn Transport>);
    impl Transport for NoDoor {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match path.contains("/door/") {
                true => Err("cut off".into()),
                false => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let friend = register(transport.clone(), "KAIKAIKAI", None, &zk);
    let other = register(transport.clone(), "MIAMIAMIA", None, &zk);
    let mut a = register(transport.clone(), "LUNALUNA", None, &zk);
    a.allow_vault_remake(true);
    let mut sibling = register(transport.clone(), "LUNALUNA", Some(a.account_secret()), &zk);
    let recovery = oy_client::backup::new_recovery_key().to_string();
    assert!(matches!(a.migrate_to_vault(Some(&recovery)).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    assert_eq!(sibling.migrate_to_vault(None).unwrap(), Migrated::Waiting);
    a.vault_sync().unwrap();
    sibling.vault_sync().unwrap();
    a.set_friend(friend.user_id(), Some("Kai".into()), None).unwrap();
    a.sync(0).unwrap();
    reset("demo").unwrap();
    a.vault_sync().unwrap();
    // After a read it: the sibling (a build that makes nothing again) writes the storage under the key before.
    sibling.sync(0).unwrap();
    sibling.set_friend(other.user_id(), Some("Mia".into()), None).unwrap();
    sibling.sync(0).unwrap();
    let mut cut = ready(Client::restore(Arc::new(NoDoor(transport.clone())), &a.saved()).unwrap(), &zk);
    cut.allow_vault_remake(true);
    assert!(cut.migrate_to_vault(None).is_err(), "the hub took it; its check through the door is cut off");
    let taken = cut.vault_state_for_tests().unwrap().unwrap().vault.serial;
    let keychain = DoorSecret::keychain(&cut.migrating_keychain_for_tests().unwrap());
    let mut phone = through(transport.clone(), &keychain, &zk);
    phone.vault_sync().unwrap();
    assert!(phone.vault_state_for_tests().unwrap().unwrap().vault.serial > taken, "a new vault key since");
    let mut a = ready(Client::restore(transport.clone(), &cut.saved()).unwrap(), &zk);
    a.allow_vault_remake(true);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    a.sync(0).unwrap();
    let phone = through(transport.clone(), &keychain, &zk);
    let mut friends: Vec<_> = phone.friends().into_iter().map(|f| f.user).collect();
    friends.sort();
    let mut wanted = vec![friend.user_id().to_owned(), other.user_id().to_owned()];
    wanted.sort();
    assert_eq!(friends, wanted, "a's and the sibling's, written under the key before");
}

/// A storage read the hub refuses is no read: nothing is made again until one went through.
#[test]
fn a_remake_waits_for_a_storage_read_that_went_through() {
    struct NoStorage(Arc<dyn Transport>);
    impl Transport for NoStorage {
        fn request(&self, method: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            match (method, path) {
                ("GET", oyip::net::api::STORAGE) => Ok(Response { status: 403, body: vec![] }),
                _ => self.0.request(method, path, h, body),
            }
        }
        fn authenticated(&self) -> bool {
            self.0.authenticated()
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "NORANORA", None, &zk);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    reset("demo").unwrap();
    let mut refused = ready(Client::restore(Arc::new(NoStorage(transport.clone())), &a.saved()).unwrap(), &zk);
    refused.allow_vault_remake(true);
    let _ = refused.vault_sync();
    assert_eq!(refused.migrate_to_vault(None).unwrap(), Migrated::Done, "nothing made again");
    let mut a = ready(Client::restore(transport.clone(), &refused.saved()).unwrap(), &zk);
    a.allow_vault_remake(true);
    a.vault_sync().unwrap();
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }), "once the read went through");
}

/// The hub takes a binding only for the app the account is of: one made for another app is refused.
#[test]
fn a_binding_for_another_app_is_refused() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let mut a = register(ohttp(&url, "demo"), "OTTOOTTO", None, &zk);
    a.set_vault_scope(VaultScope::new("test.example", "solo").unwrap());
    assert!(matches!(a.migrate_to_vault(None), Err(Error::Refused(400))));
    a.set_vault_scope(scope(&zk));
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
}

/// What a client sends to whom: the inboxes it posts to, in order.
struct Counting(Arc<dyn Transport>, std::sync::Mutex<Vec<String>>);

impl Transport for Counting {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        // Through OHTTP every request is one POST to the gateway: the inner path is in the body, so the plain
        // transport is counted, not the wrapped one.
        if let Some(user) = path.strip_prefix(&format!("{}/", oyip::net::api::INBOX)).filter(|_| method == "POST") {
            self.1.lock().unwrap().push(user.to_owned());
        }
        self.0.request(method, path, headers, body)
    }
}

/// A new device of an account with friends sends them nothing: they have its profile key (the storage carries it to
/// the new device too) and learn the new device from the hub when they next write. Before, it sent its profile key
/// to every friend at its first maintenance: a bot of thousands of friends spent minutes on it.
#[test]
fn a_new_device_sends_nothing_to_the_account_s_friends() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "FRIENDLY", None, &zk);
    let mut friends: Vec<Client> =
        (0..20).map(|i| register(transport.clone(), &format!("PAL{i:03}"), None, &zk)).collect();
    for friend in &friends {
        a.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    }
    // Its profile key made and sent to them, and in its storage.
    a.maintenance().unwrap();
    a.write_storage().unwrap();
    assert!(a.saved().state.storage.profile_key.value.is_some());
    for friend in &mut friends {
        until(friend, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "hi"));
    }
    assert_eq!(a.friends().len(), 20);
    // The second device, its posts counted.
    let counting = Arc::new(Counting(ohttp(&url, "duo"), Default::default()));
    let mut b = register(counting.clone(), "FRIENDLY", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    b.maintenance().unwrap();
    b.sync(0).unwrap();
    assert_eq!(b.friends().len(), 20, "it has the friends");
    // Its own other device may hear of it (a sync message); no friend does.
    let posts = counting.1.lock().unwrap().clone();
    let me = oyip::b64(&hex_user(a.user_id()));
    let to_friends = posts.iter().filter(|user| **user != me).count();
    assert_eq!(to_friends, 0, "a new device posted {to_friends} deliveries to friends");
    // A friend writes: the new device gets it (the hub names it to the friend), and its answer goes.
    friends[0].send(a.user_id(), Demo::Text("to all of you".into())).unwrap();
    until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "to all of you"));
    b.send(friends[0].user_id(), Demo::Text("from the new one".into())).unwrap();
    until(&mut friends[0], |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "from the new one"));
}

/// To whom deliveries went signed (their sender named), and the checks of the profile keys the hub was told. While `full`
/// nothing can be written to the storage.
struct Signed {
    inner: Arc<dyn Transport>,
    signed: std::sync::Mutex<Vec<String>>,
    told: std::sync::Mutex<std::collections::BTreeSet<Vec<u8>>>,
    full: std::sync::atomic::AtomicBool,
}

impl Transport for Signed {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use oyip::net::api;
        let delivery = method == "POST" && path.starts_with("/v1/inbox/") && path != api::INBOX_ACK;
        if delivery && headers.iter().any(|(name, _)| name == oyip::net::request::HEADER_DEVICE) {
            self.signed.lock().unwrap().push(path["/v1/inbox/".len()..].to_owned());
        }
        if path == api::ACCESS_KEY {
            let told: api::AccessKey = oyip::decode(body).unwrap();
            self.told.lock().unwrap().insert(told.check.to_vec());
        }
        if method == "PUT" && path.starts_with(api::STORAGE) && self.full.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("the line went down".into());
        }
        self.inner.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// Two friends each get a second device, by a link or restored: adding one changes no key, so none is refused, and every
/// device's Yo arrives sealed; the hub is never told of a second key, not for a moment. Also where the new device read
/// the storage before the account had a key (`Young`), where the first could not write its own there (`Unsaved`), and
/// where the friend is away meanwhile.
#[test]
fn friends_who_each_add_a_device_keep_their_keys() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    #[derive(Clone, Copy, PartialEq)]
    enum When {
        Young,
        Unsaved,
        Together,
        OneAway,
    }
    use When::*;
    for (n, (when, links)) in [
        (Young, [false, false]),
        (Young, [true, true]),
        (Young, [true, false]),
        (Unsaved, [true, false]),
        (Together, [true, true]),
        (Together, [true, false]),
        (OneAway, [true, true]),
        (OneAway, [false, true]),
    ]
    .into_iter()
    .enumerate()
    {
        let lines = [0, 1].map(|_| {
            Arc::new(Signed {
                inner: ohttp(&url, "demo"),
                signed: Default::default(),
                told: Default::default(),
                full: Default::default(),
            })
        });
        let add = |first: &mut Client, i: usize, door: &DoorSecret| -> Client {
            let line = lines[i].clone();
            if !links[i] {
                return through(line, door, &zk);
            }
            let request = oy_client::link::start(line.as_ref()).unwrap();
            first.link_approve(&oy_client::link::offer(&request.text).unwrap()).unwrap();
            let linked = oy_client::link::wait(line.as_ref(), &request, 5).unwrap().expect("the bundle");
            let store = Arc::new(Memory::<Demo>::default());
            let vault = Some(scope(&zk));
            ready(
                Client::register_linked(line.clone(), store, [6; 32], &linked, None, Push::none(), vault).unwrap(),
                &zk,
            )
        };
        let rounds = |clients: &mut [&mut Client]| {
            for _ in 0..3 {
                for c in clients.iter_mut() {
                    c.sync(0).unwrap();
                    c.maintenance().unwrap();
                }
            }
        };
        let mut firsts = [0, 1].map(|i| register(lines[i].clone(), &format!("ADDS{i}{n:03}"), None, &zk));
        let doors = [0, 1].map(|i| {
            let Migrated::Made { keychain } = firsts[i].migrate_to_vault(None).unwrap() else { panic!("not made") };
            DoorSecret::keychain(&keychain)
        });
        let ids = [firsts[0].user_id().to_owned(), firsts[1].user_id().to_owned()];
        let mut added: Vec<Client> = Vec::new();
        if matches!(when, Young | Unsaved) {
            for i in 0..2 {
                let mut c = add(&mut firsts[i], i, &doors[i]);
                c.sync(0).unwrap();
                added.push(c);
            }
        }
        if when == Unsaved {
            for i in 0..2 {
                lines[i].full.store(true, std::sync::atomic::Ordering::Relaxed);
                let _ = firsts[i].maintenance();
                assert!(firsts[i].profile_key_for_tests().0.is_some(), "made");
                lines[i].full.store(false, std::sync::atomic::Ordering::Relaxed);
                added[i].maintenance().unwrap();
            }
        }
        let [a, b] = &mut firsts;
        a.send(&ids[1], Demo::Text("hi".into())).unwrap();
        rounds(&mut [&mut *b]);
        b.send(&ids[0], Demo::Text("hi back".into())).unwrap();
        rounds(&mut [&mut *a, &mut *b]);
        // The first word to a stranger was a request; from here on they are friends.
        lines.iter().for_each(|line| line.signed.lock().unwrap().clear());
        let keys = [a.profile_key_for_tests(), b.profile_key_for_tests()];
        assert!(keys.iter().all(|(key, generation)| key.is_some() && *generation == 1), "{n}: {keys:?}");
        for i in added.len()..2 {
            let mut c = add(&mut firsts[i], i, &doors[i]);
            if when == OneAway {
                rounds(&mut [&mut c, &mut firsts[i]]);
            }
            added.push(c);
        }
        // The new devices first: what they do not know shows.
        let [a, b] = &mut firsts;
        let (a2, b2) = added.split_at_mut(1);
        let mut all = [(&mut a2[0], 0), (&mut b2[0], 1), (a, 0), (b, 1)];
        for (c, _) in &mut all {
            c.sync(0).unwrap();
            c.maintenance().unwrap();
        }
        for (i, (c, of)) in all.iter_mut().enumerate() {
            c.send(&ids[1 - *of], Demo::Text(format!("yo {i}"))).unwrap();
        }
        let mut shown = vec![Vec::new(); 4];
        for _ in 0..3 {
            for (i, (c, _)) in all.iter_mut().enumerate() {
                for event in c.sync(0).unwrap() {
                    match event {
                        Event::Message { content: Demo::Text(t), .. } if t.starts_with("yo") => shown[i].push(t),
                        Event::NotSent { .. } => panic!("{n}: not sent"),
                        _ => {}
                    }
                }
                c.maintenance().unwrap();
            }
        }
        shown.iter_mut().for_each(|s| s.sort());
        assert_eq!(shown, [["yo 1", "yo 3"], ["yo 0", "yo 2"], ["yo 1", "yo 3"], ["yo 0", "yo 2"]], "{n}: arrived");
        let own = [0, 1, 2, 3].map(|i| all[i].0.profile_key_for_tests());
        assert_eq!(own, [keys[0], keys[1], keys[0], keys[1]], "{n}: no key changed");
        assert!(all.iter().all(|(c, _)| c.waiting() == 0), "{n}: nothing waits");
        for (line, id) in lines.iter().zip(&ids) {
            let own = oyip::b64(&hex_user(id));
            assert!(line.signed.lock().unwrap().iter().all(|user| *user == own), "{n}: signed to a friend");
            assert_eq!(line.told.lock().unwrap().len(), 1, "{n}: one key told");
        }
    }
}

/// What a client fetches of groups: the ids (base64url) of the groups it posts to.
struct GroupFetches(Arc<dyn Transport>, std::sync::Mutex<Vec<String>>);

impl Transport for GroupFetches {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if let Some(id) = path.strip_prefix(&format!("{}/", oyip::net::api::GROUPS)).filter(|_| method == "POST") {
            self.1.lock().unwrap().push(id.to_owned());
        }
        self.0.request(method, path, headers, body)
    }
}

/// A new device of an account in many groups fetches none of them when it links: each is fetched when it is used (a
/// Yo to it comes, or one goes to it), joined as the storage has it, not a request. Before, the first maintenance
/// fetched every group of the storage (a service in 182 groups made 182 requests before its first answer).
#[test]
fn a_new_device_fetches_a_group_only_when_it_is_used() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "GROUPIE", None, &zk);
    let mut pal = register(transport.clone(), "GROUPPAL", None, &zk);
    a.maintenance().unwrap();
    let groups: Vec<String> =
        (0..6).map(|i| a.create_group(&format!("G{i}"), &[pal.user_id().to_owned()]).unwrap().0).collect();
    a.write_storage().unwrap();
    for _ in 0..3 {
        pal.sync(0).unwrap();
        pal.acknowledge_only(|_| true);
    }
    pal.accept_group(&groups[2]).unwrap();
    let b64 = |id: &str| {
        oyip::b64(
            &(0..id.len()).step_by(2).map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap()).collect::<Vec<u8>>(),
        )
    };
    // The second device, its group fetches counted.
    let fetches = Arc::new(GroupFetches(ohttp(&url, "duo"), Default::default()));
    let mut b = register(fetches.clone(), "GROUPIE", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    b.maintenance().unwrap();
    b.sync(0).unwrap();
    assert_eq!(fetches.1.lock().unwrap().len(), 0, "no group fetched at the link");
    assert_eq!(b.stored_groups().len(), 6, "the storage has them");
    assert!(b.groups().is_empty());
    // A Yo to one: that one is fetched, and shown as a joined group's.
    pal.send_group(&groups[2], Demo::Text("to the group".into())).unwrap();
    let events =
        until(&mut b, |e| matches!(e, Event::GroupMessage { content: Demo::Text(t), .. } if t == "to the group"));
    assert!(events.iter().any(|e| matches!(e, Event::GroupMessage { group, .. } if *group == groups[2])));
    assert!(b.groups().iter().any(|g| g.id == groups[2] && g.accepted && g.name == "G2"));
    // A Yo from this device to another: fetched then.
    b.send_group(&groups[4], Demo::Text("from the new one".into())).unwrap();
    let fetched: std::collections::BTreeSet<String> = fetches.1.lock().unwrap().iter().cloned().collect();
    assert_eq!(fetched, [b64(&groups[2]), b64(&groups[4])].into_iter().collect(), "only the groups used");
    until(&mut pal, |e| matches!(e, Event::GroupMessage { content: Demo::Text(t), .. } if t == "from the new one"));
    assert_eq!(b.stored_groups().len(), 4);
    // The app's list, a few at a time: every group fetched, joined.
    b.fetch_stored_groups(3).unwrap();
    assert_eq!(b.stored_groups().len(), 1);
    b.fetch_stored_groups(3).unwrap();
    assert!(b.stored_groups().is_empty());
    assert_eq!(b.groups().iter().filter(|g| g.accepted && !g.left).count(), 6);
}
/// A transport whose deliveries to inboxes fail (the device went offline, then was removed): what else it asks goes.
struct NoDeliveries(Arc<dyn Transport>);

impl Transport for NoDeliveries {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if method == "POST" && path.starts_with(&format!("{}/", oyip::net::api::INBOX)) {
            return Err("offline".into());
        }
        self.0.request(method, path, headers, body)
    }
}

/// A device away while another took one out (a new vault key, the storage under it) takes one out itself: the storage is
/// under the key it replaced, not the one it last had, and stays readable for the account.
#[test]
fn a_device_that_missed_a_vault_key_and_makes_the_next_keeps_the_storage() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let mut a = register(transport.clone(), "MISSEDKEY", None, &zk);
    let secret = a.account_secret();
    let mut others: Vec<Client> = (0..3).map(|_| register(transport.clone(), "MISSEDKEY", Some(secret), &zk)).collect();
    a.migrate_to_vault(None).unwrap();
    for c in &mut others {
        c.migrate_to_vault(None).unwrap();
        a.vault_sync().unwrap();
        c.vault_sync().unwrap();
        c.sync(0).unwrap();
        c.maintenance().unwrap();
    }
    a.sync(0).unwrap();
    a.maintenance().unwrap();
    let rude = register(transport.clone(), "MISSEDRUDE", None, &zk);
    let (third, second) = (others.pop().unwrap(), others.pop().unwrap());
    let mut b = others.pop().unwrap();
    b.remove_device(third.device_number()).unwrap();
    b.set_blocked(rude.user_id(), true).unwrap();
    b.maintenance().unwrap();
    a.remove_device(second.device_number()).unwrap();
    for _ in 0..3 {
        for c in [&mut a, &mut b] {
            c.sync(0).unwrap();
            c.maintenance().unwrap();
        }
    }
    for c in [&a, &b] {
        let state = c.saved().state;
        assert!(!state.storage_locked, "device {}", c.device_number());
        assert!(state.contacts.get(rude.user_id()).is_some_and(|c| c.blocked), "device {}", c.device_number());
    }
}

/// A block's new profile key is not lost when the device that made it is removed before it delivered it: the key is
/// in the account's storage before the hub takes its check, and another device of the account, an hour on, delivers
/// it to every friend. Before, the hub had the new check, no friend had the key, and no device would ever send it.
#[test]
fn a_rotated_key_reaches_the_friends_though_its_device_is_gone_first() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let offline = Arc::new(NoDeliveries(ohttp(&url, "duo")));
    let mut a = register(offline.clone(), "ROTATOR", None, &zk);
    let mut b = register(transport.clone(), "ROTATOR", Some(a.account_secret()), &zk);
    let mut friend = register(transport.clone(), "ROTFRIEND", None, &zk);
    let rude = register(transport.clone(), "ROTRUDE", None, &zk);
    // A friend that has the account's key (B wrote to it), and B has the friend from the storage.
    b.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    b.maintenance().unwrap();
    b.write_storage().unwrap();
    until(&mut friend, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "hi"));
    let first = b.saved().state.profile_key;
    let held = |friend: &Client, by: &str| friend.saved().state.contacts.get(by).and_then(|c| c.profile_key);
    assert_eq!(held(&friend, a.user_id()), first);
    a.sync(0).unwrap();
    a.maintenance().unwrap();
    assert_eq!(a.saved().state.profile_key, first, "A took the account's key");
    // A blocks someone: a new key, whose deliveries never leave A; then A is removed.
    a.set_blocked(rude.user_id(), true).unwrap();
    let _ = a.maintenance();
    let rotated = a.saved().state.profile_key;
    assert_ne!(rotated, first);
    let number = a.device_number();
    b.remove_device(number).unwrap();
    // B, a while on: it has the key from the storage, and delivers it.
    for _ in 0..3 {
        b.sync(0).unwrap();
        b.maintenance().unwrap();
    }
    b.set_clock(Arc::new(|| oy_hub::now_ms() + 2 * 3600 * 1000));
    for _ in 0..3 {
        let _ = b.sync(0);
        let _ = b.maintenance();
    }
    assert_eq!(b.saved().state.profile_key, rotated, "B took the rotated key");
    for _ in 0..5 {
        friend.sync(1).unwrap();
        friend.acknowledge_only(|_| true);
        if held(&friend, a.user_id()) == rotated {
            break;
        }
    }
    assert_eq!(held(&friend, a.user_id()), rotated, "the friend has the rotated key");
    let state = b.saved().state;
    let tag = oyip::seal::storage::key_tag(&rotated.unwrap());
    assert_eq!(state.storage.profile_key_delivered.value, (state.profile_key_gen, tag), "delivered: that key");
}
/// An inbox answer with nothing in it saves nothing: the storage's round after each was a save of the state, for
/// every client at every poll.
#[test]
fn an_empty_inbox_answer_saves_nothing() {
    struct Saves(std::sync::atomic::AtomicUsize);
    impl oy_client::Store<Demo> for Saves {
        fn save_state(&self, _: &oy_client::state::State<Demo>, _: oy_client::signal::Entries) -> Result<(), String> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            Ok(())
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut a = register(ohttp(&url, "duo"), "QUIETONE", None, &zk);
    a.maintenance().unwrap();
    let saves = Arc::new(Saves(Default::default()));
    a.persist_to(saves.clone(), [42; 32]).unwrap();
    saves.0.store(0, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..3 {
        assert!(a.sync(0).unwrap().is_empty());
    }
    assert_eq!(saves.0.load(std::sync::atomic::Ordering::Relaxed), 0);
    // A change is saved as before.
    a.set_app_icon(Some("Negative".into())).unwrap();
    a.write_storage().unwrap();
    assert!(saves.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
    assert!(a.storage_saved_at().is_some());
}
/// A session the database cannot give now (busy beside another process, no time left in the background) is no message
/// that does not open: the Yo stays at the hub, unacknowledged and unanswered, and comes once it can be read.
#[test]
fn a_yo_whose_session_cannot_be_read_now_stays_at_the_hub() {
    use oy_client::signal::{Backing, Entries};
    use oy_client::statedb::{DbStore, Loaded, StateDb};
    use std::sync::atomic::{AtomicBool, Ordering};
    /// The database, its sessions not readable while `away`.
    struct Away(Arc<dyn Backing>, Arc<AtomicBool>);
    impl Backing for Away {
        fn read(&self, name: &str) -> oy_client::Result<Option<Vec<u8>>> {
            match self.1.load(Ordering::Relaxed) && name.starts_with("s/") {
                true => Err(Error::Save("Busy".into())),
                false => self.0.read(name),
            }
        }
        fn all(&self, prefix: &str) -> oy_client::Result<Entries> {
            self.0.all(prefix)
        }
        fn id(&self) -> usize {
            self.0.id()
        }
    }
    const KEY: [u8; 32] = [42; 32];
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut a = register(ohttp(&url, "duo"), "BUSYDB", None, &zk);
    let mut pal = register(ohttp(&url, "duo"), "BUSYPAL", None, &zk);
    let text = |e: &Event<Demo>| match e {
        Event::Message { content: Demo::Text(t), .. } => Some(t.clone()),
        _ => None,
    };
    pal.send(a.user_id(), Demo::Text("first".into())).unwrap();
    until(&mut a, |e| text(e).is_some());
    a.maintenance().unwrap();
    let dir = std::env::temp_dir().join(format!("oy-away-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let db = Arc::new(StateDb::open_fresh(dir.join("state.sqlite"), KEY, Arc::new(|_| {})).unwrap());
    a.persist_to(Arc::new(DbStore::new(db.clone(), None, None)), KEY).unwrap();
    drop(a);
    let (Loaded::Newer { word, state, records }, backing) = db.load_backed::<Demo>(&KEY).unwrap() else { panic!() };
    let away = Arc::new(AtomicBool::new(true));
    let backing = Arc::new(Away(backing, away.clone()));
    let (mut a, _) = Client::from_backed_snapshot(ohttp(&url, "duo"), *state, records, backing).unwrap();
    a.persist_to(Arc::new(DbStore::new(db.clone(), Some(word), None)), KEY).unwrap();
    a = ready(a, &zk);
    pal.send(a.user_id(), Demo::Text("second".into())).unwrap();
    let got = a.sync(0);
    assert!(matches!(&got, Err(Error::Save(_))), "not now: {got:?}");
    assert!(a.drop_reasons().is_empty(), "{:?}", a.drop_reasons());
    away.store(false, Ordering::Relaxed);
    let got: Vec<_> = a.sync(0).unwrap().iter().filter_map(text).collect();
    assert_eq!(got, ["second"]);
    std::fs::remove_dir_all(&dir).ok();
}
/// An extension (a guest, iOS's notification service) with very many Yos waiting takes in one answer of them a call
/// (and calls again while more wait), 25 at a time, each 25 saved before they are acknowledged: its memory does not grow with what waits. A save that
/// fails on the way (or the process ended there) loses nothing: the app has each once.
#[test]
fn a_guest_takes_in_what_waits_in_small_saved_batches() {
    use std::sync::Mutex;
    #[derive(Debug, PartialEq)]
    enum Step {
        Saved(usize),
        Acked(usize),
    }
    type Log = Arc<Mutex<Vec<Step>>>;
    /// Notes each save (how many messages it holds), and fails those past `good`.
    struct Saves(Log, oy_client::Memory<Demo>, usize);
    impl oy_client::Store<Demo> for Saves {
        fn save_state(
            &self,
            state: &oy_client::state::State<Demo>,
            records: oy_client::signal::Entries,
        ) -> Result<(), String> {
            let mut log = self.0.lock().unwrap();
            if log.iter().filter(|s| matches!(s, Step::Saved(_))).count() >= self.2 {
                return Err("full".into());
            }
            let messages = state.events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
            log.push(Step::Saved(messages));
            self.1.save_state(state, records)
        }
    }
    struct Acks(Arc<dyn Transport>, Log);
    impl Transport for Acks {
        fn request(
            &self,
            method: &str,
            path: &str,
            headers: &[(String, String)],
            body: &[u8],
        ) -> Result<Response, String> {
            if path == oyip::net::api::INBOX_ACK {
                let ack: oyip::net::api::Ack = oyip::decode(body).unwrap();
                self.1.lock().unwrap().push(Step::Acked(ack.ids.len()));
            }
            self.0.request(method, path, headers, body)
        }
    }
    const WAITING: usize = 230;
    for good in [usize::MAX, 2] {
        let (url, zk) = hub();
        let zk = zk.of("duo").to_vec();
        let mut a = register(ohttp(&url, "duo"), "MANYWAIT", None, &zk);
        let mut pal = register(ohttp(&url, "duo"), "WAITPAL", None, &zk);
        a.maintenance().unwrap();
        for i in 0..WAITING {
            pal.send(a.user_id(), Demo::Text(i.to_string())).unwrap();
        }
        let log = Log::default();
        let store = Arc::new(Saves(log.clone(), Default::default(), good));
        let transport = Arc::new(Acks(ohttp(&url, "duo"), log.clone()));
        let mut g = Client::restore_guest(transport.clone(), &a.saved()).unwrap();
        g.keep_in(store.clone(), [42; 32]);
        let got = g.sync(0);
        {
            let log = log.lock().unwrap();
            let (mut held, mut acked) = (0, 0);
            for step in log.iter() {
                match step {
                    Step::Saved(events) => held = *events,
                    Step::Acked(n) => {
                        assert!(*n <= 25, "{n} at once");
                        acked += n;
                        assert!(acked <= held, "{acked} acknowledged, {held} saved: {log:?}");
                    }
                }
            }
            match good {
                usize::MAX => assert_eq!((held, acked), (100, 100), "one answer, the rest left: {log:?}"),
                _ => assert_eq!((held, acked), (50, 50), "stopped where it could not save: {log:?}"),
            }
        }
        match good {
            usize::MAX => {
                let messages = got.unwrap().iter().filter(|e| matches!(e, Event::Message { .. })).count();
                assert_eq!(messages, 100);
                // Called again while more wait: the rest, the newest last.
                let mut rest = Vec::new();
                while g.inbox_more() {
                    rest.extend(g.sync(0).unwrap());
                }
                let messages = rest.iter().filter(|e| matches!(e, Event::Message { .. })).count();
                assert_eq!(messages, WAITING - 100);
                let last = (WAITING - 1).to_string();
                assert!(matches!(rest.last(), Some(Event::Message { content: Demo::Text(t), .. }) if *t == last));
            }
            _ => assert!(got.is_err()),
        }
        // The extension's process is gone; the app opens what it saved last.
        let mut app = Client::restore(ohttp(&url, "duo"), &store.1.last().unwrap()).unwrap();
        let mut texts = Vec::new();
        for _ in 0..4 {
            for event in app.sync(0).unwrap() {
                if let Event::Message { content: Demo::Text(t), .. } = event {
                    texts.push(t);
                }
            }
            app.acknowledge_only(|_| true);
        }
        assert_eq!(texts, (0..WAITING).map(|i| i.to_string()).collect::<Vec<_>>(), "each once, in order");
    }
}
/// An extension that could not read all of its inbox says so (the Yo it was woken for may be among the rest, so it
/// names no sender): an acknowledgement that fails partway, and its time that runs out, after which it asks the hub
/// nothing more. The app has each once.
#[test]
fn a_guest_says_when_it_did_not_read_everything() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    /// Fails every acknowledgement if `fails`; counts them.
    struct Acks(Arc<dyn Transport>, bool, AtomicUsize);
    impl Transport for Acks {
        fn request(&self, m: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            if path == oyip::net::api::INBOX_ACK {
                self.2.fetch_add(1, Ordering::Relaxed);
                if self.1 {
                    return Err("gone".into());
                }
            }
            self.0.request(m, path, headers, body)
        }
    }
    const WAITING: usize = 60;
    for fails in [true, false] {
        let (url, zk) = hub();
        let zk = zk.of("duo").to_vec();
        let mut a = register(ohttp(&url, "duo"), "NOTALLIN", None, &zk);
        let mut pal = register(ohttp(&url, "duo"), "NOTALLPAL", None, &zk);
        a.maintenance().unwrap();
        for i in 0..WAITING {
            pal.send(a.user_id(), Demo::Text(i.to_string())).unwrap();
        }
        let store = Arc::new(oy_client::Memory::<Demo>::default());
        let transport = Arc::new(Acks(ohttp(&url, "duo"), fails, AtomicUsize::new(0)));
        let mut g = Client::restore_guest(transport.clone(), &a.saved()).unwrap();
        g.keep_in(store.clone(), [42; 32]);
        match fails {
            true => assert!(g.sync(0).is_err(), "never as if that were all"),
            false => {
                g.read_inbox_for(std::time::Duration::ZERO);
                let got = g.sync(0).unwrap();
                assert_eq!(got.iter().filter(|e| matches!(e, Event::Message { .. })).count(), 25);
                assert_eq!(transport.2.load(Ordering::Relaxed), 0, "nothing asked of the hub after its time");
            }
        }
        assert!(g.inbox_more());
        let mut app = Client::restore(ohttp(&url, "duo"), &store.last().unwrap()).unwrap();
        let mut texts = Vec::new();
        for _ in 0..4 {
            for event in app.sync(0).unwrap() {
                if let Event::Message { content: Demo::Text(t), .. } = event {
                    texts.push(t);
                }
            }
            app.acknowledge_only(|_| true);
        }
        assert_eq!(texts, (0..WAITING).map(|i| i.to_string()).collect::<Vec<_>>(), "each once, in order");
    }
}

/// A stateless account (a service's) answers whoever writes and befriends nobody: its storage stays as small however
/// many it answers. A person's account befriends whom it writes to, as before.
#[test]
fn a_stateless_account_answers_and_keeps_no_friend() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    for stateless in [true, false] {
        let name = if stateless { "SERVICE" } else { "PERSON" };
        let mut bot = register(transport.clone(), name, None, &zk);
        if stateless {
            bot.set_stateless().unwrap();
        }
        let mut people: Vec<Client> =
            (0..5).map(|i| register(transport.clone(), &format!("{name}PAL{i}"), None, &zk)).collect();
        for person in &mut people {
            // Each with its profile key, which its Yo carries.
            person.maintenance().unwrap();
            person.send(bot.user_id(), Demo::Text("yo".into())).unwrap();
        }
        let senders: Vec<String> = people.iter().map(|p| p.user_id().to_owned()).collect();
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..20 {
            for event in bot.sync(1).unwrap() {
                if let Event::Message { user, .. } = event {
                    seen.insert(user);
                }
            }
            bot.acknowledge_only(|_| true);
            if senders.iter().all(|s| seen.contains(s)) {
                break;
            }
        }
        for from in &senders {
            bot.send(from, Demo::Text("back".into())).unwrap();
        }
        for person in &mut people {
            until(person, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "back"));
        }
        assert!(senders.iter().all(|s| seen.contains(s)), "{name}: every Yo came");
        let kept = bot.friends().len();
        assert_eq!(kept, if stateless { 0 } else { 5 }, "{name}: friends kept");
        assert_eq!(bot.saved().state.storage_friends().len(), kept);
        let keys = bot.saved().state.storage_keys().values().filter(|k| k.value.is_some()).count();
        assert_eq!(keys, if stateless { 0 } else { 5 }, "{name}: profile keys in the storage");
        // A block holds (it is in the storage), and makes no friend of a stateless account's.
        bot.set_blocked(&senders[0], true).unwrap();
        bot.write_storage().unwrap();
        assert_eq!(bot.friends().iter().filter(|f| !f.blocked).count(), if stateless { 0 } else { 4 });
        assert_eq!(bot.friends().len(), kept, "{name}: friends after a block");
        // An unblock of one never blocked makes no friend either.
        bot.set_blocked(&senders[1], false).unwrap();
        assert_eq!(
            bot.friends().iter().filter(|f| !f.blocked).count(),
            if stateless { 0 } else { 4 },
            "{name}: unblock"
        );
        assert_eq!(bot.saved().state.storage_friends().get(&senders[0]).map(|f| f.blocked.value), Some(true));
        assert_eq!(bot.is_stateless(), stateless);
    }
}

/// An account of thousands of friends that turns stateless (a service's, as svc-host starts it) drops them and their
/// profile keys from the storage in one write, its blocks kept; a second device then links in seconds with nothing to
/// take in. Turning it stateless again writes nothing.
#[test]
fn an_account_turned_stateless_drops_its_friends_from_the_storage_once() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "MANYFRIENDS", None, &zk);
    let mut blocked: Vec<Client> =
        (0..3).map(|i| register(transport.clone(), &format!("RUDE{i}"), None, &zk)).collect();
    for person in &mut blocked {
        person.maintenance().unwrap();
        person.send(a.user_id(), Demo::Text("yo".into())).unwrap();
    }
    for _ in 0..5 {
        a.sync(1).unwrap();
        a.acknowledge_only(|_| true);
    }
    for i in 0..3_500u32 {
        a.set_friend(&format!("{:032x}", 0x5eed_0000_u64 + i as u64), None, None).unwrap();
    }
    for person in &blocked {
        a.set_blocked(person.user_id(), true).unwrap();
    }
    // One unblocked again: the unblock (its time) must hold too.
    a.set_blocked(blocked[2].user_id(), false).unwrap();
    a.write_storage().unwrap();
    assert!(a.friends().len() >= 3_500);
    assert!(!a.saved().state.storage_keys().is_empty(), "the blocked ones' keys are stored");

    a.set_stateless().unwrap();
    a.write_storage().unwrap();
    let saved = a.saved();
    let (friends, keys) = (saved.state.storage_friends(), saved.state.storage_keys());
    assert!(keys.is_empty(), "no profile key kept");
    let ids: Vec<&str> = blocked.iter().map(|p| p.user_id()).collect();
    assert_eq!(friends.len(), 3, "only the blocks (and the unblock) are left");
    assert!(friends.iter().all(|(user, f)| ids.contains(&user.as_str()) && f.removed.value && f.blocked.at > 0));
    assert!(friends[ids[0]].blocked.value && !friends[ids[2]].blocked.value);
    assert!(!a.saved().state.storage_dirty, "written");
    a.set_stateless().unwrap();
    assert!(!a.saved().state.storage_dirty, "a second time: nothing to write");

    let started = std::time::Instant::now();
    let mut b = register(transport.clone(), "MANYFRIENDS", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    b.maintenance().unwrap();
    let took = started.elapsed();
    assert!(took < std::time::Duration::from_secs(10), "linked in {took:?}");
    // The blocks (of strangers: no friends) reach the new device, and hold there; the unblock too.
    assert!(b.friends().is_empty());
    let contacts = &b.saved().state.contacts;
    assert!(ids[..2].iter().all(|id| contacts.get(id).is_some_and(|c| c.blocked)), "the blocks reach the new device");
    assert!(contacts.get(ids[2]).is_none_or(|c| !c.blocked), "the unblock too");

    // A device of the account not stateless adds friends. The stateless one, started (`set_stateless` above), drops
    // the first list it takes in from the hub once; later ones it takes in without a write back (no loop) and makes no
    // contact of them; it drops them at its next start. The other device keeps its own list (a service runs
    // stateless on every device).
    let take_in = |a: &mut Client, user: &str| {
        let version = a.saved().state.storage_version;
        for _ in 0..5 {
            a.sync(1).unwrap();
            a.acknowledge_only(|_| true);
            if a.saved().state.storage_version > version {
                break;
            }
        }
        a.saved().state.storage_friends().contains_key(user)
    };
    let (first, second) = (format!("{:032x}", 0xfeed_u64), format!("{:032x}", 0xbeef_u64));
    b.set_friend(&first, None, None).unwrap();
    b.write_storage().unwrap();
    assert!(!take_in(&mut a, &first), "the first list after a start: dropped");
    b.set_friend(&second, None, None).unwrap();
    b.write_storage().unwrap();
    assert!(take_in(&mut a, &second), "a later one: taken in as it is");
    assert!(!a.saved().state.storage_dirty, "nothing to write back");
    assert!(!a.saved().state.contacts.contains_key(&second), "no contact of it");
    a.set_stateless().unwrap();
    a.write_storage().unwrap();
    assert!(!a.saved().state.storage_friends().contains_key(&second), "dropped at the next start");
}

/// A stateless account keeps its sessions (spec 4.3: it drops lists, never sessions): a person and a stateless bot
/// write 50 Yos each way, the bot restarts, a second device of it links, and each side's one-time prekeys on the hub
/// go down by at most one per device of the other (one session each, never a new one per message).
#[test]
fn a_stateless_account_keeps_its_sessions_and_spends_no_prekeys() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut bot = register(transport.clone(), "SESSIONBOT", None, &zk);
    bot.set_stateless().unwrap();
    let mut person = register(transport.clone(), "SESSIONPAL", None, &zk);
    for c in [&mut bot, &mut person] {
        c.maintenance().unwrap();
        c.sync(0).unwrap();
    }
    let left = |c: &Client| c.saved().state.prekeys.left;
    // Prekeys made: a refill would hide a spend in `left`, so none may come.
    let made = |c: &Client| c.saved().state.prekeys.next_id;
    let (person_before, bot_before) = (left(&person), left(&bot));
    let (person_made, bot_made) = (made(&person), made(&bot));
    assert!(person_before > 10 && bot_before > 10);
    let bot_id = bot.user_id().to_owned();
    let person_id = person.user_id().to_owned();
    let exchange = |bot: &mut Client, person: &mut Client, n: usize, tag: &str| {
        for i in 0..n {
            let ask = format!("{tag} ask {i}");
            person.send(&bot_id, Demo::Text(ask.clone())).unwrap();
            until(bot, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if *t == ask));
            let answer = format!("{tag} answer {i}");
            bot.send(&person_id, Demo::Text(answer.clone())).unwrap();
            until(person, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if *t == answer));
        }
    };
    exchange(&mut bot, &mut person, 50, "first");
    let spent = |before: u32, c: &Client| before.saturating_sub(left(c));
    for c in [&mut bot, &mut person] {
        c.sync(0).unwrap();
    }
    // One session each way: the person's first Yo took one of the bot's; the bot answered on it.
    assert!(spent(person_before, &person) == 0 && spent(bot_before, &bot) <= 1, "after 50 each way");
    // The bot restarts from what it saved and is set stateless again (svc-host does at every start: the drop).
    let saved = bot.saved();
    let mut bot = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    assert!(bot.is_stateless());
    bot.set_stateless().unwrap();
    exchange(&mut bot, &mut person, 10, "restarted");
    for c in [&mut bot, &mut person] {
        c.sync(0).unwrap();
    }
    assert!(spent(person_before, &person) == 0 && spent(bot_before, &bot) <= 1, "after the restart");
    // A second device of the bot links (stateless too) and answers.
    let mut second = register(transport.clone(), "SESSIONBOT", Some(bot.account_secret()), &zk);
    second.set_stateless().unwrap();
    second.maintenance().unwrap();
    second.sync(0).unwrap();
    let second_before = left(&second);
    exchange(&mut second, &mut person, 10, "second");
    exchange(&mut bot, &mut person, 5, "first again");
    for c in [&mut bot, &mut person, &mut second] {
        c.sync(0).unwrap();
        c.acknowledge_only(|_| true);
    }
    // At most one per device that starts a session with it: the person's from the two bot devices; each bot device's
    // from the person and from its sibling (the sync of what it sends).
    assert!(made(&person) == person_made && made(&bot) == bot_made, "no refill");
    assert!(spent(person_before, &person) <= 2, "the person's prekeys: {} spent", spent(person_before, &person));
    assert!(spent(bot_before, &bot) <= 2, "the bot's prekeys: {} spent", spent(bot_before, &bot));
    assert!(spent(second_before, &second) <= 2, "the second bot device's: {} spent", spent(second_before, &second));
    assert!(bot.sessions_with(&person_id).iter().all(|s| s.usable && !s.retrying));
    assert!(person.sessions_with(&bot_id).iter().all(|s| s.usable && !s.retrying));
    assert_eq!(person.sessions_with(&bot_id).len(), 2, "one session per bot device");
}

/// A user id for the `i`-th made-up friend.
fn made_up(i: u64) -> String {
    format!("{:032x}", (i as u128 + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835))
}

/// An account of `n` friends, every `blocks`-th of them blocked (`n / step` blocks), written by a device the way a
/// device of before the pages saved them (all in its state, none at the hub yet): what a second device reads.
fn many_friends(n: u64, step: u64) -> (Client, Client) {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let a = register(transport.clone(), "MANYFRIENDS", None, &zk);
    let mut saved = a.saved();
    for i in 0..n {
        let at = i + 1;
        let friend = oyip::seal::storage::Friend {
            name: oyip::seal::storage::Field { value: Some(format!("Friend number {i}")), at },
            removed: oyip::seal::storage::Field { value: false, at },
            blocked: oyip::seal::storage::Field { value: i.is_multiple_of(step), at },
            ..Default::default()
        };
        saved.state.insert_friend_for_tests(&made_up(i), friend);
    }
    saved.state.storage_dirty = true;
    saved.state.storage_paged = false;
    let mut a = Client::restore(transport.clone(), &saved).unwrap();
    a.write_storage().unwrap();
    assert!(a.storage_saved_at().is_some(), "all of it written");
    let mut b = register(transport.clone(), "MANYFRIENDS", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    (a, b)
}

fn assert_whole(b: &Client, n: usize, blocks: usize) {
    let friends = b.friends();
    assert_eq!(friends.len(), n, "every friend on the new device");
    assert_eq!(friends.iter().filter(|f| f.blocked).count(), blocks, "and every block");
    assert!(friends.iter().all(|f| f.name.as_deref().is_some_and(|n| n.starts_with("Friend number"))), "and names");
    let contacts = &b.saved().state.contacts;
    let blocked = friends.iter().filter(|f| f.blocked).all(|f| contacts.get(&f.user).is_some_and(|c| c.blocked));
    assert!(blocked, "the blocks hold there");
}

/// 2,000 friends, 10 blocked: past the 60 KiB record (about 850 friends), each reaches a second device.
#[test]
fn two_thousand_friends_and_their_blocks_reach_a_second_device() {
    let (_, b) = many_friends(2000, 200);
    assert_whole(&b, 2000, 10);
}

/// 6,000 friends, 60 blocked.
#[test]
fn six_thousand_friends_and_their_blocks_reach_a_second_device() {
    let (_, b) = many_friends(6000, 100);
    assert_whole(&b, 6000, 60);
}

/// 10,000 friends; then one change writes one page and the record, not all of them.
#[test]
fn ten_thousand_friends_reach_a_second_device_and_a_change_writes_one_page() {
    let (mut a, mut b) = many_friends(10_000, 1000);
    assert_whole(&b, 10_000, 10);
    let pages = a.saved().state.storage_pages.clone();
    a.set_friend(&made_up(17), Some("Renamed".into()), None).unwrap();
    a.write_storage().unwrap();
    let after = a.saved().state.storage_pages.clone();
    let changed = pages.iter().filter(|(page, v)| after.get(page) != Some(v)).count();
    assert_eq!(changed, 1, "one page written");
    b.sync(0).unwrap();
    let renamed = b.friends().into_iter().find(|f| f.user == made_up(17)).unwrap();
    assert_eq!(renamed.name.as_deref(), Some("Renamed"));
}

/// A device of before the pages reads only the record: it still opens, it still holds what it held, and what such a
/// device adds there reaches a device with pages, which loses nothing of its own.
#[test]
fn a_reader_of_the_record_alone_is_not_broken() {
    let (mut a, mut b) = many_friends(3000, 100);
    let secret = a.account_secret();
    let id = a.user_id();
    let user: Vec<u8> = (0..id.len()).step_by(2).map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap()).collect();
    let response = a.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
    assert_eq!(response.status, 200);
    let stored: oyip::net::api::Storage = oyip::decode(&response.body).unwrap();
    assert!(stored.data.as_slice().len() <= oyip::net::limits::MAX_STORAGE_LEN);
    let mut old = oy_client::storage::open(&secret, &user, stored.data.as_slice()).unwrap();
    // 48 KiB of named friends: some 450 (a device of before held what fit its 60 KiB).
    assert!(old.friends.len() > 400, "the record holds friends as before: {}", old.friends.len());
    let blocks = old.friends.values().filter(|f| f.blocked.value).count();
    assert_eq!(blocks, 30, "every block in the record");
    // The old device adds a friend and writes the record only (as its code does: merged, version + 1).
    old.friends.insert(
        made_up(99_999),
        oyip::seal::storage::Friend {
            removed: oyip::seal::storage::Field { value: false, at: 5 },
            ..Default::default()
        },
    );
    old.version = stored.version + 1;
    let data = oy_client::storage::seal(&secret, &user, &old).unwrap();
    let body = oyip::encode(&oyip::net::api::Storage { version: stored.version, data: data.into() });
    assert_eq!(a.signed_for_tests("PUT", oyip::net::api::STORAGE, &body).unwrap().status, 204);
    b.read_storage_for_tests().unwrap();
    assert_whole_with(&b, 3001);
    // The device with pages writes again: the old device's record keeps what it had, and its friend.
    b.set_friend(&made_up(5), Some("Changed".into()), None).unwrap();
    b.write_storage().unwrap();
    let response = b.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
    let stored: oyip::net::api::Storage = oyip::decode(&response.body).unwrap();
    let again = oy_client::storage::open(&secret, &user, stored.data.as_slice()).unwrap();
    assert!(old.friends.keys().all(|u| again.friends.contains_key(u)), "nothing the old reader had is gone");
}

/// A restart forgets which users the hub's record holds; the next write reads the record to learn them. A read of the
/// version this device holds already must still teach it them: else a change of the record after a restart (here
/// left-handed) waits for a version that never comes and is never written.
#[test]
fn a_record_change_after_a_restart_is_written_though_its_version_is_the_same() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "RESTARTREC", None, &zk);
    a.set_left_handed(true).unwrap();
    a.write_storage().unwrap();
    a.read_storage_for_tests().unwrap();
    let secret = a.account_secret();
    let id = a.user_id();
    let user: Vec<u8> = (0..id.len()).step_by(2).map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap()).collect();
    let record = |c: &mut Client| {
        let response = c.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
        let stored: oyip::net::api::Storage = oyip::decode(&response.body).unwrap();
        (stored.version, oy_client::storage::open(&secret, &user, stored.data.as_slice()).unwrap())
    };
    let (before, held) = record(&mut a);
    assert_eq!(held.left_handed.value, Some(true));
    // The restart: the same device from its save, nothing else written since.
    let mut a = Client::restore(transport, &a.saved()).unwrap();
    a.set_left_handed(false).unwrap();
    a.write_storage().unwrap();
    let (after, held) = record(&mut a);
    assert_eq!(held.left_handed.value, Some(false), "the change after the restart reached the hub");
    assert!(after > before);
}

/// A sync with nothing to write saves nothing (an app's every sync, a bot's every poll): before the pages it did not,
/// and a save of the whole state each time costs a phone its battery and a bot's disk its writes.
#[test]
fn a_sync_with_nothing_to_write_saves_no_state() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Saves(AtomicUsize);
    impl oy_client::Store<oy_client::demo::Demo> for Saves {
        fn save_state(
            &self,
            _: &oy_client::state::State<oy_client::demo::Demo>,
            _: oy_client::signal::Entries,
        ) -> Result<(), String> {
            self.0.fetch_add(1, Ordering::Relaxed);
            Ok(())
        }
    }
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut a = register(ohttp(&url, "duo"), "QUIETSYNC", None, &zk);
    a.maintenance().unwrap();
    a.sync(0).unwrap();
    let saves = Arc::new(Saves(AtomicUsize::new(0)));
    a.persist_to(saves.clone(), [42; 32]).unwrap();
    saves.0.store(0, Ordering::Relaxed);
    for _ in 0..3 {
        assert!(a.sync(0).unwrap().is_empty());
    }
    assert_eq!(saves.0.load(Ordering::Relaxed), 0, "no save for a sync with nothing to write");
}

fn assert_whole_with(b: &Client, n: usize) {
    assert_eq!(b.friends().len(), n);
}

/// Two devices add friends at once, on the same pages: the one writing second is refused those pages, reads them,
/// merges and writes again; both end with all friends. A friend added with no name and no colour (an empty entry)
/// reaches the other device too.
#[test]
fn two_devices_writing_the_same_pages_at_once_both_end_with_every_friend() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "TWOWRITERS", None, &zk);
    a.write_storage().unwrap();
    let mut b = register(transport.clone(), "TWOWRITERS", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    for i in 0..1500 {
        a.set_friend(&made_up(i), Some(format!("A{i}")), None).unwrap();
        b.set_friend(&made_up(10_000 + i), None, None).unwrap();
    }
    a.write_storage().unwrap();
    b.write_storage().unwrap();
    assert!(b.storage_saved_at().is_some(), "b wrote all after merging a's pages");
    a.read_storage_for_tests().unwrap();
    for c in [&a, &b] {
        assert_eq!(c.friends().len(), 3000, "every friend on both");
    }
    let empty = b.friends().into_iter().find(|f| f.user == made_up(10_000)).unwrap();
    assert_eq!((empty.name, empty.color), (None, None));
    assert!(a.saved().state.contacts.get(&made_up(10_007)).is_some_and(|c| c.accepted), "a contact there too");
}

/// A device of the account `secret` registered into a state database of its own, read on demand from the start (as
/// the CLI: `DbStore::read_on_demand`): a link keeps the pages unopened.
fn register_on_demand(transport: Arc<dyn Transport>, name: &str, secret: [u8; 32], zk: &[u8]) -> Client {
    let dir =
        std::env::temp_dir().join(format!("oy-pages2-{}-{}", std::process::id(), oyip::sha256(name.as_bytes())[0]));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let db =
        Arc::new(oy_client::statedb::StateDb::open_fresh(dir.join("state.db"), [7; 32], Arc::new(|_| {})).unwrap());
    let store = Arc::new(oy_client::statedb::DbStore::new(db, None, None).read_on_demand());
    let client =
        Client::register_username_saved(transport, store, [7; 32], name, Some(secret), None, None, Push::none(), None)
            .unwrap();
    ready(client, zk)
}

/// A friend blocked on its page only (the record full of others): a new device that opens no page at its link still
/// drops what they send, and refuses a send to them; a friend's Yo shows as a friend's; the counts are every friend's.
#[test]
fn a_block_on_a_page_not_opened_yet_holds_on_a_new_device() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let transport = ohttp(&url, "duo");
    let mut a = register(transport.clone(), "PAGEDBLOCK", None, &zk);
    a.maintenance().unwrap();
    let mut saved = a.saved();
    for i in 0..3000u64 {
        let name = oyip::seal::storage::Field { value: Some(format!("A named friend {i}")), at: i + 1 };
        let friend = oyip::seal::storage::Friend { name, ..Default::default() };
        saved.state.insert_friend_for_tests(&made_up(i), friend);
    }
    saved.state.storage_paged = false;
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    a.write_storage().unwrap();
    let mut rude = register(transport.clone(), "PAGEDRUDE", None, &zk);
    let mut kind = register(transport.clone(), "PAGEDKIND", None, &zk);
    for person in [&mut rude, &mut kind] {
        person.maintenance().unwrap();
    }
    // The record's last room taken by friends of 64-byte names, so two more of them find none.
    for i in 3000..3200u64 {
        a.set_friend(&made_up(i), Some("F".repeat(64)), None).unwrap();
    }
    a.write_storage().unwrap();
    a.set_friend(kind.user_id(), Some("K".repeat(64)), None).unwrap();
    a.set_friend(rude.user_id(), Some("R".repeat(64)), None).unwrap();
    a.set_blocked(rude.user_id(), true).unwrap();
    a.write_storage().unwrap();
    // Neither in the record (it was full): on their pages only.
    let response = a.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
    let stored: oyip::net::api::Storage = oyip::decode(&response.body).unwrap();
    let id = a.user_id();
    let user: Vec<u8> = (0..id.len()).step_by(2).map(|i| u8::from_str_radix(&id[i..i + 2], 16).unwrap()).collect();
    let record = oy_client::storage::open(&a.account_secret(), &user, stored.data.as_slice()).unwrap();
    let size = serde_json::to_vec(&record).unwrap().len();
    assert!(
        !record.friends.contains_key(rude.user_id()) && !record.friends.contains_key(kind.user_id()),
        "{} friends, {size} bytes",
        record.friends.len()
    );

    let mut b = register_on_demand(transport.clone(), "PAGEDBLOCK", a.account_secret(), &zk);
    b.sync(0).unwrap();
    assert!(!b.saved().state.storage_unopened.is_empty(), "the link opened no page");
    assert_eq!(b.friend_counts(), (3202, 1), "every friend counted, the block too");
    rude.send(b.user_id(), Demo::Text("from the blocked".into())).unwrap();
    kind.send(b.user_id(), Demo::Text("from the kind".into())).unwrap();
    let events = until(&mut b, |e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "from the kind"));
    let shown = |e: &Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "from the blocked");
    assert!(!events.iter().any(shown), "the block held: {events:?}");
    for _ in 0..3 {
        assert!(!b.sync(1).unwrap().iter().any(shown));
        b.acknowledge_only(|_| true);
    }
    assert!(b.saved().state.contacts.get(rude.user_id()).is_none_or(|c| c.blocked), "no unblocked contact of them");
    let request = |e: &Event<Demo>| format!("{e:?}").contains(rude.user_id());
    assert!(!events.iter().any(request), "nothing of theirs shown, no request: {events:?}");
    assert!(matches!(b.send(rude.user_id(), Demo::Text("to the blocked".into())), Err(Error::Blocked)));
    assert!(b.saved().state.contacts.get(kind.user_id()).is_some_and(|c| c.accepted), "a friend, not a request");
}

/// Counts the storage records written.
struct RecordWrites(Arc<dyn Transport>, Arc<std::sync::atomic::AtomicUsize>);

impl Transport for RecordWrites {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if method == "PUT" && path == oyip::net::api::STORAGE {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.0.request(method, path, headers, body)
    }
}

/// Three devices of a stateless account that disagree whether it is in a group (one has it as left, one as joined,
/// one never fetched it) settle: after a few rounds no storage record is written any more. Before, each wrote its own
/// view with a newer time at every sync and woke the others with it, without end.
#[test]
fn devices_that_disagree_on_a_group_stop_writing_the_storage() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport: Arc<dyn Transport> = Arc::new(RecordWrites(ohttp(&url, "duo"), writes.clone()));
    let mut a = register(transport.clone(), "LOOPBOT", None, &zk);
    let pal = register(ohttp(&url, "duo"), "LOOPPAL", None, &zk);
    a.set_stateless().unwrap();
    a.maintenance().unwrap();
    let groups: Vec<String> =
        (0..3).map(|i| a.create_group(&format!("L{i}"), &[pal.user_id().to_owned()]).unwrap().0).collect();
    a.write_storage().unwrap();
    let secret = a.account_secret();
    let mut b = register(transport.clone(), "LOOPBOT", Some(secret), &zk);
    let mut c = register(transport.clone(), "LOOPBOT", Some(secret), &zk);
    for device in [&mut b, &mut c] {
        device.set_stateless().unwrap();
        device.sync(0).unwrap();
        device.maintenance().unwrap();
    }
    // B fetched two of the groups, C one; what they hold then says otherwise than the others.
    b.fetch_stored_group(&groups[0]).unwrap();
    b.fetch_stored_group(&groups[1]).unwrap();
    c.fetch_stored_group(&groups[0]).unwrap();
    let mut saved = b.saved();
    for id in &groups[..2] {
        saved.state.groups.get_mut(id).unwrap().left = true;
    }
    // One of them it stored so, too: later than the others' word.
    let later = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64 + 60_000;
    saved.state.storage.groups.get_mut(&groups[1]).unwrap().removed.set(true, later);
    saved.state.storage_dirty = true;
    saved.state.storage_fetched = false;
    let mut b = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    // That one only B holds: no other device can say B is wrong, B has to ask itself.
    let mut saved = a.saved();
    saved.state.groups.remove(&groups[1]);
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    // One left for real by a device, the others told.
    a.leave_group(&groups[2]).unwrap();
    let minute = std::sync::atomic::AtomicU64::new(0);
    let mut round = || {
        for device in [&mut a, &mut b, &mut c] {
            minutes_later(device, minute.load(std::sync::atomic::Ordering::Relaxed));
            device.sync(1).unwrap();
            device.acknowledge_only(|_| true);
            device.maintenance().unwrap();
        }
    };
    for _ in 0..4 {
        round();
    }
    // A leave one of them has in the storage stands for a minute.
    minute.store(2, std::sync::atomic::Ordering::Relaxed);
    for _ in 0..4 {
        round();
    }
    let settled = writes.load(std::sync::atomic::Ordering::Relaxed);
    for _ in 0..4 {
        round();
    }
    let more = writes.load(std::sync::atomic::Ordering::Relaxed) - settled;
    assert_eq!(more, 0, "{more} records written while idle ({settled} before)");
    // The hub decided: B is in them again.
    assert!(groups[..2].iter().all(|id| !b.saved().state.groups[id].left), "what B held wrong is right again");
    // All three hold the same: the group left is left, the others stand.
    let views: Vec<_> = [&a, &b, &c].iter().map(|d| d.saved().state.storage.groups.clone()).collect();
    assert!(views.windows(2).all(|v| v[0] == v[1]), "the devices hold the same record");
    assert!(views[0][&groups[2]].removed.value, "the one left is left");
    assert!(groups[..2].iter().all(|id| !views[0][id].removed.value), "the others stand");
}

/// A storage marked changed whose record is what the hub has already is not written again.
#[test]
fn a_record_the_hub_has_already_is_not_written_again() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport: Arc<dyn Transport> = Arc::new(RecordWrites(ohttp(&url, "duo"), writes.clone()));
    let mut a = register(transport.clone(), "SAMEREC", None, &zk);
    a.maintenance().unwrap();
    a.set_app_icon(Some("Negative".into())).unwrap();
    a.write_storage().unwrap();
    let before = writes.load(std::sync::atomic::Ordering::Relaxed);
    let mut saved = a.saved();
    saved.state.storage_dirty = true;
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    a.write_storage().unwrap();
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), before, "the same record again");
    assert!(!a.saved().state.storage_dirty, "held by the hub");
    a.set_app_icon(None).unwrap();
    a.write_storage().unwrap();
    assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), before + 1, "a change is");
}

/// Two devices that overwrite each other's record over and over slow down; the last change still goes up.
#[test]
fn devices_that_overwrite_each_other_slow_down() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport: Arc<dyn Transport> = Arc::new(RecordWrites(ohttp(&url, "duo"), writes.clone()));
    let mut a = register(transport.clone(), "PINGPONG", None, &zk);
    a.maintenance().unwrap();
    a.write_storage().unwrap();
    let mut b = register(transport.clone(), "PINGPONG", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    b.maintenance().unwrap();
    let before = writes.load(std::sync::atomic::Ordering::Relaxed);
    for i in 0..60 {
        let device = if i % 2 == 0 { &mut a } else { &mut b };
        device.read_storage_for_tests().unwrap();
        device.set_app_icon(Some(format!("I{i}"))).unwrap();
        device.write_storage().unwrap();
    }
    let written = writes.load(std::sync::atomic::Ordering::Relaxed) - before;
    assert!((8..=40).contains(&written), "{written} of 60 written");
    minutes_later(&mut b, 4);
    b.write_storage().unwrap();
    a.read_storage_for_tests().unwrap();
    assert_eq!(a.app_icon().as_deref(), Some("I59"), "the last change went up");
}

/// An account that moves to the vault's key (day X, spec 2.6) has its record sealed anew under it though the record
/// says just what the hub's does: a record is the same only under the same key. And a new device through a door then
/// reads all of it, the friends on their pages too.
#[test]
fn a_record_that_says_the_same_is_sealed_anew_under_the_vault_key() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp(&url, "dry");
    let mut a = register(transport.clone(), "RESEALER", None, &zk);
    let code = oy_client::backup::new_recovery_key();
    assert!(matches!(a.migrate_to_vault(Some(&code.to_string())).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    a.set_app_icon(Some("red".into())).unwrap();
    a.write_storage().unwrap();
    assert!(!a.saved().state.storage_vault_only, "a dry run: under the account's key");
    // Read in the dry run with a write still to go, then day X.
    let mut saved = a.saved();
    saved.state.storage_dirty = true;
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    a.read_storage_for_tests().unwrap();
    a.set_vault_enforced(true).unwrap();
    a.write_storage().unwrap();
    assert!(a.saved().state.storage_vault_only, "sealed anew under the vault's key");
    a.vault_sync().unwrap();
    let pool = oyip::seal::backup::parse_recovery_key(&code.to_string()).unwrap();
    let mut b = through(transport.clone(), &DoorSecret::recovery_key(&pool), &zk);
    b.sync(0).unwrap();
    assert_eq!(b.app_icon(), Some("red".into()), "a new device opens it");
}

/// The hub's answers to group requests, or to what their credential needs, replaced while set: a status and a body, or
/// nothing at all. How many group requests were asked, too.
#[derive(Default)]
struct Answers {
    groups: Option<Result<Response, String>>,
    credential: Option<Result<Response, String>>,
    /// Only the next group request.
    once: bool,
    /// The requests after so many fail on the way.
    offline_after: Option<usize>,
    asked: usize,
    /// How many credentials.
    credentials: usize,
    /// The asking device's clock (ms), and what it is set to while a group request is under way.
    clock: Option<(Arc<std::sync::atomic::AtomicU64>, u64)>,
}
struct GroupAnswers(Arc<dyn Transport>, Arc<std::sync::Mutex<Answers>>);

impl Transport for GroupAnswers {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let mut set = self.1.lock().unwrap();
        if method == "POST" && path.starts_with(&format!("{}/", oyip::net::api::GROUPS)) {
            set.asked += 1;
            if let Some((clock, to)) = &set.clock {
                clock.store(*to, std::sync::atomic::Ordering::Relaxed);
            }
            if set.offline_after.is_some_and(|n| set.asked > n) {
                return Err("offline".into());
            }
            let answer = if set.once { set.groups.take() } else { set.groups.clone() };
            if let Some(answer) = answer {
                return answer;
            }
        }
        if path == oyip::net::api::GROUP_AUTH {
            set.credentials += 1;
            if let Some(answer) = set.credential.clone() {
                return answer;
            }
        }
        drop(set);
        self.0.request(method, path, headers, body)
    }
}

/// A group is left only when the hub says this account is no member of it. A credential it does not take, an error of
/// any other kind, a page of something on the way, an answer that cannot be read, no answer: the group stays as it was,
/// here and in the storage, and is fetched once the hub answers again. Before, each refusal but a few marked it left.
#[test]
fn a_group_is_left_only_when_the_hub_says_so() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let transport: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(transport.clone(), "STAYER", None, &zk);
    let pal = register(ohttp(&url, "duo"), "STAYPAL", None, &zk);
    a.maintenance().unwrap();
    let (id, _) = a.create_group("Stays", &[pal.user_id().to_owned()]).unwrap();
    a.write_storage().unwrap();
    let saved = a.saved();
    let says = |status: u16, body: &str| Some(Ok(Response { status, body: body.as_bytes().to_vec() }));
    let none = || Some(Err("offline".to_owned()));
    // The group as if this account were not in it, to one the hub let in as a member; as a `409` too.
    let state = oyip::net::api::GroupState { revision: 50, title: Vec::new().into(), members: Vec::new() };
    let without = oyip::encode(&oyip::net::api::GroupAnswer { state, endorsements: Vec::new().into() });
    let bare = |status: u16| Some(Ok(Response { status, body: without.clone() }));
    // (group requests, the credential, only the next one)
    let cases = [
        (says(400, ""), None, false),
        (says(401, ""), None, false),
        (says(403, "<html>blocked</html>"), None, false),
        (says(404, "<html>not found</html>"), None, false),
        (says(403, "proof"), None, false), // a proof that does not hold, as the hub says it
        (says(404, "app"), None, false),
        (says(403, ""), None, true), // a credential grown old: the next one, fresh, is taken
        (says(413, ""), None, false),
        (says(429, ""), None, false),
        (says(500, ""), None, false),
        (says(503, ""), None, false),
        (says(200, "not a group"), None, false),
        (bare(200), None, false),
        (bare(409), None, true),
        (none(), None, false),
        (None, says(400, ""), false),
        (None, says(403, ""), false),
        (None, says(404, ""), false),
        (None, says(503, ""), false),
        (None, says(200, "not a credential"), false),
        (None, none(), false),
    ];
    for (n, (groups, credential, once)) in cases.into_iter().enumerate() {
        let what = format!("case {n}: {groups:?} / {credential:?}");
        // A newer revision named: fetched with the next sync. And a change by this device.
        let mut named = saved.clone();
        named.state.groups.get_mut(&id).unwrap().named += 1;
        for change in if once { vec![true] } else { vec![false, true] } {
            // The change itself is asked, not a fetch before it.
            let state = if change { &saved } else { &named };
            let mut a = ready(Client::restore(transport.clone(), state).unwrap(), &zk);
            if once {
                // Today's credential in hand already.
                a.rename_group(&id, "warm").unwrap();
                a.pass_time_for_tests(120_000);
            }
            *answers.lock().unwrap() =
                Answers { groups: groups.clone(), credential: credential.clone(), once, ..Default::default() };
            if change {
                let _ = a.rename_group(&id, &format!("N{n}"));
            }
            let _ = a.sync(0);
            let _ = a.sync(0);
            let state = a.saved().state;
            let group = state.groups.get(&id).unwrap_or_else(|| panic!("{what}: forgotten"));
            assert!(!group.left && group.accepted, "{what}: left (change {change})");
            assert!(!state.storage.groups[&id].removed.value, "{what}: left in the storage (change {change})");
            *answers.lock().unwrap() = Answers::default();
            a.pass_time_for_tests(2 * 3_600_000);
            minutes_later(&mut a, 120);
            a.sync(0).unwrap();
            let state = a.saved().state;
            assert!(state.groups[&id].named <= state.groups[&id].revision, "{what}: fetched again");
        }
    }
    // The hub's own word: this account left it on another device.
    let mut b = register(transport.clone(), "STAYER", Some(a.account_secret()), &zk);
    b.sync(0).unwrap();
    b.leave_group(&id).unwrap();
    let mut named = saved.clone();
    named.state.groups.get_mut(&id).unwrap().named += 100;
    let mut a = ready(Client::restore(transport.clone(), &named).unwrap(), &zk);
    a.sync(0).unwrap();
    assert!(a.saved().state.groups[&id].left, "no member any more");
    // Learned by a change, the fetch that tells why lost on the way: asked again, and left then.
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    *answers.lock().unwrap() = Answers { offline_after: Some(1), ..Default::default() };
    assert!(a.rename_group(&id, "late").is_err());
    assert!(!a.saved().state.groups[&id].left, "not known yet");
    *answers.lock().unwrap() = Answers::default();
    a.sync(0).unwrap();
    assert!(a.saved().state.groups[&id].left, "no member any more, known with the next sync");
}

/// A group two devices disagree on is asked of the hub once a minute, also while the hub answers with an error.
#[test]
fn a_group_rechecked_is_asked_once_a_minute_though_the_hub_fails() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let transport: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(transport.clone(), "RECHECK", None, &zk);
    let pal = register(ohttp(&url, "duo"), "RECHECKPAL", None, &zk);
    a.maintenance().unwrap();
    let (id, _) = a.create_group("Asked", &[pal.user_id().to_owned()]).unwrap();
    a.write_storage().unwrap();
    for failing in [
        Ok(Response { status: 429, body: Vec::new() }),
        Ok(Response { status: 503, body: Vec::new() }),
        Ok(Response { status: 400, body: Vec::new() }),
        Err("offline".to_owned()),
    ] {
        let mut saved = a.saved();
        saved.state.groups.get_mut(&id).unwrap().left = true;
        saved.state.storage_fetched = false;
        let mut c = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
        *answers.lock().unwrap() = Answers { groups: Some(failing.clone()), ..Default::default() };
        for _ in 0..6 {
            let _ = c.sync(0);
        }
        assert_eq!(answers.lock().unwrap().asked, 1, "{failing:?}: once, not at every sync");
        minutes_later(&mut c, 2);
        c.pass_time_for_tests(120_000);
        for _ in 0..6 {
            let _ = c.sync(0);
        }
        assert_eq!(answers.lock().unwrap().asked, 2, "{failing:?}: again a minute on");
        *answers.lock().unwrap() = Answers::default();
        minutes_later(&mut c, 4);
        c.pass_time_for_tests(3_600_000);
        c.sync(0).unwrap();
        c.sync(0).unwrap();
        assert!(!c.saved().state.groups[&id].left, "{failing:?}: the hub decided");
    }
}

/// An account's two devices, both holding a group with `pal` in it, the first's and the second's transports as given:
/// a group left clears on the other device.
fn two_in_a_group(
    first: Arc<dyn Transport>,
    second: Arc<dyn Transport>,
    pal: &mut Client,
    name: &str,
    zk: &[u8],
) -> (Client, Client, String) {
    let mut a = register(first, name, None, zk);
    a.maintenance().unwrap();
    let (id, _) = a.create_group("Both", &[pal.user_id().to_owned()]).unwrap();
    a.write_storage().unwrap();
    let mut b = register(second, name, Some(a.account_secret()), zk);
    b.sync(0).unwrap();
    b.fetch_stored_group(&id).unwrap();
    assert!(in_it(&a, &id) && in_it(&b, &id), "both hold it");
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    (a, b, id)
}

/// Whether the device has itself in the group, and the account's storage as it holds it says the same.
fn in_it(c: &Client, id: &str) -> bool {
    let state = c.saved().state;
    let left = state.groups[id].left;
    assert_eq!(state.storage.groups[id].removed.value, left, "the storage as the group");
    !left
}

/// Two rounds as the app makes them; whether the app is told the group changed.
fn told(c: &mut Client, id: &str) -> bool {
    let mut events = Vec::new();
    for _ in 0..2 {
        events.extend(c.sync(0).unwrap());
        c.acknowledge_only(|_| true);
        events.extend(c.maintenance().unwrap());
        c.acknowledge_only(|_| true);
    }
    events.iter().any(|e| matches!(e, Event::GroupChanged { group } if group == id))
}

/// A group left on one device, by the member another removed, or ended by its last member, is left on the account's
/// other device with its next read of the storage: the app is told once, and nothing of it is written or asked after.
/// One the account is added to again comes back on both.
#[test]
fn a_group_left_clears_on_the_accounts_other_device_and_comes_back_when_added_again() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "CLEARPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let second: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let settled = |b: &mut Client, id: &str| {
        let asked = answers.lock().unwrap().asked;
        for minute in 1..4 {
            minutes_later(b, 60 + 2 * minute);
            assert!(!told(b, id), "told once");
        }
        assert_eq!(answers.lock().unwrap().asked, asked, "nothing more to ask");
        assert!(!in_it(b, id));
    };
    // Left on the first device.
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "CLEARONE", &zk);
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    minutes_later(&mut b, 60);
    assert!(told(&mut b, &id), "the app is told");
    assert!(!in_it(&b, &id));
    settled(&mut b, &id);
    // Leaving it there too is done already, no error.
    b.leave_group(&id).unwrap();
    // Added again by the member left: both have it.
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    pal.accept_group(&id).unwrap();
    pal.add_to_group(&id, &[a.user_id().to_owned()]).unwrap();
    for device in [&mut a, &mut b] {
        assert!(told(device, &id), "back");
        let state = device.saved().state;
        assert!(!state.groups[&id].left && state.groups[&id].members.len() == 2);
    }
    // In the storage again too, once the leave there is surely older than what the hub says.
    for minute in [200, 202] {
        minutes_later(&mut a, minute);
        minutes_later(&mut b, minute);
        told(&mut a, &id);
        told(&mut b, &id);
    }
    assert!(in_it(&a, &id) && in_it(&b, &id));

    // Removed by a member: both hear of it.
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    pal.remove_from_group(&id, &[a.user_id().to_owned()]).unwrap();
    for device in [&mut a, &mut b] {
        assert!(told(device, &id), "removed");
        assert!(!in_it(device, &id));
    }

    // Ended by its last member: `404`, the same.
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second, &mut pal, "CLEARTWO", &zk);
    pal.leave_group(&id).unwrap();
    told(&mut a, &id);
    told(&mut b, &id);
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    minutes_later(&mut b, 60);
    assert!(told(&mut b, &id), "ended");
    assert!(!in_it(&b, &id));
    settled(&mut b, &id);
}

/// A change of a group reaches the account's other device as it does the members: that one asks the hub and sends to a
/// member just added, never to the list of before. It tells nobody of it: neither device asks or sends again.
#[test]
fn a_member_added_on_one_device_gets_what_the_other_sends_next() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "ADDPAL", None, &zk);
    let mut new = register(ohttp(&url, "duo"), "ADDNEW", None, &zk);
    let answers = [(); 2].map(|()| Arc::new(std::sync::Mutex::new(Answers::default())));
    let [first, second] =
        [0, 1].map(|i| -> Arc<dyn Transport> { Arc::new(GroupAnswers(ohttp(&url, "duo"), answers[i].clone())) });
    let (mut a, mut b, id) = two_in_a_group(first, second, &mut pal, "ADDONE", &zk);
    assert_eq!(a.own_devices().unwrap().len(), 2);
    a.sync(0).unwrap();
    a.maintenance().unwrap();
    told(&mut b, &id);

    // Before the new member said a word: its yes is a change of its own, which it tells everyone.
    a.add_to_group(&id, &[new.user_id().to_owned()]).unwrap();
    // What came is read, no more: no storage, no later round.
    b.sync(0).unwrap();
    b.acknowledge_only(|_| true);
    assert_eq!(b.groups().iter().find(|g| g.id == id).unwrap().members.len(), 3, "the other device has the new list");
    b.send_group(&id, Demo::Text("to all three".into())).unwrap();
    let mut got = new.sync(0).unwrap();
    new.acknowledge_only(|_| true);
    got.extend(new.accept_group(&id).unwrap());
    got.extend(new.sync(0).unwrap());
    new.acknowledge_only(|_| true);
    assert!(
        got.iter().any(|e| matches!(e, Event::GroupMessage { group, user, .. } if *group == id && user == a.user_id())),
        "the new member has it: {got:?}"
    );
    for _ in 0..2 {
        told(&mut a, &id);
        told(&mut b, &id);
    }

    // Renamed on the other one, nobody else says a word: heard of on the first. Then both are at rest.
    b.rename_group(&id, "Three").unwrap();
    assert!(told(&mut a, &id), "told");
    assert_eq!(a.groups().iter().find(|g| g.id == id).unwrap().name, "Three");
    told(&mut b, &id);
    let asked = || [0, 1].map(|i| answers[i].lock().unwrap().asked);
    let before = asked();
    for _ in 0..3 {
        assert!(!told(&mut a, &id) && !told(&mut b, &id), "no news of its own making");
    }
    assert_eq!(asked(), before, "nothing more to ask");
    assert!(a.saved().state.outbox.is_empty() && b.saved().state.outbox.is_empty());
}

/// A line that breaks off once the hub took a new group, or a change of one.
struct BreaksAfterGroup(Arc<dyn Transport>, std::sync::atomic::AtomicBool);

impl Transport for BreaksAfterGroup {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.1.load(SeqCst) {
            return Err("offline".into());
        }
        let answer = self.0.request(method, path, headers, body);
        if method == "PUT" && path.starts_with("/v1/groups/") {
            self.1.store(true, SeqCst);
        }
        answer
    }
}

/// The app ends after the hub took a new group and before its members were told: they are the next time it runs, not
/// only with the first Yo in it.
#[test]
fn a_new_group_whose_word_was_cut_off_is_told_the_next_time() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "UNTOLDPAL", None, &zk);
    let line = Arc::new(BreaksAfterGroup(ohttp(&url, "duo"), Default::default()));
    let mut a = register(line, "UNTOLD", None, &zk);
    a.maintenance().unwrap();
    let _ = a.create_group("Cut", &[pal.user_id().to_owned()]);
    let saved = a.saved();
    let id = saved.state.groups.keys().next().expect("made").clone();
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    assert!(pal.groups().is_empty(), "nobody told it");
    let mut a = ready(Client::restore(ohttp(&url, "duo"), &saved).unwrap(), &zk);
    a.sync(0).unwrap();
    pal.sync(0).unwrap();
    assert_eq!(pal.groups().into_iter().map(|g| g.id).collect::<Vec<_>>(), [id], "told now");
}

/// Both devices leave the same group at once, neither knowing of the other: the second is out of it as it asked, no
/// error, whether the group goes on (`403`) or ended with the first (`404`).
#[test]
fn two_devices_leaving_a_group_at_once_are_both_out() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "ATONCEPAL", None, &zk);
    for (name, alone) in [("ATONCEONE", false), ("ATONCETWO", true)] {
        let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), ohttp(&url, "duo"), &mut pal, name, &zk);
        if alone {
            pal.leave_group(&id).unwrap();
            told(&mut a, &id);
            told(&mut b, &id);
        }
        a.leave_group(&id).unwrap();
        b.leave_group(&id).expect("out of it, as asked");
        a.write_storage().unwrap();
        b.write_storage().unwrap();
        assert!(!in_it(&a, &id) && !in_it(&b, &id));
    }
}

/// The other device learns from the storage that the group was left, and asks a node whose copy is a moment behind
/// (it still has the account in the group), or one that cannot answer: neither puts the group back into the storage
/// nor takes it for left; asked again a minute later it is left. Before, the old answer was stored as joined over the
/// leave.
#[test]
fn a_node_a_moment_behind_does_not_undo_a_leave() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "BEHINDPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let kept = Arc::new(std::sync::Mutex::new(None));
    let second: Arc<dyn Transport> =
        Arc::new(GroupAnswers(Arc::new(Keeps(ohttp(&url, "duo"), kept.clone())), answers.clone()));
    for (name, unable) in [("BEHINDONE", false), ("BEHINDTWO", true)] {
        let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, name, &zk);
        let old = kept.lock().unwrap().clone().expect("b fetched it");
        a.leave_group(&id).unwrap();
        a.write_storage().unwrap();
        let answer = if unable { Response { status: 503, body: Vec::new() } } else { old };
        *answers.lock().unwrap() = Answers { groups: Some(Ok(answer)), ..Default::default() };
        minutes_later(&mut b, 60);
        let _ = b.sync(0);
        let _ = b.maintenance();
        assert_eq!(answers.lock().unwrap().asked, 1, "asked, once");
        let state = b.saved().state;
        assert!(!state.groups[&id].left, "not taken for left");
        assert!(state.storage.groups[&id].removed.value, "the leave stands in the storage");
        a.read_storage_for_tests().unwrap();
        assert!(!in_it(&a, &id), "and at the first device");
        *answers.lock().unwrap() = Answers::default();
        minutes_later(&mut b, 62);
        assert!(told(&mut b, &id));
        assert!(!in_it(&b, &id), "left, a minute on");
    }
}

/// A device whose every process ends after one call (a notification service, a worker, a one-shot tool), its state read
/// again from the store by the next: a group left on another device is left with the first that reads the storage; the
/// hub not answering then, or a node a moment behind, with one a minute later, and not asked at each in between.
#[test]
fn a_group_left_clears_though_every_process_ends_after_one_call() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let pal = register(ohttp(&url, "duo"), "ENDSPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let kept = Arc::new(std::sync::Mutex::new(None));
    let second: Arc<dyn Transport> =
        Arc::new(GroupAnswers(Arc::new(Keeps(ohttp(&url, "duo"), kept.clone())), answers.clone()));
    for (n, sync) in [true, false].into_iter().enumerate() {
        for (first, name) in ["ENDSNOW", "ENDSOFF", "ENDSBEHIND"].into_iter().enumerate() {
            let what = format!("{name}, sync {sync}");
            *answers.lock().unwrap() = Answers::default();
            let mut a = register(ohttp(&url, "duo"), &format!("{name}{n}"), None, &zk);
            a.maintenance().unwrap();
            let (id, _) = a.create_group("Both", &[pal.user_id().to_owned()]).unwrap();
            a.write_storage().unwrap();
            let store = Arc::new(Memory::<Demo>::default());
            let secret = Some(a.account_secret());
            let b = Client::register_username_saved(
                second.clone(),
                store.clone(),
                [9; 32],
                &format!("{name}{n}"),
                secret,
                None,
                None,
                Push::none(),
                None,
            );
            let mut b = ready(b.unwrap(), &zk);
            b.sync(0).unwrap();
            b.fetch_stored_group(&id).unwrap();
            a.leave_group(&id).unwrap();
            a.write_storage().unwrap();
            let groups = match first {
                0 => None,
                1 => Some(Err("offline".to_owned())),
                _ => Some(Ok(kept.lock().unwrap().clone().expect("b fetched it"))),
            };
            *answers.lock().unwrap() = Answers { groups, ..Default::default() };
            let wall =
                || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
            let call = |c: &mut Client, seconds: u64| {
                c.set_clock(Arc::new(move || wall() + seconds * 1000));
                let _ = if sync { c.sync(0) } else { c.maintenance() };
            };
            // The first with the store: what is saved when it ends, not what it held.
            call(&mut b, 4000);
            drop(b);
            let mut saved = store.last().unwrap();
            let left = |saved: &oy_client::Saved<Demo>| saved.state.groups[&id].left;
            assert_eq!(answers.lock().unwrap().asked, 1, "{what}: asked in the call that read the storage");
            assert_eq!(left(&saved), first == 0, "{what}: after the first");
            assert!(saved.state.storage.groups[&id].removed.value, "{what}: the leave stands");
            for (seconds, asked, out) in [(4010, 1, false), (4020, 1, false), (4070, 2, true), (4080, 2, true)] {
                if seconds == 4070 {
                    answers.lock().unwrap().groups = None;
                }
                let mut c = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
                call(&mut c, seconds);
                saved = c.saved();
                let asked = if first == 0 { 1 } else { asked };
                assert_eq!(answers.lock().unwrap().asked, asked, "{what}: asked by {seconds}");
                assert_eq!(left(&saved), out || first == 0, "{what}: by {seconds}");
            }
            assert!(saved.state.storage.groups[&id].removed.value, "{what}: left in the storage");
        }
    }
}

/// A group whose fetch the hub refused waits a pause; one that was fetched since otherwise (a change here) does not: a
/// newer revision named then is fetched with the same sync.
#[test]
fn a_group_fetched_again_waits_no_pause_of_before() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let transport: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(transport.clone(), "PAUSED", None, &zk);
    let mut pal = register(ohttp(&url, "duo"), "PAUSEDPAL", None, &zk);
    a.maintenance().unwrap();
    let (id, _) = a.create_group("One", &[pal.user_id().to_owned()]).unwrap();
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    pal.accept_group(&id).unwrap();
    a.sync(0).unwrap();
    let mut saved = a.saved();
    saved.state.groups.get_mut(&id).unwrap().named += 1;
    let mut a = ready(Client::restore(transport, &saved).unwrap(), &zk);
    answers.lock().unwrap().groups = Some(Ok(Response { status: 400, body: Vec::new() }));
    a.sync(0).unwrap();
    let asked = answers.lock().unwrap().asked;
    a.sync(0).unwrap();
    assert_eq!(answers.lock().unwrap().asked, asked, "it waits");
    answers.lock().unwrap().groups = None;
    a.rename_group(&id, "Two").unwrap();
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    pal.rename_group(&id, "Three").unwrap();
    a.sync(1).unwrap();
    assert_eq!(a.saved().state.groups[&id].name, "Three", "fetched at once");
}

/// A word that a group is at a revision it is not at, from a member and from a contact in no group: the group is looked
/// up once for each (a fetch, and once more at the newest, as the copy may be the one behind), and not again.
#[test]
fn a_word_of_a_revision_that_is_not_there_costs_one_look() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let transport: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(transport, "LIEDTO", None, &zk);
    let mut member = register(ohttp(&url, "duo"), "LIAR", None, &zk);
    let mut contact = register(ohttp(&url, "duo"), "LIARTOO", None, &zk);
    let me = a.user_id().to_owned();
    a.set_friend(contact.user_id(), None, None).unwrap();
    contact.set_friend(&me, None, None).unwrap();
    let (id, _) = a.create_group("CREW", &[member.user_id().to_owned()]).unwrap();
    for _ in 0..2 {
        for c in [&mut a, &mut member, &mut contact] {
            told(c, &id);
        }
    }
    member.accept_group(&id).unwrap();
    told(&mut a, &id);
    let group = a.saved().state.groups[&id].clone();
    let key: [u8; 32] = (0..32)
        .map(|i| u8::from_str_radix(&group.key[2 * i..2 * i + 2], 16).unwrap())
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    for (who, liar) in [("a member", &mut member), ("a contact", &mut contact)] {
        let lie = Demo::Control(oyip::seal::control::Control::Group(oyip::seal::control::GroupTag {
            key,
            revision: u32::MAX,
        }));
        let before = answers.lock().unwrap().asked;
        liar.send_as_it_is_for_tests(&me, lie).unwrap();
        told(&mut a, &id);
        assert_eq!(answers.lock().unwrap().asked, before + 2, "{who}: one look");
        for _ in 0..3 {
            told(&mut a, &id);
        }
        assert_eq!(answers.lock().unwrap().asked, before + 2, "{who}: and no other");
        let now = &a.saved().state.groups[&id];
        assert_eq!((now.revision, now.named, now.left), (group.revision, group.revision, false), "{who}");
    }
}

/// The device as its next process has it: what was saved, read again.
fn again(c: Client, transport: &Arc<dyn Transport>, zk: &[u8], minute: u64) -> Client {
    let mut c = ready(Client::restore(transport.clone(), &c.saved()).unwrap(), zk);
    minutes_later(&mut c, minute);
    c
}

fn leave_in_storage(c: &Client, id: &str) -> bool {
    c.saved().state.storage.groups[id].removed.value
}

/// An answer that this account is in a group another device just left, from a node a moment behind, changes nothing in
/// the storage, whatever the hub was asked for (a check, a newer revision named, a Yo to the group, a change), how
/// often, and though the device was restarted between any two steps or its clock set back. And so for the next leave.
#[test]
fn a_leave_stands_against_an_answer_of_before_however_it_was_asked() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "STANDSPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let kept = Arc::new(std::sync::Mutex::new(None));
    let second: Arc<dyn Transport> =
        Arc::new(GroupAnswers(Arc::new(Keeps(ohttp(&url, "duo"), kept.clone())), answers.clone()));
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "STANDS", &zk);
    for leave in 0..2_u64 {
        let start = 100 + leave * 100;
        // B's clock is set back by hours before its second leave's checks.
        let start = if leave == 1 { 20 } else { start };
        a.leave_group(&id).unwrap();
        a.write_storage().unwrap();
        let old = kept.lock().unwrap().clone().expect("b fetched it");
        *answers.lock().unwrap() = Answers { groups: Some(Ok(old)), ..Default::default() };
        b = again(b, &second, &zk, start);
        b.read_storage_for_tests().unwrap();
        for how in ["check", "named", "send", "change", "check"] {
            let mut saved = b.saved();
            let group = saved.state.groups.get_mut(&id).unwrap();
            match how {
                "named" => group.named = group.revision + 1,
                "send" => group.endorsed_until = 0,
                _ => {}
            }
            b = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
            minutes_later(&mut b, start);
            let _ = match how {
                "send" => b.send_group(&id, Demo::Text("late".into())),
                "change" => b.rename_group(&id, "Late"),
                _ => b.sync(0),
            };
            assert!(leave_in_storage(&b, &id), "leave {leave}, {how}: it stands");
            b = again(b, &second, &zk, start);
            let _ = b.write_storage();
            assert!(leave_in_storage(&b, &id), "leave {leave}, {how}: and at the hub");
        }
        *answers.lock().unwrap() = Answers::default();
        b = again(b, &second, &zk, start + 2);
        let _ = b.sync(0);
        assert!(!in_it(&b, &id), "leave {leave}: left");
        // Added again: in it on both, a minute later in the storage.
        pal.sync(0).unwrap();
        pal.acknowledge_only(|_| true);
        pal.add_to_group(&id, &[a.user_id().to_owned()]).unwrap();
        for minute in [start + 4, start + 6, start + 8] {
            minutes_later(&mut a, minute);
            told(&mut a, &id);
            b = again(b, &second, &zk, minute);
            told(&mut b, &id);
        }
        assert!(in_it(&a, &id) && in_it(&b, &id), "leave {leave}: back");
    }
}

/// Left on one device, added again and said yes to on the other, all within seconds: the yes is the person's own, so it
/// is in the storage at once and the first device is in the group again. A yes to a group the account is out of
/// meanwhile does not stay: the hub says so in the same call.
#[test]
fn a_yes_right_after_a_leave_on_the_other_device_counts_at_once() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "YESSOONPAL", None, &zk);
    let second: Arc<dyn Transport> = ohttp(&url, "duo");
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "YESSOON", &zk);
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    pal.sync(0).unwrap();
    pal.acknowledge_only(|_| true);
    pal.add_to_group(&id, &[a.user_id().to_owned()]).unwrap();
    b.read_storage_for_tests().unwrap();
    told(&mut b, &id);
    // As a member who never had this account's key adds it: a request.
    let request = |b: Client| {
        let mut saved = b.saved();
        let group = saved.state.groups.get_mut(&id).unwrap();
        (group.left, group.accepted, group.keyed) = (false, false, false);
        ready(Client::restore(second.clone(), &saved).unwrap(), &zk)
    };
    b = request(b);
    assert!(leave_in_storage(&b, &id), "the leave of a moment ago");
    b.accept_group(&id).unwrap();
    b.write_storage().unwrap();
    assert!(in_it(&b, &id), "joined, in the storage too");
    a.read_storage_for_tests().unwrap();
    assert!(!leave_in_storage(&a, &id), "and there for the other device");
    told(&mut a, &id);
    assert!(in_it(&a, &id));

    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    b.read_storage_for_tests().unwrap();
    b = request(b);
    b.accept_group(&id).unwrap();
    b.write_storage().unwrap();
    assert!(b.saved().state.groups[&id].left && leave_in_storage(&b, &id), "out of it: the hub's word");
}

/// So also when the clock is set back while the hub is asked, by less than the leave takes to settle or by more; and
/// the hub is asked again a minute later, not at once.
#[test]
fn a_leave_stands_though_the_clock_is_set_back_while_the_hub_is_asked() {
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "SETBACKPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let kept = Arc::new(std::sync::Mutex::new(None));
    let second: Arc<dyn Transport> =
        Arc::new(GroupAnswers(Arc::new(Keeps(ohttp(&url, "duo"), kept.clone())), answers.clone()));
    let (mut a, b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "SETBACK", &zk);
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    let old = kept.lock().unwrap().clone().expect("b fetched it");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
    let start = now + 3 * 3_600_000;
    for back in [5_000, 15_000, 3_600_000] {
        let clock = Arc::new(AtomicU64::new(start));
        let mut b = ready(Client::restore(second.clone(), &b.saved()).unwrap(), &zk);
        let read = clock.clone();
        b.set_clock(Arc::new(move || read.load(Relaxed)));
        let step = Some((clock.clone(), start - back));
        *answers.lock().unwrap() = Answers { groups: Some(Ok(old.clone())), clock: step, ..Default::default() };
        b.read_storage_for_tests().unwrap();
        for _ in 0..3 {
            b.write_storage().unwrap();
            assert!(leave_in_storage(&b, &id), "{back} ms back: it stands");
        }
        assert_eq!(answers.lock().unwrap().asked, 1, "{back} ms back: once");
        *answers.lock().unwrap() = Answers::default();
        clock.store(start - back + 61_000, Relaxed);
        b.write_storage().unwrap();
        assert!(b.saved().state.groups[&id].left, "{back} ms back: settled a minute on");
    }
}

/// A group both named newer and left on the other device, refused by the hub: asked once a pass, not again for the
/// check, and next after the saved pause. The leave stands meanwhile and is settled after it, also after the longest.
#[test]
fn a_leave_to_settle_waits_for_the_pause_after_a_refusal() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "PAUSEDPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let second: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "PAUSED", &zk);
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    minutes_later(&mut b, 60);
    b.read_storage_for_tests().unwrap();
    let mut saved = b.saved();
    let group = saved.state.groups.get_mut(&id).unwrap();
    group.named = group.revision + 1;
    let mut b = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
    let refused = Some(Ok(Response { status: 403, body: "proof".into() }));
    *answers.lock().unwrap() = Answers { groups: refused, ..Default::default() };
    // Pauses of one minute, two and four.
    for (minute, asked) in [(60, 1), (61, 2), (62, 2), (63, 3), (64, 3), (65, 3), (66, 3)] {
        b = again(b, &second, &zk, minute);
        let _ = b.maintenance();
        assert_eq!(answers.lock().unwrap().asked, asked, "minute {minute}");
        assert!(leave_in_storage(&b, &id) && !b.saved().state.groups[&id].left, "minute {minute}: it stands");
    }
    // The hub takes it again: only the check is open, after a pause of an hour.
    let mut saved = b.saved();
    let group = saved.state.groups.get_mut(&id).unwrap();
    (group.named, group.check.pause) = (group.revision, 3_600_000);
    let mut b = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
    *answers.lock().unwrap() = Answers::default();
    for (minute, asked) in [(63 + 58, 0), (63 + 60, 1)] {
        b = again(b, &second, &zk, minute);
        let _ = b.maintenance();
        assert_eq!(answers.lock().unwrap().asked, asked, "minute {minute}");
        assert_eq!(b.saved().state.groups[&id].left, asked == 1, "minute {minute}: settled after the pause");
        assert!(leave_in_storage(&b, &id), "minute {minute}");
    }
}

/// The hub cannot answer for hours after the other device's leave: nothing changes and the question stays, over
/// restarts; its first word after settles it, one way or the other. So from a state of before the check was saved.
#[test]
fn a_leave_is_settled_by_the_first_word_after_a_long_outage() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut pal = register(ohttp(&url, "duo"), "OUTAGEPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let second: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    for (name, added_again) in [("OUTAGEONE", false), ("OUTAGETWO", true)] {
        let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, name, &zk);
        a.leave_group(&id).unwrap();
        a.write_storage().unwrap();
        answers.lock().unwrap().groups = Some(Ok(Response { status: 503, body: Vec::new() }));
        for minute in [60, 61, 100, 300, 600] {
            b = again(b, &second, &zk, minute);
            told(&mut b, &id);
            assert!(leave_in_storage(&b, &id) && !b.saved().state.groups[&id].left, "nothing known at {minute}");
        }
        if added_again {
            pal.sync(0).unwrap();
            pal.acknowledge_only(|_| true);
            pal.add_to_group(&id, &[a.user_id().to_owned()]).unwrap();
        }
        *answers.lock().unwrap() = Answers::default();
        b = again(b, &second, &zk, 602);
        told(&mut b, &id);
        assert_eq!(in_it(&b, &id), added_again, "{name}: settled");
        // Added again: the newer revision named and the own key put in are requests too.
        assert!(answers.lock().unwrap().asked <= if added_again { 3 } else { 1 }, "{name}: at once");
    }
    // As v0.8.0 left it: a leave in the storage, the group to be fetched, nothing of when.
    let (mut a, b, id) = two_in_a_group(ohttp(&url, "duo"), second.clone(), &mut pal, "OUTAGEOLD", &zk);
    let mut saved = b.saved();
    let group = saved.state.groups.get_mut(&id).unwrap();
    (group.named, group.check) = (group.revision + 1, Default::default());
    let removed = &mut saved.state.storage.groups.get_mut(&id).unwrap().removed;
    removed.set(true, removed.at + 1);
    let mut b = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
    b.sync(0).unwrap();
    assert!(leave_in_storage(&b, &id), "learned of only now");
    b = again(b, &second, &zk, 2);
    b.sync(0).unwrap();
    assert!(in_it(&b, &id), "never left: the hub decides a minute on");
    minutes_later(&mut a, 60);
    told(&mut a, &id);
    assert!(in_it(&a, &id));
}

/// A stranger's group is a request on each device of the account. Yes said on one counts on the other, which shows the
/// group's Yos though it takes no requests. A request to a group left before is asked for no more than once.
#[test]
fn a_group_said_yes_to_on_one_device_is_joined_on_the_other() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let mut stranger = register(ohttp(&url, "duo"), "YESSTRANGER", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let second: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(ohttp(&url, "duo"), "YESONE", None, &zk);
    a.maintenance().unwrap();
    a.write_storage().unwrap();
    let mut b = register(second.clone(), "YESONE", Some(a.account_secret()), &zk);
    for device in [&mut a, &mut b] {
        device.set_requests_open(true).unwrap();
        device.sync(0).unwrap();
        device.maintenance().unwrap();
    }
    stranger.maintenance().unwrap();
    let (id, _) = stranger.create_group("Strangers", &[a.user_id().to_owned()]).unwrap();
    let accepted = |c: &Client| c.saved().state.groups[&id].accepted;
    for device in [&mut a, &mut b] {
        told(device, &id);
        assert!(!accepted(device), "a request");
    }
    a.accept_group(&id).unwrap();
    a.write_storage().unwrap();
    b = again(b, &second, &zk, 60);
    b.set_requests_open(false).unwrap();
    told(&mut b, &id);
    assert!(accepted(&b), "joined there too");
    assert!(b.saved().state.groups[&id].keyed, "as the hub has it");
    stranger.sync(0).unwrap();
    stranger.acknowledge_only(|_| true);
    stranger.send_group(&id, Demo::Text("to both".into())).unwrap();
    let got = |events: &[Event<Demo>]| events.iter().any(|e| format!("{e:?}").contains("to both"));
    assert!(got(&b.sync(1).unwrap()), "its Yo is shown");
    b.acknowledge_only(|_| true);

    // Left, and a stranger who never had this account's key adds it again: a request, no word against the leave.
    a.leave_group(&id).unwrap();
    a.write_storage().unwrap();
    let mut saved = a.saved();
    let group = saved.state.groups.get_mut(&id).unwrap();
    (group.left, group.accepted, group.check) = (false, false, Default::default());
    let mut c = ready(Client::restore(second.clone(), &saved).unwrap(), &zk);
    let asked = answers.lock().unwrap().asked;
    for minute in [60, 125, 190, 255] {
        minutes_later(&mut c, minute);
        c.sync(0).unwrap();
        c.maintenance().unwrap();
        c.read_storage_for_tests().unwrap();
    }
    assert_eq!(answers.lock().unwrap().asked, asked, "a request is asked for with no read of the storage");
}

/// Five groups the hub refuses, ten processes that live for one push each: asked once each and not again before their
/// pause is over, with one credential.
#[test]
fn refused_groups_cost_short_processes_no_storm() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let transport: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let mut a = register(transport.clone(), "STORM", None, &zk);
    let pal = register(ohttp(&url, "duo"), "STORMPAL", None, &zk);
    a.maintenance().unwrap();
    for n in 0..5 {
        a.create_group(&format!("S{n}"), &[pal.user_id().to_owned()]).unwrap();
    }
    a.write_storage().unwrap();
    let mut saved = a.saved();
    saved.state.groups.values_mut().for_each(|g| g.named += 1);
    for (status, body) in [(403, "proof"), (403, "<html>blocked</html>"), (400, "")] {
        let groups = Some(Ok(Response { status, body: body.into() }));
        *answers.lock().unwrap() = Answers { groups, ..Default::default() };
        let wall = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
        let mut state = saved.clone();
        let count = || {
            let set = answers.lock().unwrap();
            (set.credentials, set.asked)
        };
        for n in 0..10_u64 {
            let mut c = ready(Client::restore(transport.clone(), &state).unwrap(), &zk);
            c.set_clock(Arc::new(move || wall() + n * 5000));
            c.sync(0).unwrap();
            state = c.saved();
        }
        eprintln!("{status} {body}: (credentials, group requests) {:?}", count());
        assert_eq!(count(), (1, 5), "{status} {body}");
        // Two minutes on once more, then twice as long a pause; and fetched once the hub answers.
        let mut c = ready(Client::restore(transport.clone(), &state).unwrap(), &zk);
        minutes_later(&mut c, 2);
        c.sync(0).unwrap();
        assert_eq!(count(), (2, 10), "{status} {body}: after its pause");
        *answers.lock().unwrap() = Answers::default();
        minutes_later(&mut c, 5);
        c.sync(0).unwrap();
        assert!(c.saved().state.groups.values().all(|g| g.named == g.revision && !g.left), "{status} {body}");
    }
}

/// Keeps the hub's last `200` to a group request.
struct Keeps(Arc<dyn Transport>, Arc<std::sync::Mutex<Option<Response>>>);

impl Transport for Keeps {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let response = self.0.request(method, path, headers, body)?;
        if method == "POST" && path.starts_with(&format!("{}/", oyip::net::api::GROUPS)) && response.status == 200 {
            *self.1.lock().unwrap() = Some(response.clone());
        }
        Ok(response)
    }
}

/// The answers to the next so many group requests are lost, though the hub has done what they ask.
struct LosesGroups(Arc<dyn Transport>, Arc<std::sync::atomic::AtomicUsize>);

impl Transport for LosesGroups {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use std::sync::atomic::Ordering::Relaxed;
        let answer = self.0.request(method, path, headers, body);
        let group = path.starts_with(&format!("{}/", oyip::net::api::GROUPS));
        match group && self.1.try_update(Relaxed, Relaxed, |n| n.checked_sub(1)).is_ok() {
            true => Err("lost".into()),
            false => answer,
        }
    }
}

/// No answer to a write of the storage's record, as for an app closed or cut off right after it wrote the pages.
struct NoRecord(Arc<dyn Transport>, Arc<std::sync::atomic::AtomicBool>);

impl Transport for NoRecord {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let cut = self.1.load(std::sync::atomic::Ordering::Relaxed);
        if cut && method == "PUT" && path == oyip::net::api::STORAGE {
            return Err("cut off".into());
        }
        self.0.request(method, path, headers, body)
    }
}

/// A friend added right before the app goes: once their page is at the hub, the other devices are told, whatever
/// becomes of the rest of the write. Before, they heard of it when that app ran again, or read it within the hour.
#[test]
fn a_friend_added_as_the_app_closes_is_on_the_other_device() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let cut = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let first: Arc<dyn Transport> = Arc::new(NoRecord(ohttp(&url, "duo"), cut.clone()));
    let mut a = register(first, "CLOSES", None, &zk);
    let friend = register(ohttp(&url, "duo"), "CLOSESPAL", None, &zk).user_id().to_owned();
    a.maintenance().unwrap();
    a.write_storage().unwrap();
    let mut b = register(ohttp(&url, "duo"), "CLOSES", Some(a.account_secret()), &zk);
    for _ in 0..2 {
        for device in [&mut a, &mut b] {
            device.sync(0).unwrap();
            device.maintenance().unwrap();
        }
    }
    cut.store(true, std::sync::atomic::Ordering::Relaxed);
    a.set_friend(&friend, Some("Pal".into()), None).unwrap();
    a.write_storage().unwrap();
    drop(a);
    b.sync(1).unwrap();
    b.after_sync().unwrap();
    assert!(b.friends().iter().any(|f| f.user == friend), "told, and read");
}

/// A change whose maker told nobody: one device of the account finds it as it renews the group's endorsements, and the
/// account's other device then has it too. Told once, not back and forth.
#[test]
fn a_change_one_device_finds_is_on_the_other() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let lost = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut pal = register(Arc::new(LosesGroups(ohttp(&url, "duo"), lost.clone())), "FOUNDPAL", None, &zk);
    let answers = Arc::new(std::sync::Mutex::new(Answers::default()));
    let second: Arc<dyn Transport> = Arc::new(GroupAnswers(ohttp(&url, "duo"), answers.clone()));
    let (mut a, mut b, id) = two_in_a_group(ohttp(&url, "duo"), second, &mut pal, "FOUND", &zk);
    pal.accept_group(&id).unwrap();
    for _ in 0..2 {
        told(&mut pal, &id);
        told(&mut a, &id);
        told(&mut b, &id);
    }
    lost.store(2, std::sync::atomic::Ordering::Relaxed);
    let _ = pal.rename_group(&id, "NEWER");
    told(&mut a, &id);
    told(&mut b, &id);
    let name = |c: &Client| c.saved().state.groups[&id].name.clone();
    assert_ne!((name(&a).as_str(), name(&b).as_str()), ("NEWER", "NEWER"), "nobody was told");
    // Started again after days, without the pal's key: the group is fetched for the next Yo's endorsement.
    let mut saved = a.saved();
    saved.state.groups.get_mut(&id).unwrap().endorsed_until = 0;
    let mut known = oy_client::state::Contact::clone(&saved.state.contacts.get(pal.user_id()).unwrap());
    known.profile_key = None;
    saved.state.contacts.insert(pal.user_id().to_owned(), known);
    a = ready(Client::restore(ohttp(&url, "duo"), &saved).unwrap(), &zk);
    a.send_group(&id, Demo::Ping).unwrap();
    told(&mut a, &id);
    assert_eq!(name(&a), "NEWER", "found");
    told(&mut b, &id);
    assert_eq!(name(&b), "NEWER", "and told to the other device");
    let asked = answers.lock().unwrap().asked;
    for _ in 0..2 {
        told(&mut a, &id);
        told(&mut b, &id);
    }
    assert_eq!(answers.lock().unwrap().asked, asked, "and that is that");
}

/// A device of before the storage's pages: it reads and writes the record alone.
struct NoPages(Arc<dyn Transport>);

impl Transport for NoPages {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if path.starts_with(&format!("{}/pages", oyip::net::api::STORAGE)) {
            return Ok(Response { status: 404, body: Vec::new() });
        }
        self.0.request(method, path, headers, body)
    }
}

/// Whoever the person lets in on one device is let in on the account's others at once, however long the two have been
/// writing over each other's record: a device of before the pages reads that record alone (Yo 1.0.3), and until it says
/// so it drops their Yos unseen. A name may wait for its turn.
#[test]
fn who_is_let_in_waits_for_no_turn_of_the_record() {
    let (url, zk) = hub();
    let zk = zk.of("duo").to_vec();
    let writes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport: Arc<dyn Transport> = Arc::new(RecordWrites(ohttp(&url, "duo"), writes.clone()));
    let lost = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let loses: Arc<dyn Transport> = Arc::new(LosesGroups(transport.clone(), lost.clone()));
    let mut a = register(loses, "LETSIN", None, &zk);
    let mut pal = register(ohttp(&url, "duo"), "LETPAL", None, &zk);
    let mut asks = register(ohttp(&url, "duo"), "LETASKS", None, &zk);
    let added = register(ohttp(&url, "duo"), "LETADD", None, &zk).user_id().to_owned();
    let (friend, asking) = (pal.user_id().to_owned(), asks.user_id().to_owned());
    a.set_friend(&friend, None, None).unwrap();
    a.maintenance().unwrap();
    pal.set_friend(a.user_id(), None, None).unwrap();
    // A group and a request of someone this account said no yes to yet.
    let (group, _) = asks.create_group("LET", &[a.user_id().to_owned()]).unwrap();
    asks.maintenance().unwrap();
    // The other device reads the record alone.
    let old: Arc<dyn Transport> = Arc::new(NoPages(transport.clone()));
    let mut b = register(old.clone(), "LETSIN", Some(a.account_secret()), &zk);
    for device in [&mut a, &mut b] {
        device.sync(1).unwrap();
        device.maintenance().unwrap();
    }
    a.set_blocked(&friend, true).unwrap();
    a.set_requests_open(false).unwrap();
    a.write_storage().unwrap();
    // The two write over each other until this one is to wait. The other starts anew each time, so it never waits: as a
    // device of before the pages, which knows no turns.
    let count = || writes.load(std::sync::atomic::Ordering::Relaxed);
    let mut i = 0;
    let mut slow_down = |a: &mut Client, b: &mut Client| loop {
        i += 1;
        assert!(i < 200, "never told to wait");
        b.read_storage_for_tests().unwrap();
        b.set_app_icon(Some(format!("B{i}"))).unwrap();
        b.write_storage().unwrap();
        *b = ready(Client::restore(old.clone(), &b.saved()).unwrap(), &zk);
        a.read_storage_for_tests().unwrap();
        a.set_app_icon(Some(format!("A{i}"))).unwrap();
        let before = count();
        a.write_storage().unwrap();
        if count() == before {
            return;
        }
    };
    type Step = (&'static str, Box<dyn Fn(&mut Client)>);
    let (f, s, g, n, m) = (friend.clone(), asking.clone(), group.clone(), added.clone(), friend.clone());
    let l = friend.clone();
    let steps: [Step; 7] = [
        ("an unblock", Box::new(move |a| a.set_blocked(&f, false).unwrap())),
        ("a yes to a person", Box::new(move |a| drop(a.accept(&s).unwrap()))),
        ("a yes to a group", Box::new(move |a| drop(a.accept_group(&g).unwrap()))),
        ("a friend added", Box::new(move |a| a.set_friend(&n, None, None).unwrap())),
        ("a group made", Box::new(move |a| drop(a.create_group("MADE", std::slice::from_ref(&m)).unwrap()))),
        (
            "a group found made later",
            Box::new(move |a| {
                lost.store(2, std::sync::atomic::Ordering::Relaxed);
                assert!(a.create_group("LATER", std::slice::from_ref(&l)).is_err(), "no answer");
                a.sync(0).unwrap();
            }),
        ),
        ("requests on", Box::new(|a| a.set_requests_open(true).unwrap())),
    ];
    for (what, step) in steps {
        slow_down(&mut a, &mut b);
        let before = count();
        step(&mut a);
        a.write_storage().unwrap();
        assert!(count() > before, "{what}: the record waits for its turn");
        b.read_storage_for_tests().unwrap();
        let record = b.saved().state;
        let held = match what {
            "an unblock" => record.lists.friend(&friend).is_some_and(|f| !f.blocked.value),
            "a yes to a person" => record.lists.friend(&asking).is_some_and(|f| !f.removed.value),
            "a friend added" => record.lists.friend(&added).is_some_and(|f| !f.removed.value),
            "a group made" => {
                a.saved().state.groups.iter().filter(|(id, g)| **id != group && g.accepted).count() == 1
                    && record.storage.groups.iter().filter(|(id, g)| **id != group && g.accepted.value).count() == 1
            }
            "a group found made later" => {
                record.storage.groups.iter().filter(|(id, g)| **id != group && g.accepted.value).count() == 2
            }
            "a yes to a group" => record.storage.groups.get(&group).is_some_and(|g| g.accepted.value),
            _ => record.storage.requests_open.value == Some(true),
        };
        assert!(held, "{what}: not on the other device");
    }
    // The last one is told: what comes after waits again, also with a yes that changes nothing.
    slow_down(&mut a, &mut b);
    let before = count();
    a.accept_group(&group).unwrap();
    a.write_storage().unwrap();
    assert_eq!(count(), before, "a yes said before lets nothing else past");
}

/// A checked key on an account that has a device of a build of before too (`OLDER_BIN`: Oy 0.4.0, `OLD_BIN`: 0.8.0,
/// built with `old_client.rs`): that one reads the storage, names the friend anew and writes it again. The binding goes
/// through it as it is, to a device there and to one new, and nobody is held.
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn a_checked_key_goes_through_a_device_of_before() {
    for bin in ["OLDER_BIN", "OLD_BIN"] {
        for by_code in [false, true] {
            let what = format!("{bin}, by code {by_code}");
            let (url, zk) = hub();
            let zk = zk.of("duo").to_vec();
            let line = ohttp(&url, "duo");
            let dir = std::env::temp_dir().join(format!("oy-bound-{}-{bin}-{by_code}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let (file, state) = (dir.join("0.sqlite"), dir.join("state.json"));
            let name = format!("BOUND{by_code}{}", bin.len());
            let friend = register(line.clone(), &format!("{name}F"), None, &zk);
            let mut a = register(line.clone(), &name, None, &zk);
            let secret = Some(a.account_secret());
            // The device of before: signed in here, from then on only that build opens it.
            let db = Arc::new(oy_client::statedb::StateDb::open_fresh(&file, [9; 32], Arc::new(|_| {})).unwrap());
            let store = Arc::new(oy_client::statedb::DbStore::new(db, None, None));
            let old = Client::register_username_saved(
                line.clone(),
                store,
                [9; 32],
                &name,
                secret,
                None,
                None,
                Push::none(),
                None,
            );
            drop(ready(old.unwrap(), &zk));
            let who = friend.user_id().to_owned();
            let found = a.whois_begin(&who).unwrap().ask().unwrap();
            a.set_friend(&who, Some("Mia".into()), None).unwrap();
            a.match_code(&who, &found.account_key).unwrap();
            if !by_code {
                a.set_verified(&who, true).unwrap();
            }
            a.write_storage().unwrap();
            std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
            let mut app = std::process::Command::new(std::env::var(bin).expect(bin));
            app.env("STATE", &state).env("READ", &file).env("APP", "duo/cli/1").env("WRITES", &who).arg("--nocapture");
            let ran = app.output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));
            a.read_storage_for_tests().unwrap();
            let mut new = register(line.clone(), &name, secret, &zk);
            for c in [&mut a, &mut new] {
                c.sync(0).unwrap();
                c.acknowledge_only(|_| true);
                let named = c.friends().into_iter().find(|f| f.user == who).and_then(|f| f.name);
                assert_eq!(named.as_deref(), Some("Of before"), "{what}: written by the build of before");
            }
            new.set_friend(&who, Some("Mia".into()), None).unwrap();
            new.whois_begin(&who).unwrap().ask().unwrap();
            new.send(&who, Demo::Text("on".into())).unwrap();
            for c in [&a, &new] {
                let c = c.contact_info(&who).expect("a contact");
                assert_eq!((c.verified, c.code, c.unconfirmed), (!by_code, by_code, false), "{what}");
            }
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// Whether a keychain door's secret opens the account's vault now, as on a new phone.
fn opens(transport: &Arc<dyn Transport>, zk: &[u8], secret: &[u8; 32]) -> bool {
    match Client::open_door(transport.as_ref(), &scope(zk), &DoorSecret::keychain(secret)) {
        Ok(_) => true,
        Err(Error::NoSuchAccount) => false,
        Err(error) => panic!("the door not asked: {error}"),
    }
}

fn keychain_doors(c: &Client) -> usize {
    c.vault_doors().iter().filter(|d| d.kind == wire::DOOR_KEYCHAIN).count()
}

/// An account whose first device made its vault with a recovery key: the device, its keychain door, the key's door.
fn with_doors(transport: &Arc<dyn Transport>, zk: &[u8], name: &str) -> (Client, [u8; 32], DoorSecret) {
    let mut a = register(transport.clone(), name, None, zk);
    let code = oy_client::backup::new_recovery_key();
    let Migrated::Made { keychain } = a.migrate_to_vault(Some(&code.to_string())).unwrap() else { panic!("not made") };
    a.keychain_door_saved().unwrap();
    (a, keychain, DoorSecret::recovery_key(&code))
}

/// Signing in on a second device never makes the first one's keychain door invalid (spec 2.6): each device adds its
/// own, both open the vault, also after a new recovery key and after a device was taken out.
#[test]
fn two_devices_each_keep_their_own_keychain_door() {
    for app in ["demo", "dry"] {
        let (url, zk) = hub();
        let zk = zk.of(app).to_vec();
        let transport = ohttp_as(&url, app, "ios/100");
        let (mut a, first, recovery) = with_doors(&transport, &zk, "TWODOORSTW");
        let mut b = through(transport.clone(), &recovery, &zk);
        let key = b.vault_key_for_tests();
        let second = b.keychain_door(&[]).unwrap();
        b.keychain_door_saved().unwrap();
        assert_ne!(first, second);
        assert!(opens(&transport, &zk, &second), "{app}: the second device's");
        assert!(opens(&transport, &zk, &first), "{app}: the first device's still");
        assert_eq!(b.vault_key_for_tests(), key, "{app}: nothing lost access, so the same vault key");
        // Each keeps the one it has, asked again at every start.
        assert_eq!(a.keychain_door(&[first]).unwrap(), first);
        assert_eq!(b.keychain_door(&[second]).unwrap(), second);
        assert_eq!(keychain_doors(&b), 2);
        let serial = vault_at_hub(&mut a).vault.serial;
        a.keychain_door(&[first]).unwrap();
        assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "{app}: nothing to change, nothing written");
        // A new recovery key: the one before opens nothing, the keychain doors all do.
        let new = b.new_recovery_key().unwrap();
        assert!(matches!(Client::open_door(transport.as_ref(), &scope(&zk), &recovery), Err(Error::NoSuchAccount)));
        assert!(opens(&transport, &zk, &first) && opens(&transport, &zk, &second), "{app}: after a new recovery key");
        // A phone in through the new key and taken out again: the doors of the others stay.
        let new = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&new).unwrap());
        let c = through(transport.clone(), &new, &zk);
        a.vault_sync().unwrap();
        a.remove_device(c.device_number()).unwrap();
        assert!(opens(&transport, &zk, &first) && opens(&transport, &zk, &second), "{app}: after a device went");
        // And a new phone comes back through either.
        for secret in [first, second] {
            let phone = through(transport.clone(), &DoorSecret::keychain(&secret), &zk);
            assert_eq!(phone.user_id(), a.user_id(), "{app}");
        }
    }
}

/// How a vault write goes wrong for the device that sends it.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Lost {
    No,
    /// It never reaches the hub.
    Request,
    /// The hub took it, its answer never came.
    Answer,
    /// The hub took it, and the app ended there and then.
    Crash,
}

struct LosesVaultWrite(Arc<dyn Transport>, std::sync::Mutex<Lost>);

impl Transport for LosesVaultWrite {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let lost = if method == "PUT" && path == wire::VAULT { *self.1.lock().unwrap() } else { Lost::No };
        if lost == Lost::Request {
            return Err("cut off".into());
        }
        let response = self.0.request(method, path, headers, body)?;
        match lost {
            Lost::Answer => Err("cut off".into()),
            Lost::Crash => std::panic::panic_any("the app ended"),
            _ => Ok(response),
        }
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// A keychain door whose making breaks off (the request or its answer lost, the app ended before it heard or before
/// it saved the secret) is the same door at the next try: no door is left at the hub that nobody has the secret of.
#[test]
fn a_keychain_door_that_broke_off_is_gone_on_with() {
    for (n, lost) in [Lost::Request, Lost::Answer, Lost::Crash, Lost::No].into_iter().enumerate() {
        for by_migration in [false, true] {
            let (url, zk) = hub();
            let zk = zk.of("demo").to_vec();
            let transport = ohttp(&url, "demo");
            let (_a, first, recovery) = with_doors(&transport, &zk, &format!("BROKEOFF{n}{by_migration}"));
            let line = Arc::new(LosesVaultWrite(transport.clone(), std::sync::Mutex::new(Lost::No)));
            let store = Arc::new(Memory::<Demo>::default());
            let opened = Client::open_door(transport.as_ref(), &scope(&zk), &recovery).unwrap();
            let b = Client::register_through_door(
                line.clone(),
                store.clone(),
                [9; 32],
                opened,
                &recovery,
                None,
                Push::none(),
            );
            let mut b = ready(b.unwrap(), &zk);
            // What it writes anyway as it is in (the storage keys of before out) first: the door's write is the lost one.
            b.vault_sync().unwrap();
            *line.1.lock().unwrap() = lost;
            let tried = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| b.keychain_door(&[])));
            let heard = tried.ok().and_then(|made| made.ok());
            assert_eq!(heard.is_some(), lost == Lost::No, "{lost:?}");
            // The app is started again, from what it had saved.
            let mut b = ready(Client::restore(transport.clone(), &store.last().unwrap()).unwrap(), &zk);
            let secret = match by_migration {
                // As the apps ask at each start: handed out like the migration's, while it is there.
                true => match b.migrate_to_vault(None).unwrap() {
                    Migrated::Made { keychain } => keychain,
                    Migrated::Done if lost == Lost::Request => b.keychain_door(&[]).unwrap(),
                    other => panic!("{lost:?}: {other:?}"),
                },
                false => b.keychain_door(&[]).unwrap(),
            };
            assert!(heard.is_none_or(|heard| heard == secret), "{lost:?}");
            assert!(opens(&transport, &zk, &secret) && opens(&transport, &zk, &first), "{lost:?}");
            assert_eq!(keychain_doors(&b), 2, "{lost:?}: none that nobody knows");
            // Saved by the app: not handed out again.
            b.keychain_door_saved().unwrap();
            assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Done);
            assert_eq!(b.keychain_door(&[secret]).unwrap(), secret);
        }
    }
}

/// A device's keychain door that opens nothing any more (a build of before took all others out as it made its own) is
/// made anew, beside whatever is there now.
#[test]
fn a_dead_keychain_door_is_made_anew_beside_the_others() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (mut a, first, recovery) = with_doors(&transport, &zk, "DEADDOORSD");
    let mut b = through(transport.clone(), &recovery, &zk);
    let second = b.keychain_door(&[]).unwrap();
    b.keychain_door_saved().unwrap();
    // One door taken out alone: a new vault key, the other stays; none of that id, or another kind's: refused.
    let key = b.vault_key_for_tests();
    b.remove_keychain_door(&DoorSecret::keychain(&first).id()).unwrap();
    assert_ne!(b.vault_key_for_tests(), key, "what it opened is the vault of before");
    assert!(!opens(&transport, &zk, &first) && opens(&transport, &zk, &second));
    assert!(matches!(b.remove_keychain_door(&[9; 16]), Err(Error::Protocol("door"))));
    assert!(matches!(b.remove_keychain_door(&recovery.id()), Err(Error::Protocol("door"))));
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &recovery).is_ok());
    let renewed = a.keychain_door(&[first]).unwrap();
    assert_ne!(renewed, first);
    assert!(opens(&transport, &zk, &renewed) && opens(&transport, &zk, &second));
    // An unsaved one taken out is not handed out again.
    a.remove_keychain_door(&DoorSecret::keychain(&renewed).id()).unwrap();
    assert_eq!(a.migrate_to_vault(None).unwrap(), Migrated::Done);
    assert_ne!(a.keychain_door(&[]).unwrap(), renewed);
}

/// A device taken out takes its own keychain door with it; a door
/// another device has too (one iCloud Keychain on two iPhones, a phone that came in through it) stays.
#[test]
fn a_device_taken_out_loses_the_keychain_door_only_it_has() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (a, first, recovery) = with_doors(&transport, &zk, "TAKENOUTTA");
    let mut b = through(transport.clone(), &recovery, &zk);
    let second = b.keychain_door(&[]).unwrap();
    b.keychain_door_saved().unwrap();
    // c comes in through a's door; d has b's from the synced keychain.
    let mut c = through(transport.clone(), &DoorSecret::keychain(&first), &zk);
    let mut d = through(transport.clone(), &recovery, &zk);
    assert_eq!(d.keychain_door(&[second]).unwrap(), second);
    c.vault_sync().unwrap();
    c.remove_device(a.device_number()).unwrap();
    assert!(opens(&transport, &zk, &first), "c came in through it: it is c's way back too");
    c.remove_device(b.device_number()).unwrap();
    assert!(opens(&transport, &zk, &second), "d has it as well");
    c.remove_device(d.device_number()).unwrap();
    assert!(!opens(&transport, &zk, &second), "nobody else has it");
    assert!(opens(&transport, &zk, &first));
    assert_eq!(keychain_doors(&c), 1);
}

/// The most keychain doors: one more is refused while each is a device's, and none goes for it. One whose devices are
/// all gone from the account makes room, the oldest first; the recovery key and passkeys keep their places.
#[test]
fn a_full_account_never_drops_a_keychain_door_in_use() {
    use oy_client::vault::{MAX_KEYCHAIN_DOORS, MAX_PASSKEYS};
    assert_eq!(1 + MAX_PASSKEYS + MAX_KEYCHAIN_DOORS, wire::MAX_DOORS);
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, first, recovery) = with_doors(&transport, &zk, "FULLFULLFU");
    let mut devices = vec![];
    let mut secrets = vec![first];
    while secrets.len() < MAX_KEYCHAIN_DOORS {
        let mut c = through(transport.clone(), &recovery, &zk);
        secrets.push(c.keychain_door(&[]).unwrap());
        c.keychain_door_saved().unwrap();
        devices.push(c);
    }
    for n in 0..MAX_PASSKEYS {
        a.add_passkey_door(&[n as u8 + 100; 32], &[], "").unwrap();
    }
    let mut last = through(transport.clone(), &recovery, &zk);
    assert!(matches!(last.keychain_door(&[]), Err(Error::Protocol("keychain doors"))));
    assert!(secrets.iter().all(|s| opens(&transport, &zk, s)), "none dropped for it");
    assert!(a.new_recovery_key().is_ok(), "a place left for the recovery key's");
    // Two devices leave by themselves (the old path of the dry run): their doors stay, a way back, until the place is
    // needed; then the older goes.
    for c in &mut devices[1..3] {
        assert!(c.leave().unwrap());
    }
    a.vault_sync().unwrap();
    assert!(secrets.iter().all(|s| opens(&transport, &zk, s)), "a device that left alone closes nothing");
    let key = a.vault_key_for_tests();
    let made = last.keychain_door(&[]).unwrap();
    assert!(opens(&transport, &zk, &made));
    let open: Vec<bool> = secrets.iter().map(|s| opens(&transport, &zk, s)).collect();
    let expected: Vec<bool> = (0..secrets.len()).map(|n| n != 2).collect();
    assert_eq!(open, expected, "only the oldest one no device has");
    assert_ne!(last.vault_key_for_tests(), key, "a door closed: a new vault key");
}

/// A build of v0.8.0 in between, which makes a keychain door the old way (it takes out all others): the new builds
/// make theirs anew beside its, and it follows. The states of before, of 0.4.0 too, open what this one saved. By hand:
/// `OLD_BIN` is `old_client.rs` built in v0.8.0, `OLDER_BIN` in v0.4.0 (it only opens and saves).
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn an_old_client_in_between_costs_nobody_the_keychain_door_for_good() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let dir = std::env::temp_dir().join(format!("oy-doors-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("state.json");
    // Opened and saved by the old build; `doors`: "renew" as an app of before does on signing in.
    let old = |bin: &str, c: &Client, doors: &str| -> (Client, Option<[u8; 32]>) {
        let bin = std::env::var(bin).expect(bin);
        std::fs::write(&file, serde_json::to_vec(&(&url, &zk, doors, c.saved())).unwrap()).unwrap();
        let ran = std::process::Command::new(bin).env("STATE", &file).arg("--nocapture").output().unwrap();
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
        let (saved, secret): (oy_client::Saved<Demo>, Option<[u8; 32]>) =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        (ready(Client::restore(transport.clone(), &saved).unwrap(), &zk), secret)
    };
    let (mut a, first, recovery) = with_doors(&transport, &zk, "OLDBETWEEN");
    let mut b = through(transport.clone(), &recovery, &zk);
    let second = b.keychain_door(&[]).unwrap();
    // The door not saved by the app yet: the old builds keep it for it.
    let (b2, _) = old("OLD_BIN", &b, "");
    assert_eq!(b2.saved().state.keychain_door_due, Some(second), "0.8.0 keeps it");
    old("OLDER_BIN", &b, "");
    b = b2;
    assert!(matches!(b.migrate_to_vault(None).unwrap(), Migrated::Made { keychain } if keychain == second));
    b.keychain_door_saved().unwrap();
    // b goes back to 0.8.0 and changes the vault: the doors and whose they are stay.
    let (b2, _) = old("OLD_BIN", &b, "name");
    b = b2;
    assert!(opens(&transport, &zk, &first) && opens(&transport, &zk, &second));
    let c = through(transport.clone(), &recovery, &zk);
    // It renews as before: all others are out. The new build's own is made anew, the old one's stays.
    let (b2, renewed) = old("OLD_BIN", &b, "renew");
    b = b2;
    let renewed = renewed.unwrap();
    assert!(opens(&transport, &zk, &renewed) && !opens(&transport, &zk, &first), "the old rule");
    let again = a.keychain_door(&[first]).unwrap();
    a.keychain_door_saved().unwrap();
    assert!(opens(&transport, &zk, &again) && opens(&transport, &zk, &renewed), "both");
    // The old build follows, and nothing goes back and forth.
    let (mut b, _) = old("OLD_BIN", &b, "sync");
    assert_eq!(a.keychain_door(&[again]).unwrap(), again);
    assert_eq!(b.keychain_door(&[renewed]).unwrap(), renewed);
    assert_eq!(keychain_doors(&b), 2);
    // A device taken out by the old build takes no door along; one taken out by this build does.
    let mut c = c;
    let third = c.keychain_door(&[]).unwrap();
    b.vault_sync().unwrap();
    let (mut b, _) = old("OLD_BIN", &b, &format!("remove {}", c.device_number()));
    assert!(opens(&transport, &zk, &third), "0.8.0 knows of no devices' doors");
    b.vault_sync().unwrap();
    a.vault_sync().unwrap();
    a.remove_device(b.device_number()).unwrap();
    assert!(!opens(&transport, &zk, &renewed) && opens(&transport, &zk, &again));
    let _ = std::fs::remove_dir_all(dir);
}

/// Does something else (another device's step) just before this device's next vault write reaches the hub: what the
/// write was made of is older than the hub's vault by then.
#[derive(Default)]
struct Moment(std::sync::Mutex<Option<Box<dyn FnOnce() + Send>>>);

impl Moment {
    fn then(&self, what: impl FnOnce() + Send + 'static) {
        *self.0.lock().unwrap() = Some(Box::new(what));
    }
}

struct WhileWriting(Arc<dyn Transport>, Arc<Moment>);

impl Transport for WhileWriting {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if method == "PUT" && path == wire::VAULT {
            let what = self.1 .0.lock().unwrap().take();
            if let Some(what) = what {
                what();
            }
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// Whose doors the vault says they are (`keychain_devices`), as `c` last read it: how many devices, by door id.
fn whose(c: &Client) -> std::collections::BTreeMap<String, Vec<String>> {
    let held = c.saved().state.vault.clone().expect("a vault");
    held.contents.other.get("keychain_devices").map(|v| serde_json::from_value(v.clone()).unwrap()).unwrap_or_default()
}

fn door_id(secret: &[u8; 32]) -> String {
    DoorSecret::keychain(secret).id().iter().map(|b| format!("{b:02x}")).collect()
}

/// A keychain door taken out is never made again with the same secret, though the
/// device that made it had not said yet that its app saved it: neither with the secret in hand, nor without.
#[test]
fn a_keychain_door_taken_out_never_comes_back() {
    for in_hand in [false, true] {
        let (url, zk) = hub();
        let zk = zk.of("demo").to_vec();
        let transport = ohttp(&url, "demo");
        let (mut a, _, recovery) = with_doors(&transport, &zk, &format!("REVOKED{in_hand}"));
        let mut b = through(transport.clone(), &recovery, &zk);
        let taken = b.keychain_door(&[]).unwrap();
        a.vault_sync().unwrap();
        a.remove_keychain_door(&DoorSecret::keychain(&taken).id()).unwrap();
        let held = if in_hand { vec![taken] } else { vec![] };
        let made = b.keychain_door(&held).unwrap();
        assert_ne!(made, taken);
        assert!(opens(&transport, &zk, &made) && !opens(&transport, &zk, &taken));
        // Taken out just as it asks: decided on the vault of now all the same.
        b.vault_sync().unwrap();
        a.vault_sync().unwrap();
    }
}

/// Two phones of one iCloud Keychain that came in before it synced: the one that finds the other's door in its keychain
/// takes that one, its own begun door goes (nobody has it), and is not handed out at the next start.
#[test]
fn a_device_that_finds_a_door_in_its_keychain_forgets_the_one_it_began() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (_a, first, recovery) = with_doors(&transport, &zk, "FINDSFINDS");
    let mut b = through(transport.clone(), &recovery, &zk);
    let begun = b.keychain_door(&[]).unwrap();
    assert_eq!(b.keychain_door(&[first]).unwrap(), first);
    assert_eq!(b.migrate_to_vault(None).unwrap(), Migrated::Done, "the begun one is not handed out over it");
    assert!(!opens(&transport, &zk, &begun) && opens(&transport, &zk, &first));
    assert_eq!(whose(&b).into_iter().map(|(id, d)| (id, d.len())).collect::<Vec<_>>(), [(door_id(&first), 2)]);
}

/// A device comes in through a door while another adds its keychain door (the same vault key) or while the vault key
/// changes: what the other wrote stays in the vault, so its door goes with it when it is taken out.
#[test]
fn a_device_that_comes_in_loses_nothing_another_wrote_meanwhile() {
    for new_key in [false, true] {
        let (url, zk) = hub();
        let zk = zk.of("demo").to_vec();
        let transport = ohttp(&url, "demo");
        let (mut a, first, recovery) = with_doors(&transport, &zk, &format!("COMESIN{new_key}"));
        let b = Arc::new(std::sync::Mutex::new(through(transport.clone(), &recovery, &zk)));
        let moment = Arc::new(Moment::default());
        let line = Arc::new(WhileWriting(transport.clone(), moment.clone()));
        let made = Arc::new(std::sync::Mutex::new([0; 32]));
        let (other, told) = (b.clone(), made.clone());
        moment.then(move || {
            let mut b = other.lock().unwrap();
            *told.lock().unwrap() = b.keychain_door(&[]).unwrap();
            b.keychain_door_saved().unwrap();
            if new_key {
                b.rekey_vault().unwrap();
            }
            b.set_device_name("B").unwrap();
        });
        let door = DoorSecret::keychain(&first);
        let opened = Client::open_door(line.as_ref(), &scope(&zk), &door).unwrap();
        let store = Arc::new(Memory::<Demo>::default());
        let c = Client::register_through_door(line, store, [9; 32], opened, &door, None, Push::none()).unwrap();
        let c = ready(c, &zk);
        let made = *made.lock().unwrap();
        assert!(c.keychain_door_current(&made), "{new_key}: noted in the vault c wrote");
        let noted: Vec<usize> = [&made, &first].iter().map(|s| whose(&c)[&door_id(s)].len()).collect();
        assert_eq!(noted, [1, 2], "{new_key}: b's own, and a's that c came in through");
        assert!(c.vault_doors().iter().any(|d| d.id == door.id() && d.confirmed));
        assert_eq!(c.device_name(b.lock().unwrap().device_number()).as_deref(), Some("B"), "{new_key}");
        a.vault_sync().unwrap();
        a.remove_device(b.lock().unwrap().device_number()).unwrap();
        assert!(!opens(&transport, &zk, &made), "{new_key}: the device taken out does not come back");
        assert!(opens(&transport, &zk, &first));
    }
}

/// A door that is taken out just as a device takes it over: it gets one that opens, never the dead one, and stays noted
/// at a door.
#[test]
fn a_door_gone_as_it_is_taken_over_is_not_handed_out() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (a, first, recovery) = with_doors(&transport, &zk, "GONEASTAKE");
    let moment = Arc::new(Moment::default());
    let mut b = through(Arc::new(WhileWriting(transport.clone(), moment.clone())), &recovery, &zk);
    let a = Arc::new(std::sync::Mutex::new(a));
    let other = a.clone();
    moment.then(move || {
        let mut a = other.lock().unwrap();
        a.vault_sync().unwrap();
        a.remove_keychain_door(&DoorSecret::keychain(&first).id()).unwrap();
    });
    let made = b.keychain_door(&[first]).unwrap();
    assert_ne!(made, first);
    assert!(opens(&transport, &zk, &made) && !opens(&transport, &zk, &first));
    assert_eq!(whose(&b).keys().collect::<Vec<_>>(), [&door_id(&made)]);
    b.keychain_door_saved().unwrap();
    assert_eq!(b.keychain_door(&[made]).unwrap(), made);
}

/// The devices a door notes are the account's now: phones that came in through it and went again leave no key behind,
/// however many they were. A device that goes over to another door takes its old one along, which only it had.
#[test]
fn the_notes_of_a_door_do_not_grow_with_devices_gone() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (mut a, first, recovery) = with_doors(&transport, &zk, "NOTESNOTES");
    for _ in 0..4 {
        let c = through(transport.clone(), &DoorSecret::keychain(&first), &zk);
        a.vault_sync().unwrap();
        assert_eq!(whose(&a)[&door_id(&first)].len(), 2);
        a.remove_device(c.device_number()).unwrap();
        assert_eq!(whose(&a)[&door_id(&first)].len(), 1, "gone with it");
    }
    let mut b = through(transport.clone(), &recovery, &zk);
    let second = b.keychain_door(&[]).unwrap();
    b.keychain_door_saved().unwrap();
    assert_eq!(b.keychain_door(&[first]).unwrap(), first);
    assert!(!opens(&transport, &zk, &second), "b keeps its secret, and could come back through it once taken out");
    a.vault_sync().unwrap();
    a.remove_device(b.device_number()).unwrap();
    assert!(opens(&transport, &zk, &first), "a's too");
}

/// A cloud account's keychain: its item, and when it was written (the last one written wins, whenever it syncs).
#[derive(Clone, Copy, Default)]
struct Item {
    at: u64,
    secret: Option<[u8; 32]>,
}

/// A phone of the random test: its app (none: wiped, or taken out), its view of its cloud's keychain, and every secret
/// it ever saw.
struct Phone {
    name: usize,
    client: Option<Client>,
    store: Arc<Memory<Demo>>,
    line: Arc<LosesVaultWrite>,
    moment: Arc<Moment>,
    cloud: usize,
    item: Item,
    /// The app's note that a door is to come (it signed in with the recovery key).
    due: bool,
    /// The app is v0.8.0: every step of it by `OLD_BIN`.
    old: bool,
    seen: std::collections::BTreeSet<[u8; 32]>,
}

struct World {
    transport: Arc<dyn Transport>,
    url: String,
    zk: Vec<u8>,
    clouds: [Item; 2],
    clock: u64,
    trace: Vec<String>,
}

impl World {
    /// The keychain syncs: this phone's write goes up if it is the newest, and the newest comes down.
    fn sync_keychain(&mut self, p: &mut Phone) {
        let cloud = &mut self.clouds[p.cloud];
        if p.item.at > cloud.at {
            *cloud = p.item;
        }
        p.item = *cloud;
        p.seen.extend(p.item.secret);
    }

    fn save(&mut self, p: &mut Phone, secret: [u8; 32]) {
        if p.item.secret != Some(secret) {
            self.clock += 1;
            p.item = Item { at: self.clock, secret: Some(secret) };
        }
        p.seen.insert(secret);
        p.due = false;
    }

    /// v0.8.0 opens the state, does `what` and saves it.
    fn old_app(&mut self, p: &mut Phone, what: &str) {
        let file = std::env::temp_dir().join(format!("oy-door-{}-{:p}.json", std::process::id(), p));
        let state = (&self.url, &self.zk, what, p.client.as_ref().unwrap().saved());
        std::fs::write(&file, serde_json::to_vec(&state).unwrap()).unwrap();
        let ran = std::process::Command::new(std::env::var("OLD_BIN").unwrap()).env("STATE", &file).output().unwrap();
        if ran.status.success() {
            let (saved, secret): (oy_client::Saved<Demo>, Option<[u8; 32]>) =
                serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
            p.client = Some(ready(Client::restore(p.line.clone(), &saved).unwrap(), &self.zk));
            if let Some(secret) = secret {
                self.save(p, secret);
            }
        }
        self.trace.push(format!("  v0.8.0 {what}: {}", ran.status.success()));
        let _ = std::fs::remove_file(file);
    }

    /// The app starts, as Yo does (`vaultStep`, `keepDoor`). `lost`: how its next vault write goes; `ends`: it ends
    /// after the door is in the keychain and before it says so.
    fn start(&mut self, p: &mut Phone, lost: Lost, ends: bool) {
        self.trace.push(format!("start {} lost {lost:?} ends {ends}", p.name));
        if p.old {
            return self.old_app(p, "sync");
        }
        let Some(mut c) = p.client.take() else { return };
        *p.line.1.lock().unwrap() = lost;
        let went = (|| -> Result<(), Error> {
            if let Migrated::Made { keychain } = c.migrate_to_vault(None)? {
                self.save(p, keychain);
                if ends {
                    return Ok(());
                }
                c.keychain_door_saved()?;
            }
            c.vault_sync()?;
            if p.due || p.item.secret.is_some() {
                let held: Vec<_> = p.item.secret.into_iter().collect();
                let secret = c.keychain_door(&held)?;
                assert!(c.keychain_door_current(&secret), "handed out dead");
                self.save(p, secret);
                if !ends {
                    c.keychain_door_saved()?;
                }
            }
            Ok(())
        })();
        *p.line.1.lock().unwrap() = Lost::No;
        p.seen.extend(c.saved().state.keychain_door_due);
        if let Err(error) = &went {
            self.trace.push(format!("  {error}"));
        }
        // Ended, or its write went wrong: the next start opens what it had saved.
        if ends || went.is_err() {
            c = ready(Client::restore(p.line.clone(), &p.store.last().unwrap()).unwrap(), &self.zk);
            c.keep_in(p.store.clone(), [9; 32]);
        }
        p.client = Some(c);
    }

    /// A phone signs in: through the door in its keychain where that opens, else with the recovery key.
    fn sign_in(&mut self, p: &mut Phone, recovery: &DoorSecret) {
        let own = p.item.secret.as_ref().map(DoorSecret::keychain);
        for (keychain, door) in own.iter().map(|own| (true, own)).chain([(false, recovery)]) {
            let Ok(opened) = Client::open_door(self.transport.as_ref(), &scope(&self.zk), door) else { continue };
            p.store = Arc::new(Memory::default());
            let new = Client::register_through_door(
                p.line.clone(),
                p.store.clone(),
                [9; 32],
                opened,
                door,
                None,
                Push::none(),
            );
            self.trace.push(format!("sign in {} keychain {keychain}: {:?}", p.name, new.as_ref().err()));
            if let Ok(new) = new {
                p.client = Some(ready(new, &self.zk));
                p.due = !keychain;
                return;
            }
        }
    }
}

/// A door's notes and the phones' keychains, after any mix of steps: phones that sign in, start, are wiped and signed in
/// again, take each other out, take a door out, on two keychains whose sync comes late, with answers lost, the app ended
/// in between, two at once, and (with `OLD_BIN`, as above) a v0.8.0 among them. Once all is quiet: every phone has a
/// door that opens; none of a phone taken out does, unless a phone still there has that very door in its keychain (one
/// cloud account), or a v0.8.0 took it out; at most `MAX_KEYCHAIN_DOORS`; and nothing changes any more.
/// `DOOR_SEEDS=FROM..TO` for others than the usual.
#[test]
fn any_mix_of_devices_and_keychains_comes_to_rest() {
    let seeds = std::env::var("DOOR_SEEDS").unwrap_or("0..10".into());
    let (from, to) = seeds.split_once("..").expect("FROM..TO");
    let with_old = std::env::var("OLD_BIN").is_ok();
    let (url, zk) = hub();
    for seed in from.parse::<u64>().unwrap()..to.parse().unwrap() {
        let app = ["demo", "dry"][seed as usize % 2];
        let zk = zk.of(app).to_vec();
        let world = World {
            transport: ohttp_as(&url, app, "ios/100"),
            url: url.clone(),
            zk,
            clouds: Default::default(),
            clock: 0,
            trace: vec![],
        };
        let world = Arc::new(std::sync::Mutex::new(world));
        let ran =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| mix(&world, seed, with_old && seed % 4 > 1)));
        if let Err(why) = ran {
            let trace = world.lock().unwrap_or_else(|w| w.into_inner()).trace.join("\n");
            println!("seed {seed} on {app}, v0.8.0 {}:\n{trace}", with_old && seed % 4 > 1);
            std::panic::resume_unwind(why);
        }
    }
}

fn mix(world: &Arc<std::sync::Mutex<World>>, seed: u64, with_old: bool) {
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0xD00F;
    let mut roll = move |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % n
    };
    let (transport, zk) = {
        let w = world.lock().unwrap();
        (w.transport.clone(), w.zk.clone())
    };
    let phone = |name: usize, cloud: usize| {
        let moment = Arc::new(Moment::default());
        let line: Arc<dyn Transport> = Arc::new(WhileWriting(transport.clone(), moment.clone()));
        let line = Arc::new(LosesVaultWrite(line, std::sync::Mutex::new(Lost::No)));
        let (store, item, seen) = (Arc::new(Memory::default()), Item::default(), Default::default());
        Phone { name, client: None, store, line, moment, cloud, item, due: false, old: false, seen }
    };
    // The keeper: made the vault, stays, and signs every new recovery key; its keychain is the first cloud's.
    let mut keeper = phone(0, 0);
    let mut c = register(keeper.line.clone(), &format!("MIX{seed:07}"), None, &zk);
    c.persist_to(keeper.store.clone(), [9; 32]).unwrap();
    let code = oy_client::backup::new_recovery_key();
    let Migrated::Made { keychain } = c.migrate_to_vault(Some(&code.to_string())).unwrap() else { panic!("not made") };
    c.keychain_door_saved().unwrap();
    let recovery = DoorSecret::recovery_key(&code);
    keeper.client = Some(c);
    world.lock().unwrap().save(&mut keeper, keychain);
    let mut phones = vec![Arc::new(std::sync::Mutex::new(keeper))];
    // What the phones taken out ever saw; doors taken out by themselves; devices of a wiped app, still the account's.
    let (mut out, mut revoked) = (std::collections::BTreeSet::new(), std::collections::BTreeSet::new());
    let mut spared = std::collections::BTreeSet::new();
    let mut ghosts: Vec<(u8, std::collections::BTreeSet<[u8; 32]>)> = vec![];
    let mut names = 1;
    for _ in 0..30 {
        let n = roll(phones.len() as u64) as usize;
        let one = phones[n].clone();
        match roll(12) {
            0..=3 => {
                let lost = [Lost::No, Lost::No, Lost::Request, Lost::Answer][roll(4) as usize];
                // Another phone's start, just before this one's write.
                if phones.len() > 1 && roll(2) == 0 {
                    let other = phones[(n + 1) % phones.len()].clone();
                    let far = Arc::downgrade(world);
                    let moment = one.lock().unwrap().moment.clone();
                    moment.then(move || {
                        // The first phone's step holds the world: the other's is one of its own.
                        let Some(world) = far.upgrade() else { return };
                        let Ok(mut other) = other.try_lock() else { return };
                        let held: Vec<_> = other.item.secret.into_iter().collect();
                        let free = world.try_lock();
                        if let (Ok(mut w), true, false) = (free, other.client.is_some(), other.old) {
                            w.start(&mut other, Lost::No, false);
                        } else if let Some(c) = other.client.as_mut().filter(|c| c.has_vault()) {
                            if let Ok(secret) = c.keychain_door(&held) {
                                other.seen.insert(secret);
                            }
                        };
                    });
                }
                let ends = roll(4) == 0;
                let mut p = one.lock().unwrap();
                world.lock().unwrap().start(&mut p, lost, ends);
                *p.moment.0.lock().unwrap() = None;
            }
            4..=6 => world.lock().unwrap().sync_keychain(&mut one.lock().unwrap()),
            7 | 8 if phones.len() < 4 => {
                let mut p = phone(names, roll(2) as usize);
                names += 1;
                let mut w = world.lock().unwrap();
                if roll(2) == 0 {
                    w.sync_keychain(&mut p);
                }
                w.sign_in(&mut p, &recovery);
                p.old = with_old && !phones.iter().any(|p| p.lock().unwrap().old) && p.due;
                if p.old {
                    w.old_app(&mut p, "renew");
                }
                if p.client.is_some() {
                    phones.push(Arc::new(std::sync::Mutex::new(p)));
                }
            }
            // Wiped and signed in again: the device of before stays the account's until someone takes it out.
            9 if n > 0 => {
                let mut p = one.lock().unwrap();
                let (number, seen) = (p.client.take().unwrap().device_number(), std::mem::take(&mut p.seen));
                ghosts.push((number, seen));
                (p.due, p.old, p.item) = (false, false, Item::default());
                let mut w = world.lock().unwrap();
                w.trace.push(format!("wiped {}", p.name));
                if roll(3) > 0 {
                    w.sync_keychain(&mut p);
                }
                w.sign_in(&mut p, &recovery);
                drop((w, p));
                if one.lock().unwrap().client.is_none() {
                    phones.remove(n);
                }
            }
            // A phone taken out, or the device of a wiped app: by any other of the phones.
            10 if phones.len() > 1 => {
                let (number, seen, who) = match ghosts.pop() {
                    Some((number, seen)) => (number, seen, n),
                    None if n > 0 => {
                        let gone = phones.remove(n);
                        let gone = gone.lock().unwrap();
                        let who = roll(phones.len() as u64) as usize;
                        (gone.client.as_ref().unwrap().device_number(), gone.seen.clone(), who)
                    }
                    None => continue,
                };
                let mut p = phones[who].lock().unwrap();
                let mut w = world.lock().unwrap();
                w.trace.push(format!("{} takes out device {number}", p.name));
                if p.old {
                    spared.extend(seen);
                    w.old_app(&mut p, &format!("remove {number}"));
                } else {
                    let c = p.client.as_mut().unwrap();
                    c.vault_sync().unwrap();
                    c.remove_device(number).unwrap();
                    out.extend(seen);
                }
            }
            // A door taken out by itself.
            11 if roll(2) == 0 => {
                let mut p = one.lock().unwrap();
                if let (false, Some(secret)) = (p.old, p.item.secret) {
                    let c = p.client.as_mut().unwrap();
                    if c.vault_sync().is_ok() && c.remove_keychain_door(&DoorSecret::keychain(&secret).id()).is_ok() {
                        revoked.insert(secret);
                        world.lock().unwrap().trace.push(format!("{} takes out its door", p.name));
                    }
                }
            }
            _ => {}
        }
        for secret in &revoked {
            assert!(!opens(&transport, &zk, secret), "a door taken out came back");
        }
    }
    // Quiet: every keychain syncs, every app starts, a few times over.
    let mut w = world.lock().unwrap();
    w.trace.push("quiet".into());
    let round = |w: &mut World| {
        for p in &phones {
            let mut p = p.lock().unwrap();
            w.sync_keychain(&mut p);
            w.start(&mut p, Lost::No, false);
            w.sync_keychain(&mut p);
        }
    };
    (0..3).for_each(|_| round(&mut w));
    let look = |w: &World| {
        let items: Vec<_> = phones.iter().map(|p| p.lock().unwrap().item.secret).collect();
        let mut keeper = phones[0].lock().unwrap();
        (vault_at_hub(keeper.client.as_mut().unwrap()).vault.serial, items, w.clock)
    };
    let before = look(&w);
    round(&mut w);
    assert_eq!(look(&w), before, "back and forth");
    let mut kept = std::collections::BTreeSet::new();
    for p in &phones {
        let p = p.lock().unwrap();
        let secret = p.item.secret;
        kept.extend(secret);
        // A v0.8.0 never makes a door anew.
        if !p.old {
            assert!(secret.is_some_and(|s| opens(&transport, &zk, &s)), "phone {} has no door that opens", p.name);
        }
    }
    for (_, seen) in ghosts {
        kept.extend(seen);
    }
    for secret in out.iter().filter(|s| !kept.contains(*s) && !spared.contains(*s)) {
        assert!(!opens(&transport, &zk, secret), "a phone taken out comes back");
    }
    let mut keeper = phones[0].lock().unwrap();
    let at_hub = vault_at_hub(keeper.client.as_mut().unwrap());
    let doors = at_hub.mailboxes.iter().filter(|m| m.kind == wire::DOOR_KEYCHAIN).count();
    assert!(doors <= oy_client::vault::MAX_KEYCHAIN_DOORS, "{doors}");
    assert_eq!(doors, keychain_doors(keeper.client.as_ref().unwrap()), "each noted in the vault");
}

// ---- the storage as the old path goes off, and under each new vault key (spec 4.3 under 2.6) ----

/// A line that breaks off: after so many requests every one fails, the first of them before it reached the hub or
/// (`true`) with only its answer lost.
#[derive(Clone)]
struct Cut(Arc<dyn Transport>, Arc<std::sync::Mutex<Option<(usize, bool)>>>);

impl Cut {
    fn new(line: &Arc<dyn Transport>) -> Self {
        Cut(line.clone(), Default::default())
    }

    fn after(&self, requests: Option<(usize, bool)>) {
        *self.1.lock().unwrap() = requests;
    }

    fn off(&self) -> bool {
        self.1.lock().unwrap().is_some_and(|(left, _)| left == 0)
    }
}

impl Transport for Cut {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let now = {
            let mut left = self.1.lock().unwrap();
            let now = *left;
            *left = now.map(|(n, answer)| (n.saturating_sub(1), answer));
            now
        };
        match now {
            Some((0, _)) => Err("cut off".into()),
            Some((1, true)) => self.0.request(method, path, headers, body).and_then(|_| Err("answer lost".into())),
            _ => self.0.request(method, path, headers, body),
        }
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// Counts the writes of the storage, record and pages.
struct StorageWrites(Arc<dyn Transport>, Arc<std::sync::atomic::AtomicUsize>);

impl Transport for StorageWrites {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if method == "PUT" && path.starts_with(oyip::net::api::STORAGE) {
            self.1.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

type Names = std::collections::BTreeMap<String, String>;

/// A user that is only in the storage.
fn pal(n: u64) -> String {
    format!("{:032x}", 0xa000 + n)
}

/// The friends as a device shows them.
fn names(c: &Client) -> Names {
    c.friends().into_iter().map(|f| (f.user, f.name.unwrap_or_default())).collect()
}

fn befriend(c: &mut Client, pals: std::ops::Range<u64>) {
    for n in pals {
        c.set_friend(&pal(n), Some(format!("Pal {n}")), None).unwrap();
    }
}

/// A field of the state a device saved (null: not there, as in a build that does not know it).
fn saved_field(c: &Client, name: &str) -> serde_json::Value {
    serde_json::to_value(c.saved()).unwrap()["state"][name].take()
}

/// The storage page a friend is on.
fn page_of_pal(c: &Client, n: u64) -> u16 {
    oyip::seal::storage::page_of(&oyip::seal::storage::page_key(&c.account_secret()), &pal(n))
}

/// What an app does at a start and while it is open.
fn go_on(c: &mut Client) -> Result<(), Error> {
    c.vault_sync()?;
    c.sync(0)?;
    c.acknowledge_only(|_| true);
    c.write_storage()?;
    c.vault_sync()
}

/// The storage's pages at the hub.
fn pages_at_hub(c: &mut Client) -> Vec<oyip::net::api::StoragePage> {
    let (mut all, mut since) = (vec![], 0);
    loop {
        let path = oyip::net::api::storage_pages_path(since);
        let answer = c.signed_for_tests("GET", &path, &[]).unwrap();
        let answer: oyip::net::api::StoragePages = oyip::decode(&answer.body).unwrap();
        since = answer.pages.iter().map(|page| page.change).max().unwrap_or(since);
        all.extend(answer.pages);
        if answer.more == 0 {
            return all;
        }
    }
}

/// A page over the one at the hub, sealed under `key`, as a device that has that key writes it.
fn put_page(c: &mut Client, page: &oyip::net::api::StoragePage, key: &[u8; 32], content: oyip::seal::storage::Storage) {
    let content = oyip::seal::storage::Storage { version: page.version + 1, ..content };
    let data = oyip::seal::storage::seal_page_under(key, &hex_user(c.user_id()), page.page, &content, || [3; 12]);
    let page =
        oyip::net::api::StoragePage { page: page.page, version: page.version, change: 0, data: data.unwrap().into() };
    let put = oyip::encode(&oyip::net::api::StoragePages { pages: vec![page], more: 0 });
    let answer = c.signed_for_tests("PUT", oyip::net::api::STORAGE_PAGES, &put).unwrap();
    let refused: oyip::net::api::StoragePages = oyip::decode(&answer.body).unwrap();
    assert_eq!((answer.status, refused.pages.len()), (200, 0));
}

/// The record at the hub, under the vault's key, without the friends it holds too: only the pages have them.
fn record_without_friends(c: &mut Client) {
    let key = seal::storage_key(&c.vault_key_for_tests().unwrap());
    record_without_friends_under(c, key);
}

fn record_without_friends_under(c: &mut Client, key: [u8; 32]) {
    let user = hex_user(c.user_id());
    let answer = c.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
    let there: oyip::net::api::Storage = oyip::decode(&answer.body).unwrap();
    let mut record = oyip::seal::storage::open_under(&key, &user, there.data.as_slice()).unwrap();
    record.version = there.version + 1;
    record.friends.clear();
    record.keys.clear();
    let data = oyip::seal::storage::seal_under(&key, &user, &record, || [4; 12]).unwrap();
    let put = oyip::encode(&oyip::net::api::Storage { version: there.version, data: data.into() });
    let answer = c.signed_for_tests("PUT", oyip::net::api::STORAGE, &put).unwrap();
    assert!((200..300).contains(&answer.status), "{}", answer.status);
}

/// The pages at the hub that are not under the storage key of the vault `c` holds.
fn pages_elsewhere(c: &mut Client) -> Vec<u16> {
    let (key, user) = (seal::storage_key(&c.vault_key_for_tests().unwrap()), hex_user(c.user_id()));
    let opens = |p: &oyip::net::api::StoragePage| {
        oyip::seal::storage::open_page_under(&key, &user, p.page, p.data.as_slice()).is_ok()
    };
    pages_at_hub(c).iter().filter(|p| !opens(p)).map(|p| p.page).collect()
}

/// An account of the dry run with a recovery key and `pals` friends, its storage at the hub.
fn with_pals(transport: &Arc<dyn Transport>, zk: &[u8], name: &str, pals: u64) -> (Client, DoorSecret) {
    let (mut a, _, recovery) = with_doors(transport, zk, name);
    befriend(&mut a, 0..pals);
    go_on(&mut a).unwrap();
    (a, recovery)
}

/// The old path goes off for an account that has a storage (found on Dev, 22 Dec 2026): the first change after it put
/// one page and the record under the vault's key, every other page stayed under the account key, which no device took
/// any more. All of it goes over, whoever hears of it first; a new device has every friend.
#[test]
fn every_friend_stays_as_the_old_path_goes_off() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, "MOVESOVER", 6);
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    a.vault_sync().unwrap();
    a.set_vault_enforced(true).unwrap();
    befriend(&mut a, 6..7);
    go_on(&mut a).unwrap();
    // b has not heard of it from the hub: it does from what a wrote.
    befriend(&mut b, 7..8);
    go_on(&mut b).unwrap();
    go_on(&mut a).unwrap();
    assert_eq!(names(&a).len(), 8);
    let mut c = through(transport.clone(), &recovery, &zk);
    go_on(&mut c).unwrap();
    assert_eq!(names(&c), names(&a), "a new device");
    for device in [&mut a, &mut b] {
        go_on(device).unwrap();
        assert_eq!(names(device), names(&c));
        assert!(!device.saved().state.storage_locked);
    }
    assert_eq!(pages_elsewhere(&mut a), [0; 0], "every page under the vault's key of now");
}

/// The state a build of before left such an account in: the record under the vault's key and said so in the vault,
/// pages under the account's, one under a key no device has any more, every device locked. It heals by itself.
#[test]
fn an_account_locked_by_a_build_of_before_heals() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, "LOCKEDOUT", 5);
    let under_account = oyip::seal::storage::key(&a.account_secret());
    let user = hex_user(a.user_id());
    let before = pages_at_hub(&mut a);
    a.set_vault_enforced(true).unwrap();
    go_on(&mut a).unwrap();
    for (n, page) in pages_at_hub(&mut a).into_iter().enumerate() {
        let of_before = before.iter().find(|p| p.page == page.page).unwrap();
        let data = of_before.data.as_slice();
        let content = oyip::seal::storage::open_page_under(&under_account, &user, page.page, data).unwrap();
        put_page(&mut a, &page, if n == 0 { &[77; 32] } else { &under_account }, content);
    }
    // As 14daa64 saved it, and wrote it into the vault: nothing said of the pages.
    let mut saved = serde_json::to_value(a.saved()).unwrap();
    let state = saved["state"].as_object_mut().unwrap();
    state.insert("storage_locked".into(), true.into());
    for field in ["storage_moved", "storage_scanned"] {
        state.remove(field);
    }
    let contents = state["vault"]["contents"].as_object_mut().unwrap();
    contents.remove("storage_moved");
    assert_eq!(contents["enforced"], true);
    let saved: oy_client::Saved<Demo> = serde_json::from_value(saved).unwrap();
    let mut a = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    a.rekey_vault().unwrap();
    record_without_friends(&mut a);
    // A new device meanwhile: what opens is there, and it leaves the page nobody opens as it is.
    let mut c = through(transport.clone(), &recovery, &zk);
    go_on(&mut c).unwrap();
    minutes_later(&mut c, 2);
    go_on(&mut c).unwrap();
    assert_eq!(names(&c).len(), 4, "but for the one on the page no key opens");
    go_on(&mut a).unwrap();
    minutes_later(&mut a, 2);
    go_on(&mut a).unwrap();
    assert_eq!(names(&a).len(), 5);
    go_on(&mut c).unwrap();
    assert_eq!(names(&c), names(&a), "written anew by the device that has it");
    assert_eq!(pages_elsewhere(&mut a), [0; 0]);
}

/// Once all of the storage was under the vault's key, a page put under the account key is not taken (the hub with a
/// removed device), by no device and none that comes later; what the devices have of it goes up over it.
#[test]
fn no_page_under_the_account_key_is_taken_once_all_were_moved() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, "FORGEDPAGE", 1);
    a.set_vault_enforced(true).unwrap();
    go_on(&mut a).unwrap();
    let page = pages_at_hub(&mut a).remove(0);
    let mut forged = oyip::seal::storage::Storage::default();
    forged.friends.entry(pal(0)).or_default().name.set(Some("Forged".into()), u64::MAX / 2);
    let under_account = oyip::seal::storage::key(&a.account_secret());
    put_page(&mut a, &page, &under_account, forged);
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    assert_eq!(names(&b)[&pal(0)], "Pal 0", "not taken by a new device: as the record has it");
    a.read_storage_for_tests().unwrap();
    minutes_later(&mut a, 2);
    go_on(&mut a).unwrap();
    go_on(&mut b).unwrap();
    assert_eq!(names(&b)[&pal(0)], "Pal 0");
    assert_eq!(names(&a), names(&b));
}

/// A device that has not heard of a new vault key writes pages under the one before, once all of the storage was under
/// the new one: it puts that right itself.
#[test]
fn a_page_written_late_under_the_vault_key_of_before_is_not_lost() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (mut a, recovery) = with_pals(&transport, &zk, "LATEPAGE", 3);
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    for _ in 0..2 {
        a.rekey_vault().unwrap();
        go_on(&mut a).unwrap();
    }
    befriend(&mut b, 3..9);
    b.write_storage().unwrap();
    go_on(&mut a).unwrap();
    go_on(&mut b).unwrap();
    go_on(&mut a).unwrap();
    assert_eq!(names(&a).len(), 9);
    let mut c = through(transport.clone(), &recovery, &zk);
    go_on(&mut c).unwrap();
    assert_eq!(names(&c), names(&a));
    go_on(&mut a).unwrap();
    assert_eq!(pages_elsewhere(&mut a), [0; 0]);
}

/// A page no device's key opens: a device with nothing of it leaves it as it is, however long; one that has some of it
/// writes that, and one that has more adds the rest.
#[test]
fn a_page_nobody_opens_is_written_anew_from_what_the_devices_have() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (mut a, recovery) = with_pals(&transport, &zk, "LOSTPAGE", 1);
    // Two on one page, b knows of the first.
    let lost = page_of_pal(&a, 0);
    let second = (1..100_000).find(|n| page_of_pal(&a, *n) == lost).unwrap();
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    befriend(&mut a, second..second + 1);
    go_on(&mut a).unwrap();
    let at_hub = |c: &mut Client| pages_at_hub(c).into_iter().find(|p| p.page == lost).unwrap();
    let page = at_hub(&mut a);
    put_page(&mut a, &page, &[77; 32], Default::default());
    record_without_friends(&mut a);
    let left = page.version + 1;
    let mut c = through(transport.clone(), &recovery, &zk);
    for minutes in [0, 2, 4] {
        minutes_later(&mut c, minutes);
        go_on(&mut c).unwrap();
    }
    assert_eq!((names(&c).len(), at_hub(&mut c).version), (0, left), "nothing of it here: left alone");
    // Its other friends go up all the same.
    let other = (1..100_000).find(|n| page_of_pal(&a, *n) != lost).unwrap();
    befriend(&mut c, other..other + 1);
    go_on(&mut c).unwrap();
    b.vault_sync().unwrap();
    b.read_storage_for_tests().unwrap();
    b.write_storage().unwrap();
    assert_eq!(at_hub(&mut b).version, left, "not at once");
    minutes_later(&mut b, 2);
    b.write_storage().unwrap();
    assert!(at_hub(&mut b).version > left);
    // Each reads again within the hour, also what no hint told it of (b does not know c yet).
    for minutes in [70, 140] {
        for device in [&mut a, &mut b, &mut c] {
            minutes_later(device, minutes);
            go_on(device).unwrap();
        }
    }
    for device in [&a, &b, &c] {
        assert_eq!(names(device).len(), 3, "device {}", device.device_number());
    }
}

/// In through a door, and the answer to its write into the vault lost as its app ends. Started again it is the same
/// device: the vault opens from its own mailbox.
#[test]
fn a_device_in_the_vault_whose_answer_was_lost_opens_it() {
    struct Ends(Arc<dyn Transport>, std::sync::atomic::AtomicBool);
    impl Transport for Ends {
        fn request(&self, m: &str, path: &str, h: &[(String, String)], body: &[u8]) -> Result<Response, String> {
            use std::sync::atomic::Ordering::SeqCst;
            if self.1.load(SeqCst) {
                return Err("ended".into());
            }
            let answer = self.0.request(m, path, h, body);
            if vault_write(m, path) {
                self.1.store(true, SeqCst);
                return Err("ended".into());
            }
            answer
        }
    }
    let (url, zk) = hub();
    for app in ["demo", "dry"] {
        let zk = zk.of(app).to_vec();
        let direct = ohttp_as(&url, app, "ios/100");
        let mut a = register(direct.clone(), "LOSTANSWER", None, &zk);
        let Migrated::Made { .. } = a.migrate_to_vault(None).unwrap() else { panic!("no vault") };
        let words = a.new_recovery_key().unwrap();
        let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&words).unwrap());
        let kept = Arc::new(Memory::<Demo>::default());
        let opened = Client::open_door(direct.as_ref(), &scope(&zk), &door).unwrap();
        let line = Arc::new(Ends(direct.clone(), false.into()));
        let ended = Client::register_through_door(line, kept.clone(), [9; 32], opened, &door, None, Push::none());
        assert!(ended.is_err());
        let mut new = ready(Client::restore(direct, &kept.last().unwrap()).unwrap(), &zk);
        new.vault_sync().unwrap();
        a.vault_sync().unwrap();
        assert!(new.vault_key_for_tests().is_some() && new.vault_key_for_tests() == a.vault_key_for_tests(), "{app}");
        assert_eq!(a.own_devices().unwrap().len(), 2, "{app}");
    }
}

/// A new device whose state is read on demand, as the CLI's: it keeps the storage's pages as they came.
fn through_on_demand(transport: &Arc<dyn Transport>, door: &DoorSecret, zk: &[u8], file: &std::path::Path) -> Client {
    let _ = std::fs::remove_file(file);
    let opened = Client::open_door(transport.as_ref(), &scope(zk), door).unwrap();
    let kept = Arc::new(oy_client::statedb::DbStore::new(database(file), None, None).read_on_demand());
    let new = Client::register_through_door(transport.clone(), kept, [9; 32], opened, door, None, Push::none());
    ready(new.unwrap(), zk)
}

/// A CLI linked before the storage moved, and one linked just after, keep pages under the account key and under a vault
/// key they never had (found on Dev, 22 Dec 2026: "storage page not open yet" at every sync and send, for good). Once
/// the others have moved all of it, they have every friend, and what those send comes in.
#[test]
fn a_cli_that_kept_pages_under_a_key_of_before_goes_on() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let dir = std::env::temp_dir().join(format!("oy-kept-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (mut a, recovery) = with_pals(&transport, &zk, "KEPTPAGES", 4);
    let mut friend = register(transport.clone(), "KEPTFRIEND", None, &zk);
    a.set_friend(friend.user_id(), Some("Friend".into()), None).unwrap();
    go_on(&mut a).unwrap();
    let before = through_on_demand(&transport, &recovery, &zk, &dir.join("before.sqlite"));
    a.set_vault_enforced(true).unwrap();
    go_on(&mut a).unwrap();
    // The friend's page under a key of a device long gone, as the second one links.
    let theirs = a.saved().state.page_of(friend.user_id());
    let page = pages_at_hub(&mut a).into_iter().find(|p| p.page == theirs).unwrap();
    put_page(&mut a, &page, &[78; 32], Default::default());
    let after = through_on_demand(&transport, &recovery, &zk, &dir.join("after.sqlite"));
    for _ in 0..2 {
        a.rekey_vault().unwrap();
        go_on(&mut a).unwrap();
    }
    minutes_later(&mut a, 2);
    go_on(&mut a).unwrap();
    friend.send(a.user_id(), Demo::Text("are you there".into())).unwrap();
    for (what, mut c) in [("before", before), ("after", after)] {
        // The first may still say "not now", as it finds that what it kept opens no more.
        let first = go_on(&mut c);
        go_on(&mut c).unwrap_or_else(|error| panic!("linked {what}: {first:?}, then {error}"));
        assert_eq!(names(&c), names(&a), "linked {what}");
        assert!(c.saved().state.contacts.get(friend.user_id()).is_some_and(|c| c.accepted), "linked {what}");
        c.set_friend(friend.user_id(), Some(format!("Friend {what}")), None).unwrap();
        c.write_storage().unwrap();
        assert!(c.storage_saved_at().is_some(), "linked {what}: its changes go up");
        go_on(&mut a).unwrap();
        assert_eq!(names(&a)[friend.user_id()], format!("Friend {what}"));
        c.send(friend.user_id(), Demo::Text(format!("from {what}"))).unwrap();
        text(&mut friend, &format!("from {what}"));
    }
    let _ = std::fs::remove_dir_all(dir);
}

/// A page under a key this device cannot have, kept as it came by a CLI just linked while the storage is still under the
/// account key, with a friend only that page has (a list past what the record holds): their message comes in, with one
/// "not now" at most, and what goes to them goes at once, not refused anew after every read of the storage.
#[test]
fn a_page_kept_that_opens_with_no_key_holds_up_nothing() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let dir = std::env::temp_dir().join(format!("oy-foreign-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (mut a, recovery) = with_pals(&transport, &zk, "FOREIGNPAGE", 4);
    let mut friend = register(transport.clone(), "FOREIGNPAL", None, &zk);
    a.set_friend(friend.user_id(), Some("Friend".into()), None).unwrap();
    go_on(&mut a).unwrap();
    let theirs = a.saved().state.page_of(friend.user_id());
    let page = pages_at_hub(&mut a).into_iter().find(|p| p.page == theirs).unwrap();
    put_page(&mut a, &page, &[78; 32], Default::default());
    let account = oyip::seal::storage::key(&a.account_secret());
    record_without_friends_under(&mut a, account);
    let mut c = through_on_demand(&transport, &recovery, &zk, &dir.join("c.sqlite"));
    friend.send(a.user_id(), Demo::Text("are you there".into())).unwrap();
    let mut came = false;
    let passes: Vec<_> = (0..4)
        .map(|_| {
            let events = c.sync(0);
            came |= events
                .iter()
                .flatten()
                .any(|e| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "are you there"));
            c.acknowledge_only(|_| true);
            events.map(drop)
        })
        .collect();
    assert!(came && passes[1..].iter().all(Result::is_ok), "came {came}: {passes:?}");
    c.send(friend.user_id(), Demo::Text("yes".into())).unwrap();
    text(&mut friend, "yes");
    let _ = std::fs::remove_dir_all(dir);
}

/// Friends as a build of before shows them: user and name.
type Shown = Vec<(String, String)>;

/// What this build saves loads in the builds of before (Yo 1.0.3 is on Oy 0.4.0, 1.1.0-RC1 on 0.8.0's line): their app
/// opens the database, shows every friend, reads the storage at the hub and saves; this build then goes on from what
/// they saved, with every friend, its keychain door and nothing sealed that it cannot open. In the dry run, as every
/// account is today, and with the storage's move broken off in the middle, with pages unread and keys of before kept.
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn what_this_build_saves_loads_in_the_builds_of_before() {
    for bin in ["OLDER_BIN", "OLD_BIN"] {
        for moving in [false, true] {
            let what = format!("{bin}, moving {moving}");
            let (url, zk) = hub();
            let zk = zk.of("dry").to_vec();
            let transport = ohttp_as(&url, "dry", "ios/100");
            let dir = std::env::temp_dir().join(format!("oy-loads-{}-{bin}-{moving}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (file, state) = (dir.join("0.sqlite"), dir.join("state.json"));
            let (mut a, recovery) = with_pals(&transport, &zk, &format!("LOADS{moving}{}", bin.len()), 12);
            let mut b = through_on_demand(&transport, &recovery, &zk, &file);
            let door = b.keychain_door(&[]).unwrap();
            for _ in 0..2 {
                go_on(&mut a).unwrap();
                go_on(&mut b).unwrap();
            }
            if moving {
                // b has the switch and some of the pages moved, then nothing goes any more; a's new key is unknown to it.
                b.set_vault_enforced(true).unwrap();
                a.set_vault_enforced(true).unwrap();
                go_on(&mut a).unwrap();
                a.rekey_vault().unwrap();
                let _ = b.read_storage_for_tests();
                let kept = |field: &str| !saved_field(&b, field).is_null();
                assert!(
                    kept("storage_unread") || kept("storage_keys_before") || kept("storage_scanned"),
                    "{what}: nothing of the move in what it saved: the test proves nothing"
                );
            }
            let mut there = names(&b);
            assert_eq!(there.len(), 12, "{what}");
            assert_eq!(
                saved_field(&b, "keychain_door_due"),
                serde_json::json!(door),
                "{what}: the door still to be saved"
            );
            drop(b);
            let new = pal(77);
            std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
            let mut app = std::process::Command::new(std::env::var(bin).expect(bin));
            app.env("STATE", &state).env("READ", &file).env("APP", "dry/ios/100").arg("--nocapture");
            // One without the old path does not come to the old builds (`min_build`): there they only open and save.
            if !moving {
                app.env("WRITES", &new);
                there.insert(new, "Of before".into());
            }
            let ran = app.output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));
            let (first, read): (Shown, Shown) = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
            assert_eq!(first.len(), 12, "{what}: shown at its start");
            assert_eq!(read.into_iter().collect::<Names>(), there, "{what}: shown with the storage read");
            // Back in this build: nothing is lost, here or on the other device.
            let mut b = ready(Client::open_backed(transport.clone(), database(&file), [9; 32]).unwrap(), &zk);
            for _ in 0..4 {
                go_on(&mut a).unwrap();
                go_on(&mut b).unwrap();
            }
            assert_eq!((names(&b), names(&a)), (there.clone(), there), "{what}");
            assert!(pages_elsewhere(&mut a).is_empty() || !moving, "{what}: all moved in the end");
            let again = b.keychain_door(&[door]).unwrap();
            b.keychain_door_saved().unwrap();
            assert!(opens(&transport, &zk, &again), "{what}: its keychain door opens");
            assert_eq!(names(&through(transport.clone(), &recovery, &zk)), names(&a), "{what}: a new device");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// The database as it is on the disk now, opened by a build of before that asks the hub nothing: whom it shows.
fn seen_by_a_build_of_before(bin: &str, file: &std::path::Path, url: &str, zk: &[u8]) -> Names {
    let copy = file.with_extension("copy");
    let beside = |path: &std::path::Path, end: &str| std::path::PathBuf::from(format!("{}{end}", path.display()));
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(beside(&copy, end));
        if beside(file, end).exists() {
            std::fs::copy(beside(file, end), beside(&copy, end)).unwrap();
        }
    }
    let state = file.with_extension("json");
    std::fs::write(&state, serde_json::to_vec(&(url, zk)).unwrap()).unwrap();
    let mut app = std::process::Command::new(std::env::var(bin).expect(bin));
    app.env("STATE", &state).env("READ", &copy).env("LOOK", "1").env("APP", "dry/ios/100");
    let ran = app.output().unwrap();
    assert!(ran.status.success(), "{bin}: {}", String::from_utf8_lossy(&ran.stderr));
    let (there, _): (Shown, Shown) = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
    there.into_iter().collect()
}

/// What this build notes of a friend whose key is awaited, in the database: the builds of before open it and show every
/// friend, and this one has it still.
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn builds_of_before_open_what_is_noted_of_an_awaited_key() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let dir = std::env::temp_dir().join(format!("oy-awaited-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (mut a, _) = with_pals(&transport, &zk, "AWAITED", 4);
    let mut friend = register(transport.clone(), "AWAITEDFRIEND", None, &zk);
    a.set_friend(friend.user_id(), Some("Friend".into()), None).unwrap();
    a.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
    go_on(&mut friend).unwrap();
    friend.send(a.user_id(), Demo::Text("hi".into())).unwrap();
    go_on(&mut a).unwrap();
    let noted = |c: &Client| {
        let contact = c.saved().state.contacts.get(friend.user_id()).unwrap();
        contact.words_unanswered.clone()
    };
    let mut saved = a.saved();
    let contact = saved.state.contacts.get_mut(friend.user_id()).unwrap();
    contact.words_unanswered = vec![1_798_000_000_000, 1_798_000_060_000];
    let mut b = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
    let file = dir.join("b.sqlite");
    b.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None)), [9; 32]).unwrap();
    let there = names(&b);
    assert_eq!((noted(&b).len(), there.len()), (2, 5));
    drop(b);
    for bin in ["OLDER_BIN", "OLD_BIN"] {
        assert_eq!(seen_by_a_build_of_before(bin, &file, &url, &zk), there, "{bin}");
    }
    let b = Client::open_backed(transport.clone(), database(&file), [9; 32]).unwrap();
    assert_eq!(noted(&b).len(), 2);
    let _ = std::fs::remove_dir_all(dir);
}

/// A build of before has the database in between, writes a friend and saves: nothing is lost, neither friends, the group,
/// what waited to go out nor what waited to come in, all of it there once. It drops the mark the answers about groups not
/// known here are for: none from before it holds then.
#[test]
#[ignore = "needs OLDER_BIN, OLD_BIN and LAST_BIN"]
fn a_build_of_before_in_between_loses_nothing_and_lets_answers_go() {
    for (n, bin) in ["OLDER_BIN", "OLD_BIN", "LAST_BIN"].into_iter().enumerate() {
        let (url, zk) = hub();
        let zk = zk.of("dry").to_vec();
        let transport = ohttp_as(&url, "dry", "ios/100");
        let dir = std::env::temp_dir().join(format!("oy-mark-{}-{bin}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut a, _) = with_pals(&transport, &zk, &format!("MARK{n}"), 4);
        let mut friend = register(transport.clone(), &format!("MARKFRIEND{n}"), None, &zk);
        let to = friend.user_id().to_owned();
        a.set_friend(&to, Some("Friend".into()), None).unwrap();
        a.send(&to, Demo::Text("first".into())).unwrap();
        go_on(&mut friend).unwrap();
        friend.accept(a.user_id()).unwrap();
        friend.send(a.user_id(), Demo::Text("first back".into())).unwrap();
        go_on(&mut a).unwrap();
        go_on(&mut friend).unwrap();
        let (group, _) = a.create_group("G", std::slice::from_ref(&to)).unwrap();
        go_on(&mut friend).unwrap();
        friend.accept_group(&group).unwrap();

        let file = dir.join("a.sqlite");
        let line = Cut::new(&transport);
        let own: Arc<dyn Transport> = Arc::new(line.clone());
        let mut a = ready(Client::restore(own.clone(), &a.saved()).unwrap(), &zk);
        a.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None)), [9; 32]).unwrap();
        // One waits to go out, one to come in.
        line.after(Some((0, false)));
        let _ = a.send(&to, Demo::Text("queued".into()));
        line.after(None);
        friend.send(a.user_id(), Demo::Text("waiting".into())).unwrap();
        let (unknown, there) = ("5".repeat(64), names(&a));
        let known = |c: &Client| c.saved().state.groups.get(&group).map(|g| (g.name.clone(), g.members.clone()));
        let (asked, in_group, unread) = (a.answer_about_group(&unknown), known(&a), a.unread());
        assert!(asked.is_some() && in_group.is_some(), "{bin}: {asked:?}, {in_group:?}");
        let marked = saved_field(&a, "groups_forgotten");
        assert!(!marked.is_null(), "{bin}");
        drop(a);

        let state = dir.join("state.json");
        std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
        let mut app = std::process::Command::new(std::env::var(bin).expect(bin));
        app.env("STATE", &state).env("READ", &file).env("APP", "dry/ios/100").env("WRITES", pal(77));
        let ran = app.output().unwrap();
        assert!(ran.status.success(), "{bin}: {}", String::from_utf8_lossy(&ran.stderr));

        let mut a = ready(Client::open_backed(own.clone(), database(&file), [9; 32]).unwrap(), &zk);
        let mut with_new = there.clone();
        with_new.insert(pal(77), "Of before".into());
        assert_eq!((names(&a), known(&a)), (with_new.clone(), in_group.clone()), "{bin}");
        // Its mark was dropped: another is made as it is opened, and no answer from before holds, whatever is saved then.
        let now = saved_field(&a, "groups_forgotten");
        assert!(!now.is_null() && now != marked, "{bin}: {now}");
        assert_ne!(a.answer_about_group(&unknown), asked, "{bin}: an old answer holds");
        a.set_friend(&pal(78), Some("Of now".into()), None).unwrap();
        assert_ne!(a.answer_about_group(&unknown), asked, "{bin}: an old answer holds");

        a.send_group(&group, Demo::Text("in the group".into())).unwrap();
        friend.send(a.user_id(), Demo::Text("after".into())).unwrap();
        let mut came = Vec::new();
        for _ in 0..3 {
            came.extend(friend.sync(0).unwrap());
            friend.acknowledge_only(|_| true);
            go_on(&mut a).unwrap();
        }
        let texts = |events: &[Event<Demo>]| -> Vec<String> {
            let text = |e: &Event<Demo>| match e {
                Event::Message { content: Demo::Text(t), .. } | Event::GroupMessage { content: Demo::Text(t), .. } => {
                    Some(t.clone())
                }
                _ => None,
            };
            let mut all: Vec<String> = events.iter().filter_map(text).collect();
            all.sort();
            all
        };
        assert_eq!(texts(&came), ["in the group", "queued"], "{bin}");
        with_new.insert(pal(78), "Of now".into());
        assert_eq!((names(&a), known(&a), a.outbox_view().len()), (with_new, in_group, 0), "{bin}");
        // What waited to come in was read by the build of before, what came later here: each counted once.
        assert_eq!(a.unread(), unread + 2, "{bin}");
        let _ = std::fs::remove_dir_all(dir);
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

/// Does something else just before the hub gets a new key.
struct BeforeKey(Arc<dyn Transport>, Meanwhile);

impl Transport for BeforeKey {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        if (method, path) == ("PUT", oyip::net::api::ACCESS_KEY) {
            let what = self.1.lock().unwrap().take();
            if let Some(what) = what {
                what();
            }
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// The app is ended after a block, with what it reads after the new key still due, and a build of before has the database
/// in between: it drops the note of that. Also where the account's other device made a later key and told the hub first.
/// In the end it is one key for both devices, the friend and the hub, and whom either blocked is blocked.
#[test]
#[ignore = "needs OLDER_BIN, OLD_BIN and LAST_BIN"]
fn a_build_of_before_in_between_leaves_the_last_key() {
    for (n, bin) in ["OLDER_BIN", "OLD_BIN", "LAST_BIN"].into_iter().enumerate() {
        for later in [false, true] {
            let what = format!("{bin}, a later key {later}");
            let (url, zk) = hub();
            let zk = zk.of("dry").to_vec();
            let transport = ohttp_as(&url, "dry", "ios/100");
            let dir = std::env::temp_dir().join(format!("oy-key-{}-{bin}-{later}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let (mut a, recovery) = with_pals(&transport, &zk, &format!("KEYOF{n}{later}"), 4);
            let mut person = |who: &str| {
                let taken = Arc::new(Taken(transport.clone(), Default::default()));
                let mut person = register(taken.clone(), &format!("KEYOF{who}{n}{later}"), None, &zk);
                a.send(person.user_id(), Demo::Text("first".into())).unwrap();
                go_on(&mut person).unwrap();
                person.accept(a.user_id()).unwrap();
                person.send(a.user_id(), Demo::Text("first back".into())).unwrap();
                go_on(&mut a).unwrap();
                go_on(&mut person).unwrap();
                (person, taken)
            };
            let ((mut friend, taken), (mut x, x_taken), (mut y, y_taken)) = (person("F"), person("X"), person("Y"));
            let mut sibling = through(transport.clone(), &recovery, &zk);
            for _ in 0..3 {
                for c in [&mut a, &mut sibling, &mut friend, &mut x, &mut y] {
                    go_on(c).unwrap();
                }
            }
            let me = a.user_id().to_owned();
            let file = dir.join("a.sqlite");
            a.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None)), [9; 32]).unwrap();
            drop(a);

            let sibling = Arc::new(std::sync::Mutex::new(sibling));
            let (other, whom) = (sibling.clone(), y.user_id().to_owned());
            let does = later.then(|| -> Box<dyn FnOnce() + Send> {
                Box::new(move || {
                    let mut other = other.lock().unwrap();
                    other.set_blocked(&whom, true).unwrap();
                    go_on(&mut other).unwrap();
                })
            });
            let line = Arc::new(BeforeKey(transport.clone(), std::sync::Mutex::new(does)));
            let app = Behind::open(line, &zk, &file, &Default::default());
            oy_client::shared::set_blocked(&app, x.user_id(), true).unwrap();
            let state = app.client.lock().unwrap().saved().state;
            assert!(state.access_key_unread.is_some() && !state.access_key_told, "{what}: the reading is due");
            let theirs = sibling.lock().unwrap().saved().state.profile_key;
            assert!(!later || theirs != state.profile_key, "{what}: the hub has the one of before");
            drop(app);

            let state = dir.join("state.json");
            std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
            let mut old = std::process::Command::new(std::env::var(bin).expect(bin));
            old.env("STATE", &state).env("READ", &file).env("APP", "dry/ios/100").env("WRITES", pal(77));
            let ran = old.output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));

            let mut a = ready(Client::open_backed(transport.clone(), database(&file), [9; 32]).unwrap(), &zk);
            let after = a.saved().state;
            println!("{what}: noted {}, told {}", after.access_key_unread.is_some(), after.access_key_told);
            let mut sibling = sibling.lock().unwrap();
            for _ in 0..4 {
                for c in [&mut a, &mut *sibling, &mut friend, &mut x, &mut y] {
                    go_on(c).unwrap();
                }
            }
            let states = [a.saved().state, sibling.saved().state];
            let keys = states.each_ref().map(|s| (s.profile_key, s.access_key_told, s.access_key_unread.is_some()));
            assert_eq!(keys[0], keys[1], "{what}");
            assert_eq!((keys[0].1, keys[0].2), (true, false), "{what}");
            assert_eq!(friend.saved().state.contacts.get(&me).and_then(|c| c.profile_key), keys[0].0, "{what}");
            for state in &states {
                let blocked = |who: &Client| state.contacts.get(who.user_id()).is_some_and(|c| c.blocked);
                assert_eq!((blocked(&x), blocked(&y)), (true, later), "{what}");
            }
            // The hub's: a friend's message goes, a blocked one's does not.
            let goes = |who: &mut Client, taken: &Taken| {
                taken.1.lock().unwrap().clear();
                let _ = who.send(&me, Demo::Text("end".into()));
                let answers = taken.1.lock().unwrap().clone();
                println!("{what}: answered {answers:?}");
                answers.last().is_some_and(|status| *status < 300) && who.saved().state.outbox.is_empty()
            };
            assert!(goes(&mut friend, &taken), "{what}: the friend");
            assert!(goes(&mut friend, &taken) && taken.1.lock().unwrap().len() == 1, "{what}: the friend, again");
            assert!(!goes(&mut x, &x_taken), "{what}: x is blocked");
            assert_eq!(goes(&mut y, &y_taken), !later, "{what}: y");
            let _ = std::fs::remove_dir_all(dir);
        }
    }
}

/// A database where the save of that number from now on fails, once (0: none).
struct FailsOnce {
    kept: Arc<oy_client::statedb::DbStore>,
    next: Arc<std::sync::atomic::AtomicUsize>,
    failed: std::sync::atomic::AtomicUsize,
}

impl oy_client::Store<Demo> for FailsOnce {
    fn save_state(
        &self,
        state: &oy_client::state::State<Demo>,
        records: oy_client::signal::Entries,
    ) -> Result<(), String> {
        self.kept.save_state(state, records)
    }

    fn save_records(
        &self,
        state: &oy_client::state::State<Demo>,
        records: &oy_client::signal::Records,
    ) -> Result<(), String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.next.try_update(SeqCst, SeqCst, |n| n.checked_sub(1)) == Ok(1) {
            self.failed.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            return Err("disk full".into());
        }
        self.kept.save_records(state, records)
    }

    fn backing_id(&self) -> Option<usize> {
        oy_client::Store::<Demo>::backing_id(&*self.kept)
    }

    fn trail(&self, user: &str) -> Result<Option<oy_client::state::Trail>, String> {
        oy_client::Store::<Demo>::trail(&*self.kept, user)
    }

    fn backable(&self) -> Option<Arc<oy_client::statedb::StateDb>> {
        oy_client::Store::<Demo>::backable(&*self.kept)
    }
}

/// Has a save fail (`FailsOnce`) once the hub answered a read of `after`, that of the number; `down`: no network.
struct ReadThenFull {
    inner: Arc<dyn Transport>,
    down: std::sync::atomic::AtomicBool,
    after: std::sync::Mutex<Option<(&'static str, usize)>>,
    full: Arc<std::sync::atomic::AtomicUsize>,
    reads: std::sync::atomic::AtomicUsize,
}

impl Transport for ReadThenFull {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        use std::sync::atomic::Ordering::SeqCst;
        if self.down.load(SeqCst) {
            return Err("no network".into());
        }
        let answer = self.inner.request(method, path, headers, body);
        if method == "GET" && path.starts_with(oyip::net::api::STORAGE) {
            self.reads.fetch_add(1, SeqCst);
            let mut after = self.after.lock().unwrap();
            if let Some((_, save)) =
                after.take_if(|(read, _)| path == *read || read.ends_with("pages") && path.starts_with(*read))
            {
                self.full.store(save, SeqCst);
            }
        }
        answer
    }

    fn authenticated(&self) -> bool {
        self.inner.authenticated()
    }
}

/// Says a delivery to `to` is taken, once told whom, and lets it go: it is still on its way.
struct OnItsWay(Arc<dyn Transport>, Arc<std::sync::Mutex<Option<String>>>);

impl Transport for OnItsWay {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let to = self.1.lock().unwrap().clone();
        if method == "POST" && to.is_some_and(|to| path == format!("/v1/inbox/{to}")) {
            return Ok(Response { status: 202, body: Vec::new() });
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// Two devices block somebody each, the other one's key is the later one and the hub has this one's: what this one reads
/// after that is answered, and the save right after fails, once. It is due still and read again; nothing of the one the
/// other device blocked is shown, though that one's word of it did not come yet, what waits here and what a friend sent goes and comes once, and it is one key.
#[test]
fn a_save_that_fails_after_the_reading_leaves_it_due() {
    use std::sync::atomic::Ordering::SeqCst;
    let mut wrong = Vec::new();
    let ways = [true, false].into_iter().flat_map(|locked| {
        ["/v1/storage/pages", oyip::net::api::STORAGE]
            .into_iter()
            .flat_map(move |after| (1..5).map(move |save| (locked, after, save)))
    });
    let mut failures = 0;
    for (n, (locked, after, save)) in ways.enumerate() {
        let what = format!("locked {locked}, save {save} after {after}");
        let (url, zk) = hub();
        let zk = zk.of("dry").to_vec();
        let transport = ohttp_as(&url, "dry", "ios/100");
        let dir = std::env::temp_dir().join(format!("oy-due-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut a, recovery) = with_pals(&transport, &zk, &format!("DUE{n}"), 4);
        let mut person = |who: &str| {
            let taken = Arc::new(Taken(transport.clone(), Default::default()));
            let mut person = register(taken.clone(), &format!("DUE{who}{n}"), None, &zk);
            a.send(person.user_id(), Demo::Text("first".into())).unwrap();
            go_on(&mut person).unwrap();
            person.accept(a.user_id()).unwrap();
            person.send(a.user_id(), Demo::Text("first back".into())).unwrap();
            go_on(&mut a).unwrap();
            go_on(&mut person).unwrap();
            (person, taken)
        };
        let ((mut friend, _), (mut x, _), (mut y, y_taken)) = (person("F"), person("X"), person("Y"));
        let words = Arc::new(std::sync::Mutex::new(None));
        let mut sibling = through(Arc::new(OnItsWay(transport.clone(), words.clone())), &recovery, &zk);
        for _ in 0..3 {
            for c in [&mut a, &mut sibling, &mut friend, &mut x, &mut y] {
                go_on(c).unwrap();
            }
        }
        let me = a.user_id().to_owned();
        let file = dir.join("a.sqlite");
        a.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None)), [9; 32]).unwrap();
        drop(a);

        *words.lock().unwrap() = Some(me.clone());
        let sibling = Arc::new(std::sync::Mutex::new(sibling));
        let (other, whom) = (sibling.clone(), y.user_id().to_owned());
        let does: Box<dyn FnOnce() + Send> = Box::new(move || {
            let mut other = other.lock().unwrap();
            other.set_blocked(&whom, true).unwrap();
            go_on(&mut other).unwrap();
        });
        let full = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let line = Arc::new(ReadThenFull {
            inner: transport.clone(),
            down: false.into(),
            after: Default::default(),
            full: full.clone(),
            reads: 0.into(),
        });
        let own = Arc::new(BeforeKey(line.clone(), std::sync::Mutex::new(Some(does))));
        // Read on demand, as the apps do: what a read brought is saved between the pages and the record.
        let db = database(&file);
        let (loaded, backing) = db.load_backed::<Demo>(&[9; 32]).unwrap();
        let oy_client::statedb::Loaded::Newer { word, state, records } = loaded else { panic!("no state") };
        let (mut client, _) = Client::from_backed_snapshot(own, *state, records, backing).unwrap();
        let kept = Arc::new(oy_client::statedb::DbStore::new(db.clone(), Some(word), None).read_on_demand());
        let store = Arc::new(FailsOnce { kept: kept.clone(), next: full, failed: 0.into() });
        client.keep_in(store.clone(), [9; 32]);
        let app = Behind { client: started(client, &zk).unwrap().into(), store: kept, turn: Default::default() };

        oy_client::shared::set_blocked(&app, x.user_id(), true).unwrap();
        let noted = |app: &Behind| {
            let state = app.client.lock().unwrap().saved().state;
            (state.access_key_unread.is_some(), state.access_key_told)
        };
        assert_eq!(noted(&app), (true, false), "{what}: due");
        // One waits to go out; the friend's comes, and the hub takes that of the one the other device blocked.
        line.down.store(true, SeqCst);
        let _ = app.client.lock().unwrap().send(friend.user_id(), Demo::Text("mine".into()));
        line.down.store(false, SeqCst);
        friend.send(&me, Demo::Text("theirs".into())).unwrap();
        go_on(&mut y).unwrap();
        y_taken.1.lock().unwrap().clear();
        let _ = y.send(&me, Demo::Text("of y".into()));
        let answers = y_taken.1.lock().unwrap().clone();
        assert!(
            answers.last().is_some_and(|status| *status < 300),
            "{what}: the hub has the key of before: {answers:?}"
        );

        let texts = |events: Vec<Event<Demo>>| -> Vec<String> {
            let text = |e| match e {
                Event::Message { content: Demo::Text(t), .. } => Some(t),
                _ => None,
            };
            events.into_iter().filter_map(text).collect()
        };
        // As the app looks, or as a client nobody shares.
        let look = || -> Result<Vec<String>, Error> {
            let events = if locked {
                let (wait, deliveries) = oy_client::shared::sync_begin(&app, 0)?;
                let mut events =
                    deliveries.map_or(Vec::new(), |d| oy_client::shared::deliver(&app, d).unwrap_or_default());
                events.extend(oy_client::shared::sync_end(&app, &wait, wait.send(), false, false)?);
                events
            } else {
                app.client.lock().unwrap().sync(0)?
            };
            app.client.lock().unwrap().acknowledge_only(|_| true);
            Ok(texts(events))
        };
        *line.after.lock().unwrap() = Some((after, save));
        let first = look();
        let (failed, reads, due) = (store.failed.load(SeqCst), line.reads.load(SeqCst), noted(&app));
        println!("{what}: {failed} save failed after {reads} reads: {first:?}; due, told {due:?}");
        // As many as there are in this look.
        store.next.store(0, SeqCst);
        failures += failed;
        assert!(failed == 1 || save > 1, "{what}: no save after the reading");
        // Due still, unless the later key is taken in, or one newer than both is made here that the hub is told yet.
        let last = |app: &Behind| {
            app.client.lock().unwrap().saved().state.profile_key == sibling.lock().unwrap().saved().state.profile_key
        };
        let taken_in = last(&app);
        if failed == 1 && due == (false, true) && !taken_in {
            wrong.push(format!("{what}: taken as done after the save that failed"));
        }
        let (mut shown, mut came) = (first.unwrap_or_default(), Vec::new());
        shown.extend(look().unwrap());
        if !taken_in && line.reads.load(SeqCst) < reads + 2 {
            wrong.push(format!("{what}: not read again"));
        }
        if !last(&app) {
            wrong.push(format!("{what}: the later key not known after the next look"));
        }
        for _ in 0..4 {
            shown.extend(look().unwrap());
            app.client.lock().unwrap().write_storage().unwrap();
            came.extend(texts(friend.sync(0).unwrap()));
            friend.acknowledge_only(|_| true);
            for c in [&mut *sibling.lock().unwrap(), &mut friend, &mut x, &mut y] {
                go_on(c).unwrap();
            }
        }
        let there = |state: &oy_client::state::State<Demo>| (state.profile_key, state.access_key_told);
        let states = [app.client.lock().unwrap().saved().state, sibling.lock().unwrap().saved().state];
        if there(&states[0]) != there(&states[1]) || !states[0].access_key_told {
            wrong.push(format!("{what}: not one key"));
        }
        if friend.saved().state.contacts.get(&me).and_then(|c| c.profile_key) != states[0].profile_key {
            wrong.push(format!("{what}: the friend has another key"));
        }
        if (&shown[..], &came[..]) != (&["theirs".to_owned()][..], &["mine".to_owned()][..]) {
            wrong.push(format!("{what}: shown {shown:?}, came {came:?}"));
        }
        let _ = std::fs::remove_dir_all(dir);
    }
    println!("{failures} saves failed");
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The disk full at any save of an update from a build of before, of the storage's move and of a new key in it, and the
/// app ended right there; every other time it starts once more with the disk still full. With room again it is the same
/// device with every friend, what waited to go out and to come in is there once, the move is gone on with by itself, and
/// the builds of before open what is on the disk, as it broke off and at the end.
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn a_full_disk_at_any_save_of_the_move_loses_nothing() {
    for (way, enforced, keys) in [("UPDATE", false, 0), ("MOVE", true, 0), ("NEWKEY", true, 2)] {
        for n in 0.. {
            let bin = ["OLDER_BIN", "OLD_BIN"][n % 2];
            let what = format!("{way}, full after {n} saves, {bin}");
            let (url, zk) = hub();
            let zk = zk.of("dry").to_vec();
            let transport = ohttp_as(&url, "dry", "ios/100");
            let dir = std::env::temp_dir().join(format!("oy-full-{}-{way}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("b.sqlite");
            let (mut a, recovery) = with_pals(&transport, &zk, &format!("FULL{way}{n}"), 5);
            let mut friend = register(transport.clone(), &format!("FRIEND{way}{n}"), None, &zk);
            a.set_friend(friend.user_id(), Some("Friend".into()), None).unwrap();
            go_on(&mut a).unwrap();
            let mut b = through_on_demand(&transport, &recovery, &zk, &file);
            for _ in 0..2 {
                go_on(&mut b).unwrap();
                go_on(&mut a).unwrap();
            }
            let (number, all) = (b.device_number(), names(&a));
            assert_eq!((names(&b), all.len()), (all.clone(), 6), "{what}");
            // Both have written to each other: a message with no network goes into the outbox.
            b.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
            go_on(&mut friend).unwrap();
            friend.send(b.user_id(), Demo::Text("hi".into())).unwrap();
            go_on(&mut b).unwrap();
            go_on(&mut a).unwrap();
            drop(b);
            // The build of before had it last: opened, synced and saved.
            let state = dir.join("state.json");
            std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
            let mut app = std::process::Command::new(std::env::var(bin).expect(bin));
            let ran = app.env("STATE", &state).env("READ", &file).env("APP", "dry/ios/100").output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));
            // What waits: one to go out, queued with no network, and one to come in.
            let line = Cut::new(&transport);
            let own: Arc<dyn Transport> = Arc::new(line.clone());
            let mut b = ready(Client::open_backed(own.clone(), database(&file), [9; 32]).unwrap(), &zk);
            line.after(Some((0, false)));
            let sent = b.send(friend.user_id(), Demo::Text("queued".into()));
            // Beside the copy for the own other device.
            let to_friend = b.outbox_view().iter().filter(|e| e.user == friend.user_id()).count();
            assert_eq!(to_friend, 1, "{what}: queued, {sent:?}");
            drop(b);
            line.after(None);
            friend.send(a.user_id(), Demo::Text("waiting".into())).unwrap();
            if enforced {
                a.set_vault_enforced(true).unwrap();
                go_on(&mut a).unwrap();
            }
            for _ in 0..keys {
                a.rekey_vault().unwrap();
                go_on(&mut a).unwrap();
            }

            let start = |db: &Arc<oy_client::statedb::StateDb>| -> Result<(), Error> {
                let mut b = ready(Client::open_backed(own.clone(), db.clone(), [9; 32])?, &zk);
                if enforced {
                    b.set_vault_enforced(true)?;
                }
                for _ in 0..2 {
                    b.vault_sync()?;
                    b.sync(0)?;
                    b.write_storage()?;
                }
                Ok(())
            };
            let db = database(&file);
            db.full_after_for_tests(Some(n));
            let went = start(&db);
            let full = db.full_for_tests() > 0;
            drop(db);
            for old in ["OLDER_BIN", "OLD_BIN"] {
                let shown = seen_by_a_build_of_before(old, &file, &url, &zk);
                assert_eq!(shown, all, "{what} {went:?}: opened by {old} as it broke off");
            }
            if n % 4 > 1 {
                let db = database(&file);
                db.full_after_for_tests(Some(0));
                let _ = start(&db);
            }

            // Room again, the app started anew.
            let mut b = ready(Client::open_backed(own.clone(), database(&file), [9; 32]).unwrap(), &zk);
            if enforced {
                b.set_vault_enforced(true).unwrap();
            }
            let is = |e: &Event<Demo>, wanted: &str| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == wanted);
            let (mut came, mut went_out) = (0, 0);
            for _ in 0..4 {
                b.vault_sync().unwrap_or_else(|e| panic!("{what} {went:?}: {e}"));
                let events = b.sync(0).unwrap_or_else(|e| panic!("{what} {went:?}: {e}"));
                came += events.iter().filter(|e| is(e, "waiting")).count();
                b.acknowledge_only(|_| true);
                b.write_storage().unwrap_or_else(|e| panic!("{what} {went:?}: {e}"));
                go_on(&mut a).unwrap();
                went_out += friend.sync(0).unwrap().iter().filter(|e| is(e, "queued")).count();
                friend.acknowledge_only(|_| true);
            }
            assert_eq!((came, went_out), (1, 1), "{what} {went:?}: came in, went out");
            assert_eq!((names(&b), names(&a)), (all.clone(), all.clone()), "{what} {went:?}");
            assert_eq!(b.device_number(), number, "{what}: the same device");
            assert_eq!(devices_twice(&mut a).0.len(), 2, "{what}: none registered again");
            assert!(b.storage_saved_at().is_some(), "{what} {went:?}: all of it at the hub");
            if enforced {
                assert_eq!(pages_elsewhere(&mut a), [0; 0], "{what} {went:?}: all moved");
            }
            assert_eq!(names(&through(transport.clone(), &recovery, &zk)), all, "{what} {went:?}: a new device");
            drop(b);
            for old in ["OLDER_BIN", "OLD_BIN"] {
                assert_eq!(seen_by_a_build_of_before(old, &file, &url, &zk), all, "{what}: and at the end, by {old}");
            }
            let _ = std::fs::remove_dir_all(dir);
            if !full {
                println!("{way}: {n} saves");
                assert!(n > 3, "{what}: {n} saves only");
                break;
            }
        }
    }
}

/// A client behind a lock, as the apps hold it: a process of its own on a database, on its state of now at each step
/// where another may have saved.
struct Behind {
    client: std::sync::Mutex<Client>,
    store: Arc<oy_client::statedb::DbStore>,
    turn: Arc<std::sync::Mutex<()>>,
}

impl Behind {
    fn open(line: Arc<dyn Transport>, zk: &[u8], file: &std::path::Path, turn: &Arc<std::sync::Mutex<()>>) -> Behind {
        Behind::on(line, zk, database(file), turn).unwrap()
    }

    fn on(
        line: Arc<dyn Transport>,
        zk: &[u8],
        db: Arc<oy_client::statedb::StateDb>,
        turn: &Arc<std::sync::Mutex<()>>,
    ) -> Result<Behind, Error> {
        use oy_client::statedb::{DbStore, Loaded};
        let _turn = turn.lock().unwrap();
        let Loaded::Newer { word, state, records } = db.load::<Demo>(None, &[9; 32])? else { panic!("no state") };
        let (mut client, _) = Client::from_snapshot(line, *state, records, false)?;
        let store = Arc::new(DbStore::new(db, Some(word), None));
        client.keep_in(store.clone(), [9; 32]);
        Ok(Behind { client: started(client, zk)?.into(), store, turn: turn.clone() })
    }
}

impl oy_client::shared::Locked for Behind {
    type Error = Error;
    type Content = Demo;

    fn step<T>(&self, step: impl FnOnce(&mut Client) -> T) -> Result<T, Error> {
        let _turn = self.turn.lock().unwrap();
        let mut client = self.client.lock().unwrap();
        assert!(client.catch_up(&self.store)?);
        Ok(step(&mut client))
    }
}

/// An account from before the vault, last used by the builds of before, makes its vault without holding the lock, the
/// disk full at any save of it. The builds of before open what is on the disk; with room again the next start ends it:
/// every friend, the Yo that waited once, and a keychain door that opens on a new phone.
#[test]
#[ignore = "needs OLD_BIN and OLDER_BIN"]
fn a_full_disk_as_the_vault_is_made_loses_nothing() {
    for app in ["dry", "demo"] {
        for n in 0.. {
            let bin = ["OLDER_BIN", "OLD_BIN"][n % 2];
            let what = format!("{app}, full after {n} saves, {bin}");
            let (url, zk) = hub();
            let zk = zk.of(app).to_vec();
            let transport = ohttp_as(&url, app, "ios/100");
            let dir = std::env::temp_dir().join(format!("oy-made-{}-{app}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let file = dir.join("a.sqlite");
            let kept = Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None).read_on_demand());
            let name = format!("MADE{app}{n}");
            let push = Push::none();
            let a =
                Client::register_username_saved(transport.clone(), kept, [9; 32], &name, None, None, None, push, None);
            let mut a = ready(a.unwrap(), &zk);
            befriend(&mut a, 0..5);
            let mut friend = register(transport.clone(), &format!("PAL{app}{n}"), None, &zk);
            a.set_friend(friend.user_id(), Some("Friend".into()), None).unwrap();
            a.send(friend.user_id(), Demo::Text("hi".into())).unwrap();
            friend.sync(0).unwrap();
            friend.send(a.user_id(), Demo::Text("hi".into())).unwrap();
            for _ in 0..2 {
                a.sync(0).unwrap();
                a.acknowledge_only(|_| true);
                a.write_storage().unwrap();
            }
            let (me, all) = (a.user_id().to_owned(), names(&a));
            assert!(!a.has_vault() && all.len() == 6, "{what}: {all:?}");
            drop(a);
            let state = dir.join("state.json");
            std::fs::write(&state, serde_json::to_vec(&(&url, &zk)).unwrap()).unwrap();
            let mut old = std::process::Command::new(std::env::var(bin).expect(bin));
            let ran =
                old.env("STATE", &state).env("READ", &file).env("APP", format!("{app}/ios/100")).output().unwrap();
            assert!(ran.status.success(), "{what}: {}", String::from_utf8_lossy(&ran.stderr));
            friend.send(&me, Demo::Text("waiting".into())).unwrap();

            let start = |db: &Arc<oy_client::statedb::StateDb>| -> Result<Migrated, Error> {
                let a = Behind::on(transport.clone(), &zk, db.clone(), &Default::default())?;
                oy_client::shared::migrate_to_vault(&a, None)
            };
            let db = database(&file);
            db.full_after_for_tests(Some(n));
            let went = start(&db).map(|made| matches!(made, Migrated::Made { .. }));
            let full = db.full_for_tests() > 0;
            drop(db);
            for old in ["OLDER_BIN", "OLD_BIN"] {
                let shown = seen_by_a_build_of_before(old, &file, &url, &zk);
                assert_eq!(shown, all, "{what} {went:?}: opened by {old} as it broke off");
            }

            // Room again, the app started anew.
            let Migrated::Made { keychain } = start(&database(&file)).unwrap() else { panic!("{what} {went:?}: none") };
            let mut a = ready(Client::open_backed(transport.clone(), database(&file), [9; 32]).unwrap(), &zk);
            a.keychain_door_saved().unwrap();
            let mut came = 0;
            for _ in 0..3 {
                a.vault_sync().unwrap();
                let is =
                    |e: &&Event<Demo>| matches!(e, Event::Message { content: Demo::Text(t), .. } if t == "waiting");
                came += a.sync(0).unwrap().iter().filter(is).count();
                a.acknowledge_only(|_| true);
                a.write_storage().unwrap();
            }
            assert_eq!((came, names(&a)), (1, all.clone()), "{what} {went:?}");
            let door = DoorSecret::keychain(&keychain);
            assert_eq!(names(&through(transport.clone(), &door, &zk)), all, "{what} {went:?}: a new phone");
            let _ = std::fs::remove_dir_all(dir);
            if !full {
                println!("{app}: {n} saves");
                assert!(n > 1, "{what}: {n} saves only");
                break;
            }
        }
    }
}

type Then = Box<dyn FnOnce() + Send>;

/// Before its `n`th request asked without the turn, the other process does something.
struct Beside {
    line: Arc<dyn Transport>,
    turn: Arc<std::sync::Mutex<()>>,
    then: std::sync::Mutex<Option<(usize, Then)>>,
}

impl Transport for Beside {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let free = self.turn.try_lock().is_ok();
        let then = match &mut *self.then.lock().unwrap() {
            due @ Some((0, _)) if free => due.take(),
            Some((left, _)) if free => {
                *left -= 1;
                None
            }
            _ => None,
        };
        if let Some((_, then)) = then {
            then();
        }
        self.line.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.line.authenticated()
    }
}

/// Two processes of one device make the vault: at each place where the first holds no turn the second does all of it, or
/// breaks off after any number of its requests. One vault and one keychain door, and the hub password the state holds is
/// the hub's.
#[test]
fn two_processes_that_make_the_vault_at_once_agree() {
    for app in ["dry", "demo"] {
        let (url, zk) = hub();
        let zk = zk.of(app).to_vec();
        let transport = ohttp_as(&url, app, "ios/100");
        let dir = std::env::temp_dir().join(format!("oy-both-{}-{app}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let (mut places, mut cases) = (0, 0);
        for place in 0.. {
            let mut reached = false;
            for after in 0..14 {
                let what = format!("{app}, before the {place}th, off after {after}");
                let file = dir.join(format!("{place}-{after}.sqlite"));
                let kept = Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None));
                let name = format!("BOTH{app}{place}X{after}");
                let push = Push::none();
                let new = Client::register_username_saved(
                    transport.clone(),
                    kept,
                    [9; 32],
                    &name,
                    None,
                    None,
                    None,
                    push,
                    None,
                );
                let mut new = ready(new.unwrap(), &zk);
                befriend(&mut new, 0..3);
                new.write_storage().unwrap();
                let all = names(&new);
                drop(new);
                let turn = Arc::new(std::sync::Mutex::new(()));
                let cut = Cut::new(&transport);
                let other = Behind::open(Arc::new(cut.clone()), &zk, &file, &turn);
                cut.after((after < 13).then_some((after, after % 2 == 1)));
                let line = Arc::new(Beside { line: transport.clone(), turn: turn.clone(), then: Default::default() });
                let first = Behind::open(line.clone(), &zk, &file, &turn);
                let then = move || drop(oy_client::shared::migrate_to_vault(&other, None));
                *line.then.lock().unwrap() = Some((place, Box::new(then)));
                let made = oy_client::shared::migrate_to_vault(&first, None);
                let ran = line.then.lock().unwrap().take().is_none();
                reached |= ran;
                cases += 1;
                // The next start, whatever came of it.
                let next = Behind::open(transport.clone(), &zk, &file, &turn);
                let Migrated::Made { keychain } = oy_client::shared::migrate_to_vault(&next, None).unwrap() else {
                    panic!("{what}: {made:?}, then no vault")
                };
                assert!(
                    matches!(&made, Ok(Migrated::Made { keychain: first }) if *first == keychain),
                    "{what}: {made:?}"
                );
                let mut next = next.client.into_inner().unwrap();
                let headers = [
                    (oyip::net::request::HEADER_DEVICE.to_owned(), oyip::b64(&next.device_id())),
                    (wire::HEADER_PASSWORD.to_owned(), oyip::b64(&next.hub_password_for_tests().unwrap())),
                ];
                let answer = transport.request("GET", wire::VAULT, &headers, &[]).unwrap();
                assert_eq!(answer.status, 200, "{what}: the hub has another password than the state");
                assert!(opens(&transport, &zk, &keychain), "{what}: the door");
                go_on(&mut next).unwrap_or_else(|e| panic!("{what}: {e}"));
                assert_eq!(names(&next), all, "{what}");
            }
            if !reached {
                break;
            }
            places += 1;
        }
        println!("{app}: {places} places, {cases} cases");
        assert!(places > 3, "{app}: {places} places only");
        let _ = std::fs::remove_dir_all(dir);
    }
}

type OnPages = Box<dyn FnOnce() + Send>;

/// Does something as this device's read of the storage's pages is answered: what it got is older than the vault then.
struct AsPagesCome(Arc<dyn Transport>, Arc<std::sync::Mutex<Vec<OnPages>>>);

impl Transport for AsPagesCome {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let answer = self.0.request(method, path, headers, body);
        if method == "GET" && path.starts_with("/v1/storage/pages") {
            let what = self.1.lock().unwrap().pop();
            if let Some(what) = what {
                what();
            }
        }
        answer
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// A phone signed in again, three devices taken out by the CLI as it reads, its recovery key turned off (a new one
/// nobody sees): four new vault keys. What it changes still goes up and comes to the others, and theirs to it.
fn devices_out_and_the_key_off(name: &str, enforced: bool) {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, name, 5);
    let off = |c: &mut Client| c.set_vault_enforced(enforced).unwrap();
    off(&mut a);
    go_on(&mut a).unwrap();
    let mut gone = vec![a.device_number()];
    for _ in 0..2 {
        let mut other = through(transport.clone(), &recovery, &zk);
        off(&mut other);
        go_on(&mut other).unwrap();
        gone.push(other.device_number());
    }
    let mut cli = through(transport.clone(), &recovery, &zk);
    off(&mut cli);
    go_on(&mut cli).unwrap();
    let steps = Arc::new(std::sync::Mutex::new(Vec::<OnPages>::new()));
    let line: Arc<dyn Transport> = Arc::new(AsPagesCome(transport.clone(), steps.clone()));
    let mut phone = through(line, &recovery, &zk);
    off(&mut phone);
    go_on(&mut phone).unwrap();
    let cli = Arc::new(std::sync::Mutex::new(cli));
    for number in gone {
        let cli = cli.clone();
        steps.lock().unwrap().push(Box::new(move || {
            let mut cli = cli.lock().unwrap();
            cli.vault_sync().unwrap();
            cli.remove_device(number).unwrap();
        }));
    }
    for _ in 0..3 {
        phone.read_storage_for_tests().unwrap();
        phone.write_storage().unwrap();
    }
    assert!(steps.lock().unwrap().is_empty(), "each taken out as the phone read");
    let mut cli = cli.lock().unwrap();
    let code = phone.new_recovery_key().unwrap();
    phone.remove_friend(&pal(0)).unwrap();
    phone.write_storage().unwrap();
    assert!(phone.storage_saved_at().is_some(), "what the phone changed went up");
    go_on(&mut cli).unwrap();
    assert!(!names(&cli).contains_key(&pal(0)), "and came to the CLI");
    befriend(&mut cli, 5..6);
    go_on(&mut cli).unwrap();
    go_on(&mut phone).unwrap();
    assert_eq!((names(&phone).len(), names(&phone)), (5, names(&cli)));
    let pool = oyip::seal::backup::parse_recovery_key(&code).unwrap();
    let mut new = through(transport.clone(), &DoorSecret::recovery_key(&pool), &zk);
    off(&mut new);
    go_on(&mut new).unwrap();
    assert_eq!(names(&new), names(&cli));
    if enforced {
        go_on(&mut cli).unwrap();
        assert_eq!(pages_elsewhere(&mut cli), [0; 0]);
        return;
    }
    // Offered only: all of it under the account key, which no new vault key changes, and nobody has the old path off.
    let (key, user) = (oyip::seal::storage::key(&cli.account_secret()), hex_user(cli.user_id()));
    for page in pages_at_hub(&mut cli) {
        assert!(oyip::seal::storage::open_page_under(&key, &user, page.page, page.data.as_slice()).is_ok());
    }
    for c in [&*cli, &phone, &new] {
        let state = c.saved().state;
        assert!(!state.vault_enforced && !state.storage_vault_only && !state.storage_locked);
        assert!(!state.vault.as_ref().unwrap().contents.enforced);
    }
}

/// What an app does while it is open, without a start (`go_on`): it never asks for the vault itself.
fn stays_open(c: &mut Client) {
    c.sync(0).unwrap();
    c.acknowledge_only(|_| true);
    c.write_storage().unwrap();
}

/// A device linked by a code in the dry run has no vault yet and is in no roster as the old path goes off; no app is
/// started after that (found with a hub of its own, 22 Dec 2026: it stayed "pending" for good, a friend added there
/// came to nobody and was gone with it). It comes in, what it had goes up, and stays as it is taken out.
#[test]
fn a_device_without_the_vault_comes_in_after_the_old_path_goes_off() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    for by_new_phone in [false, true] {
        let name = if by_new_phone { "NOVAULTPHONE" } else { "NOVAULTYET" };
        let (mut a, recovery) = with_pals(&transport, &zk, name, 5);
        let mut b = through(transport.clone(), &recovery, &zk);
        go_on(&mut b).unwrap();
        go_on(&mut a).unwrap();
        let mut late = register(transport.clone(), name, Some(a.account_secret()), &zk);
        assert_eq!(late.migrate_to_vault(None).unwrap(), Migrated::Waiting);
        stays_open(&mut late);
        assert_eq!((late.has_vault(), names(&late).len()), (false, 5));
        a.set_vault_enforced(true).unwrap();
        late.set_vault_enforced(true).unwrap();
        // A new phone is the first to write, which knows of no dry run.
        let mut phone = by_new_phone.then(|| {
            let mut phone = through(transport.clone(), &recovery, &zk);
            phone.set_vault_enforced(true).unwrap();
            befriend(&mut phone, 5..6);
            phone.write_storage().unwrap();
            phone
        });
        b.set_vault_enforced(true).unwrap();
        befriend(&mut a, 6..7);
        stays_open(&mut a);
        // A new vault key, and a friend added where the vault is still missing.
        a.rekey_vault().unwrap();
        befriend(&mut late, 7..8);
        for minutes in 1..5 {
            // Each looks again: the hour between two looks at the vault, by its clock.
            for c in [&mut late, &mut b, &mut a].into_iter().chain(&mut phone) {
                minutes_later(c, minutes * 61);
                c.vault_steps_again_for_tests();
                stays_open(c);
            }
        }
        assert!(late.has_vault() && late.storage_saved_at().is_some(), "{name}: let in");
        let pals = if by_new_phone { 8 } else { 7 };
        for c in [&late, &b, &a].into_iter().chain(&phone) {
            assert_eq!(names(c).len(), pals, "{name}: device {}", c.device_number());
            assert!(names(c).contains_key(&pal(7)));
        }
        b.remove_device(late.device_number()).unwrap();
        let mut new = through(transport.clone(), &recovery, &zk);
        go_on(&mut new).unwrap();
        assert_eq!(names(&new), names(&b), "{name}: also with it gone");
        assert_eq!(pages_elsewhere(&mut new), [0; 0]);
    }
}

/// What the apps say of a device that waits to be let in: from when the storage is shut to it until another device was
/// there, with the friends that only it has (none: nothing would be lost); never of any other device.
#[test]
fn a_device_that_waits_to_be_let_in_says_so_and_what_only_it_has() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, _) = with_pals(&transport, &zk, "WAITSHERE", 5);
    // It never asked for the vault: nobody can let it in before it finds the storage shut.
    let mut late = register(transport.clone(), "WAITSHERE", Some(a.account_secret()), &zk);
    stays_open(&mut late);
    befriend(&mut late, 5..6);
    // The dry run: no vault here either, but the storage goes up as ever.
    assert_eq!((late.has_vault(), late.waits_for_vault()), (false, None));
    stays_open(&mut late);
    stays_open(&mut a);
    a.set_vault_enforced(true).unwrap();
    late.set_vault_enforced(true).unwrap();
    assert_eq!(late.waits_for_vault(), None, "off, and the storage still open to it");
    befriend(&mut a, 6..7);
    for _ in 0..2 {
        stays_open(&mut a);
    }
    minutes_later(&mut late, 61);
    late.vault_steps_again_for_tests();
    stays_open(&mut late);
    assert_eq!((late.has_vault(), late.waits_for_vault()), (false, Some(0)), "shut, and nothing would be lost");
    assert_eq!(a.waits_for_vault(), None);
    befriend(&mut late, 7..9);
    stays_open(&mut late);
    assert_eq!(late.waits_for_vault(), Some(2), "two friends only here");
    late.remove_friend(&pal(8)).unwrap();
    assert_eq!(late.waits_for_vault(), Some(1));
    // The other device was there.
    for minutes in 2..5 {
        for c in [&mut a, &mut late] {
            minutes_later(c, minutes * 61);
            c.vault_steps_again_for_tests();
            stays_open(c);
        }
    }
    assert_eq!((late.has_vault(), late.waits_for_vault(), a.waits_for_vault()), (true, None, None));
    assert!(names(&a).contains_key(&pal(7)));
}

/// A friend added on a device that does not know yet of one that just came in: the new one had read before, and heard of
/// it only as it read again an hour later (found 22 Dec 2026, with a vault and without one).
#[test]
fn a_new_device_hears_of_a_change_by_one_that_did_not_know_it() {
    let (url, zk) = hub();
    let transport = ohttp(&url, "demo");
    let (mut a, recovery) = with_pals(&transport, zk.of("demo"), "NEWCOMER", 2);
    let mut b = through(transport.clone(), &recovery, zk.of("demo"));
    for _ in 0..3 {
        stays_open(&mut b);
    }
    befriend(&mut a, 2..3);
    a.write_storage().unwrap();
    for _ in 0..3 {
        stays_open(&mut b);
        stays_open(&mut a);
    }
    stays_open(&mut b);
    assert_eq!(names(&b), names(&a), "of the one before");
    // The other way round: c is known to nobody as it writes, and a asked for the devices just now.
    let mut c = through(transport.clone(), &recovery, zk.of("demo"));
    befriend(&mut c, 3..4);
    c.write_storage().unwrap();
    for minutes in [0, 0, 2, 2] {
        for device in [&mut c, &mut a, &mut b] {
            minutes_later(device, minutes);
            stays_open(device);
        }
    }
    for device in [&a, &b] {
        assert_eq!(names(device), names(&c), "of the new one: device {}", device.device_number());
    }
}

/// Two devices just come in, one by the key, one by a link, change something at once: the ones there before show it with
/// their next syncs, no minute later (found with a hub of its own, 22 Dec 2026: they lacked it for longer than 28 s).
#[test]
fn a_change_on_a_device_just_come_in_shows_on_the_others_at_once() {
    let (url, zk) = hub();
    for app in ["demo", "dry"] {
        let key = zk.of(app).to_vec();
        let transport = if app == "dry" { ohttp_as(&url, "dry", "ios/100") } else { ohttp(&url, "demo") };
        let name = format!("JUSTIN{app}").to_uppercase();
        let (mut a, recovery) = with_pals(&transport, &key, &name, 5);
        let mut there = vec![through(transport.clone(), &recovery, &key), through(transport.clone(), &recovery, &key)];
        for _ in 0..3 {
            there.iter_mut().for_each(stays_open);
            stays_open(&mut a);
        }
        let mut by_key = through(transport.clone(), &recovery, &key);
        for _ in 0..2 {
            stays_open(&mut a);
            there.iter_mut().for_each(stays_open);
            stays_open(&mut by_key);
        }
        let linked = bundle(&mut a, &name);
        let store = Arc::new(Memory::<Demo>::default());
        let vault = Some(scope(&key));
        let c = Client::register_linked(transport.clone(), store, [6; 32], &linked, None, Push::none(), vault);
        let mut by_link = ready(c.unwrap(), &key);
        stays_open(&mut by_link);
        befriend(&mut by_key, 5..6);
        stays_open(&mut by_key);
        by_link.remove_friend(&pal(0)).unwrap();
        stays_open(&mut by_link);
        let mut rounds = 0;
        loop {
            rounds += 1;
            stays_open(&mut a);
            there.iter_mut().for_each(stays_open);
            stays_open(&mut by_key);
            stays_open(&mut by_link);
            let all: Vec<Names> = [&a, &by_key, &by_link].into_iter().chain(&there).map(names).collect();
            if all.iter().all(|n| n.len() == 5 && n == &all[0]) {
                break;
            }
            let who: Vec<_> = all.iter().map(|n| (n.contains_key(&pal(5)), !n.contains_key(&pal(0)))).collect();
            assert!(rounds < 4, "{app}: a, by the key, by a link, two there before (added, removed): {who:?}");
        }
    }
}

/// Refuses every write of the storage while told to: a device that is lost right after a new vault key.
struct NoStorageWrites(Arc<dyn Transport>, std::sync::atomic::AtomicBool);

impl Transport for NoStorageWrites {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        let storage = method == "PUT" && path.starts_with(oyip::net::api::STORAGE);
        if storage && self.1.load(std::sync::atomic::Ordering::Relaxed) {
            return Err("cut off".into());
        }
        self.0.request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        self.0.authenticated()
    }
}

/// A device two vault keys behind writes the vault (a name): the storage keys in between, noted there by one that is
/// gone, stay until all of the storage is under the key of now, and are out of the vault then.
#[test]
fn a_device_behind_keeps_the_storage_keys_noted_in_the_vault() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let line = Arc::new(NoStorageWrites(transport.clone(), Default::default()));
    let (mut a, recovery) = with_pals(&(line.clone() as Arc<dyn Transport>), &zk, "BEHINDKEYS", 3);
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    go_on(&mut a).unwrap();
    // All under the second key, with a friend b has not heard of; then a third, and a is gone.
    a.rekey_vault().unwrap();
    befriend(&mut a, 3..4);
    go_on(&mut a).unwrap();
    record_without_friends(&mut a);
    line.1.store(true, std::sync::atomic::Ordering::Relaxed);
    a.rekey_vault().unwrap();
    let all = names(&a);
    drop(a);
    b.set_device_name("Behind").unwrap();
    let mut c = through(transport.clone(), &recovery, &zk);
    for device in [&mut c, &mut b] {
        go_on(device).unwrap();
        assert_eq!(names(device), all, "device {}", device.device_number());
    }
    for _ in 0..2 {
        go_on(&mut c).unwrap();
        go_on(&mut b).unwrap();
    }
    assert_eq!(noted_keys(&transport, &recovery, &zk), 1, "nothing more to open with them");
}

/// A device that missed a new vault key puts a page the hub did not have under the one before, is cut off there, and
/// then writes the vault (a name) and is gone: the key it notes stays until that page is under the key of now, however
/// sure the others were before that nothing is under it.
#[test]
fn a_page_of_a_device_behind_opens_with_the_vaults_keys_until_it_is_moved() {
    for answer_lost in [false, true] {
        let (url, zk) = hub();
        let zk = zk.of("demo").to_vec();
        let transport = ohttp(&url, "demo");
        let (mut a, recovery) = with_pals(&transport, &zk, &format!("PAGEBEHIND{answer_lost}"), 3);
        let line = Cut::new(&transport);
        let mut c = through(Arc::new(line.clone()), &recovery, &zk);
        for _ in 0..2 {
            go_on(&mut a).unwrap();
            go_on(&mut c).unwrap();
        }
        a.rekey_vault().unwrap();
        go_on(&mut a).unwrap();
        go_on(&mut a).unwrap();
        assert_eq!(noted_keys(&transport, &recovery, &zk), 1, "all of it under the key of now");
        let new = (3..).find(|n| pages_at_hub(&mut a).iter().all(|p| p.page != page_of_pal(&a, *n))).unwrap();
        befriend(&mut c, new..new + 1);
        line.after(Some((1, answer_lost)));
        let _ = c.write_storage();
        line.after(None);
        assert_eq!(pages_elsewhere(&mut a), [page_of_pal(&a, new)], "under the key of before");
        c.set_device_name("Behind").unwrap();
        drop(c);
        // Whatever a writes, before it has read the storage again.
        a.set_device_name("Ahead").unwrap();
        a.vault_sync().unwrap();
        assert!(noted_keys(&transport, &recovery, &zk) > 1, "the key of before is out, a page under it");
        for _ in 0..2 {
            go_on(&mut a).unwrap();
        }
        assert!(names(&a).contains_key(&pal(new)));
        assert_eq!((pages_elsewhere(&mut a).len(), noted_keys(&transport, &recovery, &zk)), (0, 1));
        assert_eq!(names(&through(transport.clone(), &recovery, &zk)), names(&a));
        go_on(&mut a).unwrap();
        let serial = vault_at_hub(&mut a).vault.serial;
        go_on(&mut a).unwrap();
        assert_eq!(vault_at_hub(&mut a).vault.serial, serial, "and nothing more to write");
    }
}

/// The storage keys a device in through the door now would take.
fn noted_keys(transport: &Arc<dyn Transport>, door: &DoorSecret, zk: &[u8]) -> usize {
    Client::open_door(transport.as_ref(), &scope(zk), door).unwrap().storage_keys_for_tests().len()
}

/// A device taken out had the storage key of before: with all of the storage under the new one, the vault names it no
/// more, else a device that comes in later would take what the removed one and the hub put under it.
#[test]
fn the_storage_key_of_a_device_taken_out_goes_from_the_vault_too() {
    let (url, zk) = hub();
    let zk = zk.of("demo").to_vec();
    let transport = ohttp(&url, "demo");
    let (mut a, recovery) = with_pals(&transport, &zk, "KEYSOUTTOO", 3);
    let b = through(transport.clone(), &recovery, &zk);
    go_on(&mut a).unwrap();
    a.remove_device(b.device_number()).unwrap();
    go_on(&mut a).unwrap();
    go_on(&mut a).unwrap();
    assert_eq!(noted_keys(&transport, &recovery, &zk), 1);
    // And no write for nothing after it.
    let serial = vault_at_hub(&mut a).vault.serial;
    go_on(&mut a).unwrap();
    assert_eq!(vault_at_hub(&mut a).vault.serial, serial);
}

/// What a link v2 hands over (the hub of the dry run makes codes of v1 only).
fn bundle(a: &mut Client, name: &str) -> oy_client::link::Linked {
    oy_client::link::Linked {
        username: name.into(),
        account_secret: a.account_secret(),
        legacy_storage_key: None,
        user_id: Some(hex_user(a.user_id())),
        vault_key: a.vault_key_for_tests(),
        admit: Some(a.admit_device().unwrap()),
        mailbox_seed: Some([5; 64]),
    }
}

/// Linked by a code long after the old path went off: not a device of the dry run, so it lets nobody in for being on
/// the hub's list, and takes nothing under the account key.
#[test]
fn a_device_linked_after_the_old_path_went_off_lets_nobody_in() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, _) = with_pals(&transport, &zk, "LINKEDLATE", 3);
    a.set_vault_enforced(true).unwrap();
    for _ in 0..3 {
        go_on(&mut a).unwrap();
    }
    let mut out = register(transport.clone(), "LINKEDLATE", Some(a.account_secret()), &zk);
    out.vault_sync().unwrap();
    // The hub and the one that is out: a page of their own under the account key.
    let page = pages_at_hub(&mut a).remove(0);
    let key = oyip::seal::storage::key(&a.account_secret());
    let theirs = (1000..100_000).find(|n| page_of_pal(&a, *n) == page.page).unwrap();
    let mut forged = oyip::seal::storage::Storage::default();
    forged.friends.insert(pal(theirs), a.saved().state.storage_friends().into_iter().next().unwrap().1);
    put_page(&mut a, &page, &key, forged);
    let linked = bundle(&mut a, "LINKEDLATE");
    let store = Arc::new(Memory::<Demo>::default());
    let b = Client::register_linked(transport.clone(), store, [6; 32], &linked, None, Push::none(), Some(scope(&zk)));
    let mut b = ready(b.unwrap(), &zk);
    assert!(b.has_vault());
    out.vault_sync().unwrap();
    go_on(&mut b).unwrap();
    out.vault_sync().unwrap();
    let state = vault_at_hub(&mut a);
    let roster: seal::Roster = oyip::decode(state.roster.roster.as_slice()).unwrap();
    assert!(roster.devices.iter().all(|d| d.device_key != out.device_key()), "in no roster");
    assert!(!out.has_vault());
    assert!(!names(&b).contains_key(&pal(theirs)), "nothing under the account key");
}

/// Through a door while the vault does not say yet that the old path is off, broken off anywhere and started again, the
/// app then hearing it from the hub: no device of the dry run either, it lets in nobody for being on the hub's list.
#[test]
fn a_device_whose_coming_in_broke_off_lets_nobody_in() {
    let mut broken = 0;
    for after in 0..12 {
        let (url, zk) = hub();
        let zk = zk.of("dry").to_vec();
        let transport = ohttp_as(&url, "dry", "ios/100");
        let name = format!("COMINGIN{after}");
        let (mut a, recovery) = with_pals(&transport, &zk, &name, 1);
        a.set_vault_enforced(true).unwrap();
        let mut out = register(transport.clone(), &name, Some(a.account_secret()), &zk);
        out.vault_sync().unwrap();
        let opened = Client::open_door(transport.as_ref(), &scope(&zk), &recovery).unwrap();
        let line = Cut::new(&transport);
        line.after(Some((after, false)));
        let store = Arc::new(Memory::<Demo>::default());
        let own = Arc::new(line.clone());
        let b = Client::register_through_door(own, store.clone(), [9; 32], opened, &recovery, None, Push::none());
        drop(b);
        line.after(None);
        let Some(saved) = store.last().filter(|s| serde_json::to_value(s).unwrap()["state"]["vault_join_due"] == true)
        else {
            continue;
        };
        broken += 1;
        let mut b = ready(Client::restore(transport.clone(), &saved).unwrap(), &zk);
        b.set_vault_enforced(true).unwrap();
        for _ in 0..2 {
            let _ = go_on(&mut b);
            out.vault_sync().unwrap();
        }
        let roster: seal::Roster = oyip::decode(vault_at_hub(&mut a).roster.roster.as_slice()).unwrap();
        assert!(roster.devices.iter().all(|d| d.device_key != out.device_key()), "cut after {after}: in the roster");
        assert!(!out.has_vault(), "cut after {after}");
    }
    assert!(broken > 1, "{broken}");
}

/// A CLI linked by the old path keeps the pages as they came, one of them under a key no device it knows has: with
/// nothing of that page it leaves it, however long, and never writes it empty.
#[test]
fn a_page_kept_unopened_is_never_written_empty() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, "NEVEREMPTY", 1);
    a.set_vault_enforced(true).unwrap();
    go_on(&mut a).unwrap();
    go_on(&mut a).unwrap();
    let lost = page_of_pal(&a, 0);
    let page = pages_at_hub(&mut a).into_iter().find(|p| p.page == lost).unwrap();
    put_page(&mut a, &page, &[79; 32], Default::default());
    record_without_friends(&mut a);
    let mut linked = bundle(&mut a, "NEVEREMPTY");
    // A key of before: it reads the storage first and gets the vault later.
    linked.vault_key = Some([7; 32]);
    let dir = std::env::temp_dir().join(format!("oy-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("cli.sqlite");
    let kept = Arc::new(oy_client::statedb::DbStore::new(database(&file), None, None).read_on_demand());
    let cli = Client::register_linked(transport.clone(), kept, [9; 32], &linked, None, Push::none(), Some(scope(&zk)));
    let mut cli = ready(cli.unwrap(), &zk);
    stays_open(&mut cli);
    a.vault_sync().unwrap();
    let version = |c: &mut Client| pages_at_hub(c).into_iter().find(|p| p.page == lost).unwrap().version;
    for minutes in [0, 2, 4, 70, 140] {
        minutes_later(&mut cli, minutes);
        let _ = go_on(&mut cli);
        assert!(cli.has_vault());
        assert_eq!(version(&mut a), page.version + 1, "after {minutes} minutes");
    }
    // The one that has it does.
    for minutes in [0, 2, 70] {
        minutes_later(&mut a, minutes);
        go_on(&mut a).unwrap();
    }
    assert!(version(&mut a) > page.version + 1);
    let mut new = through(transport.clone(), &recovery, &zk);
    go_on(&mut new).unwrap();
    assert_eq!(names(&new).len(), 1);
    drop(cli);
    let _ = std::fs::remove_dir_all(dir);
}

/// v0.8.0's doors: one it made goes with it also where a device that shared it is gone already, and a passkey more than
/// this build makes does not take the recovery key's place while a keychain door is nobody's. By hand: `OLD_BIN` as in
/// `an_old_client_in_between_costs_nobody_the_keychain_door_for_good`.
#[test]
#[ignore = "needs OLD_BIN"]
fn the_doors_of_an_old_client_go_with_it_and_leave_the_recovery_key_its_place() {
    use oy_client::vault::{MAX_KEYCHAIN_DOORS, MAX_PASSKEYS};
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let file = std::env::temp_dir().join(format!("oy-olddoors-{}.json", std::process::id()));
    let old = |c: &Client, what: &str| -> (Client, Option<[u8; 32]>) {
        std::fs::write(&file, serde_json::to_vec(&(&url, &zk, what, c.saved())).unwrap()).unwrap();
        let mut app = std::process::Command::new(std::env::var("OLD_BIN").unwrap());
        let ran = app.env("STATE", &file).env("APP", "dry/ios/100").arg("--nocapture").output().unwrap();
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stdout));
        let (saved, secret): (oy_client::Saved<Demo>, Option<[u8; 32]>) =
            serde_json::from_slice(&std::fs::read(&file).unwrap()).unwrap();
        (ready(Client::restore(transport.clone(), &saved).unwrap(), &zk), secret)
    };
    let (a, _, recovery) = with_doors(&transport, &zk, "OLDSDOORSS");
    let (a, renewed) = old(&a, "renew");
    let renewed = renewed.unwrap();
    let mut b = through(transport.clone(), &recovery, &zk);
    let own = b.keychain_door(&[]).unwrap();
    // c has a's from one iCloud Keychain, and leaves by itself.
    let mut c = through(transport.clone(), &DoorSecret::keychain(&renewed), &zk);
    assert!(c.leave().unwrap());
    b.vault_sync().unwrap();
    assert!(opens(&transport, &zk, &renewed));
    b.remove_device(a.device_number()).unwrap();
    assert!(!opens(&transport, &zk, &renewed) && opens(&transport, &zk, &own));

    // No recovery key: every place is a door's, one of them a phone's that left.
    let mut a = register(transport.clone(), "OLDSPLACES", None, &zk);
    let Migrated::Made { keychain } = a.migrate_to_vault(None).unwrap() else { panic!("not made") };
    let mut left = None;
    for _ in 1..MAX_KEYCHAIN_DOORS {
        let mut c = through(transport.clone(), &DoorSecret::keychain(&keychain), &zk);
        c.keychain_door(&[]).unwrap();
        c.keychain_door_saved().unwrap();
        // Its own, not the one it came in through.
        a.vault_sync().unwrap();
        left = Some(c);
    }
    let made = keychain_doors(&a);
    a.vault_sync().unwrap();
    for n in 0..MAX_PASSKEYS {
        a.add_passkey_door(&[n as u8 + 100; 32], &[], "").unwrap();
    }
    let mut passkeys = 0;
    while a.vault_doors().len() < wire::MAX_DOORS {
        a = old(&a, &format!("passkey {passkeys}")).0;
        passkeys += 1;
    }
    assert!(passkeys > 0, "{made} keychain doors");
    assert!(left.unwrap().leave().unwrap());
    a.vault_sync().unwrap();
    let code = a.new_recovery_key().expect("a door nobody has makes room");
    let door = DoorSecret::recovery_key(&oyip::seal::backup::parse_recovery_key(&code).unwrap());
    assert!(Client::open_door(transport.as_ref(), &scope(&zk), &door).is_ok());
    let _ = std::fs::remove_file(file);
}

/// Only those linked before: with the old path off, a device registered with the account key alone (a hub that lets it)
/// gets into no roster and no vault, however often it offers its mailbox.
#[test]
fn a_device_by_the_account_key_after_the_old_path_went_off_stays_out() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let (mut a, recovery) = with_pals(&transport, &zk, "TOOLATE", 3);
    let mut b = through(transport.clone(), &recovery, &zk);
    go_on(&mut b).unwrap();
    for c in [&mut a, &mut b] {
        c.set_vault_enforced(true).unwrap();
        go_on(c).unwrap();
    }
    let mut late = register(transport.clone(), "TOOLATE", Some(a.account_secret()), &zk);
    for _ in 0..3 {
        late.vault_sync().unwrap();
        a.rekey_vault().unwrap();
        late.vault_sync().unwrap();
        for c in [&mut a, &mut b] {
            go_on(c).unwrap();
        }
    }
    assert!(!late.has_vault());
    let state = vault_at_hub(&mut a);
    let roster: seal::Roster = oyip::decode(state.roster.roster.as_slice()).unwrap();
    assert!(roster.devices.iter().all(|d| d.device_key != late.device_key()));
}

#[test]
fn a_phone_still_writes_after_devices_went_and_its_key_was_turned_off() {
    devices_out_and_the_key_off("KEYSGONE", true);
}

/// The vault offered only (RC1 on live): the same steps never leave anything under another key.
#[test]
fn an_offered_vault_never_changes_the_key_of_the_storage() {
    devices_out_and_the_key_off("KEYSGONEDRY", false);
}

/// The move to the vault's key, and one to a new vault key, broken off at every request there is, the app started again
/// from what it saved: every friend is there, for a new device too.
#[test]
fn a_move_broken_off_anywhere_is_gone_on_with() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    for by_new_key in [false, true] {
        for n in 0.. {
            let answer = n % 2 == 1;
            let line = Cut::new(&transport);
            let own: Arc<dyn Transport> = Arc::new(line.clone());
            let (mut a, recovery) = with_pals(&own, &zk, &format!("BROKEN{n}{by_new_key}"), 4);
            let store = Arc::new(Memory::<Demo>::default());
            a.persist_to(store.clone(), [9; 32]).unwrap();
            if by_new_key {
                a.set_vault_enforced(true).unwrap();
                go_on(&mut a).unwrap();
            }
            line.after(Some((n / 2 + usize::from(answer), answer)));
            let went = match by_new_key {
                true => a.rekey_vault().and_then(|()| go_on(&mut a)),
                false => a.set_vault_enforced(true).and_then(|()| go_on(&mut a)),
            };
            let cut = line.off();
            line.after(None);
            let mut a = ready(Client::restore(own.clone(), &store.last().unwrap()).unwrap(), &zk);
            // A new device, before the first one goes on and after it.
            let mut b = through(transport.clone(), &recovery, &zk);
            go_on(&mut b).unwrap();
            assert_eq!(names(&b).len(), 4, "{by_new_key} {n} {went:?}: while it is broken off");
            go_on(&mut a).unwrap();
            go_on(&mut b).unwrap();
            let mut c = through(transport.clone(), &recovery, &zk);
            for device in [&mut c, &mut a] {
                go_on(device).unwrap();
            }
            for device in [&a, &b, &c] {
                assert_eq!(names(device).len(), 4, "{by_new_key} {n}");
            }
            assert_eq!(pages_elsewhere(&mut a), [0; 0], "{by_new_key} {n}");
            if !cut {
                assert!(n > 6, "{n} requests only");
                break;
            }
        }
    }
}

/// One device in `any_mix_of_devices_keeps_every_friend`.
struct Holder {
    client: Option<Client>,
    line: Cut,
    /// Its state in memory, or in a database read on demand (as the CLI's).
    store: Arc<Memory<Demo>>,
    file: Option<std::path::PathBuf>,
    /// The app is 0.9.0 (`RC1_BIN`; its client is 14daa64's).
    old: bool,
}

fn database(file: &std::path::Path) -> Arc<oy_client::statedb::StateDb> {
    Arc::new(oy_client::statedb::StateDb::open_fresh(file, [9; 32], Arc::new(|_| {})).unwrap())
}

impl Holder {
    fn client(&mut self) -> &mut Client {
        self.client.as_mut().unwrap()
    }

    fn restart(&mut self, zk: &[u8]) {
        drop(self.client.take());
        self.line.after(None);
        let line = Arc::new(self.line.clone());
        let client = match &self.file {
            Some(file) => Client::open_backed(line, database(file), [9; 32]).unwrap(),
            None => {
                let mut client = Client::restore(line, &self.store.last().unwrap()).unwrap();
                client.keep_in(self.store.clone(), [9; 32]);
                client
            }
        };
        self.client = Some(ready(client, zk));
    }

    /// 0.9.0 opens the database, does `what` and saves there as it goes, its line cut after so many requests.
    fn old_app(&mut self, url: &str, zk: &[u8], what: &str, cut: Option<usize>) -> bool {
        let db = self.file.clone().expect("in a database");
        drop(self.client.take());
        let file = db.with_extension("json");
        std::fs::write(&file, serde_json::to_vec(&(url, zk, what, ())).unwrap()).unwrap();
        let mut app = std::process::Command::new(std::env::var("RC1_BIN").unwrap());
        app.env("STATE", &file).env("DB", &db).env("APP", "dry/ios/100");
        let ran = app.env("CUT", cut.map_or(String::new(), |n| n.to_string())).output().unwrap();
        let _ = std::fs::remove_file(file);
        self.restart(zk);
        ran.status.success()
    }
}

/// The storage at the hub as `any_mix_of_devices_keeps_every_friend` follows it, with every key that was ever in use.
struct Watch {
    recovery: DoorSecret,
    zk: Vec<u8>,
    keys: Vec<[u8; 32]>,
    /// The keys of before the vault named at the last look.
    noted: Vec<[u8; 32]>,
    /// By page: its version, whether it was under the key of its time as it was first seen, whether under one that is
    /// lost, and what is on it.
    pages: std::collections::BTreeMap<u16, (u64, bool, bool, oyip::seal::storage::Storage)>,
}

/// The key of a device that is gone and told nobody.
const LOST_KEY: [u8; 32] = [81; 32];

impl Watch {
    /// After a step. A page written under the vault's key of its time opens with what the vault names until it is
    /// written anew (`named`: not with 0.9.0 among them, which notes no key it replaces). One written anew lacks no
    /// user it had, but one under a lost key: that is never written with nothing on it.
    fn look(&mut self, transport: &Arc<dyn Transport>, c: &mut Client, switched: bool, named: bool) {
        let vault = Client::open_door(transport.as_ref(), &scope(&self.zk), &self.recovery).unwrap();
        let (now, user) = (vault.storage_keys_for_tests(), hex_user(c.user_id()));
        let account = oyip::seal::storage::key(&c.account_secret());
        for key in now.iter().chain([&account, &LOST_KEY]) {
            if !self.keys.contains(key) {
                self.keys.push(*key);
            }
        }
        // A key taken out of the vault, whoever noted it and whoever is among them: nothing is under it (but the oldest
        // of a full list).
        let noted: Vec<[u8; 32]> = now[1..].iter().filter(|key| **key != account).copied().collect();
        let mut out = std::mem::replace(&mut self.noted, noted);
        out.retain(|key| !now.contains(key));
        let full = self.noted.len() >= 15;
        for page in pages_at_hub(c) {
            let sealed = page.data.as_slice();
            let open = |key: &[u8; 32]| oyip::seal::storage::open_page_under(key, &user, page.page, sealed).ok();
            assert!(full || !out.iter().any(|key| open(key).is_some()), "page {}: its key was taken out", page.page);
            let before = self.pages.get(&page.page);
            if let Some((version, true, ..)) = before {
                let reachable = *version != page.version || !named || now.iter().any(|key| open(key).is_some());
                assert!(reachable, "page {}: its key is in the vault no more", page.page);
            }
            if before.is_some_and(|(version, ..)| *version == page.version) {
                continue;
            }
            let Some((key, content)) = self.keys.iter().find_map(|key| Some((*key, open(key)?))) else {
                self.pages.remove(&page.page);
                continue;
            };
            if let Some((_, _, lost, was)) = before {
                let users = |s: &oyip::seal::storage::Storage| -> std::collections::BTreeSet<String> {
                    s.friends.keys().chain(s.keys.keys()).cloned().collect()
                };
                let (had, has) = (users(was), users(&content));
                let fine = if *lost { had.is_empty() || !has.is_empty() } else { had.is_subset(&has) };
                assert!(fine, "page {} written with {has:?} over {had:?}, lost key {lost}", page.page);
            }
            let timely = if key == account { !switched } else { key == now[0] };
            self.pages.insert(page.page, (page.version, timely, key == LOST_KEY, content));
        }
    }

    /// The page of `friend`, whom only `c` has, under a key that is lost: nobody else heard of them, and the record
    /// names no friend either.
    fn lose_page_of(&mut self, c: &mut Client, friend: &str) -> Option<u16> {
        c.set_vault_enforced(true).unwrap();
        if (0..3).any(|_| go_on(c).is_err())
            || saved_field(c, "storage_moved") != true
            || !pages_elsewhere(c).is_empty()
        {
            return None;
        }
        let state = c.saved().state;
        if state.storage_locked || !state.storage_pages_due.is_empty() || state.storage_dirty {
            return None;
        }
        let (key, user) = (seal::storage_key(&c.vault_key_for_tests()?), hex_user(c.user_id()));
        let theirs = state.page_of(friend);
        let page = pages_at_hub(c).into_iter().find(|page| page.page == theirs).unwrap();
        let on = oyip::seal::storage::open_page_under(&key, &user, page.page, page.data.as_slice()).unwrap();
        put_page(c, &page, &LOST_KEY, on);
        record_without_friends(c);
        Some(page.page)
    }
}

/// Two to four devices of an account, in memory and read on demand, with `RC1_BIN` some of them 0.9.0: friends added,
/// renamed and taken off, devices linked and taken out, new vault keys, the old path going off on each at any moment,
/// and any of it broken off at any request. Once all is quiet every device, and one just linked, has every friend and
/// none taken off; all of the storage is under the vault's key of now, and nothing is written any more. On the way no
/// page loses what it had, nor the vault a key one is still under (`Watch`): not where one is broken off between a page
/// and the record, nor where one that has read none of the storage yet writes the vault.
/// `MOVE_SEEDS=FROM..TO` for others than the usual, `MOVE_DRY=1` with the vault offered only: then all of it stays under
/// the account key.
#[test]
fn any_mix_of_devices_keeps_every_friend() {
    let seeds = std::env::var("MOVE_SEEDS").unwrap_or("0..13".into());
    let (from, to) = seeds.split_once("..").expect("FROM..TO");
    let with_old = std::env::var("RC1_BIN").is_ok();
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    for seed in from.parse::<u64>().unwrap()..to.parse().unwrap() {
        let with_old = with_old && seed % 3 > 0;
        let trace = std::sync::Mutex::new(vec![]);
        let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            keeps_every_friend(&url, &zk, seed, with_old, &trace)
        }));
        if let Err(why) = ran {
            let trace = trace.lock().unwrap_or_else(|t| t.into_inner()).join("\n");
            println!("seed {seed}, 0.9.0 {with_old}:\n{trace}");
            std::panic::resume_unwind(why);
        }
    }
}

fn keeps_every_friend(url: &str, zk: &[u8], seed: u64, with_old: bool, trace: &std::sync::Mutex<Vec<String>>) {
    let enforced = std::env::var("MOVE_DRY").is_err();
    let mut state = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) ^ 0x5704;
    let mut roll = move |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 11) % n
    };
    let say = |what: String| trace.lock().unwrap().push(what);
    let dir = std::env::temp_dir().join(format!("oy-move-{}-{seed}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let puts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let transport: Arc<dyn Transport> = Arc::new(StorageWrites(ohttp_as(url, "dry", "ios/100"), puts.clone()));
    let line = Cut::new(&transport);
    let own: Arc<dyn Transport> = Arc::new(line.clone());
    let (mut a, recovery) = with_pals(&own, zk, &format!("KEEPS{seed:06}"), 3);
    let mut there = names(&a);
    let store = Arc::new(Memory::<Demo>::default());
    // One of 0.9.0 is in a database, as every app keeps it: that is what one build hands to the other.
    let old = with_old && roll(2) == 0;
    let file = old.then(|| dir.join("0.sqlite"));
    match &file {
        Some(file) => a.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(file), None, None)), [9; 32]),
        None => a.persist_to(store.clone(), [9; 32]),
    }
    .unwrap();
    let mut first = Holder { client: Some(a), line, store, file, old };
    first.restart(zk);
    let mut devices = vec![first];
    let (mut linked, mut pals, mut switched, mut clock) = (0, 3, false, 0);
    let mut watch =
        Watch { recovery: recovery.clone(), zk: zk.to_vec(), keys: vec![], noted: vec![], pages: Default::default() };
    let link = |cut: Option<(usize, bool)>, on_demand: Option<u64>, old: bool| -> Option<Holder> {
        let opened = Client::open_door(transport.as_ref(), &scope(zk), &recovery).ok()?;
        let line = Cut::new(&transport);
        line.after(cut);
        let store = Arc::new(Memory::<Demo>::default());
        let file = on_demand.map(|n| dir.join(format!("{n}.sqlite")));
        let kept: Arc<dyn oy_client::Store<Demo>> = match &file {
            Some(file) => Arc::new(oy_client::statedb::DbStore::new(database(file), None, None).read_on_demand()),
            None => store.clone(),
        };
        let own = Arc::new(line.clone());
        let client = Client::register_through_door(own, kept, [9; 32], opened, &recovery, None, Push::none());
        line.after(None);
        Some(Holder { client: Some(ready(client.ok()?, zk)), line, store, file, old })
    };
    // One that is off for a while, by its number, and the step it is back at: the others go on, with new keys often; back
    // it does one thing, and then the others the vault alone, as often as not.
    let mut asleep: Option<(u8, usize)> = None;
    let mut back = usize::MAX;
    for step in 0..40 {
        watch.look(&transport, devices[0].client(), switched, !with_old);
        if asleep.is_none() && devices.len() > 1 && roll(3) == 0 {
            let n = roll(devices.len() as u64) as usize;
            asleep = Some((devices[n].client().device_number(), step + 3 + roll(6) as usize));
        }
        let mut n = roll(devices.len() as u64) as usize;
        let mut what = roll(31);
        if let Some((number, until)) = asleep {
            let it = devices.iter_mut().position(|d| d.client().device_number() == number).unwrap();
            if step >= until {
                (n, asleep, back) = (it, None, step);
                what = if roll(2) == 0 { 25 } else { what };
            } else {
                n = if n == it { (n + 1) % devices.len() } else { n };
                what = [what, what, 14, 6, 6][roll(5) as usize];
            }
        } else if step == back.saturating_add(1) && roll(2) == 0 {
            what = [18, 28][roll(2) as usize];
        }
        let cut = (roll(3) == 0).then(|| (roll(14) as usize, roll(2) == 0));
        let count = devices.len();
        let d = &mut devices[n];
        let number = d.client().device_number();
        let who = format!("{step}: device {number}{}", if d.old { " (0.9.0)" } else { "" });
        // Each change later than the last by the clock too.
        std::thread::sleep(Duration::from_millis(3));
        let went: Result<(), Error> = match what {
            // A friend added or renamed; it goes up now or later.
            0..=4 => {
                let which = if roll(3) == 0 { roll(pals) } else { pals };
                let user = pal(which);
                // Taken off elsewhere, not known here yet: a new name does not bring them back.
                if which < pals && !(names(d.client()).contains_key(&user) && there.contains_key(&user)) {
                    continue;
                }
                pals = pals.max(which + 1);
                let name = format!("Pal_{which}_{step}");
                say(format!("{who} names {user} {name}, cut {cut:?}"));
                there.insert(user.clone(), name.clone());
                if d.old {
                    assert!(d.old_app(url, zk, &format!("friend {user} {name}"), cut.map(|c| c.0)));
                    Ok(())
                } else {
                    d.client().set_friend(&user, Some(name), None).unwrap();
                    d.line.after(cut);
                    match roll(3) {
                        0 => Ok(()),
                        _ => d.client().write_storage(),
                    }
                }
            }
            5 => {
                let Some(user) = names(d.client()).into_keys().next().filter(|_| !d.old) else { continue };
                say(format!("{who} takes off {user}, cut {cut:?}"));
                d.client().remove_friend(&user).unwrap();
                there.remove(&user);
                d.line.after(cut);
                d.client().write_storage()
            }
            6..=8 => {
                say(format!("{who} goes on, cut {cut:?}"));
                if d.old {
                    let went = d.old_app(url, zk, "storage", cut.map(|c| c.0));
                    say(format!("  went: {went}"));
                    Ok(())
                } else {
                    d.line.after(cut);
                    go_on(d.client())
                }
            }
            9 | 10 if enforced => {
                switched = true;
                say(format!("{who}: the old path off, cut {cut:?}"));
                if d.old {
                    d.old_app(url, zk, "enforce", cut.map(|c| c.0));
                    Ok(())
                } else {
                    d.client().set_vault_enforced(true).unwrap();
                    d.line.after(cut);
                    match roll(2) {
                        0 => Ok(()),
                        _ => go_on(d.client()),
                    }
                }
            }
            // By a code of the dry run: no vault until another device lets it in. Not with 0.9.0 among them: where that
            // is the one to turn the old path off, it never takes in who is not in the roster yet.
            11 if count < 4 && !switched && !with_old => {
                let secret = d.client().account_secret();
                let line = Cut::new(&transport);
                let own = Arc::new(line.clone());
                let store = Arc::new(Memory::<Demo>::default());
                // Read on demand it keeps the pages as they come, whatever they are sealed under.
                let file = (roll(2) == 0).then(|| dir.join(format!("old-path-{step}.sqlite")));
                let kept: Arc<dyn oy_client::Store<Demo>> = match &file {
                    Some(file) => {
                        Arc::new(oy_client::statedb::DbStore::new(database(file), None, None).read_on_demand())
                    }
                    None => store.clone(),
                };
                let name = format!("KEEPS{seed:06}");
                let secret = Some(secret);
                let new =
                    Client::register_username_saved(own, kept, [9; 32], &name, secret, None, None, Push::none(), None);
                let client = ready(new.unwrap(), zk);
                let on_demand = file.is_some();
                say(format!("{step}: linked {} by the old path, on demand {on_demand}", client.device_number()));
                devices.push(Holder { client: Some(client), line, store, file, old: false });
                continue;
            }
            11 | 12 if count < 4 => {
                linked += 1;
                let on_demand = (roll(2) == 0).then_some(linked);
                let old = with_old && on_demand.is_some() && roll(2) == 0;
                let mut new = link(cut, on_demand, old);
                let number = new.as_mut().map(|d| d.client().device_number());
                say(format!("{step}: linked {number:?}, on demand {on_demand:?}, 0.9.0 {old}, cut {cut:?}"));
                devices.extend(new);
                continue;
            }
            // Taken out by another one, all of its own at the hub (else what only it has is gone with it).
            13 if n > 0 && !d.old => {
                let done = (0..3).all(|_| go_on(d.client()).is_ok());
                let state = d.client().saved().state;
                let user = hex_user(d.client().user_id());
                // A page under the lost key: this one may be the last that has what is on it.
                let lost = pages_at_hub(d.client()).iter().any(|page| {
                    oyip::seal::storage::open_page_under(&LOST_KEY, &user, page.page, page.data.as_slice()).is_ok()
                });
                if !done
                    || lost
                    || !state.storage_pages_due.is_empty()
                    || state.storage_locked
                    || saved_field(d.client(), "storage_unread").as_object().is_some_and(|pages| !pages.is_empty())
                {
                    continue;
                }
                drop(devices.remove(n));
                let by = roll(devices.len() as u64) as usize;
                let d = &mut devices[by];
                let by = d.client().device_number();
                if d.old || d.client().vault_sync().is_err() {
                    say(format!("{step}: device {number} is lost, nobody takes it out"));
                    continue;
                }
                say(format!("{step}: device {number} taken out by {by}, cut {cut:?}"));
                d.line.after(cut);
                let went = d.client().remove_device(number);
                say(format!("  {went:?}"));
                if went.is_err() || d.line.off() {
                    d.restart(zk);
                }
                d.line.after(None);
                continue;
            }
            14 | 20 | 21 if !d.old => {
                say(format!("{who}: a new vault key, cut {cut:?}"));
                d.line.after(cut);
                d.client().rekey_vault()
            }
            14 | 20 | 21 => {
                say(format!("{who}: a new vault key, cut {cut:?}"));
                d.old_app(url, zk, "rekey", cut.map(|c| c.0));
                Ok(())
            }
            15 if !d.old => Err(Error::State),
            // A friend on a page of its own, maybe the first there, broken off between that and the record; then the vault
            // written, and nothing more of the storage.
            25..=27 if !d.old => {
                let (user, name) = (pal(pals), format!("Pal_{pals}_{step}"));
                pals += 1;
                there.insert(user.clone(), name.clone());
                d.client().set_friend(&user, Some(name), None).unwrap();
                let cut = (1 + roll(3) as usize, roll(2) == 0);
                d.line.after(Some(cut));
                let _ = d.client().write_storage();
                d.restart(zk);
                let went = d.client().set_device_name(&format!("Name {step}"));
                say(format!("{who} names {user}, cut {cut:?}, then itself: {went:?}"));
                Ok(())
            }
            // The vault alone, also by one that has not read the storage yet.
            28..=30 if !d.old => {
                say(format!("{who} looks at the vault, cut {cut:?}"));
                d.line.after(cut);
                d.client().vault_sync()
            }
            // Two minutes later by its clock than any before it: what does not open then may be written anew.
            22..=24 if !d.old => {
                clock += 2;
                say(format!("{who} goes on at minute {clock}, cut {cut:?}"));
                minutes_later(d.client(), clock);
                d.line.after(cut);
                go_on(d.client())
            }
            // The vault written as this device finds it, however far behind it is.
            18 | 19 if !d.old => {
                say(format!("{who} names itself, cut {cut:?}"));
                d.line.after(cut);
                d.client().set_device_name(&format!("Name {step}"))
            }
            // The others keep the page as it comes, or never opened it.
            16 | 17 if enforced && !with_old => {
                switched = true;
                let (user, name) = (pal(pals), format!("Pal_{pals}_{step}"));
                pals += 1;
                there.insert(user.clone(), name.clone());
                d.client().set_friend(&user, Some(name), None).unwrap();
                let lost = watch.lose_page_of(d.client(), &user);
                say(format!("{who} alone has {user}, on the lost page {lost:?}"));
                continue;
            }
            _ => continue,
        };
        // Broken off: the app starts again from what it saved.
        if went.is_err() || (d.line.off() && !d.old) {
            say(format!("{who} starts again: {went:?}"));
            d.restart(zk);
        }
        d.line.after(None);
    }
    // Quiet: every app is the new one, the old path off for all, a few starts each, later each time.
    say("quiet".into());
    for d in &mut devices {
        d.old = false;
        d.restart(zk);
        d.client().set_vault_enforced(enforced).unwrap();
    }
    let mut round = |devices: &mut Vec<Holder>, minutes: u64| {
        for d in devices {
            let c = d.client();
            minutes_later(c, minutes);
            let went = go_on(c);
            watch.look(&transport, c, true, !with_old);
            say(format!(
                "  after {minutes} min, device {} {went:?}: {} friends, all right {}, unread {}, locked {}, moved {}",
                c.device_number(),
                names(c).len(),
                names(c) == there,
                saved_field(c, "storage_unread"),
                saved_field(c, "storage_locked"),
                saved_field(c, "storage_moved"),
            ));
            went.unwrap();
        }
    };
    // The last ones over an hour on: a change whose hint did not come (a device its writer did not know yet) is read
    // then at the latest (`REREAD_MS`).
    for minutes in [0, 0, 2, 2, 2, 4, 4, 70, 70, 140, 140] {
        round(&mut devices, minutes);
    }
    let written = puts.load(std::sync::atomic::Ordering::Relaxed);
    round(&mut devices, 144);
    assert_eq!(puts.load(std::sync::atomic::Ordering::Relaxed), written, "back and forth");
    for d in &mut devices {
        let c = d.client();
        if names(c) != there {
            let state = serde_json::to_value(c.saved()).unwrap()["state"].take();
            let kept = c.saved().state.storage_friends();
            for (user, friend) in kept {
                let friend = serde_json::to_string(&friend).unwrap();
                say(format!("    {user} on {}: {friend}", c.saved().state.page_of(&user)));
            }
            for (field, value) in state.as_object().unwrap() {
                if field.starts_with("storage") || ["vault_enforced", "device_number", "contacts"].contains(&&**field) {
                    say(format!("    {field}: {}", value.to_string().chars().take(300).collect::<String>()));
                }
            }
        }
        assert_eq!(names(c), there, "device {}", c.device_number());
        if !enforced {
            let state = c.saved().state;
            assert!(!state.vault_enforced && !state.storage_vault_only && !state.storage_locked);
            continue;
        }
        assert_eq!(pages_elsewhere(c), [0; 0], "device {}", c.device_number());
        assert_eq!(saved_field(c, "storage_moved"), true, "device {}", c.device_number());
        assert!(saved_field(c, "storage_keys_before").is_null(), "device {}: keys kept", c.device_number());
    }
    for on_demand in [None, Some(1000)] {
        let mut new = link(None, on_demand, false).expect("linked");
        go_on(new.client()).unwrap();
        assert_eq!(names(new.client()), there, "a new device, on demand {on_demand:?}");
    }
    drop(devices);
    let _ = std::fs::remove_dir_all(dir);
}

/// The same client as one build or another, at one node or another: the line in use of several.
struct Lines(Vec<Arc<dyn Transport>>, std::sync::atomic::AtomicUsize);

impl Lines {
    fn new(lines: Vec<Arc<dyn Transport>>) -> Arc<Lines> {
        Arc::new(Lines(lines, 0.into()))
    }
}

impl Transport for Lines {
    fn request(&self, method: &str, path: &str, headers: &[(String, String)], body: &[u8]) -> Result<Response, String> {
        self.0[self.1.load(std::sync::atomic::Ordering::SeqCst)].request(method, path, headers, body)
    }

    fn authenticated(&self) -> bool {
        true
    }
}

/// `c` writes the stored record again over its line `line`: the status, and whether it is held back (a record nobody
/// can open for an answer).
fn writes_storage(c: &mut Client, lines: &Lines, line: usize) -> (u16, bool) {
    lines.1.store(line, std::sync::atomic::Ordering::SeqCst);
    let stored = c.signed_for_tests("GET", oyip::net::api::STORAGE, &[]).unwrap();
    assert_eq!(stored.status, 200);
    let answer = c.signed_for_tests("PUT", oyip::net::api::STORAGE, &stored.body).unwrap();
    let held = |body: &[u8]| oyip::decode::<oyip::net::api::Storage>(body).unwrap().data.as_slice() == [0; 64];
    (answer.status, answer.status == 409 && held(&answer.body))
}

/// In the dry run a device that holds the vault writes no storage from a build before it: that build seals it under the
/// vault's key. Alone it, by the build the request names: a later build or a platform not listed writes, as does a
/// device of the same account and old build that holds no vault.
#[test]
fn a_vaults_device_on_a_build_before_it_writes_no_storage() {
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let builds = ["ios/100", "ios/99", "cli/1", "android/1"];
    let lines = Lines::new(builds.map(|build| ohttp_as(&url, "dry", build)).into());
    let mut a = register(lines.clone(), "BACKBEFORE", None, &zk);
    befriend(&mut a, 0..2);
    go_on(&mut a).unwrap();
    assert_eq!(writes_storage(&mut a, &lines, 1), (204, false), "no vault yet");
    lines.1.store(0, std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let old = Lines::new(vec![ohttp_as(&url, "dry", "ios/99")]);
    let mut c = register(old.clone(), "BACKBEFORE", Some(a.account_secret()), &zk);
    for _ in 0..2 {
        assert_eq!(writes_storage(&mut a, &lines, 1), (409, true), "back on a build before the vault");
        assert_eq!(writes_storage(&mut c, &old, 0), (204, false), "never had the vault");
        for line in [0, 2, 3] {
            assert_eq!(writes_storage(&mut a, &lines, line), (204, false), "{}", builds[line]);
        }
    }
}

/// The same in a mesh, whichever node is asked, its leader too; and while the nodes are updated one by one
/// (`OY_OLD_BIN`: the release before): the updated ones hold such a write back, the others not yet.
#[test]
#[ignore = "needs OY_BIN and OY_OLD_BIN (the release before)"]
fn every_node_holds_back_a_build_before_the_vault() {
    let old = std::path::PathBuf::from(std::env::var_os("OY_OLD_BIN").expect("OY_OLD_BIN: the `oy` of before"));
    let section = "vault = true\nvault_min_build = [\"ios/100\"]";
    let mut mesh = mesh_harness::Mesh::start(&old, 3, section, "", false);
    let at = |build: &str| -> Vec<Arc<dyn Transport>> {
        let line = |url: &String| -> Arc<dyn Transport> { mesh_harness::Inside::with_app(url, 0, build) };
        mesh.urls().iter().map(line).collect()
    };
    let lines = Lines::new([at("demo/ios/100"), at("demo/ios/99")].concat());
    let mut a = mesh_harness::register(lines.clone(), "BACKINMESH", None, &mesh.zk);
    a.set_vault_scope(VaultScope::new("test.example", "demo").unwrap());
    befriend(&mut a, 0..2);
    go_on(&mut a).unwrap();
    assert!(matches!(a.migrate_to_vault(None).unwrap(), Migrated::Made { .. }));
    let without = Lines::new(at("demo/ios/99"));
    let mut c = mesh_harness::register(without.clone(), "BACKINMESH", Some(a.account_secret()), &mesh.zk);
    for updated in 0..=3 {
        if updated > 0 {
            mesh.nodes[updated - 1].bin = mesh_harness::binary();
            mesh.restart(updated - 1);
        }
        for _ in 0..2 {
            for node in 0..3 {
                let back = if node < updated { (409, true) } else { (204, false) };
                assert_eq!(writes_storage(&mut a, &lines, 3 + node), back, "{updated} updated, node {node}");
                assert_eq!(writes_storage(&mut a, &lines, node), (204, false), "{updated} updated, node {node}");
                assert_eq!(writes_storage(&mut c, &without, node), (204, false), "{updated} updated, node {node}");
            }
        }
        let leaders = mesh.nodes.iter().map(|n| n.status()["role"].to_string()).collect::<Vec<_>>();
        println!("{updated} of 3 updated: {leaders:?}");
    }
}

/// A device of Yo 1.0.3 (`APP_103`: `dev/tests/app_103.rs` built in v0.4.0), its state in a database as the app's.
struct Store103<'a> {
    url: &'a str,
    zk: &'a [u8],
    name: &'a str,
    file: std::path::PathBuf,
    /// It holds the vault: the hub holds back what it writes, which it says nowhere but in its diagnostics, once.
    back: bool,
}

impl Store103<'_> {
    /// Does `steps`, one word list each; what it shows after them, nothing failed.
    fn does(&self, steps: &[&[&str]]) -> serde_json::Value {
        let state = self.file.with_extension("json");
        std::fs::write(&state, serde_json::to_vec(&(self.url, self.zk, self.name, steps)).unwrap()).unwrap();
        let mut app = std::process::Command::new(std::env::var("APP_103").expect("APP_103"));
        app.env("STATE", &state).env("DB", &self.file).env("APP", "dry/ios/99").arg("--nocapture");
        let ran = app.output().unwrap();
        assert!(ran.status.success(), "{}", String::from_utf8_lossy(&ran.stderr));
        let shows: serde_json::Value = serde_json::from_slice(&std::fs::read(&state).unwrap()).unwrap();
        assert_eq!(shows["failed"], serde_json::json!([]), "{shows}");
        assert_eq!(shows["locked"], self.back, "{shows}");
        let why = shows["why"].as_array().unwrap();
        assert!(why.len() <= self.back.into() && why.iter().all(|w| w == "storage: protocol: storage"), "{shows}");
        shows
    }
}

/// The dry run as live is, and a phone with the vault goes back to Yo 1.0.3 for days: a phone of 1.0.3 without the vault
/// and one signed in there meanwhile have every friend, the old path stays on at the one of this build, Yos go both
/// ways, nothing fails on its screen, and what it asks of the hub stays bounded. Its own change waits, and is
/// everywhere once it is updated.
#[test]
#[ignore = "needs APP_103"]
fn a_phone_back_on_the_store_version() {
    const DAYS: usize = 30;
    let (url, zk) = hub();
    let zk = zk.of("dry").to_vec();
    let transport = ohttp_as(&url, "dry", "ios/100");
    let name = "BACKFORDAYS";
    let dir = std::env::temp_dir().join(format!("oy-103-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let old = |file: &str| Store103 { url: &url, zk: &zk, name, file: dir.join(file), back: file == "a" };
    let mut a = register(transport.clone(), name, None, &zk);
    let mut mia = register(transport.clone(), "MIAFORDAYS", None, &zk);
    let me = a.user_id().to_owned();
    let secret: String = a.account_secret().iter().map(|b| format!("{b:02x}")).collect();
    let code = oy_client::backup::new_recovery_key();
    let none = oyip::seal::backup::PasskeyDoor::None;
    a.put_backup(&oy_client::backup::make(&oy_client::backup::new_k(), secret.as_bytes(), &code, none).unwrap())
        .unwrap();
    assert!(matches!(a.migrate_to_vault(Some(&code.to_string())).unwrap(), Migrated::Made { .. }));
    a.keychain_door_saved().unwrap();
    a.persist_to(Arc::new(oy_client::statedb::DbStore::new(database(&dir.join("a")), None, None)), [9; 32]).unwrap();
    befriend(&mut a, 0..50);
    go_on(&mut a).unwrap();
    let mut b = through(transport.clone(), &DoorSecret::recovery_key(&code), &zk);
    go_on(&mut b).unwrap();
    let c = old("c");
    c.does(&[&["keychain", &secret]]);
    drop(a);

    let phone = old("a");
    let pals = |shows: &serde_json::Value, of: std::ops::Range<u64>| {
        of.filter(|n| shows["friends"].get(pal(*n)).is_some()).count()
    };
    let shows = phone.does(&[&["start"], &["friend", &pal(50), "Of 103"], &["start"]]);
    assert_eq!((pals(&shows, 0..51), &shows["saved"]), (51, &false.into()), "its own change waits");
    // Days: each a start, a Yo that comes, one that goes, and turns with nothing new. Beside it the same without the vault.
    let mut asked = [("back", &phone), ("no vault", &c)].map(|(what, device)| (what, device, vec![]));
    for day in 0..DAYS {
        minutes_later(&mut mia, day as u64 * 24 * 60);
        mia.send(&me, Demo::Text(format!("day {day}"))).unwrap();
        mia.sync(0).unwrap();
        if day == 9 {
            befriend(&mut b, 60..61);
            b.remove_friend(&pal(0)).unwrap();
        }
        go_on(&mut b).unwrap();
        for (what, device, asked) in &mut asked {
            let text = format!("{what} {day}");
            for (kind, steps) in [
                ("a Yo comes", vec![vec!["sync"]]),
                ("a start", vec![vec!["start"]]),
                ("nothing new", vec![vec!["sync"]; 10]),
                ("one goes", vec![vec!["send", mia.user_id(), &text], vec!["sync"]]),
            ] {
                let steps: Vec<&[&str]> = std::iter::once(&["open"][..]).chain(steps.iter().map(|s| &s[..])).collect();
                let shows = device.does(&steps);
                if kind == "a Yo comes" {
                    assert!(shows["got"].to_string().contains(&format!("\"day {day}\"")), "{what} {day}: {shows}");
                }
                let put = shows["asked"]["PUT /v1/storage"].as_array();
                assert!(
                    put.is_none() || !device.back,
                    "asked once, never again: day {day}, {kind}: {}",
                    shows["asked"]
                );
                asked.push((day, kind, shows["asked"].clone()));
            }
            self::text(&mut mia, &text);
        }
        assert!(!b.vault_enforced(), "the old path stays on");
    }
    for (what, _, asked) in &asked {
        for kind in ["a Yo comes", "a start", "nothing new", "one goes"] {
            let of = |day: usize| asked.iter().find(|(d, k, _)| *d == day && *k == kind).map(|(.., n)| n.to_string());
            println!("{what}, {kind}:\n  day 1 {}\n  last {}", of(1).unwrap(), of(DAYS - 1).unwrap());
        }
    }
    let shows = phone.does(&[&["start"]]);
    assert_eq!((pals(&shows, 0..1), pals(&shows, 1..51), pals(&shows, 60..61)), (0, 50, 1), "it follows the others");
    assert_eq!(pals(&c.does(&[&["start"]]), 0..61), 50, "all but the one that waits");
    for (n, sign_in) in [("d", ["keychain", &secret]), ("e", ["recovery", &code.to_string()])] {
        assert_eq!(pals(&old(n).does(&[&sign_in]), 0..61), 50, "{n} signs in on 1.0.3");
    }
    // Updated: written at once, without anyone's doing.
    let mut a = ready(Client::open_backed(transport.clone(), database(&dir.join("a")), [9; 32]).unwrap(), &zk);
    go_on(&mut a).unwrap();
    go_on(&mut b).unwrap();
    let ends = |c: &Client| -> Vec<String> { names(c).into_keys().collect() };
    let mut all: Vec<String> = (1..51).chain([60]).map(pal).chain([mia.user_id().to_owned()]).collect();
    all.sort();
    assert_eq!(
        (ends(&a), ends(&b)),
        (all.clone(), all),
        "every friend, whoever was written to, and not the one removed"
    );
    assert_eq!(pals(&c.does(&[&["start"]]), 0..61), 51);
    assert!(!a.vault_enforced() && !b.vault_enforced());
    let _ = std::fs::remove_dir_all(dir);
}
