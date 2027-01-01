//! Two apps on one hub (SPEC.md, Apps): `alpha` and `beta`, each with accounts of its own, told apart by
//! configuration only. A real hub over TCP (standalone SQLite), clients as raw HTTP with oyip.
//!
//! The series (PLAN.md 3.6): 1 the same username in both, 2 reserved names per app, 3 lookups never cross,
//! 4 deliveries never cross and sender certificates carry each app's key id, 5 groups by each app's zk params,
//! 6 blobs: per-app retention, 7 limits by address per app, 8 inbox limits per app, 9 pushes by each app's
//! credentials and text, 10 attestation per app, 11 minimum builds per app, 12 help threads per app, 13 legacy
//! clients are `yo`, 14 reload: add, change, refuse removal, disable, 15 an app another node serves is "later",
//! 16 totals per app (accounts, blob bytes). 17 (old client versions against a newer server) comes with oy-client.
//! Before a second app (the review's isolation findings): 18 blobs by their uploader's app, 19 links by the app they
//! were opened for, 20 backups by their account's app, 21 push tokens released within one app, 22 the operator's
//! support threads by app, 23 totals under concurrent requests, 24 what a reload never changes, 25 minimum builds by
//! the account's app. Drift in the mesh and a reload whose write fails: `apps.rs`'s own tests.

#[path = "support/inside.rs"]
mod inside;

use inside::Inside;
use libsignal_protocol::{Aci, KeyPair, Pni, SenderCertificate};
use oy_hub::config::{AppConfig, Config, PushText};
use oy_hub::{now_ms, push, Hub};
use oyip::net::{api, cert, devices, handle::Handle, request};
use sha2::{Digest, Sha256};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use zkgroup::auth::{AuthCredentialWithPni, AuthCredentialWithPniZkcResponse};
use zkgroup::groups::{GroupMasterKey, GroupSecretParams};
use zkgroup::{ServerPublicParams, ServerSecretParams, Timestamp};

const ADMIN: &str = "test-admin-token";

/// A hub serving `apps` on a free port of localhost, with test settings changed by `tweak`.
struct Running {
    url: String,
    hub: Arc<Hub>,
    pushes: Arc<push::Recorder>,
    _stop: tokio::sync::oneshot::Sender<()>,
}

async fn serve(apps: Vec<AppConfig>, tweak: impl FnOnce(&mut Config)) -> Running {
    let mut config = Config::for_tests();
    config.apps = apps;
    config.admin_token = Some(ADMIN.into());
    tweak(&mut config);
    let pushes = Arc::new(push::Recorder::default());
    let hub = Hub::new(config, pushes.clone()).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(hub.clone().serve(listener, async move {
        let _ = stopped.await;
    }));
    Running { url, hub, pushes, _stop: stop }
}

fn alpha() -> AppConfig {
    AppConfig::for_tests("alpha")
}

fn beta() -> AppConfig {
    AppConfig::for_tests("beta")
}

/// `Yo-App` of an app's iOS client, build 100.
fn named(app: &str) -> String {
    format!("{app}/ios/100")
}

fn public(pair: &KeyPair) -> [u8; 32] {
    pair.public_key.public_key_bytes().try_into().unwrap()
}

fn signed_prekey(id: u32) -> api::SignedPrekey {
    api::SignedPrekey { id, key: vec![(id & 0xff) as u8; 32].into(), signature: vec![0x5a; 64].into() }
}

/// A device of an account on the hub.
struct Phone {
    app: String,
    user: oyip::UserId,
    device: oyip::DeviceId,
    hash: [u8; 32],
    auth: KeyPair,
    last_time: AtomicU64,
}

/// A new account's registration, as an app without attestation sends it, and its account and auth keys.
fn registration(name: &str, push: api::Push) -> (api::Register, KeyPair, KeyPair) {
    let account = KeyPair::generate(&mut rand::rng());
    let auth = KeyPair::generate(&mut rand::rng());
    let device_key = public(&KeyPair::generate(&mut rand::rng()));
    let mut device_id = [0u8; 16];
    getrandom::fill(&mut device_id).unwrap();
    let handle = Handle::username(name);
    let sign =
        |msg: &[u8]| (*account.private_key.calculate_signature(msg, &mut rand::rng()).unwrap()).try_into().unwrap();
    let certificate =
        cert::DeviceCertificate { account_key: public(&account), signature: sign(&cert::to_be_signed(&device_key)) };
    let register = api::Register {
        username: handle.value.clone(),
        attest: None,
        device: api::NewDevice {
            device_id,
            device_key,
            auth_key: public(&auth),
            certificate: certificate.to_bytes().into(),
            push,
            registration_id: 1,
            proof: sign(&api::registration_to_be_signed(&handle, &device_id, &device_key, &public(&auth))),
            prekeys: api::Prekeys {
                signed: Some(signed_prekey(1)),
                last_resort: Some(signed_prekey(2)),
                one_time: Vec::new(),
                kyber: Vec::new(),
            },
        },
    };
    (register, account, auth)
}

/// What a registration answered: the phone, or the status.
async fn register(url: &str, app: Option<&str>, name: &str, push: api::Push) -> Result<Phone, u16> {
    let (register, account, auth) = registration(name, push);
    let api::NewDevice { device_id, device_key, .. } = register.device;
    let mut post = reqwest::Client::new().post(format!("{url}{}", api::REGISTER)).body(oyip::encode(&register));
    // A client of before apps names its platform and build only.
    post = post.header(api::HEADER_APP, app.map_or("ios/100".to_owned(), named));
    let answer = post.inside().await.unwrap();
    let status = answer.status().as_u16();
    if status != 200 {
        return Err(status);
    }
    let registered: api::Registered = oyip::decode(&answer.bytes().await.unwrap()).unwrap();
    Ok(Phone {
        app: app.unwrap_or("yo").to_owned(),
        user: registered.user_id,
        device: device_id,
        hash: devices::hash(&public(&account), &[device_key]),
        auth,
        last_time: AtomicU64::new(0),
    })
}

impl Phone {
    async fn new(url: &str, app: &str, name: &str) -> Phone {
        register(url, Some(app), name, api::Push::none()).await.unwrap_or_else(|s| panic!("register {name}: {s}"))
    }

    fn headers(&self, method: &str, path: &str, body_hash: &[u8; 32]) -> Vec<(&'static str, String)> {
        let now = now_ms();
        let time = now.max(self.last_time.fetch_add(1, Ordering::Relaxed) + 1);
        self.last_time.store(time, Ordering::Relaxed);
        let data = request::to_be_signed_hash(method, path, time, body_hash);
        let signature = self.auth.private_key.calculate_signature(&data, &mut rand::rng()).unwrap();
        vec![
            (request::HEADER_TIME, time.to_string()),
            (request::HEADER_SIGNATURE, oyip::b64(&signature)),
            (request::HEADER_DEVICE, oyip::b64(&self.device)),
            (api::HEADER_APP, named(&self.app)),
        ]
    }

    async fn signed(&self, url: &str, method: reqwest::Method, path: &str, body: Vec<u8>) -> reqwest::Response {
        let hash: [u8; 32] = Sha256::digest(&body).into();
        let mut req = reqwest::Client::new().request(method.clone(), format!("{url}{path}"));
        for (name, value) in self.headers(method.as_str(), path, &hash) {
            req = req.header(name, value);
        }
        req.body(body).inside().await.unwrap()
    }

    /// A lookup of `handle` by this phone: the status, and the user found.
    async fn lookup(&self, url: &str, handle: Handle) -> (u16, Option<oyip::UserId>) {
        let body = oyip::encode(&api::Lookup { handle, flags: 0, except: Vec::new() });
        let answer = self.signed(url, reqwest::Method::POST, api::LOOKUP, body).await;
        let status = answer.status().as_u16();
        let found = (status == 200).then_some(()).map(|_| answer.bytes());
        let user = match found {
            Some(bytes) => Some(oyip::decode::<api::LookupResult>(&bytes.await.unwrap()).unwrap().user_id),
            None => None,
        };
        (status, user)
    }
}

/// A sealed envelope to `to`, sent as a client of `app`: the status.
async fn deliver(url: &str, app: &str, to: &Phone) -> u16 {
    let mut body = vec![oyip::seal::envelope::SEALED; 1024];
    body[1] = 7;
    reqwest::Client::new()
        .post(format!("{url}{}", api::deliver_path(&to.user)))
        .header(api::HEADER_DEVICES, oyip::b64(&to.hash))
        .header(api::HEADER_COPIES, "1")
        .header(api::HEADER_APP, named(app))
        .body(inside::copies(1, body))
        .inside()
        .await
        .unwrap()
        .status()
        .as_u16()
}

/// More acknowledgements at once than a standalone hub has places for its handlers, each of which runs on one: none takes
/// a second, or all would wait for each other for good.
#[test]
fn many_acknowledgements_at_once_do_not_wait_for_each_other() {
    const AT_ONCE: usize = 400;
    let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(16).enable_all().build().unwrap();
    let answers = runtime.block_on(async {
        let hub = serve(vec![alpha()], |_| {}).await;
        let phone = Arc::new(Phone::new(&hub.url, "alpha", "Robin").await);
        let (client, start) = (reqwest::Client::new(), Arc::new(tokio::sync::Barrier::new(AT_ONCE)));
        let body = oyip::encode(&api::Ack { ids: vec![1] });
        let hash: [u8; 32] = Sha256::digest(&body).into();
        let acks: Vec<_> = (0..AT_ONCE)
            .map(|_| {
                let mut ack = client.post(format!("{}{}", hub.url, api::INBOX_ACK)).body(body.clone());
                for (name, value) in phone.headers("POST", api::INBOX_ACK, &hash) {
                    ack = ack.header(name, value);
                }
                let start = start.clone();
                tokio::spawn(async move {
                    start.wait().await;
                    ack.inside().await.unwrap().status().as_u16()
                })
            })
            .collect();
        tokio::time::timeout(std::time::Duration::from_secs(30), futures_util::future::join_all(acks)).await
    });
    // Handlers that wait for good would hold up the runtime's end, and so this test's word.
    runtime.shutdown_background();
    assert!(answers.expect("the hub hangs").into_iter().all(|status| status.unwrap() == 204));
}

/// An anonymous GET as a client of `app` (`Yo-App` exactly `header`): the status.
async fn get(url: &str, path: &str, header: &str) -> u16 {
    let req = reqwest::Client::new().get(format!("{url}{path}")).header(api::HEADER_APP, header);
    req.inside().await.unwrap().status().as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t01_the_same_username_is_one_account_in_each_app() {
    let hub = serve(vec![AppConfig::for_tests("yo"), alpha(), beta()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Robin").await;
    let b = Phone::new(&hub.url, "beta", "Robin").await;
    assert_ne!(a.user, b.user);
    // Within one app the name is taken.
    assert_eq!(register(&hub.url, Some("alpha"), "robin", api::Push::none()).await.err(), Some(409));
    assert_eq!(a.lookup(&hub.url, Handle::username("Robin")).await, (200, Some(a.user)));
    assert_eq!(b.lookup(&hub.url, Handle::username("Robin")).await, (200, Some(b.user)));
    // The name check answers by app.
    assert_eq!(get(&hub.url, &api::username_path("Robin"), &named("alpha")).await, 409);
    assert_eq!(get(&hub.url, &api::username_path("Robin"), &named("yo")).await, 204);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t02_a_reserved_name_is_one_apps() {
    let hub = serve(vec![alpha(), beta()], |_| {}).await;
    let reserve = reqwest::Client::new()
        .post(format!("{}/v1/admin/reserved?app=alpha", hub.url))
        .header("yo-admin-token", ADMIN)
        .body(r#"["Boss"]"#)
        .send()
        .await
        .unwrap();
    assert_eq!(reserve.status(), 200);
    let listed: serde_json::Value = reserve.json().await.unwrap();
    assert_eq!((listed["app"].as_str(), listed["names"].clone()), (Some("alpha"), serde_json::json!(["Boss"])));
    assert_eq!(register(&hub.url, Some("alpha"), "Boss", api::Push::none()).await.err(), Some(409));
    assert!(register(&hub.url, Some("beta"), "Boss", api::Push::none()).await.is_ok(), "free in beta");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t03_lookups_never_find_another_apps_account() {
    let hub = serve(vec![alpha(), beta()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    assert_eq!(a.lookup(&hub.url, Handle::user(&b.user)).await.0, 404, "by user id");
    assert_eq!(a.lookup(&hub.url, Handle::username("Ben")).await.0, 404, "by name");
    assert_eq!(b.lookup(&hub.url, Handle::user(&a.user)).await.0, 404);
    assert_eq!(a.lookup(&hub.url, Handle::user(&a.user)).await, (200, Some(a.user)));
    // A signed request naming another app than its account's is refused.
    let mut lying = a.headers("POST", api::LOOKUP, &[0; 32]);
    lying.retain(|(name, _)| *name != api::HEADER_APP);
    let body = oyip::encode(&api::Lookup { handle: Handle::user(&a.user), flags: 0, except: Vec::new() });
    let hash: [u8; 32] = Sha256::digest(&body).into();
    let mut req = reqwest::Client::new().post(format!("{}{}", hub.url, api::LOOKUP)).body(body);
    for (name, value) in a.headers("POST", api::LOOKUP, &hash) {
        req = req.header(name, if name == api::HEADER_APP { named("beta") } else { value });
    }
    assert_eq!(req.inside().await.unwrap().status(), 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t04_deliveries_never_cross_and_certificates_carry_each_apps_key_id() {
    let hub = serve(vec![alpha(), beta()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202, "within its app");
    assert_eq!(deliver(&hub.url, "alpha", &b).await, 404, "to another app's account: none such");
    assert_eq!(deliver(&hub.url, "beta", &b).await, 202);
    // Sender certificates: one trust root, each app's own key id. A beta device accepts only beta's key ids, so a
    // sealed message from an alpha account fails at the recipient even past a server that routed it wrongly.
    async fn certificate(url: &str, phone: &Phone) -> SenderCertificate {
        let answer = phone.signed(url, reqwest::Method::GET, api::CERTIFICATE, Vec::new()).await;
        assert_eq!(answer.status(), 200);
        SenderCertificate::deserialize(&answer.bytes().await.unwrap()).unwrap()
    }
    let (ca, cb) = (certificate(&hub.url, &a).await, certificate(&hub.url, &b).await);
    let id = |c: &SenderCertificate| c.signer().unwrap().key_id().unwrap();
    assert_ne!(id(&ca), id(&cb));
    let root = libsignal_protocol::PrivateKey::deserialize(&oyip::seal::envelope::TEST_TRUST_ROOT).unwrap();
    let root = root.public_key().unwrap();
    let at = libsignal_protocol::Timestamp::from_epoch_millis(now_ms());
    assert!(ca.validate(&root, at).unwrap() && cb.validate(&root, at).unwrap(), "one root for both");
}

/// A group create request of `user` of an app whose zk secret params are `params`, as its client makes it.
fn new_group(params: &[u8], issued: &api::GroupAuthCredential, user: &oyip::UserId) -> (api::NewGroup, [u8; 32]) {
    let secret_params: ServerSecretParams = zkgroup::deserialize(params).unwrap();
    let public: ServerPublicParams = secret_params.get_public_params();
    let response: AuthCredentialWithPniZkcResponse = zkgroup::deserialize(issued.credential.as_slice()).unwrap();
    let credential = response
        .receive(
            Aci::from_uuid_bytes(*user),
            Pni::from_uuid_bytes(*user),
            Timestamp::from_epoch_seconds(issued.redemption_s),
            &public,
        )
        .unwrap();
    let mut master = [0u8; 32];
    getrandom::fill(&mut master).unwrap();
    let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new(master));
    let presentation = AuthCredentialWithPni::Zkc(credential).present(&public, &secret, rand::random());
    let me = zkgroup::serialize(&secret.encrypt_service_id(Aci::from_uuid_bytes(*user).into()));
    let group = api::NewGroup {
        public_params: zkgroup::serialize(&secret.get_public_params()).into(),
        auth: zkgroup::serialize(&presentation).into(),
        title: Vec::new().into(),
        members: vec![api::NewMember { user: me.into(), presentation: Vec::new().into() }],
    };
    (group, secret.get_group_identifier())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t05_groups_hold_by_each_apps_zk_params_only() {
    let (alpha, beta) = (alpha(), beta());
    let alpha_params = alpha.zk_params.clone();
    let hub = serve(vec![alpha, beta], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let answer = a.signed(&hub.url, reqwest::Method::GET, api::GROUP_AUTH, Vec::new()).await;
    let issued: api::GroupAuthCredential = oyip::decode(&answer.bytes().await.unwrap()).unwrap();
    let put = |app: &str, group: &api::NewGroup, id: &[u8; 32]| {
        let req = reqwest::Client::new()
            .put(format!("{}{}", hub.url, api::group_path(id)))
            .header(api::HEADER_APP, named(app))
            .body(oyip::encode(group));
        async move { req.inside().await.unwrap().status().as_u16() }
    };
    let (group, id) = new_group(&alpha_params, &issued, &a.user);
    assert_eq!(put("beta", &group, &id).await, 403, "alpha's credential does not hold under beta's params");
    assert_eq!(put("alpha", &group, &id).await, 200);
    // Alpha's group is no group to beta.
    let ask = api::GroupRequest { auth: group.auth.clone(), revision: 1, actions: Vec::new() };
    let post = |app: &str| {
        let req = reqwest::Client::new()
            .post(format!("{}{}", hub.url, api::group_path(&id)))
            .header(api::HEADER_APP, named(app))
            .body(oyip::encode(&ask));
        async move { req.inside().await.unwrap().status().as_u16() }
    };
    assert_eq!(post("beta").await, 404);
    assert_eq!(post("alpha").await, 200);
    // Each app's public params, as its clients pin them.
    let params = |app: &str| {
        let req = reqwest::Client::new()
            .get(format!("{}{}", hub.url, api::ZK_PARAMS_PATH))
            .header(api::HEADER_APP, named(app));
        async move { req.send().await.unwrap().bytes().await.unwrap().to_vec() }
    };
    assert_ne!(params("alpha").await, params("beta").await);
}

/// Uploads a blob of `size` bytes as `phone`: the status.
async fn upload(url: &str, phone: &Phone, id: [u8; 16], size: usize) -> u16 {
    let payload = vec![9u8; size];
    let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&id));
    let hash: [u8; 32] = Sha256::digest(&payload).into();
    let mut req = reqwest::Client::new()
        .put(format!("{url}{path}"))
        .header(reqwest::header::CONTENT_LENGTH, size.to_string())
        .header(api::HEADER_BODY_HASH, oyip::b64(&hash));
    for (name, value) in phone.headers("PUT", &path, &hash) {
        req = req.header(name, value);
    }
    req.body(payload).inside().await.unwrap().status().as_u16()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t06_blobs_go_by_their_apps_retention() {
    let mut alpha = alpha();
    alpha.limits.blob_ttl_days = 1;
    let mut beta = beta();
    beta.limits.blob_ttl_days = 30;
    let hub = serve(vec![alpha, beta], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    assert_eq!(upload(&hub.url, &a, [1; 16], 64).await, 201);
    assert_eq!(upload(&hub.url, &b, [2; 16], 64).await, 201);
    hub.hub.prune(now_ms() + 2 * 24 * 3600 * 1000).unwrap();
    let path = |id: [u8; 16]| format!("{}/{}", api::BLOBS, oyip::b64(&id));
    assert_eq!(get(&hub.url, &path([1; 16]), &named("alpha")).await, 404, "past alpha's day");
    assert_eq!(get(&hub.url, &path([2; 16]), &named("beta")).await, 200, "beta keeps its 30");
}

/// A full day of separate media transfers, each fetched and acknowledged. Run explicitly, away from UTC midnight.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "2000 uploads, downloads and acknowledgements over TCP"]
async fn two_thousand_fetched_files_fit_a_hundred_mib_and_the_next_is_429() {
    let mut app = alpha();
    app.limits.storage_per_user = 100 << 20;
    let hub = serve(vec![app], |_| {}).await;
    let phone = Phone::new(&hub.url, "alpha", "Ann").await;
    let name = named("alpha");
    let client = reqwest::Client::new();
    for n in 1u128..=2000 {
        let id = n.to_be_bytes();
        let path = blob_path(id);
        assert_eq!(upload(&hub.url, &phone, id, 65536).await, 201, "upload {n}");
        let response = client.get(format!("{}{path}", hub.url)).header(api::HEADER_APP, &name).inside().await.unwrap();
        assert_eq!(response.status(), 200, "fetch {n}");
        assert_eq!(response.bytes().await.unwrap().len(), 65536);
        assert_eq!(delete(&hub.url, &path, &name).await, 204, "ack {n}");
    }
    assert_eq!(upload(&hub.url, &phone, 2001u128.to_be_bytes(), 64).await, 429);
}

/// Lowering a quota keeps existing media fetchable. Only the last acknowledgement frees its space.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hundred_mib_after_reload_keeps_media_over_the_new_limit() {
    let mut app = alpha();
    app.limits.storage_per_user = 1 << 30;
    let hub = serve(vec![app.clone()], |_| {}).await;
    let phone = Phone::new(&hub.url, "alpha", "Ann").await;
    for id in 1..=10 {
        assert_eq!(upload(&hub.url, &phone, [id; 16], 10 << 20).await, 201);
    }
    assert_eq!(upload(&hub.url, &phone, [11; 16], 64).await, 201);
    app.limits.storage_per_user = 100 << 20;
    hub.hub.set_apps(vec![app]).unwrap();
    let next = || upload(&hub.url, &phone, [12; 16], 64);
    assert_eq!(next().await, 429, "64 bytes over");
    for (id, status) in [(11, 429), (1, 201)] {
        let path = blob_path([id; 16]);
        let fetched = reqwest::Client::new()
            .get(format!("{}{path}", hub.url))
            .header(api::HEADER_APP, named("alpha"))
            .inside()
            .await
            .unwrap();
        assert_eq!(fetched.status(), 200);
        assert_eq!(fetched.bytes().await.unwrap().len(), if id == 11 { 64 } else { 10 << 20 });
        assert_eq!(next().await, 429, "GET alone releases nothing");
        assert_eq!(delete(&hub.url, &path, &named("alpha")).await, 204);
        assert_eq!(get(&hub.url, &path, &named("alpha")).await, 404);
        assert_eq!(next().await, status, "after acknowledgement of {id}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t07_an_address_has_one_limit_for_all_apps() {
    let (mut alpha, mut beta) = (alpha(), beta());
    alpha.limits.requests_per_ip_minute = 2;
    beta.limits.requests_per_ip_minute = 4;
    let hub = serve(vec![alpha, beta], |_| {}).await;
    for app in ["alpha", "alpha", "alpha", "beta"] {
        assert_eq!(
            get(&hub.url, &api::username_path("Free"), &named(app)).await,
            204,
            "the largest of theirs, once each"
        );
    }
    for app in ["alpha", "beta"] {
        assert_eq!(get(&hub.url, &api::username_path("Free"), &named(app)).await, 429, "{app}: before it is unwrapped");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t08_inbox_limits_are_each_apps() {
    let mut alpha = alpha();
    alpha.limits.max_pending_per_device = 2;
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    for _ in 0..2 {
        assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    }
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 507, "alpha's inbox full at 2");
    for _ in 0..5 {
        assert_eq!(deliver(&hub.url, "beta", &b).await, 202, "beta's takes more");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t09_pushes_go_by_each_apps_credentials_and_text() {
    let apns = |topic: &str| oy_hub::config::ApnsConfig {
        key_pem: include_str!("fixtures/test-apns.p8").into(),
        key_id: "KEYID12345".into(),
        team_id: "TEAMID1234".into(),
        topic: topic.into(),
    };
    let mut alpha = alpha();
    alpha.apns = Some(apns("app.example.alpha"));
    alpha.push_text =
        PushText { alert: "Alpha!".into(), sound: "a.caf".into(), category: "a".into(), data_key: "a".into() };
    let mut beta = beta();
    beta.apns = Some(apns("app.example.beta"));
    let hub = serve(vec![alpha, beta], |_| {}).await;
    let token = |t: &str| api::Push { platform: api::PUSH_APNS, token: t.as_bytes().to_vec().into() };
    let a = register(&hub.url, Some("alpha"), "Ann", token("aa11")).await.unwrap();
    let b = register(&hub.url, Some("beta"), "Ben", token("bb22")).await.unwrap();
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    assert_eq!(deliver(&hub.url, "beta", &b).await, 202);
    let mut sent = Vec::new();
    for _ in 0..100 {
        sent = hub.pushes.sent.lock().unwrap().clone();
        if sent.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let to = |token: &str| sent.iter().find(|r| r.url.ends_with(token)).expect("a push").clone();
    let topic = |r: &push::Request| r.headers.iter().find(|(n, _)| n == "apns-topic").unwrap().1.clone();
    let body = |r: &push::Request| serde_json::from_slice::<serde_json::Value>(&r.body).unwrap();
    let (pa, pb) = (to("aa11"), to("bb22"));
    assert_eq!((topic(&pa), topic(&pb)), ("app.example.alpha".into(), "app.example.beta".into()));
    assert_eq!(body(&pa)["aps"]["alert"]["body"], "Alpha!");
    assert_eq!(body(&pa)["aps"]["sound"], "a.caf");
    assert_eq!(body(&pb)["aps"]["alert"]["body"], "New message", "beta names none: the plain text");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t10_attestation_is_each_apps() {
    let mut alpha = alpha();
    alpha.attest = true;
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    assert_eq!(get(&hub.url, api::ATTEST_CHALLENGE, &named("alpha")).await, 200, "alpha measures: a challenge");
    assert_eq!(get(&hub.url, api::ATTEST_CHALLENGE, &named("beta")).await, 204, "beta does not");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11_minimum_builds_are_each_apps() {
    let mut alpha = alpha();
    alpha.min_app = vec![("ios".into(), 200), ("cli".into(), 30)];
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    let path = api::username_path("Free");
    assert_eq!(get(&hub.url, &path, "alpha/ios/100").await, 426, "alpha's build 100 is too old");
    assert_eq!(get(&hub.url, &path, "alpha/ios/200").await, 204);
    // The CLI names its build and version (`cli/BUILD VERSION`): its own minimum.
    assert_eq!(get(&hub.url, &path, "alpha/cli/29 1.0.4").await, 426);
    assert_eq!(get(&hub.url, &path, "alpha/cli/30 1.0.4").await, 204);
    assert_eq!(get(&hub.url, &path, "beta/ios/100").await, 204, "beta's is not");
    assert_eq!(get(&hub.url, &path, "alpha/android/1").await, 204, "another platform");
}

/// Spec 2.2: with attestation deciding the name minimum, a client without one (the CLI, old apps) needs 8 by
/// default, and each app may set both minimums (`YO_NAME_MIN_UNATTESTED`, `[apps.NAME.names] min_unattested`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t11b_the_name_minimum_without_attestation_is_8_or_the_apps() {
    let attesting = |name: &str, unattested: Option<usize>| {
        let mut app = AppConfig::for_tests(name);
        app.name_attest = true;
        app.attest = true;
        if let Some(n) = unattested {
            app.name_min_unattested = n;
        }
        app
    };
    let hub = serve(vec![attesting("yo", None), attesting("alpha", Some(6))], |_| {}).await;
    let check = |app: &str, name: &str| {
        let req = reqwest::Client::new()
            .get(format!("{}{}", hub.url, api::username_path(name)))
            .header(api::HEADER_APP, named(app));
        async move {
            let answer = req.inside().await.unwrap();
            let min = answer.headers().get(api::HEADER_NAME_MIN).map(|v| v.to_str().unwrap().to_owned());
            (answer.status().as_u16(), min)
        }
    };
    assert_eq!(check("yo", "Abcdefg").await, (400, Some("8".into())), "7 without attestation: too short");
    assert_eq!(check("yo", "Abcdefgh").await, (204, Some("8".into())));
    assert_eq!(check("alpha", "Abcde").await, (400, Some("6".into())), "alpha's own minimum");
    assert_eq!(check("alpha", "Abcdef").await, (204, Some("6".into())));
    assert_eq!(register(&hub.url, Some("yo"), "Abcdefg", api::Push::none()).await.err(), Some(400));
    assert!(register(&hub.url, Some("yo"), "Abcdefgh", api::Push::none()).await.is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t12_help_threads_are_each_apps() {
    let hub = serve(vec![alpha(), beta()], |_| {}).await;
    let install = "0123456789abcdef0123456789abcdef";
    let message = oyip::encode(&api::Feedback { text: b"hello".to_vec().into(), app_version: b"1".to_vec().into() });
    let post = reqwest::Client::new()
        .post(format!("{}{}", hub.url, api::HELP_MESSAGES))
        .header(api::HEADER_INSTALL, install)
        .header(api::HEADER_APP, named("alpha"))
        .body(message);
    assert_eq!(post.inside().await.unwrap().status(), 204);
    let thread = |app: &str| {
        let req = reqwest::Client::new()
            .get(format!("{}{}", hub.url, api::HELP_MESSAGES))
            .header(api::HEADER_INSTALL, install)
            .header(api::HEADER_APP, named(app));
        async move { oyip::decode::<api::SupportThread>(&req.inside().await.unwrap().bytes().await.unwrap()).unwrap() }
    };
    assert_eq!(thread("alpha").await.messages.len(), 1);
    assert!(thread("beta").await.messages.is_empty(), "the same install id in beta: another thread");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t13_a_client_that_names_no_app_is_yo() {
    let hub = serve(vec![AppConfig::for_tests("yo"), alpha()], |_| {}).await;
    let old = register(&hub.url, None, "Leo", api::Push::none()).await.unwrap();
    let new = Phone::new(&hub.url, "yo", "Mia").await;
    // The old client's account is yo's: found by yo, not by alpha.
    assert_eq!(new.lookup(&hub.url, Handle::username("Leo")).await, (200, Some(old.user)));
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    assert_eq!(a.lookup(&hub.url, Handle::username("Leo")).await.0, 404);
    assert_eq!(get(&hub.url, &api::username_path("Leo"), "ios/100").await, 409, "PLATFORM/BUILD is yo");
    // A server without the app yo answers such clients 404.
    let only = serve(vec![alpha()], |_| {}).await;
    assert_eq!(get(&only.url, &api::username_path("Leo"), "ios/100").await, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t14_reload_adds_changes_refuses_a_removal_and_disables() {
    // The same keys on every reload (`for_tests` makes new zk params each time, and a reload never changes them).
    let (alpha, beta, gamma) = (alpha(), beta(), AppConfig::for_tests("gamma"));
    let hub = serve(vec![alpha.clone(), beta.clone()], |_| {}).await;
    let path = api::username_path("Free");
    assert_eq!(get(&hub.url, &path, &named("gamma")).await, 404, "no such app yet");
    let mut alpha_now = alpha.clone();
    alpha_now.min_app = vec![("ios".into(), 1_000_000_000_000)];
    let digest = hub.hub.set_apps(vec![alpha_now.clone(), beta.clone(), gamma.clone()]).unwrap();
    assert_eq!(hub.hub.apps().digest(), digest);
    assert!(Phone::new(&hub.url, "gamma", "Gus").await.user != [0; 16], "gamma registers at once");
    assert_eq!(get(&hub.url, &path, &named("alpha")).await, 426, "alpha's new minimum holds");
    // An app with accounts is never removed; disabled, it answers 410 and keeps its data.
    let _b = Phone::new(&hub.url, "beta", "Ben").await;
    let refused = hub.hub.set_apps(vec![alpha_now.clone(), gamma.clone()]).unwrap_err();
    assert!(refused.contains("beta has accounts"), "{refused}");
    assert_eq!(hub.hub.apps().names(), ["alpha", "beta", "gamma"], "the old apps stay");
    let mut beta_off = beta.clone();
    beta_off.disabled = true;
    hub.hub.set_apps(vec![alpha_now, beta_off, gamma]).unwrap();
    assert_eq!(get(&hub.url, &path, &named("beta")).await, 410);
    // Two apps under one key id, or a broken certificate: refused whole.
    let mut twin = beta.clone();
    twin.name = "delta".into();
    assert!(hub.hub.set_apps(vec![alpha, beta, twin]).unwrap_err().contains("one server certificate key id"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t16_totals_hold_an_app_whatever_the_others_leave() {
    let mut alpha = alpha();
    alpha.total_accounts = Some(2);
    alpha.total_blob_bytes = Some(100);
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let _a2 = Phone::new(&hub.url, "alpha", "Abe").await;
    assert_eq!(register(&hub.url, Some("alpha"), "Ada", api::Push::none()).await.err(), Some(507), "two at most");
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    assert_eq!(upload(&hub.url, &a, [1; 16], 80).await, 201);
    assert_eq!(upload(&hub.url, &a, [2; 16], 40).await, 507, "alpha's 100 bytes");
    assert_eq!(upload(&hub.url, &b, [3; 16], 400).await, 201, "beta's room is its own");
}

// ---- before a second app: what keeps one app's data and limits its own (review, "before a second app") ----

fn blob_path(id: [u8; 16]) -> String {
    format!("{}/{}", api::BLOBS, oyip::b64(&id))
}

/// An anonymous DELETE as a client of `header`: the status.
async fn delete(url: &str, path: &str, header: &str) -> u16 {
    let req = reqwest::Client::new().delete(format!("{url}{path}")).header(api::HEADER_APP, header);
    req.inside().await.unwrap().status().as_u16()
}

/// An operator's request (`Yo-Admin-Token`): the status and the body.
async fn admin(url: &str, method: reqwest::Method, path: &str, body: &str) -> (u16, String) {
    let req = reqwest::Client::new().request(method, format!("{url}{path}")).header("yo-admin-token", ADMIN);
    let answer = req.body(body.to_owned()).send().await.unwrap();
    (answer.status().as_u16(), answer.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t18_a_blob_is_its_uploaders_apps_only() {
    let (alpha, beta) = (alpha(), beta());
    let hub = serve(vec![alpha.clone(), beta.clone()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    assert_eq!(upload(&hub.url, &a, [1; 16], 64).await, 201, "for one fetch");
    let path = blob_path([1; 16]);
    assert_eq!(get(&hub.url, &path, &named("beta")).await, 404, "alpha's blob is none to beta");
    assert_eq!(delete(&hub.url, &path, &named("beta")).await, 204);
    assert_eq!(get(&hub.url, &path, &named("alpha")).await, 200, "beta's DELETE took none of its fetches");
    // A disabled app's blobs: gone to it, and reachable through no other app.
    let mut off = alpha.clone();
    off.disabled = true;
    hub.hub.set_apps(vec![off, beta]).unwrap();
    assert_eq!(get(&hub.url, &path, &named("alpha")).await, 410);
    assert_eq!(get(&hub.url, &path, &named("beta")).await, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t19_a_link_is_the_apps_it_was_opened_for() {
    let (mut alpha, mut beta) = (alpha(), beta());
    alpha.add_devices = true;
    beta.add_devices = true;
    let hub = serve(vec![alpha, beta], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "beta", "Ben").await;
    let open = reqwest::Client::new().post(format!("{}{}", hub.url, api::LINK)).header(api::HEADER_APP, named("alpha"));
    let answer = open.inside().await.unwrap();
    assert_eq!(answer.status(), 200);
    let path = api::link_path(&answer.text().await.unwrap());
    let put = reqwest::Method::PUT;
    let by_beta = b.signed(&hub.url, put.clone(), &path, vec![5; 64]).await;
    assert_eq!(by_beta.status(), 404, "a beta device puts nothing into alpha's link");
    let taken = format!("{path}?wait=0");
    assert_eq!(get(&hub.url, &taken, &named("beta")).await, 404, "nor does beta take from it");
    assert_eq!(a.signed(&hub.url, put, &path, vec![5; 64]).await.status(), 204);
    assert_eq!(get(&hub.url, &taken, &named("beta")).await, 404);
    assert_eq!(get(&hub.url, &taken, &named("alpha")).await, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t20_a_backup_is_found_by_its_accounts_app_only() {
    let (alpha, beta) = (alpha(), beta());
    let hub = serve(vec![alpha.clone(), beta.clone()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let code = KeyPair::generate(&mut rand::rng());
    let locator = [7u8; api::LOCATOR_LEN];
    let backup = api::Backup::new(Vec::new(), vec![1; 48], vec![2; 64], locator.to_vec(), None, public(&code));
    let stored = a.signed(&hub.url, reqwest::Method::PUT, api::BACKUP, oyip::encode(&backup)).await;
    assert_eq!(stored.status(), 204);
    let path = api::backup_path(&locator);
    let empty: [u8; 32] = Sha256::digest(b"").into();
    let fetch = |app: &str| {
        let time = now_ms();
        let data = request::to_be_signed_hash("GET", &path, time, &empty);
        let signature = code.private_key.calculate_signature(&data, &mut rand::rng()).unwrap();
        let req = reqwest::Client::new()
            .get(format!("{}{path}", hub.url))
            .header(request::HEADER_TIME, time.to_string())
            .header(request::HEADER_SIGNATURE, oyip::b64(&signature))
            .header(api::HEADER_APP, named(app));
        async move { req.inside().await.unwrap().status().as_u16() }
    };
    assert_eq!(fetch("beta").await, 404, "alpha's record is none to beta");
    assert_eq!(fetch("alpha").await, 200);
    let mut off = alpha;
    off.disabled = true;
    hub.hub.set_apps(vec![off, beta]).unwrap();
    assert_eq!(fetch("alpha").await, 410, "a disabled app hands out no record");
    assert_eq!(fetch("beta").await, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t21_a_push_token_is_released_within_its_app_only() {
    let apns = |topic: &str| oy_hub::config::ApnsConfig {
        key_pem: include_str!("fixtures/test-apns.p8").into(),
        key_id: "KEYID12345".into(),
        team_id: "TEAMID1234".into(),
        topic: topic.into(),
    };
    let (mut alpha, mut beta) = (alpha(), beta());
    alpha.apns = Some(apns("app.example.alpha"));
    beta.apns = Some(apns("app.example.beta"));
    let hub = serve(vec![alpha, beta], |_| {}).await;
    let token = api::Push { platform: api::PUSH_APNS, token: b"cc33".to_vec().into() };
    let a = register(&hub.url, Some("alpha"), "Ann", token.clone()).await.unwrap();
    // Beta's app registers the same token (it knows it, or its service hands out alike): alpha's stays alpha's.
    register(&hub.url, Some("beta"), "Ben", token).await.unwrap();
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    let topic = |r: &push::Request| r.headers.iter().find(|(n, _)| n == "apns-topic").map(|h| h.1.clone());
    let mut woke = false;
    for _ in 0..100 {
        let sent = hub.pushes.sent.lock().unwrap().clone();
        woke = sent.iter().any(|r| r.url.ends_with("cc33") && topic(r).as_deref() == Some("app.example.alpha"));
        if woke {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(woke, "alpha's device is woken by its token still");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t22_the_operator_answers_each_apps_thread() {
    let hub = serve(vec![alpha(), beta()], |c| c.support_enabled = true).await;
    let install = "0123456789abcdef0123456789abcdef";
    for app in ["alpha", "beta"] {
        let message =
            oyip::encode(&api::Feedback { text: app.as_bytes().to_vec().into(), app_version: b"1".to_vec().into() });
        let post = reqwest::Client::new()
            .post(format!("{}{}", hub.url, api::HELP_MESSAGES))
            .header(api::HEADER_INSTALL, install)
            .header(api::HEADER_APP, named(app))
            .body(message);
        assert_eq!(post.inside().await.unwrap().status(), 204);
    }
    let (status, threads) = admin(&hub.url, reqwest::Method::GET, "/v1/admin/messages", "").await;
    assert_eq!(status, 200);
    let threads: serde_json::Value = serde_json::from_str(&threads).unwrap();
    let mut apps: Vec<&str> = threads.as_array().unwrap().iter().map(|t| t["app"].as_str().unwrap()).collect();
    apps.sort();
    assert_eq!(apps, ["alpha", "beta"], "one install, two apps: two threads");
    let thread = format!("/v1/admin/messages/{install}?app=beta");
    let (status, read) = admin(&hub.url, reqwest::Method::GET, &thread, "").await;
    let read: serde_json::Value = serde_json::from_str(&read).unwrap();
    assert_eq!((status, read["messages"].as_array().unwrap().len()), (200, 1), "beta's thread only");
    assert_eq!(read["messages"][0]["text"], "beta");
    assert_eq!(admin(&hub.url, reqwest::Method::POST, &thread, "to beta").await.0, 204);
    let seen = |app: &str| {
        let req = reqwest::Client::new()
            .get(format!("{}{}", hub.url, api::HELP_MESSAGES))
            .header(api::HEADER_INSTALL, install)
            .header(api::HEADER_APP, named(app));
        async move { oyip::decode::<api::SupportThread>(&req.inside().await.unwrap().bytes().await.unwrap()).unwrap() }
    };
    assert_eq!(seen("beta").await.messages.len(), 2, "the answer is in beta's thread");
    assert_eq!(seen("alpha").await.messages.len(), 1, "and not in alpha's");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t23_totals_hold_when_many_ask_at_once() {
    let mut alpha = alpha();
    alpha.total_accounts = Some(3);
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    let url = hub.url.clone();
    let asked: Vec<_> = (0..12)
        .map(|i| {
            let url = url.clone();
            tokio::spawn(async move { register(&url, Some("alpha"), &format!("Racer{i:02}"), api::Push::none()).await })
        })
        .collect();
    let mut made = 0;
    for answer in asked {
        match answer.await.unwrap() {
            Ok(_) => made += 1,
            Err(status) => assert_eq!(status, 507),
        }
    }
    assert_eq!(made, 3, "three accounts at most, however many ask at once");

    let mut alpha = oy_hub::config::AppConfig::for_tests("alpha");
    alpha.total_blob_bytes = Some(100);
    let hub = serve(vec![alpha], |_| {}).await;
    let mut phones = Vec::new();
    for i in 0..8 {
        phones.push(Arc::new(Phone::new(&hub.url, "alpha", &format!("Upper{i:02}")).await));
    }
    let uploads: Vec<_> = phones
        .into_iter()
        .enumerate()
        .map(|(i, phone)| {
            let url = hub.url.clone();
            tokio::spawn(async move { upload(&url, &phone, [i as u8 + 1; 16], 40).await })
        })
        .collect();
    let mut stored = 0;
    for answer in uploads {
        match answer.await.unwrap() {
            201 => stored += 1,
            status => assert_eq!(status, 507),
        }
    }
    assert_eq!(stored, 2, "100 bytes hold two of 40, however many come at once");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t24_a_reload_never_changes_the_root_an_apps_key_id_or_zk_params() {
    use oy_hub::certificate::{new_root, server_file, Signer};
    let (alpha, beta) = (alpha(), beta());
    let hub = serve(vec![alpha.clone(), beta.clone()], |_| {}).await;
    let served = hub.hub.apps().digest().to_owned();
    let refused = |configs: Vec<AppConfig>| hub.hub.set_apps(configs).unwrap_err();
    let key_id = |app: &AppConfig| Signer::from_bytes(&app.server_certificate).unwrap().key_id();
    let root = oyip::seal::envelope::TEST_TRUST_ROOT;

    let mut zk = alpha.clone();
    zk.zk_params = oy_hub::groups::new_params().0;
    assert!(refused(vec![zk, beta.clone()]).contains("app alpha: zk params"));
    let mut id = alpha.clone();
    id.server_certificate = server_file(&root, key_id(&alpha) + 500).unwrap();
    assert!(refused(vec![id, beta.clone()]).contains("app alpha: server certificate key id"));
    // Every app under another root, their key ids as before.
    let (other, _) = new_root();
    let (mut a2, mut b2) = (alpha.clone(), beta.clone());
    a2.server_certificate = server_file(&other, key_id(&alpha)).unwrap();
    b2.server_certificate = server_file(&other, key_id(&beta)).unwrap();
    assert!(refused(vec![a2, b2]).contains("trust root"));
    // A new app with another's zk params.
    let mut gamma = AppConfig::for_tests("gamma");
    gamma.zk_params = alpha.zk_params.clone();
    assert!(refused(vec![alpha.clone(), beta.clone(), gamma]).contains("one set of zk params"));
    assert_eq!(hub.hub.apps().digest(), served, "each refused whole");
    // A server key renewed under the same key id, and limits changed: a reload as any.
    let mut renewed = alpha.clone();
    renewed.server_certificate = server_file(&root, key_id(&alpha)).unwrap();
    renewed.limits.requests_per_ip_minute = 9;
    assert_ne!(hub.hub.set_apps(vec![renewed, beta]).unwrap(), served);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t25_minimum_builds_go_by_the_accounts_app() {
    let mut alpha = alpha();
    alpha.min_app = vec![("android".into(), 200)];
    let hub = serve(vec![AppConfig::for_tests("yo"), alpha], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    // Its client names its platform and build only (`yo`'s, which has no minimum): the account's app decides.
    let body = oyip::encode(&api::Lookup { handle: Handle::user(&a.user), flags: 0, except: Vec::new() });
    let hash: [u8; 32] = Sha256::digest(&body).into();
    let mut req = reqwest::Client::new().post(format!("{}{}", hub.url, api::LOOKUP)).body(body);
    for (name, value) in a.headers("POST", api::LOOKUP, &hash) {
        req = req.header(name, if name == api::HEADER_APP { "android/100".into() } else { value });
    }
    assert_eq!(req.inside().await.unwrap().status(), 426);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t26_unifiedpush_is_per_app_and_410_clears_the_token() {
    let mut alpha = alpha();
    alpha.unifiedpush = true;
    let hub = serve(vec![alpha, beta()], |_| {}).await;
    // The endpoint, then the device's Web Push key and auth secret (RFC 8291's example device).
    let device = "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4 BTBZMqHH6r4Tts7J_aSIgg";
    let raw = |t: String| api::Push { platform: api::PUSH_UNIFIEDPUSH, token: t.into_bytes().into() };
    let token = |u: &str| raw(format!("{u} {device}"));
    let a = register(&hub.url, Some("alpha"), "Ann", token("https://ntfy.example/a")).await.unwrap();
    let b = register(&hub.url, Some("beta"), "Ben", token("https://ntfy.example/b")).await.unwrap();
    // Setting it later: taken where the app has it on, refused (400) where not or without the keys, so the client
    // keeps another way.
    for (phone, status) in [(&a, 204), (&b, 400)] {
        let body = oyip::encode(&token("https://ntfy.example/c"));
        let answer = phone.signed(&hub.url, reqwest::Method::PUT, api::PUSH, body).await;
        assert_eq!(answer.status().as_u16(), status, "{}", phone.app);
    }
    let body = oyip::encode(&raw("https://ntfy.example/c".into()));
    assert_eq!(a.signed(&hub.url, reqwest::Method::PUT, api::PUSH, body).await.status().as_u16(), 400);
    // The keys take 111 bytes of the 512: an endpoint of 401 fits, one of 402 does not.
    for (len, status) in [(401, 204), (402, 400)] {
        let endpoint = format!("https://ntfy.example/{}", "a".repeat(len - 21));
        let body = oyip::encode(&token(&endpoint));
        assert_eq!(a.signed(&hub.url, reqwest::Method::PUT, api::PUSH, body).await.status().as_u16(), status, "{len}");
    }
    let body = oyip::encode(&token("https://ntfy.example/a"));
    assert_eq!(a.signed(&hub.url, reqwest::Method::PUT, api::PUSH, body).await.status().as_u16(), 204);
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    assert_eq!(deliver(&hub.url, "beta", &b).await, 202);
    let wait_sent = |want: usize| {
        let pushes = hub.pushes.clone();
        async move {
            for _ in 0..100 {
                if pushes.sent.lock().unwrap().len() >= want {
                    return;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        }
    };
    wait_sent(1).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    {
        let sent = hub.pushes.sent.lock().unwrap();
        assert_eq!(sent.len(), 1, "beta has unifiedpush off");
        assert_eq!(sent[0].url, "https://ntfy.example/a");
    }
    *hub.pushes.device_status.lock().unwrap() = Some(410);
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    wait_sent(2).await;
    // Allow clear_push to commit, then a third delivery sends no push.
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    assert_eq!(hub.pushes.sent.lock().unwrap().len(), 2);
}

/// The path of a ticket for uploading `size` bytes to `path`, asked for inside OHTTP with `headers`.
async fn upload_ticket(hub: &str, path: &str, headers: &[(&str, String)], size: usize) -> String {
    let mut ask = reqwest::Client::new()
        .put(format!("{hub}{path}"))
        .header(api::HEADER_TICKET, "1")
        .header(api::HEADER_BLOB_LENGTH, size);
    for (name, value) in headers {
        ask = ask.header(*name, value);
    }
    let answer = ask.inside().await.unwrap();
    assert_eq!(answer.status(), 200, "a ticket");
    api::ticket_path(&answer.text().await.unwrap())
}

/// The next request on a raw connection: one served direct.
async fn next_is_answered(tcp: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncWriteExt;
    tcp.write_all(format!("GET {} HTTP/1.1\r\nhost: hub\r\n\r\n", api::OHTTP_KEYS_PATH).as_bytes()).await.unwrap();
    let answer =
        tokio::time::timeout(std::time::Duration::from_secs(10), read_answer(tcp)).await.expect("the next answer");
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// One answer read off a raw connection: its head (the body, by its length, read and dropped).
async fn read_answer(tcp: &mut tokio::net::TcpStream) -> String {
    use tokio::io::AsyncReadExt;
    let mut got = Vec::new();
    let mut byte = [0u8; 1];
    while !got.ends_with(b"\r\n\r\n") {
        assert_eq!(tcp.read(&mut byte).await.unwrap(), 1, "closed before its answer");
        got.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&got).into_owned();
    let length = head
        .lines()
        .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|n| n.trim().parse().unwrap()))
        .unwrap_or(0);
    tcp.read_exact(&mut vec![0u8; length]).await.unwrap();
    head
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t27_a_refused_upload_is_answered_after_its_body_on_an_open_connection() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::time::{timeout, Duration};
    let hub = serve(vec![alpha()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    assert_eq!(upload(&hub.url, &a, [7; 16], 64).await, 201);
    // The same id again (its first answer lost). Answered before its body, the connection closed under the body and
    // a proxy in front answered 502 in place of the 409.
    let size = 1 << 20;
    let payload = vec![9u8; size];
    let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&[7u8; 16]));
    let hash: [u8; 32] = Sha256::digest(&payload).into();
    let mut headers = a.headers("PUT", &path, &hash);
    headers.push((api::HEADER_BODY_HASH, oyip::b64(&hash)));
    let ticket = upload_ticket(&hub.url, &path, &headers, size).await;
    let head = format!("PUT {ticket} HTTP/1.1\r\nhost: hub\r\ncontent-length: {size}\r\n");
    let mut tcp = tokio::net::TcpStream::connect(hub.url.trim_start_matches("http://")).await.unwrap();
    tcp.write_all(format!("{head}\r\n").as_bytes()).await.unwrap();
    // Half the body: no answer yet, the connection open.
    tcp.write_all(&payload[..size / 2]).await.unwrap();
    let mut early = [0u8; 1];
    assert!(timeout(Duration::from_millis(300), tcp.read(&mut early)).await.is_err(), "answered before its body");
    tcp.write_all(&payload[size / 2..]).await.expect("the whole body taken");
    let answer = timeout(Duration::from_secs(10), read_answer(&mut tcp)).await.expect("its answer");
    assert!(answer.starts_with("HTTP/1.1 409"), "{answer}");
    // The connection stays open for the next request.
    next_is_answered(&mut tcp).await;
}

/// An upload whose first half is sent, on a connection of its own.
async fn half_sent(hub: &str, phone: &Phone, id: [u8; 16], payload: &[u8]) -> tokio::net::TcpStream {
    use tokio::io::AsyncWriteExt;
    let (path, hash) = (format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&id)), Sha256::digest(payload).into());
    let mut headers = phone.headers("PUT", &path, &hash);
    headers.push((api::HEADER_BODY_HASH, oyip::b64(&hash)));
    let ticket = upload_ticket(hub, &path, &headers, payload.len()).await;
    let mut tcp = tokio::net::TcpStream::connect(hub.trim_start_matches("http://")).await.unwrap();
    let head = format!("PUT {ticket} HTTP/1.1\r\nhost: hub\r\ncontent-length: {}\r\n\r\n", payload.len());
    tcp.write_all(head.as_bytes()).await.unwrap();
    tcp.write_all(&payload[..payload.len() / 2]).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    tcp
}

/// Its second half, and the answer's status.
async fn other_half(mut tcp: tokio::net::TcpStream, payload: &[u8]) -> u16 {
    use tokio::io::AsyncWriteExt;
    tcp.write_all(&payload[payload.len() / 2..]).await.unwrap();
    status_of(&mut tcp).await
}

async fn status_of(tcp: &mut tokio::net::TcpStream) -> u16 {
    let answer = tokio::time::timeout(std::time::Duration::from_secs(15), read_answer(tcp)).await.expect("an answer");
    answer.split(' ').nth(1).unwrap().parse().unwrap()
}

/// What lies in a hub's blob directory: the files of uploads under way, and the sizes of the stored ones.
fn files(dir: &std::path::Path) -> (usize, Vec<u64>) {
    let list = |dir: &std::path::Path| std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).collect::<Vec<_>>();
    let shards = list(dir).into_iter().filter(|shard| !shard.ends_with("tmp"));
    let sizes = shards.flat_map(|shard| list(&shard)).map(|file| file.metadata().unwrap().len()).collect();
    (list(&dir.join("tmp")).len(), sizes)
}

/// An upload on a connection that went silent, and the same again on a new one: the second is taken beside it, not
/// "later" until the first one's time is over. Kept once, counted once; the first, should it end after all, is 409.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t31_an_upload_goes_again_beside_one_that_hangs_and_counts_once() {
    let mut alpha = alpha();
    alpha.limits.blobs_per_user_day = 2;
    let hub = serve(vec![alpha], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let payload = vec![9u8; 200_000];
    let first = half_sent(&hub.url, &a, [5; 16], &payload).await;
    let second = half_sent(&hub.url, &a, [5; 16], &payload).await;
    assert_eq!(other_half(second, &payload).await, 201);
    assert_eq!(other_half(first, &payload).await, 409);
    assert_eq!(upload(&hub.url, &a, [6; 16], 64).await, 201, "the photo counted once");
    assert_eq!(upload(&hub.url, &a, [8; 16], 64).await, 429, "the day's two are used");
}

/// The line dies in the middle of one upload after the other, and nobody tells the hub: each more of the same ends the
/// one silent longest and goes at once, five times. What it held is free, the photo there once, whole, counted once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t32_a_third_upload_ends_the_one_silent_longest() {
    let mut alpha = alpha();
    alpha.limits.blobs_per_user_day = 2;
    let mut dir = std::path::PathBuf::new();
    let hub = serve(vec![alpha], |config| dir = config.blobs.dir.clone()).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let payload = vec![9u8; 200_000];
    let mut hanging = std::collections::VecDeque::new();
    for n in 0..6 {
        let since = std::time::Instant::now();
        hanging.push_back(half_sent(&hub.url, &a, [5; 16], &payload).await);
        if hanging.len() == 3 {
            // The oldest is told, on a connection that would still hear it.
            assert_eq!(status_of(&mut hanging.pop_front().unwrap()).await, 503, "{n}");
        }
        assert!(files(&dir).0 <= 2, "{n}: {:?}", files(&dir));
        println!("upload {n} under way after {:?}", since.elapsed());
        tokio::time::sleep(std::time::Duration::from_millis(3_200)).await;
    }
    assert_eq!(upload(&hub.url, &a, [5; 16], payload.len()).await, 201, "whole at last");
    for left in hanging {
        // One was ended for it, the other finds it there.
        let _ = other_half(left, &payload).await;
    }
    let path = format!("{}/{}", api::BLOBS, oyip::b64(&[5u8; 16]));
    assert_eq!(get(&hub.url, &path, &named("alpha")).await, 200);
    assert_eq!(files(&dir), (0, vec![payload.len() as u64]), "once and whole");
    assert_eq!(upload(&hub.url, &a, [6; 16], 64).await, 201, "counted once");
    assert_eq!(upload(&hub.url, &a, [8; 16], 64).await, 429, "the day's two are used");
}

/// An upload ended for another of the same, whose connection wakes and brings the rest: it is not stored any more, and
/// does no harm to the one that took its place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t33_an_ended_upload_that_wakes_stores_nothing() {
    use tokio::io::AsyncWriteExt;
    let mut dir = std::path::PathBuf::new();
    let hub = serve(vec![alpha()], |config| dir = config.blobs.dir.clone()).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let payload = vec![9u8; 200_000];
    let mut first = half_sent(&hub.url, &a, [5; 16], &payload).await;
    let second = half_sent(&hub.url, &a, [5; 16], &payload).await;
    tokio::time::sleep(std::time::Duration::from_millis(3_200)).await;
    let third = half_sent(&hub.url, &a, [5; 16], &payload).await;
    let _ = first.write_all(&payload[payload.len() / 2..]).await;
    assert_eq!(status_of(&mut first).await, 503);
    assert_eq!(files(&dir).1, [0; 0], "nothing of the one ended");
    assert_eq!(other_half(third, &payload).await, 201);
    assert_eq!(other_half(second, &payload).await, 409);
    assert_eq!(files(&dir), (0, vec![payload.len() as u64]));
}

/// Two uploads that both still come are ended for nobody, and a third of another device or another content ends none
/// however silent they are: "later", as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn t34_a_third_upload_ends_none_that_comes_and_no_others() {
    use tokio::io::AsyncWriteExt;
    let hub = serve(vec![alpha()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let b = Phone::new(&hub.url, "alpha", "Ben").await;
    let payload = vec![9u8; 200_000];
    // Slow, but coming: a little every second.
    let slow = |mut tcp: tokio::net::TcpStream, payload: Vec<u8>| async move {
        let mut rest = &payload[payload.len() / 2..];
        for _ in 0..13 {
            tcp.write_all(&rest[..1_000]).await.unwrap();
            rest = &rest[1_000..];
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
        tcp.write_all(rest).await.unwrap();
        status_of(&mut tcp).await
    };
    let first = half_sent(&hub.url, &a, [5; 16], &payload).await;
    let second = half_sent(&hub.url, &a, [5; 16], &payload).await;
    let (x, y, third) = tokio::join!(
        slow(first, payload.clone()),
        slow(second, payload.clone()),
        upload(&hub.url, &a, [5; 16], payload.len())
    );
    assert_eq!(third, 503, "both others come");
    assert_eq!((x.min(y), x.max(y)), (201, 409));

    let mut first = half_sent(&hub.url, &a, [6; 16], &payload).await;
    let second = half_sent(&hub.url, &a, [6; 16], &payload).await;
    tokio::time::sleep(std::time::Duration::from_millis(3_200)).await;
    assert_eq!(upload(&hub.url, &b, [6; 16], payload.len()).await, 503, "another device's");
    assert_eq!(upload(&hub.url, &a, [6; 16], 100_000).await, 503, "another content");
    first.write_all(&payload[payload.len() / 2..]).await.unwrap();
    assert_eq!(status_of(&mut first).await, 201, "neither was ended");
    assert_eq!(other_half(second, &payload).await, 409);
}

/// A request refused before anything is signed, its body far past the sockets' buffers, and the next request on the
/// same connection: the refusal comes after the whole body, on a connection that stays open.
async fn refused_after_body(hub: &str, head: &str, size: usize, status: &str) {
    use tokio::io::AsyncWriteExt;
    let mut tcp = tokio::net::TcpStream::connect(hub.trim_start_matches("http://")).await.unwrap();
    tcp.write_all(format!("{head}content-length: {size}\r\n\r\n").as_bytes()).await.unwrap();
    tcp.write_all(&vec![9u8; size]).await.expect("the whole body taken");
    let answer = read_answer(&mut tcp).await;
    assert!(answer.starts_with(&format!("HTTP/1.1 {status}")), "{answer}");
    next_is_answered(&mut tcp).await;
}

/// A ticket's upload to a node that never issued it (tickets live on the issuing node) or after it expired: its 404
/// after the body. Answered before it, a tunnel in front answered 502 and the app tried the upload again and again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t28_an_unknown_tickets_upload_is_answered_after_its_body() {
    let hub = serve(vec![alpha()], |_| {}).await;
    let head = format!("PUT {}/{} HTTP/1.1\r\nhost: hub\r\n", api::TICKETS, "AAAAAAAAAAAAAAAAAAAAAA");
    refused_after_body(&hub.url, &head, 4 << 20, "404").await;
}

/// An upload whose signature does not hold: its 401 after the body as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t29_an_unsigned_upload_is_answered_after_its_body() {
    let hub = serve(vec![alpha()], |_| {}).await;
    let size = 4 << 20;
    let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&[8u8; 16]));
    let headers = [(api::HEADER_BODY_HASH, oyip::b64(&[0u8; 32])), (api::HEADER_APP, named("alpha"))];
    let ticket = upload_ticket(&hub.url, &path, &headers, size).await;
    let head = format!("PUT {ticket} HTTP/1.1\r\nhost: hub\r\n");
    refused_after_body(&hub.url, &head, size, "401").await;
}

/// An app too old for the hub (`min_build`, a middleware's 426 before the route): its upload's answer after the body
/// too, so the app sees "update" and not a proxy's 502.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t30_a_too_old_apps_upload_is_answered_after_its_body() {
    let mut alpha = alpha();
    alpha.min_app = vec![("android".into(), 200)];
    let hub = serve(vec![alpha], |_| {}).await;
    let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&[9u8; 16]));
    let size = 4 << 20;
    let headers = [(api::HEADER_APP, "alpha/android/100".to_owned())];
    let ticket = upload_ticket(&hub.url, &path, &headers, size).await;
    refused_after_body(&hub.url, &format!("PUT {ticket} HTTP/1.1\r\nhost: hub\r\n"), size, "426").await;
}

/// An upload straight to its route, as apps before OHTTP sent it: told to update after the body as well.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t31_a_direct_upload_is_answered_426_after_its_body() {
    let hub = serve(vec![alpha()], |_| {}).await;
    let path = format!("{}/{}?fetches=1", api::BLOBS, oyip::b64(&[9u8; 16]));
    let head = format!("PUT {path} HTTP/1.1\r\nhost: hub\r\n{}: {}\r\n", api::HEADER_APP, named("alpha"));
    refused_after_body(&hub.url, &head, 4 << 20, "426").await;
}

/// An app without attestation (F-Droid) registers with an empty `attest`; a body without the field, as apps before
/// attestation sent it, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t32_a_register_needs_the_attest_field_but_no_attestation() {
    let hub = serve(vec![alpha()], |_| {}).await;
    let (register, ..) = registration("Fdroid", api::Push::none());
    let old = api::RegisterLegacy { username: register.username.clone(), device: register.device.clone() };
    for (body, status) in [(oyip::encode(&old), 400), (oyip::encode(&register), 200)] {
        let request = reqwest::Client::new()
            .post(format!("{}{}", hub.url, api::REGISTER))
            .header(api::HEADER_APP, named("alpha"))
            .body(body);
        assert_eq!(request.inside().await.unwrap().status().as_u16(), status);
    }
}

/// A delivery names an envelope per device (`Yo-Copies`): one envelope for all, as apps before multi-device sent it,
/// is refused, whether its body says so or only its header is missing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn t33_a_delivery_without_copies_is_refused() {
    let hub = serve(vec![alpha()], |_| {}).await;
    let a = Phone::new(&hub.url, "alpha", "Ann").await;
    let envelope = vec![oyip::seal::envelope::SEALED; 1024];
    for body in [envelope.clone(), inside::copies(1, envelope)] {
        let request = reqwest::Client::new()
            .post(format!("{}{}", hub.url, api::deliver_path(&a.user)))
            .header(api::HEADER_DEVICES, oyip::b64(&a.hash))
            .header(api::HEADER_APP, named("alpha"))
            .body(body);
        assert_eq!(request.inside().await.unwrap().status(), 400);
    }
    assert_eq!(deliver(&hub.url, "alpha", &a).await, 202);
}
