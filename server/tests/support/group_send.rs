//! `POST /v1/group-send` on a mesh of three hubs: one message to several accounts, made with libsignal's own
//! `sealed_sender_multi_recipient_encrypt` and the token a group's endorsements give; what each account's answer is, what
//! each device gets, and that nothing is lost, doubled or left whatever ends or changes in between.

#[path = "way_back.rs"]
mod way_back;
use super::*;
use libsignal_protocol::{
    kem, process_prekey_bundle, sealed_sender_decrypt_to_usmc, sealed_sender_multi_recipient_encrypt, Aci,
    CiphertextMessageType, ContentHint, DeviceId, IdentityKey, IdentityKeyPair, IdentityKeyStore,
    InMemSignalProtocolStore, PreKeyBundle, ProtocolAddress, SenderCertificate, ServerCertificate, ServiceId,
    SessionStore, Timestamp, UnidentifiedSenderMessageContent,
};
use zkgroup::groups::{GroupMasterKey, GroupSecretParams, GroupSendDerivedKeyPair, GroupSendEndorsement};

/// The first build that reads them, and one before.
const NEW: &str = "ios/202612240000";
const OLD: &str = "ios/202612010000";
/// The smallest envelope, and a receipt's word for it.
const SIZE: usize = 1024;

/// An account with a device at each of some hubs, its app's build known to every hub.
struct Member {
    account: KeyPair,
    phones: Vec<Phone>,
}

impl Member {
    fn user(&self) -> oyip::UserId {
        self.phones[0].user
    }

    /// The devices a sender knows: each with the registration id it signed up with.
    fn named(&self) -> Vec<(u8, u32)> {
        (1..=self.phones.len() as u8).map(|n| (n, 1)).collect()
    }
}

/// `path` asked by `phone`'s app `app`.
async fn ask(phone: &Phone, url: &str, app: &str, path: &str) -> reqwest::Response {
    let mut req = reqwest::Client::new().get(format!("{url}{path}")).header(api::HEADER_APP, app);
    for (k, v) in phone.headers("GET", path, &[]) {
        req = req.header(k, v);
    }
    req.inside().await.unwrap()
}

async fn inbox(phone: &Phone, url: &str, app: &str, wait: u64) -> Vec<api::InboxItem> {
    let answer = ask(phone, url, app, &api::inbox_path(wait)).await;
    assert_eq!(answer.status(), 200);
    oyip::decode::<api::Inbox>(&answer.bytes().await.unwrap()).unwrap().items
}

/// `inbox`, once all `n` are there: taken means stored at the hub that took it, and the copy where the device fetches
/// follows on its own, as an ordinary envelope's does. Never more than `n`.
async fn gets(phone: &Phone, url: &str, n: usize) -> Vec<api::InboxItem> {
    let started = tokio::time::Instant::now();
    loop {
        let got = inbox(phone, url, NEW, 0).await;
        if got.len() >= n || started.elapsed() > Duration::from_secs(20) {
            assert_eq!(got.len(), n);
            return got;
        }
        eprintln!("gets: {} of {n} so far", got.len());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn member(cluster: &MurmCluster, name: &str, at: &[usize], app: &str) -> Member {
    let account = KeyPair::generate(&mut rand::rng());
    let mut phones = Vec::new();
    for &i in at {
        let auth = KeyPair::generate(&mut rand::rng());
        let device_key = public(&KeyPair::generate(&mut rand::rng()));
        let device: [u8; 16] = rand::random();
        let body = build_register_body(&account, &auth, device, device_key, name, prekeys());
        let url = &cluster.urls[i];
        let client = reqwest::Client::new();
        let answer =
            client.post(format!("{url}{}", api::REGISTER)).header(api::HEADER_APP, app).body(body).inside().await;
        let answer = answer.unwrap();
        assert_eq!(answer.status(), 200, "{name} at hub-{i}");
        let user = oyip::decode::<api::Registered>(&answer.bytes().await.unwrap()).unwrap().user_id;
        // Its own key's list: right for an account of one device.
        let hash = devices::hash(&public(&account), &[device_key]);
        phones.push(Phone { user, device, hash, auth, last_time: AtomicU64::new(0) });
        // Its build, and where it fetches.
        assert_eq!(inbox(phones.last().unwrap(), url, app, 0).await.len(), 0);
    }
    let build = app.rsplit_once('/').map(|(head, n)| format!("{}/{n}", head.rsplit('/').next().unwrap())).unwrap();
    for (phone, &at) in phones.iter().zip(at) {
        wait_for("the device, its build and its hub at every hub", Duration::from_secs(90), || {
            (0..3).all(|i| {
                let seen =
                    cluster.db(i, "app").query_row("SELECT app FROM device_seen WHERE id=?1", [phone.device], |r| {
                        r.get::<_, String>(0)
                    });
                fetches_at(cluster, i, phone) == format!("hub-{at}") && seen.is_ok_and(|seen| seen == build)
            })
        })
        .await;
    }
    Member { account, phones }
}

/// Someone who writes to them all: their sessions with each device, and a certificate.
struct Sender {
    store: InMemSignalProtocolStore,
    certificate: SenderCertificate,
}

/// Whom a message goes to: an account, its key, its devices with their registration ids.
type To = (oyip::UserId, KeyPair, Vec<(u8, u32)>);

fn to(member: &Member) -> To {
    (member.user(), member.account, member.named())
}

fn aci(user: &oyip::UserId) -> Aci {
    Aci::from_uuid_bytes(*user)
}

fn identity(pair: &KeyPair) -> IdentityKeyPair {
    IdentityKeyPair::new(IdentityKey::new(pair.public_key), pair.private_key)
}

impl Sender {
    fn new() -> Self {
        let mut rng = rand::rng();
        let [root, server, own] = [0; 3].map(|_| KeyPair::generate(&mut rand::rng()));
        let signed = ServerCertificate::new(1, server.public_key, &root.private_key, &mut rng).unwrap();
        let until = Timestamp::from_epoch_millis(now_ms() + 86_400_000);
        let who = aci(&[7; 16]).service_id_string();
        let device = DeviceId::new(1).unwrap();
        let certificate =
            SenderCertificate::new(who, None, own.public_key, device, until, signed, &server.private_key, &mut rng);
        Self { store: InMemSignalProtocolStore::new(identity(&own), 5).unwrap(), certificate: certificate.unwrap() }
    }

    /// `text` for all of `to` at once, each device's envelope `size` bytes.
    async fn seal(&mut self, to: &[To], text: &[u8], size: usize) -> Vec<u8> {
        let mut rng = rand::rng();
        let own = ProtocolAddress::new(aci(&[7; 16]).service_id_string(), DeviceId::new(1).unwrap());
        let mut addresses = Vec::new();
        for (user, account, devices) in to {
            for (number, registration) in devices {
                let at = ProtocolAddress::new(aci(user).service_id_string(), DeviceId::new(*number).unwrap());
                let signed = KeyPair::generate(&mut rng);
                let kyber = kem::KeyPair::generate(kem::KeyType::Kyber1024, &mut rng);
                let sign =
                    |key: &[u8]| account.private_key.calculate_signature(key, &mut rand::rng()).unwrap().to_vec();
                let bundle = PreKeyBundle::new(
                    *registration,
                    DeviceId::new(*number).unwrap(),
                    None,
                    1.into(),
                    signed.public_key,
                    sign(&signed.public_key.serialize()),
                    1.into(),
                    kyber.public_key.clone(),
                    sign(&kyber.public_key.serialize()),
                    IdentityKey::new(account.public_key),
                )
                .unwrap();
                let (sessions, identities) = (&mut self.store.session_store, &mut self.store.identity_store);
                let now = std::time::SystemTime::now();
                process_prekey_bundle(&at, &own, sessions, identities, &bundle, now, &mut rng).await.unwrap();
                addresses.push(at);
            }
        }
        let mut sessions = Vec::new();
        for at in &addresses {
            sessions.push(self.store.session_store.load_session(at).await.unwrap().unwrap());
        }
        let content = |len: usize| {
            let mut padded = text.to_vec();
            padded.resize(len, 0);
            let (kind, hint) = (CiphertextMessageType::SenderKey, ContentHint::Resendable);
            UnidentifiedSenderMessageContent::new(kind, self.certificate.clone(), padded, hint, None).unwrap()
        };
        // Beside the content: version, the account's part, the ephemeral key, the tag.
        let want = size - (1 + 48 + 32 + 16);
        let mut len = want - (content(want / 2).serialized().unwrap().len() - want / 2);
        while content(len).serialized().unwrap().len() > want {
            len -= 1;
        }
        let made = content(len);
        assert_eq!(made.serialized().unwrap().len(), want);
        sealed_sender_multi_recipient_encrypt(
            &addresses.iter().collect::<Vec<_>>(),
            &sessions.iter().collect::<Vec<_>>(),
            [],
            &made,
            &self.store.identity_store,
            &mut rng,
        )
        .await
        .unwrap()
    }
}

/// What a device reads of an envelope: only its own account's key opens it.
async fn open(member: &Member, envelope: &[u8]) -> Vec<u8> {
    let store = InMemSignalProtocolStore::new(identity(&member.account), 1).unwrap();
    assert!(store.identity_store.get_identity_key_pair().await.is_ok());
    let content = sealed_sender_decrypt_to_usmc(envelope, &store.identity_store).await.expect("opens");
    let text = content.contents().unwrap();
    text[..text.iter().rposition(|b| *b != 0).map_or(0, |at| at + 1)].to_vec()
}

/// The token a group of `users` gives for all of them together, as its members' endorsements make it.
fn token(users: &[oyip::UserId]) -> String {
    let server = zkgroup::ServerSecretParams::generate(api::TEST_ZK_SEED);
    let secret = GroupSecretParams::derive_from_master_key(GroupMasterKey::new([3; 32]));
    let now = zkgroup::Timestamp::from_epoch_seconds(now_ms() / 1000);
    let until = zkgroup::groups::GroupSendEndorsementsResponse::default_expiration(now);
    let key = GroupSendDerivedKeyPair::for_expiration(until, &server);
    let ids: Vec<ServiceId> = users.iter().map(|user| aci(user).into()).collect();
    let made = zkgroup::groups::GroupSendEndorsementsResponse::issue(
        ids.iter().map(|id| secret.encrypt_service_id(*id)),
        &key,
        [9; 32],
    );
    let received = made.receive_with_service_ids_single_threaded(ids, now, &secret, server.get_public_params());
    let each = received.unwrap().into_iter().map(|e| e.decompressed);
    let token = GroupSendEndorsement::combine(each).to_token(secret).into_full_token(until);
    oyip::b64(&zkgroup::serialize(&token))
}

async fn send(url: &str, token: &str, body: Vec<u8>) -> reqwest::Response {
    let client = reqwest::Client::new();
    let request = client.post(format!("{url}{}", api::GROUP_SEND)).header(api::HEADER_GROUP_SEND, token);
    request.header(api::HEADER_URGENT, "true").body(body).inside().await.unwrap()
}

/// `send`, taken: whom it came back for, and why.
async fn sent(url: &str, token: &str, body: Vec<u8>) -> Vec<api::GivenBack> {
    let answer = send(url, token, body).await;
    assert_eq!(answer.status(), 202);
    oyip::decode::<api::GroupSent>(&answer.bytes().await.unwrap()).unwrap().back
}

/// A mesh that takes them from build `NEW` on, its minute half a second.
async fn cluster(prepare: impl FnOnce(&mut MurmCluster)) -> MurmCluster {
    MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
        cluster.group_send = Some("ios = 202612240000");
        prepare(cluster);
    })
    .await
}

/// Whether hub `i` says it takes them.
async fn on(cluster: &MurmCluster, i: usize) -> bool {
    let answer = reqwest::get(format!("{}{}", cluster.urls[i], api::FEATURES_PATH)).await.unwrap();
    let features: serde_json::Value = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
    features["group_send"] == true
}

async fn all_on(cluster: &MurmCluster) {
    for i in 0..3 {
        wait_until_async(Duration::from_secs(30), async || on(cluster, i).await).await;
    }
}

/// Rows of `table` at each hub that no delete holds for.
fn rows(cluster: &MurmCluster, table: &str) -> Vec<i64> {
    let sql = format!(
        "SELECT count(*) FROM {table} WHERE NOT EXISTS
         (SELECT 1 FROM records r WHERE r.id='{table}'||char(0)||{table}.id AND r.deleted IS NOT NULL)"
    );
    (0..3).map(|i| cluster.db(i, "stray").query_row(&sql, [], |r| r.get(0)).unwrap()).collect()
}

async fn none_left(cluster: &MurmCluster) {
    for table in ["group_message", "group_body"] {
        wait_for(&format!("{table} is empty everywhere"), Duration::from_secs(30), || {
            rows(cluster, table).iter().all(|n| *n == 0)
        })
        .await;
    }
}

fn reasons(back: &[api::GivenBack]) -> Vec<(oyip::UserId, u8)> {
    back.iter().map(|given| (given.user, given.reason)).collect()
}

/// One request, every answer an account can get: two devices at two hubs and one at a third have it, each what its key
/// opens; the others come back with why, and nothing of theirs is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_message_for_many_says_for_each_account_what_became_of_it() {
    let cluster = cluster(|c| c.pending = Some(2)).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "groupann", &[0, 1], NEW).await;
    let ben = member(&cluster, "groupben", &[2], NEW).await;
    let old = member(&cluster, "groupold", &[1], OLD).await;
    let web = member(&cluster, "groupweb", &[1], "web/999999999999").await;
    let moved = member(&cluster, "groupmoved", &[0], NEW).await;
    let full = member(&cluster, "groupfull", &[0], NEW).await;
    let other = member(&cluster, "groupother", &[0], &format!("other/{NEW}")).await;
    let nobody = ([0xee; 16], KeyPair::generate(&mut rand::rng()), vec![(1, 1)]);
    let mut sender = Sender::new();
    for n in 0..2 {
        let one = sender.seal(&[to(&full)], &[b'f', n], SIZE).await;
        assert_eq!(sent(&cluster.urls[n as usize], &token(&[full.user()]), one).await, []);
    }
    let everyone = [
        to(&ann),
        to(&ben),
        to(&old),
        to(&web),
        (moved.user(), moved.account, vec![(1, 9)]),
        to(&full),
        to(&other),
        nobody.clone(),
    ];
    let body = sender.seal(&everyone, b"to all of you", SIZE).await;
    let users: Vec<_> = everyone.iter().map(|(user, ..)| *user).collect();
    let back = sent(&cluster.urls[0], &token(&users), body).await;
    let mut want = vec![
        (old.user(), api::BACK_OLD),
        (web.user(), api::BACK_OLD),
        (moved.user(), api::BACK_DEVICES),
        (full.user(), api::BACK_FULL),
        (other.user(), api::BACK_UNKNOWN),
        (nobody.0, api::BACK_UNKNOWN),
    ];
    want.sort_unstable();
    assert_eq!(reasons(&back), want);
    for given in &back {
        match given.reason {
            api::BACK_DEVICES => {
                assert_eq!(given.devices[0].account_key, public(&moved.account));
                assert_eq!(given.devices[0].devices.iter().map(|d| d.id).collect::<Vec<_>>(), [1]);
            }
            _ => assert_eq!(given.devices, []),
        }
    }
    for (whose, phone, at) in [(&ann, 0, 0), (&ann, 1, 1), (&ben, 0, 2)] {
        let got = gets(&whose.phones[phone], &cluster.urls[at], 1).await;
        assert_eq!(got[0].envelope.as_slice().len(), SIZE);
        assert_eq!(got[0].envelope.as_slice()[0], oyip::seal::envelope::KEPT_ONCE);
        assert_eq!(open(whose, got[0].envelope.as_slice()).await, b"to all of you");
        whose.phones[phone].ack(&cluster.urls[at], vec![got[0].id]).await;
        assert_eq!(inbox(&whose.phones[phone], &cluster.urls[at], NEW, 0).await.len(), 0, "acknowledged");
    }
    // What is left is the full device's, whose oldest is still its first.
    let got = gets(&full.phones[0], &cluster.urls[0], 2).await;
    let mut texts = Vec::new();
    for one in &got {
        texts.push(open(&full, one.envelope.as_slice()).await);
    }
    assert_eq!(texts, [vec![b'f'], vec![b'f', 1]], "in the order they came");
    full.phones[0].ack(&cluster.urls[0], got.iter().map(|e| e.id).collect()).await;
    none_left(&cluster).await;
    // Sums, no set of accounts: what the hub counted.
    wait_for("the counts", Duration::from_secs(20), || {
        let n = |kind: &str| -> i64 {
            let sql = "SELECT coalesce(sum(value),0) FROM stat WHERE metric=?1 AND key=''";
            (0..3).map(|i| cluster.db(i, "local").query_row(sql, [kind], |r| r.get::<_, i64>(0)).unwrap()).sum()
        };
        [
            ("group-send", 3),
            ("group-send-accounts", 10),
            ("group-back-old", 2),
            ("group-back-devices", 1),
            ("group-back-full", 1),
            ("group-back-unknown", 2),
            ("group-back-later", 0),
        ]
        .iter()
        .all(|(kind, want)| n(kind) == *want)
    })
    .await;
}

/// What is refused as a whole, before anything is looked up or stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_for_many_is_refused_whole_before_anything_is_stored() {
    let cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "refuseann", &[0], NEW).await;
    let ben = member(&cluster, "refuseben", &[1], NEW).await;
    let (url, both) = (&cluster.urls[0], [ann.user(), ben.user()]);
    let mut sender = Sender::new();
    let good = sender.seal(&[to(&ann), to(&ben)], b"good", SIZE).await;
    let status = async |token: &str, body: &[u8]| send(url, token, body.to_vec()).await.status().as_u16();
    // The token: for exactly these accounts, no fewer and no more.
    for users in [&both[..1], &both[1..], &[both[0], both[1], [5; 16]]] {
        assert_eq!(status(&token(users), &good).await, 403);
    }
    assert_eq!(status("", &good).await, 403);
    let ok = token(&both);
    // One account twice, though its token would hold: as libsignal reads it one with both rows' devices.
    let row = |user: &oyip::UserId, device: u8| {
        [&[0][..], user, &[device, 0, 1], &[4; 48]].concat() // an account id, one device, C, AT
    };
    let whole =
        |rows: &[Vec<u8>], said: u8, shared: usize| [&[0x23, said][..], &rows.concat(), &vec![5; shared]].concat();
    let shared = SIZE - 49;
    let twice = [row(&both[0], 1), row(&both[0], 2)];
    assert_eq!(status(&token(&both[..1]), &whole(&twice, 2, shared)).await, 400);
    let two = [row(&both[0], 1), row(&both[1], 1)];
    // As good as the good one but for its size: no bucket's, then larger than any.
    assert_eq!(status(&ok, &whole(&two, 2, shared + 1)).await, 400);
    assert_eq!(status(&ok, &whole(&two, 2, limits_max() + 1)).await, 413);
    // Another version, a device twice, an account without one, no account.
    assert_eq!(status(&ok, &[&[0x22][..], &good[1..]].concat()).await, 400);
    let same = [[&[0][..], &both[0], &[1, 0x80, 1, 1, 0, 1], &[4; 48]].concat()];
    assert_eq!(status(&token(&both[..1]), &whole(&same, 1, shared)).await, 400);
    assert_eq!(status(&token(&both[..1]), &whole(&[[&[0][..], &both[0], &[0]].concat()], 1, shared)).await, 400);
    assert_eq!(status(&ok, &whole(&[], 0, shared)).await, 400);
    // More accounts than a group has.
    let many: Vec<_> = (0..21u8).map(|n| row(&[n; 16], 1)).collect();
    assert_eq!(status(&ok, &whole(&many, 21, shared)).await, 413);
    for table in ["group_message", "group_body", "message"] {
        assert_eq!(rows(&cluster, table), [0, 0, 0], "{table}");
    }
    assert_eq!(status(&ok, &good).await, 202);
    // The answer lost, the same sent again: taken again, as a delivery is; who has it knows the same envelope.
    assert_eq!(status(&ok, &good).await, 202);
    let got = inbox(&ann.phones[0], url, NEW, 0).await;
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].envelope, got[1].envelope);
}

/// The largest envelope there is.
fn limits_max() -> usize {
    *oyip::seal::envelope::SMALL_BUCKETS.iter().max().unwrap()
}

/// Off in the configuration, or with one node of before in the mesh: `404`, as a hub that has no such route, and
/// `/.well-known/yo-hub` says nothing of it. What waits is handed out whatever is switched off meanwhile, and only to a
/// build that reads it: another's row stays where it is and counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_for_many_is_taken_only_by_a_whole_mesh_and_waits_for_a_build_that_reads_it() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "offann", &[0], NEW).await;
    let ben = member(&cluster, "offben", &[1], NEW).await;
    let (users, mut sender) = ([ann.user(), ben.user()], Sender::new());
    let body = sender.seal(&[to(&ann), to(&ben)], b"waits", SIZE).await;
    assert_eq!(sent(&cluster.urls[2], &token(&users), body.clone()).await, []);
    // A node of before joins in: nobody takes one.
    cluster.restart_with(2, &[("YO_TEST_OLD_GROUP_SEND", "1")]).await;
    for i in 0..3 {
        wait_until_async(Duration::from_secs(20), async || !on(&cluster, i).await).await;
        assert_eq!(send(&cluster.urls[i], &token(&users), body.clone()).await.status(), 404, "hub-{i}");
    }
    // An app gone back to a build that does not read it: not handed over, neither here nor from elsewhere, and there.
    for (i, url) in cluster.urls.iter().enumerate() {
        assert_eq!(inbox(&ann.phones[0], url, OLD, 0).await.len(), 0, "hub-{i}");
    }
    let started = tokio::time::Instant::now();
    assert_eq!(inbox(&ann.phones[0], &cluster.urls[0], OLD, 2).await.len(), 0);
    assert!(started.elapsed() >= Duration::from_millis(1500), "its long poll waits");
    assert!(rows(&cluster, "group_message").iter().sum::<i64>() >= 4, "both rows, twice each");
    // Every node up again, and switched off.
    cluster.group_send = None;
    for i in 0..3 {
        cluster.restart(i).await;
    }
    for i in 0..3 {
        assert!(!on(&cluster, i).await);
        assert_eq!(send(&cluster.urls[i], &token(&users), body.clone()).await.status(), 404);
        assert_eq!(inbox(&ann.phones[0], &cluster.urls[i], OLD, 0).await.len(), 0, "an old build");
    }
    for (member, at) in [(&ann, 0), (&ben, 1)] {
        let got = gets(&member.phones[0], &cluster.urls[at], 1).await;
        assert_eq!(open(member, got[0].envelope.as_slice()).await, b"waits");
        member.phones[0].ack(&cluster.urls[at], vec![got[0].id]).await;
    }
    none_left(&cluster).await;
}

/// The device fetches somewhere else than when the message was taken, or a hub lost the body: it comes once, from
/// whichever hub has it. A long poll wakes for one. An account deleted in between leaves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_for_many_follows_its_device_and_finds_its_body() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "bodyann", &[0], NEW).await;
    let ben = member(&cluster, "bodyben", &[0], NEW).await;
    let (users, all, mut sender) = ([ann.user(), ben.user()], [to(&ann), to(&ben)], Sender::new());
    // Waiting, she is woken.
    let body = sender.seal(&all, b"wakes", SIZE).await;
    let (url, token) = (cluster.urls[1].clone(), token(&users));
    let started = tokio::time::Instant::now();
    let (got, back) = tokio::join!(inbox(&ann.phones[0], &cluster.urls[0], NEW, 20), async {
        tokio::time::sleep(Duration::from_millis(500)).await;
        sent(&url, &token, body).await
    });
    assert_eq!((got.len(), back.len()), (1, 0));
    assert!(started.elapsed() < Duration::from_secs(10));
    ann.phones[0].ack(&cluster.urls[0], vec![got[0].id]).await;
    let got = gets(&ben.phones[0], &cluster.urls[0], 1).await;
    ben.phones[0].ack(&cluster.urls[0], vec![got[0].id]).await;
    none_left(&cluster).await;
    // Taken at hub-0 for hub-0; she comes at hub-2 next.
    let body = sender.seal(&all, b"moved", SIZE).await;
    assert_eq!(sent(&cluster.urls[0], &token, body).await, []);
    let mut got = Vec::new();
    for _ in 0..10 {
        got = inbox(&ann.phones[0], &cluster.urls[2], NEW, 1).await;
        if !got.is_empty() {
            break;
        }
    }
    assert_eq!(got.len(), 1);
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"moved");
    ann.phones[0].ack(&cluster.urls[2], vec![got[0].id]).await;
    for (i, url) in cluster.urls.iter().enumerate() {
        assert_eq!(inbox(&ann.phones[0], url, NEW, 0).await.len(), 0, "once, also at hub-{i}");
    }
    // hub-0 lost the body, not Ben's row: from another node.
    cluster.kill(0);
    let lost = rusqlite::Connection::open(cluster.root.join("hub-0/stray.db")).unwrap();
    assert_eq!(lost.execute("DELETE FROM group_body", []).unwrap(), 1);
    lost.execute("DELETE FROM records WHERE id LIKE 'group_body%'", []).unwrap();
    drop(lost);
    cluster.restart(0).await;
    let mut got = Vec::new();
    for _ in 0..20 {
        got = inbox(&ben.phones[0], &cluster.urls[0], NEW, 0).await;
        if !got.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    assert_eq!(got.len(), 1);
    assert_eq!(open(&ben, got[0].envelope.as_slice()).await, b"moved");
    // Not acknowledged: he deletes his account instead.
    let gone = ben.phones[0].signed(&cluster.urls[0], reqwest::Method::DELETE, api::ACCOUNT, vec![]).await;
    assert!(gone.status().is_success(), "{}", gone.status());
    // Its body goes with the others' next hour: hub-0, which took it, has none to sweep.
    wait_for("his row is gone everywhere", Duration::from_secs(30), || rows(&cluster, "group_message") == [0, 0, 0])
        .await;
}

/// The hub that took one has its body and no row of it any more, another still has the row of a device: the body stays
/// until that one is fetched, though the first sweeps every half second and its own table names it nowhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_stays_while_a_row_at_another_node_names_it() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "sweepann", &[1], NEW).await;
    let mut sender = Sender::new();
    let body = sender.seal(&[to(&ann)], b"named elsewhere", SIZE).await;
    assert_eq!(sent(&cluster.urls[0], &token(&[ann.user()]), body).await, []);
    wait_for("her row and the body where she fetches", Duration::from_secs(20), || {
        rows(&cluster, "group_message")[1] == 1 && rows(&cluster, "group_body")[1] == 1
    })
    .await;
    cluster.kill(0);
    let lost = rusqlite::Connection::open(cluster.root.join("hub-0/stray.db")).unwrap();
    assert_eq!(lost.execute("DELETE FROM group_message", []).unwrap(), 1);
    lost.execute("DELETE FROM records WHERE id LIKE 'group_message%'", []).unwrap();
    drop(lost);
    cluster.restart(0).await;
    assert_eq!(rows(&cluster, "group_message")[0], 0, "not back yet");
    // Several rounds of the sweep, each with every member there to answer.
    all_on(&cluster).await;
    tokio::time::sleep(Duration::from_secs(4)).await;
    assert_eq!(rows(&cluster, "group_body")[..2], [1, 1], "a row names it");
    let got = gets(&ann.phones[0], &cluster.urls[1], 1).await;
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"named elsewhere");
    ann.phones[0].ack(&cluster.urls[1], vec![got[0].id]).await;
    none_left(&cluster).await;
}

/// The way back: `oy group-send-back` on one node makes every row that waits, at any node, an ordinary envelope of the
/// same id and time, and the mesh takes no more until it starts again. With `OY_OLD_BIN` (a release's `oy` from before)
/// all three nodes then run that, which hands them out, and this build again after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_for_many_survives_the_way_back() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "backann", &[0], NEW).await;
    let ben = member(&cluster, "backben", &[1], NEW).await;
    let cleo = member(&cluster, "backcleo", &[2], NEW).await;
    let people = [&ann, &ben, &cleo];
    let (users, all) = (people.map(Member::user), people.map(to));
    let mut sender = Sender::new();
    for n in 0..5u8 {
        let body = sender.seal(&all, &[b'n', n + 1], SIZE).await;
        assert_eq!(sent(&cluster.urls[usize::from(n) % 3], &token(&users), body).await, []);
    }
    // Hers are half fetched already.
    let first = gets(&ann.phones[0], &cluster.urls[0], 5).await;
    ann.phones[0].ack(&cluster.urls[0], first[..2].iter().map(|e| e.id).collect()).await;
    let before: Vec<_> = futures_util::future::join_all(
        people.iter().enumerate().map(|(i, who)| gets(&who.phones[0], &cluster.urls[i], [3, 5, 5][i])),
    )
    .await;
    let status = cluster.status(1);
    assert_eq!(status["group_send"]["on"], true);
    assert!(status["group_send"]["rows"]["hub-0"].as_u64().unwrap() >= 3, "{}", status["group_send"]);
    let done = cluster.command(1, &["group-send-back"]);
    assert!(done.contains("ok: 13 waiting"), "{done}");
    for i in 0..3 {
        wait_until_async(Duration::from_secs(20), async || !on(&cluster, i).await).await;
        let left = cluster.status(i)["group_send"].clone();
        assert!(left["rows"].as_object().unwrap().values().all(|n| n == 0), "{left}");
        assert_eq!(left["kept"], serde_json::json!({}));
    }
    assert_eq!(cluster.status(1)["group_send"]["on"], false);
    none_left(&cluster).await;
    if let Ok(old) = std::env::var("OY_OLD_BIN") {
        cluster.group_send = None;
        for i in 0..3 {
            cluster.restart_with(i, &[("YO_TEST_BIN", &old)]).await;
        }
        cluster.three_voters().await;
    }
    for (i, who) in people.iter().enumerate() {
        let after = gets(&who.phones[0], &cluster.urls[i], before[i].len()).await;
        assert_eq!(after, before[i], "the same envelopes, ids and times, once each");
        if i != 1 {
            who.phones[0].ack(&cluster.urls[i], after.iter().map(|e| e.id).collect()).await;
            assert_eq!(inbox(&who.phones[0], &cluster.urls[i], NEW, 0).await.len(), 0);
        }
    }
    // This build again: what an old one did not hand out yet comes, and they are taken anew.
    cluster.group_send = Some("ios = 202612240000");
    for i in 0..3 {
        cluster.restart(i).await;
    }
    all_on(&cluster).await;
    assert_eq!(gets(&ben.phones[0], &cluster.urls[1], 5).await, before[1]);
    let body = sender.seal(&all, b"again", SIZE).await;
    assert_eq!(sent(&cluster.urls[0], &token(&users), body).await, []);
    gets(&ben.phones[0], &cluster.urls[1], 6).await;
}

/// Hub `i` again as one of the release before: `OY_OLD_BIN`, else this build that says it is one and has no section.
async fn put_back(cluster: &mut MurmCluster, i: usize) {
    let (section, collect) = (cluster.group_send.take(), cluster.collect_deletes_s.take());
    match std::env::var("OY_OLD_BIN") {
        Ok(old) => cluster.restart_with(i, &[("YO_TEST_BIN", &old)]).await,
        Err(_) => cluster.restart_with(i, &[("YO_TEST_OLD_GROUP_SEND", "1")]).await,
    }
    (cluster.group_send, cluster.collect_deletes_s) = (section, collect);
}

/// Every hub knows that the device's app is not below `app` (`device_build`).
async fn known_build(cluster: &MurmCluster, phone: &Phone, app: &str) {
    let build: i64 = app.rsplit_once('/').unwrap().1.parse().unwrap();
    wait_for("its build at every hub", Duration::from_secs(20), || {
        (0..3).all(|i| {
            let sql = "SELECT build FROM device_build WHERE device_id=?1";
            cluster
                .db(i, "app")
                .query_row(sql, [phone.device], |r| r.get::<_, i64>(0))
                .is_ok_and(|known| known == build)
        })
    })
    .await;
}

/// A hub's stray.db while the hub is stopped, to write to.
fn stopped(cluster: &MurmCluster, i: usize) -> rusqlite::Connection {
    rusqlite::Connection::open(cluster.root.join(format!("hub-{i}/stray.db"))).unwrap()
}

/// An app put back to a build that cannot open one drops and acknowledges it: what waits for it is made no ordinary
/// envelope on the way back, lies at the hubs of the release before untouched, longer than a body without rows would,
/// and comes once each when hub and app are new again. The app went back on the day it was new, so only its last fetch
/// tells.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_an_old_app_cannot_read_outlasts_the_way_back() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "keptann", &[0], NEW).await;
    let ben = member(&cluster, "keptben", &[1], NEW).await;
    let (users, all, mut sender) = ([ann.user(), ben.user()], [to(&ann), to(&ben)], Sender::new());
    for (i, text) in [(2, &b"one"[..]), (0, b"two")] {
        let body = sender.seal(&all, text, SIZE).await;
        assert_eq!(sent(&cluster.urls[i], &token(&users), body).await, []);
    }
    let hers = gets(&ann.phones[0], &cluster.urls[0], 2).await;
    let his = gets(&ben.phones[0], &cluster.urls[1], 2).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    known_build(&cluster, &ben.phones[0], NEW).await;
    assert_eq!(inbox(&ann.phones[0], &cluster.urls[0], OLD, 0).await.len(), 0);
    known_build(&cluster, &ann.phones[0], OLD).await;
    // Nor does she get one more so: it goes to her as a delivery of its own.
    let body = sender.seal(&all, b"three", SIZE).await;
    let back = sent(&cluster.urls[1], &token(&users), body).await;
    assert_eq!(reasons(&back), [(ann.user(), api::BACK_OLD)]);
    let his = [his, gets(&ben.phones[0], &cluster.urls[1], 3).await.split_off(2)].concat();

    let done = cluster.command(1, &["group-send-back"]);
    assert!(done.contains("ok: 3 waiting") && done.contains("2 kept for devices"), "{done}");
    let left = cluster.status(1)["group_send"].clone();
    assert!(left["rows"].as_object().unwrap().values().all(|n| n == 0), "{left}");
    assert_eq!(left["kept"]["hub-0"], 2, "{left}");
    let lying = (rows(&cluster, "group_message"), rows(&cluster, "group_body"));
    for i in [1, 0, 2] {
        put_back(&mut cluster, i).await;
    }
    cluster.three_voters().await;
    let got = gets(&ben.phones[0], &cluster.urls[1], 3).await;
    assert_eq!(got, his);
    ben.phones[0].ack(&cluster.urls[1], got.iter().map(|e| e.id).collect()).await;
    // What she is handed she would acknowledge unread.
    for url in &cluster.urls {
        assert_eq!(inbox(&ann.phones[0], url, OLD, 1).await.len(), 0, "an envelope her app cannot open");
    }
    assert_eq!((rows(&cluster, "group_message"), rows(&cluster, "group_body")), lying, "nobody touched them");
    // This build again, two hours later by their time: the sweep of old bodies goes with each start.
    for i in 0..3 {
        cluster.kill(i);
        for table in ["group_message", "group_body"] {
            stopped(&cluster, i).execute(&format!("UPDATE {table} SET received_at=received_at-7200000"), []).unwrap();
        }
        cluster.restart(i).await;
    }
    all_on(&cluster).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(inbox(&ann.phones[0], &cluster.urls[0], OLD, 0).await.len(), 0);
    let got = gets(&ann.phones[0], &cluster.urls[0], 2).await;
    for (now, before) in got.iter().zip(&hers) {
        assert_eq!((now.id, &now.envelope), (before.id, &before.envelope));
    }
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"one");
    assert_eq!(open(&ann, got[1].envelope.as_slice()).await, b"two");
    ann.phones[0].ack(&cluster.urls[0], got.iter().map(|e| e.id).collect()).await;
    for url in &cluster.urls {
        assert_eq!(inbox(&ann.phones[0], url, NEW, 0).await.len(), 0, "once");
        assert_eq!(inbox(&ben.phones[0], url, NEW, 0).await.len(), 0, "once");
    }
    none_left(&cluster).await;
}

/// What was kept at a hub that goes back but still runs this release: a device whose app is new again gets it at
/// another hub, also with the third one down, which has the only other copy of some; acknowledged there, it is gone at
/// the one that goes back too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_goes_back_is_still_asked_for_what_it_kept() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let ann = member(&cluster, "askedann", &[1], NEW).await;
    let (phone, mut sender) = (&ann.phones[0], Sender::new());
    for n in 0..12u8 {
        let body = sender.seal(&[to(&ann)], &[n], SIZE).await;
        assert_eq!(sent(&cluster.urls[1], &token(&[ann.user()]), body).await, []);
    }
    assert_eq!(inbox(phone, &cluster.urls[1], OLD, 0).await.len(), 0);
    known_build(&cluster, phone, OLD).await;
    let done = cluster.command(0, &["group-send-back"]);
    assert!(done.contains("12 kept"), "{done}");
    assert_eq!(cluster.status(2)["group_send"]["kept"].as_object().unwrap().len(), 3);
    tokio::time::sleep(Duration::from_secs(3)).await;
    for i in 0..3 {
        assert!(!on(&cluster, i).await, "hub-{i} takes more of them while one goes back");
    }
    assert!(rows_at(&cluster, 2, phone) < 12, "some are at hub-0 and not at hub-2");
    cluster.kill(1);
    let ids: Vec<u64> = gets(phone, &cluster.urls[2], 12).await.iter().map(|item| item.id).collect();
    assert_eq!(definite(async || ack_status(phone, &cluster.urls[2], ids.clone()).await.as_u16()).await, 204);
    wait_for("gone at both", Duration::from_secs(20), || [0, 2].iter().all(|i| rows_at(&cluster, *i, phone) == 0))
        .await;
}

/// One hub of the release before beside two of this one, with rows that were kept: a device whose app is new again gets
/// its own at once from those that know them, and never a second time from the old one's copy, not even once the word of
/// its delete is gone there too; the other's waits on. A copy lost while only hubs of before could mend it is no loss.
/// Where deletes are not collected (`collect_deletes_s = 0`), those of these tables are.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kept_rows_beside_a_hub_of_the_release_before() {
    let mut cluster = cluster(|c| c.collect_deletes_s = Some(0)).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "besideann", &[0], NEW).await;
    let ben = member(&cluster, "besideben", &[0], NEW).await;
    let (users, all, mut sender) = ([ann.user(), ben.user()], [to(&ann), to(&ben)], Sender::new());
    let body = sender.seal(&all, b"beside", SIZE).await;
    assert_eq!(sent(&cluster.urls[2], &token(&users), body).await, []);
    for who in [&ann, &ben] {
        gets(&who.phones[0], &cluster.urls[0], 1).await;
        known_build(&cluster, &who.phones[0], NEW).await;
    }
    for who in [&ann, &ben] {
        assert_eq!(inbox(&who.phones[0], &cluster.urls[0], OLD, 0).await.len(), 0);
        known_build(&cluster, &who.phones[0], OLD).await;
    }
    let done = cluster.command(2, &["group-send-back"]);
    assert!(done.contains("ok: 0 waiting") && done.contains("2 kept for devices"), "{done}");
    put_back(&mut cluster, 2).await;
    cluster.three_voters().await;
    assert_eq!(rows(&cluster, "group_message"), [2, 0, 2]);
    // Her app is new again, the hubs are not all yet.
    let got = gets(&ann.phones[0], &cluster.urls[0], 1).await;
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"beside");
    ann.phones[0].ack(&cluster.urls[0], vec![got[0].id]).await;
    for url in &cluster.urls {
        assert_eq!(inbox(&ann.phones[0], url, NEW, 0).await.len(), 0, "once");
    }
    assert_eq!(rows(&cluster, "group_message"), [1, 0, 1], "deleted there as well");
    assert_eq!(rows(&cluster, "group_body")[0], 1, "his row names it");
    cluster.kill(2);
    let lies = |db: &rusqlite::Connection| -> i64 {
        db.query_row("SELECT count(*) FROM group_message", [], |r| r.get(0)).unwrap()
    };
    let db = stopped(&cluster, 2);
    if std::env::var("OY_OLD_BIN").is_ok() {
        assert_eq!(lies(&db), 2, "the release before leaves the deleted row where it lies");
    }
    // As a day later, when Murmur drops the word of a delete: the row goes with it.
    db.execute("DELETE FROM records WHERE deleted IS NOT NULL AND id LIKE 'group_message%'", []).unwrap();
    assert_eq!(lies(&db), 1);
    drop(db);
    // All of before, and one of the two that hold his loses its copies.
    put_back(&mut cluster, 2).await;
    put_back(&mut cluster, 1).await;
    cluster.kill(0);
    let db = stopped(&cluster, 0);
    for table in ["group_message", "group_body"] {
        db.execute(&format!("DELETE FROM {table}"), []).unwrap();
        db.execute(&format!("DELETE FROM records WHERE id LIKE '{table}%'"), []).unwrap();
    }
    drop(db);
    put_back(&mut cluster, 0).await;
    cluster.three_voters().await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    let empty: i64 = cluster
        .db(0, "stray")
        .query_row("SELECT count(*) FROM records WHERE id LIKE 'group_%'", [], |r| r.get(0))
        .unwrap();
    eprintln!("kept: {empty} records mended by the release before");
    for i in 0..3 {
        cluster.restart(i).await;
    }
    all_on(&cluster).await;
    for url in &cluster.urls {
        assert_eq!(inbox(&ann.phones[0], url, NEW, 0).await.len(), 0, "never again");
    }
    let got = gets(&ben.phones[0], &cluster.urls[0], 1).await;
    assert_eq!(open(&ben, got[0].envelope.as_slice()).await, b"beside");
    ben.phones[0].ack(&cluster.urls[0], vec![got[0].id]).await;
    for url in &cluster.urls {
        assert_eq!(inbox(&ben.phones[0], url, NEW, 0).await.len(), 0, "once");
    }
    none_left(&cluster).await;
}

/// What each hub knows of the device's build.
fn builds(cluster: &MurmCluster, hubs: usize, phone: &Phone) -> Vec<Option<i64>> {
    let sql = "SELECT max(build) FROM device_build WHERE device_id=?1";
    (0..hubs).map(|i| cluster.db(i, "app").query_row(sql, [phone.device], |r| r.get(0)).unwrap()).collect()
}

/// A fetch neither waits for the word of its device's older build nor fails by it, though no majority is there to take
/// it: the hub tells it once there is one, without another fetch, and the way back begun at once waits for that: what
/// waits for the device is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fetch_is_answered_whatever_becomes_of_its_group_send_build() {
    let cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "buildann", &[0], NEW).await;
    known_build(&cluster, &ann.phones[0], NEW).await;
    let body = Sender::new().seal(&[to(&ann)], b"waits", SIZE).await;
    assert_eq!(sent(&cluster.urls[1], &token(&[ann.user()]), body).await, []);
    gets(&ann.phones[0], &cluster.urls[0], 1).await;
    for i in [1, 2] {
        cluster.signal(i, "-STOP");
    }
    let mut took = Vec::new();
    for app in [NEW, OLD, OLD] {
        let started = std::time::Instant::now();
        let status = ask(&ann.phones[0], &cluster.urls[0], app, &api::inbox_path(0)).await.status();
        took.push((status.as_u16(), started.elapsed()));
    }
    let before = builds(&cluster, 1, &ann.phones[0]);
    for i in [1, 2] {
        cluster.signal(i, "-CONT");
    }
    eprintln!("a build without a majority: {took:?}");
    assert_eq!(before, [Some(202612240000)], "nobody took it yet");
    assert!(took.iter().all(|(status, _)| *status == took[0].0), "{took:?}");
    assert!(took[1..].iter().all(|(_, time)| *time < took[0].1 + Duration::from_secs(1)), "{took:?}");
    let mut done = String::new();
    wait_until(Duration::from_secs(60), || {
        done = cluster.try_command(1, &["group-send-back"]).1;
        done.contains("ok:")
    })
    .await;
    assert!(done.contains("ok: 0 waiting") && done.contains("1 kept for devices"), "{done}");
    known_build(&cluster, &ann.phones[0], OLD).await;
}

/// The table of builds, filled, beside hubs of the release before and under them alone: they start and serve, carry it
/// on, take a deleted account's row out, bring it to a hub that joins, and their backup goes back into a mesh without it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn group_send_builds_beside_a_release_before() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "tableann", &[0], NEW).await;
    let ben = member(&cluster, "tableben", &[1], NEW).await;
    let cat = member(&cluster, "tablecat", &[2], NEW).await;
    for who in [&ann, &ben, &cat] {
        known_build(&cluster, &who.phones[0], NEW).await;
    }
    // One of before among them: what the others write comes there too, and what goes there goes everywhere.
    put_back(&mut cluster, 2).await;
    cluster.three_voters().await;
    assert_eq!(inbox(&ann.phones[0], &cluster.urls[0], OLD, 0).await.len(), 0);
    known_build(&cluster, &ann.phones[0], OLD).await;
    let gone = |who: &Member| {
        let device = who.phones[0].device;
        let sql = "SELECT count(*) FROM device_build WHERE device_id=?1";
        (0..3).all(|i| cluster.db(i, "app").query_row(sql, [device], |r| r.get::<_, i64>(0)).unwrap() == 0)
    };
    let delete = async |who: &Member| {
        let answer = who.phones[0].signed(&cluster.urls[2], reqwest::Method::DELETE, api::ACCOUNT, vec![]).await;
        assert_eq!(answer.status(), 204);
    };
    delete(&cat).await;
    wait_for("cat's build is gone", Duration::from_secs(10), || gone(&cat)).await;
    // All of before.
    put_back(&mut cluster, 0).await;
    put_back(&mut cluster, 1).await;
    cluster.three_voters().await;
    for (i, who) in [(0, &ann), (1, &ben)] {
        assert_eq!(inbox(&who.phones[0], &cluster.urls[i], OLD, 0).await.len(), 0);
    }
    // One of before knows nothing of it, whatever ben's app names there (this build in its place does).
    let real = std::env::var("OY_OLD_BIN").is_ok();
    let left = [Some(202612010000), Some(if real { 202612240000 } else { 202612010000 })];
    for (who, build) in [&ann, &ben].into_iter().zip(left) {
        wait_for("the build at every hub", Duration::from_secs(10), || {
            builds(&cluster, 3, &who.phones[0]) == [build; 3]
        })
        .await;
    }
    // A backup of theirs, and back into a new mesh with either release.
    let old = std::env::var("OY_OLD_BIN").unwrap_or_else(|_| env!("CARGO_BIN_EXE_oy").into());
    let run = |bin: &str, dir: &std::path::Path, args: &[&str]| {
        let mut command = Command::new(bin);
        command.env_clear().current_dir(dir).env("MURMUR_CONFIG", dir.join("murmur.toml"));
        let output = command.args(args).output().unwrap();
        assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    };
    let config = cluster.root.join("config-1");
    let (snapshot, export) = (cluster.root.join("snapshot"), cluster.root.join("export"));
    let (snapshot, export) = (snapshot.to_str().unwrap(), export.to_str().unwrap());
    run(&old, &config, &["backup", "snapshot", snapshot]);
    let copy = rusqlite::Connection::open(format!("{snapshot}/app.db")).unwrap();
    let count = |db: &rusqlite::Connection, table: &str| {
        db.query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get::<_, i64>(0))
    };
    assert_eq!((count(&copy, "account").unwrap(), count(&copy, "device_build").unwrap()), (2, 2));
    run(&old, &config, &["backup", "synced", snapshot, &format!("{snapshot}-synced")]);
    run(&old, &config, &["backup", "export", snapshot, export]);
    for (n, bin) in [&old[..], env!("CARGO_BIN_EXE_oy")].into_iter().enumerate() {
        let dir = cluster.root.join(format!("restored-{n}"));
        fs::create_dir(&dir).unwrap();
        let mut node: toml::Table = toml::from_str(include_str!("../fixtures/node.toml")).unwrap();
        node["node"]["data_dir"] = "new".into();
        node["node"]["listen"] = format!("127.0.0.1:{}", ports::free_port()).into();
        fs::write(dir.join("murmur.toml"), toml::to_string(&node).unwrap()).unwrap();
        run(bin, &dir, &["migrate", "--from", &format!("{export}/yo-hub.sqlite")]);
        let db = rusqlite::Connection::open(dir.join("new/app.db")).unwrap();
        assert_eq!(count(&db, "account_device").unwrap(), 2);
        assert_eq!(count(&db, "device_build").unwrap_or(0), 0, "not known there: what waits is kept");
    }
    // A hub that joins them has it as well.
    let section = cluster.group_send.take();
    let env = match std::env::var("OY_OLD_BIN") {
        Ok(_) => [("YO_TEST_BIN", &old[..])],
        Err(_) => [("YO_TEST_OLD_GROUP_SEND", "1")],
    };
    join_fourth(&mut cluster, &env).await;
    cluster.group_send = section;
    wait_for("the new hub has them", Duration::from_secs(20), || {
        builds(&cluster, 4, &ann.phones[0]) == [left[0]; 4] && builds(&cluster, 4, &ben.phones[0]) == [left[1]; 4]
    })
    .await;
    // This release again: as it was left, and ben's step back told with his next fetch.
    for i in 0..4 {
        cluster.restart(i).await;
    }
    all_on(&cluster).await;
    assert_eq!(builds(&cluster, 4, &ben.phones[0]), [left[1]; 4]);
    assert_eq!(inbox(&ben.phones[0], &cluster.urls[1], OLD, 0).await.len(), 0);
    known_build(&cluster, &ben.phones[0], OLD).await;
    assert_eq!(inbox(&ben.phones[0], &cluster.urls[1], NEW, 0).await.len(), 0);
    known_build(&cluster, &ben.phones[0], NEW).await;
}

/// A fourth hub joins, started with `env`.
async fn join_fourth(cluster: &mut MurmCluster, env: &[(&str, &str)]) {
    let config = fs::read_to_string(cluster.root.join("config-0/murmur.toml")).unwrap();
    let config: toml::Table = toml::from_str(&config).unwrap();
    cluster.configure(3, "z4", config["cluster"]["operator_keys"][0].as_str().unwrap());
    let join = Launch::Join(cluster.authorize(3, 0, &[]));
    let (hub, url) = cluster.spawn_with(3, join, env).await;
    cluster.hubs.push(hub);
    cluster.urls.push(url);
    cluster.wait_serving(3).await;
}

/// Messages made ordinary envelopes for a new app, then hubs of the release before, then this one without the section:
/// the app, put back meanwhile, is handed none of them at any hub, also one that joined since; its other Yos come as
/// ever, at once where it waits for one, and nothing answers its long poll in vain nor pushes again for what is withheld.
/// New again it gets each once, but not while one hub is configured with a later build.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_the_section_an_old_app_is_handed_nothing_it_cannot_read() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "withheldann", &[0], NEW).await;
    let phone = &ann.phones[0];
    let mut sender = Sender::new();
    for (i, text) in [(2, &b"one"[..]), (0, b"two")] {
        let body = sender.seal(&[to(&ann)], text, SIZE).await;
        assert_eq!(sent(&cluster.urls[i], &token(&[ann.user()]), body).await, []);
    }
    let hers = gets(phone, &cluster.urls[0], 2).await;
    known_build(&cluster, phone, NEW).await;
    let done = cluster.command(1, &["group-send-back"]);
    assert!(done.contains("ok: 2 waiting") && done.contains(" 0 kept "), "{done}");
    for i in 0..3 {
        put_back(&mut cluster, i).await;
    }
    cluster.three_voters().await;
    cluster.group_send = None;
    cluster.push_log = true;
    for i in 0..3 {
        cluster.restart(i).await;
    }
    cluster.three_voters().await;
    join_fourth(&mut cluster, &[]).await;
    let push = oyip::encode(&unifiedpush("withheldann"));
    assert_eq!(phone.signed(&cluster.urls[0], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
    push_known(&cluster, phone.device).await;
    let mut yos = 0;
    for i in [0, 1, 3] {
        let status = definite(async || deliver_status(&cluster.urls[i], &phone.user, &phone.hash, 1).await).await;
        assert_eq!(status, 202);
        yos += 1;
    }
    let sealed = |got: &[api::InboxItem]| got.iter().all(|i| i.envelope.as_slice()[0] == oyip::seal::envelope::SEALED);
    for url in cluster.urls.iter().chain(&cluster.urls) {
        wait_until_async(Duration::from_secs(20), async || {
            let got = inbox(phone, url, OLD, 0).await;
            assert!(sealed(&got), "one her app cannot open, at {url}");
            got.len() == yos
        })
        .await;
    }
    let got = inbox(phone, &cluster.urls[0], OLD, 0).await;
    phone.ack(&cluster.urls[0], got.iter().map(|i| i.id).collect()).await;
    // A long poll lasts as long as it asks to, wherever: those withheld end none. (The first may still find the word of
    // the deletes on its way.) Nor is a push sent for them, over some fifty of the hubs' minutes (`YO_MINUTE_MS`).
    wait_for("a push for her Yos", Duration::from_secs(10), || pushes(&cluster, "withheldann") > 0).await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    let pushed = pushes(&cluster, "withheldann");
    assert!(pushed <= yos, "{pushed}");
    for url in &cluster.urls {
        inbox(phone, url, OLD, 1).await;
        let started = std::time::Instant::now();
        assert_eq!(inbox(phone, url, OLD, 5).await.len(), 0);
        assert!(started.elapsed() > Duration::from_millis(4500), "{:?} at {url}", started.elapsed());
    }
    assert_eq!(pushes(&cluster, "withheldann"), pushed, "again for what is withheld");
    // And a Yo ends it.
    let started = std::time::Instant::now();
    let (got, status) = tokio::join!(inbox(phone, &cluster.urls[0], OLD, 20), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        deliver_status(&cluster.urls[1], &phone.user, &phone.hash, 1).await
    });
    assert_eq!((status, got.len(), sealed(&got)), (202, 1, true));
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    phone.ack(&cluster.urls[0], vec![got[0].id]).await;
    wait_for("the push of that Yo", Duration::from_secs(10), || pushes(&cluster, "withheldann") > pushed).await;
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(pushes(&cluster, "withheldann"), pushed + 1, "one, though two are withheld still");
    // One hub with a later build: by the higher, everywhere.
    cluster.group_send = Some("ios = 202612250000");
    cluster.restart(1).await;
    for url in &cluster.urls {
        wait_until_async(Duration::from_secs(20), async || inbox(phone, url, NEW, 0).await.is_empty()).await;
    }
    cluster.group_send = Some("ios = 202612240000");
    cluster.restart(1).await;
    wait_until_async(Duration::from_secs(20), async || !inbox(phone, &cluster.urls[0], NEW, 0).await.is_empty()).await;
    let got = gets(phone, &cluster.urls[0], 2).await;
    assert_eq!(got, hers, "the same, with their ids and times");
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"one");
    assert_eq!(open(&ann, got[1].envelope.as_slice()).await, b"two");
    phone.ack(&cluster.urls[0], got.iter().map(|e| e.id).collect()).await;
    for url in &cluster.urls {
        assert_eq!(inbox(phone, url, NEW, 0).await.len(), 0, "once");
    }
}

/// What hub `i` says of group sending, and whom it waits for.
fn says(cluster: &MurmCluster, i: usize) -> (String, Vec<(String, String)>) {
    let status = cluster.status(i);
    let said = &status["group_send"];
    let word = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_owned();
    let waits = said["waits_for"].as_array().into_iter().flatten().map(|w| (word(&w["node"]), word(&w["why"])));
    (word(&said["says"]), waits.collect())
}

/// The first switching on with a hub that is down: `oy status` names it and no other, and none is taken; back, one that
/// joined beside it down too and then removed: each time it says so, and takes them. Before, it has not a word of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_names_whom_the_first_switching_on_waits_for() {
    let mut cluster =
        MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
            cluster.apps = true;
        })
        .await;
    cluster.three_voters().await;
    for i in 0..3 {
        assert!(cluster.status(i).get("group_send").is_none(), "never configured");
    }
    let leader = cluster.leader().await;
    let down = (leader + 1) % 3;
    let up: Vec<usize> = (0..3).filter(|i| *i != down).collect();
    let name = format!("hub-{down}");
    cluster.kill(down);
    cluster.group_send = Some("ios = 202612240000");
    for &i in &up {
        cluster.restart(i).await;
    }
    let waits = |cluster: &MurmCluster, name: &str, why: &str| {
        up.iter().all(|i| {
            let (said, waits) = says(cluster, *i);
            waits == [(name.to_owned(), why.to_owned())] && said == format!("group sending waits for {name} ({why})")
        })
    };
    wait_for("both name the one that is down", Duration::from_secs(40), || waits(&cluster, &name, "away")).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(waits(&cluster, &name, "away"));
    for &i in &up {
        assert!(!on(&cluster, i).await);
        assert_eq!(cluster.status(i)["group_send"]["on"], false);
    }
    // Back, as a release before: still waited for, by another name of why. Then as this one.
    put_back(&mut cluster, down).await;
    cluster.group_send = None;
    wait_for("on an older release", Duration::from_secs(40), || waits(&cluster, &name, "older release")).await;
    cluster.restart(down).await;
    let is_on = |cluster: &MurmCluster, i: usize| says(cluster, i) == ("group sending is on".to_owned(), Vec::new());
    wait_for("both say that it is on", Duration::from_secs(40), || up.iter().all(|i| is_on(&cluster, *i))).await;
    assert_eq!(says(&cluster, down).0, "group sending is off: no app here has the section");
    // One that joins and is not of this release is waited for; removed, it is not.
    join_fourth(&mut cluster, &[("YO_TEST_OLD_GROUP_SEND", "1")]).await;
    wait_for("the new one named", Duration::from_secs(40), || waits(&cluster, "hub-3", "older release")).await;
    assert!(!on(&cluster, up[0]).await);
    cluster.kill(3);
    wait_for("the new one away", Duration::from_secs(40), || waits(&cluster, "hub-3", "away")).await;
    let leader = up[0];
    wait_until(Duration::from_secs(40), || {
        cluster.try_command(leader, &["remove", "hub-3", "--accept-loss"]).0 == Some(0)
    })
    .await;
    wait_for("on without it", Duration::from_secs(40), || up.iter().all(|i| is_on(&cluster, *i))).await;
    let ann = member(&cluster, "waitedann", &[up[1]], NEW).await;
    let mut sender = Sender::new();
    let body = sender.seal(&[to(&ann)], b"first", SIZE).await;
    assert_eq!(sent(&cluster.urls[up[0]], &token(&[ann.user()]), body).await, []);
    assert_eq!(open(&ann, gets(&ann.phones[0], &cluster.urls[up[1]], 1).await[0].envelope.as_slice()).await, b"first");
}

/// How long the phones of `the_first_ever_comes_at_once_to_a_phone_that_waits` ask to wait.
const WAIT: u64 = 25;

/// The end of a phone's wait: what it got, when its last request began and when that was answered.
struct Came {
    got: Vec<api::InboxItem>,
    began: tokio::time::Instant,
    at: tokio::time::Instant,
}

/// Waits at `url` until something comes. One that came back may be answered with nothing, once.
async fn waits(phone: &Phone, url: &str) -> Came {
    let mut began = tokio::time::Instant::now();
    let mut got = inbox(phone, url, NEW, WAIT).await;
    if got.is_empty() {
        began = tokio::time::Instant::now();
        got = inbox(phone, url, NEW, WAIT).await;
    }
    Came { got, began, at: tokio::time::Instant::now() }
}

/// Runs `send`, a message to `phone`, and tells when it began, when it was answered and when the message stood whole at
/// one of the hubs `at`, seen in their tables. What a disk that stalls takes lies before that: the hub's writes are done.
async fn stood(
    cluster: &MurmCluster,
    at: &[usize],
    phone: &Phone,
    send: impl AsyncFnOnce(),
) -> [tokio::time::Instant; 3] {
    let hubs: Vec<_> = at.iter().map(|i| cluster.db(*i, "stray")).collect();
    let newest = |hub: &rusqlite::Connection| -> i64 {
        let sql = "SELECT max((SELECT coalesce(max(CAST(id AS INTEGER)),0) FROM message WHERE device=?1),
             (SELECT coalesce(max(CAST(m.id AS INTEGER)),0) FROM group_message m JOIN group_body b ON b.id=m.body
              WHERE m.device=?1))";
        hub.query_row(sql, [&hex(&phone.device)], |r| r.get(0)).unwrap()
    };
    let before: Vec<i64> = hubs.iter().map(newest).collect();
    let started = tokio::time::Instant::now();
    let sending = async {
        send().await;
        tokio::time::Instant::now()
    };
    let standing = async {
        while !hubs.iter().zip(&before).any(|(hub, before)| newest(hub) > *before) {
            assert!(started.elapsed() < Duration::from_secs(40), "it stands at none of the hubs {at:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::Instant::now()
    };
    let (answered, stands) = tokio::join!(sending, standing);
    [started, answered, stands]
}

/// Whether a phone had a message at most `most` after it stood at the hub that hands it out: named in the log if not, and
/// sent once more by the caller, for a busy machine may hold up one. A phone that nobody woke has it as its wait runs
/// out: that is never tried again.
fn at_once(what: &str, [started, answered, stands]: [tokio::time::Instant; 3], came: &Came, most: Duration) -> bool {
    assert_eq!(came.got.len(), 1, "{what}");
    let took = came.at.saturating_duration_since(stands);
    let (answered, stands) = (answered - started, stands - started);
    eprintln!("TOOK {what}: answered after {answered:?}, there after {stands:?}, at the phone {took:?} later");
    let waited = came.at - came.began;
    assert!(took < most || waited < Duration::from_secs(WAIT - 1), "{what}: not woken, its wait of {waited:?} ran out");
    if took >= most {
        eprintln!("SLOW {what}: {took:?}, not {most:?}");
    }
    took < most
}

/// The first switching on, with one hub that hears of it late: nothing before it asks another hub for these messages or
/// writes a word of them. None is taken until every hub looks for them, so the first is there at once, for a phone that
/// waits at the late hub since before, wherever its Yos go.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_ever_comes_at_once_to_a_phone_that_waits() {
    let mut cluster =
        MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
            cluster.apps = true;
        })
        .await;
    let logs: Vec<String> = (0..3).map(|i| cluster.root.join(format!("asked-{i}")).display().to_string()).collect();
    let (late, taking) = (2, 0);
    for (i, log) in logs.iter().enumerate() {
        let minute = if i == late { "9000" } else { "500" };
        cluster.restart_with(i, &[("YO_TEST_ASK_LOG", log.as_str()), ("YO_MINUTE_MS", minute)]).await;
    }
    cluster.three_voters().await;
    let mut anns = Vec::new();
    for n in 0..4 {
        // Two fetch at the late hub, two waited elsewhere before.
        let at = if n < 2 { late } else { 1 };
        anns.push(member(&cluster, &format!("firstann{n}"), &[at], NEW).await);
    }
    let asked = || {
        logs.iter().map(|l| fs::read_to_string(l).unwrap_or_default().matches("group_message").count()).sum::<usize>()
    };
    let words = |table: &str, i: usize| -> i64 {
        cluster.db(i, "app").query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0)).unwrap()
    };
    // The first two only ever at the late hub, where their Yos go. The others at each, hub 1 the last: there theirs go,
    // also while they wait at the late one, which does not write again that they came.
    for app in [OLD, NEW] {
        for at in [late, taking, 1] {
            for ann in &anns[2..] {
                assert_eq!(inbox(&ann.phones[0], &cluster.urls[at], app, 0).await.len(), 0);
                if app == OLD {
                    let there = format!("hub-{at}");
                    wait_for("it fetches there", Duration::from_secs(20), || {
                        (0..3).all(|i| fetches_at(&cluster, i, &ann.phones[0]) == there)
                    })
                    .await;
                }
            }
        }
    }
    // Long polls too, whose hub asks the others every two seconds, and an acknowledged Yo.
    let polls = anns.iter().map(|ann| inbox(&ann.phones[0], &cluster.urls[late], NEW, 6));
    assert!(futures_util::future::join_all(polls).await.iter().all(Vec::is_empty));
    let phone = &anns[0].phones[0];
    let url = &cluster.urls[taking];
    assert_eq!(definite(async || deliver_status(url, &phone.user, &phone.hash, 1).await).await, 202);
    let got = gets(phone, &cluster.urls[late], 1).await;
    phone.ack(&cluster.urls[late], vec![got[0].id]).await;
    // Where a phone's Yos go to the hub it waits at, a message there wakes it. Where they go to another, the hub's
    // question to the others finds it, every two seconds or so.
    let found = |n: usize| match n {
        0 | 1 => (vec![late], Duration::from_millis(500)),
        _ => (vec![taking, 1], Duration::from_secs(4)),
    };
    let ordinary = async |n: usize| {
        let phone = &anns[n].phones[0];
        for again in 0..3 {
            let (came, sent) = tokio::join!(waits(phone, &cluster.urls[late]), async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                let send = async || {
                    assert_eq!(definite(async || deliver_status(url, &phone.user, &phone.hash, 1).await).await, 202)
                };
                stood(&cluster, &found(n).0, phone, send).await
            });
            let quick = at_once(&format!("an ordinary Yo to phone {n}, try {again}"), sent, &came, found(n).1);
            phone.ack(&cluster.urls[late], vec![came.got[0].id]).await;
            if quick {
                return;
            }
        }
        panic!("phone {n}: three ordinary Yos were slow");
    };
    for n in 0..anns.len() {
        ordinary(n).await;
    }
    assert_eq!(asked(), 0, "nobody is asked for what was never there");
    assert!(anns[2..].iter().all(|ann| fetches_at(&cluster, late, &ann.phones[0]) == "hub-1"), "still");
    for i in 0..3 {
        assert_eq!((words("group_look", i), words("group_first_build", i)), (0, 0), "nothing written");
    }
    let first = async |n: usize| {
        let body = Sender::new().seal(&[to(&anns[n])], b"first", SIZE).await;
        let send = async || assert_eq!(sent(&cluster.urls[taking], &token(&[anns[n].user()]), body).await, []);
        stood(&cluster, &found(n).0, &anns[n].phones[0], send).await
    };
    // Their waits begin, then the section comes to the taking hub alone, right after a minute of the late one.
    let polls = futures_util::future::join_all(anns.iter().map(|ann| waits(&ann.phones[0], &cluster.urls[late])));
    let sends = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        let file = cluster.root.join(format!("config-{taking}/hub.toml"));
        let config = fs::read_to_string(&file).unwrap();
        fs::write(&file, format!("{config}[apps.yo.group_send]\nios = 202612240000\n")).unwrap();
        cluster.signal(taking, "-HUP");
        wait_until_async(Duration::from_secs(20), async || {
            let on = on(&cluster, taking).await;
            assert!(!on || words("group_look", taking) == 3, "taken before every hub looks");
            on
        })
        .await;
        let mut at = Vec::new();
        for n in 0..anns.len() {
            at.push(first(n).await);
        }
        at
    };
    let (came, sent) = tokio::join!(polls, sends);
    for (n, (mut came, mut sent)) in came.into_iter().zip(sent).enumerate() {
        let phone = &anns[n].phones[0];
        for again in 0.. {
            assert!(again < 3, "phone {n}: three of these messages were slow");
            let what =
                format!("{} to phone {n}, try {again}", if again == 0 { "the first of these" } else { "one more" });
            let quick = at_once(&what, sent, &came, found(n).1);
            assert_eq!(open(&anns[n], came.got[0].envelope.as_slice()).await, b"first");
            if quick {
                break;
            }
            phone.ack(&cluster.urls[late], vec![came.got[0].id]).await;
            (came, sent) = tokio::join!(waits(phone, &cluster.urls[late]), async {
                tokio::time::sleep(Duration::from_millis(700)).await;
                first(n).await
            });
        }
    }
    inbox(phone, &cluster.urls[1], NEW, 0).await;
    wait_for("from now on the others are asked", Duration::from_secs(10), || asked() > 0).await;
}

/// At the first switching on the mesh knows builds by `device_seen` alone. A device it never heard a build of gets its
/// messages one by one, until its next fetch names one. One put back that day before the switching on is sent one: that
/// waits, handed to no old app, and its next fetch ends it: from then on it gets them one by one, and new again the one
/// that waited, once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_not_known_at_the_first_switching_on_loses_nothing() {
    let mut cluster =
        MurmCluster::start_prepared(true, false, true, None, false, false, false, None, None, |cluster| {
            cluster.apps = true;
        })
        .await;
    cluster.three_voters().await;
    let mut ann = member(&cluster, "unknownann", &[0], NEW).await;
    let ben = member(&cluster, "unknownben", &[1], NEW).await;
    // Ann's app names no build: a device of its own, registered so.
    let auth = KeyPair::generate(&mut rand::rng());
    let (device, device_key): ([u8; 16], _) = (rand::random(), public(&KeyPair::generate(&mut rand::rng())));
    ann.account = KeyPair::generate(&mut rand::rng());
    let body = build_register_body(&ann.account, &auth, device, device_key, "namelessann", prekeys());
    let answer = reqwest::Client::new().post(format!("{}{}", cluster.urls[0], api::REGISTER)).body(body).inside().await;
    let user = oyip::decode::<api::Registered>(&answer.unwrap().bytes().await.unwrap()).unwrap().user_id;
    let hash = devices::hash(&public(&ann.account), &[device_key]);
    ann.phones = vec![Phone { user, device, hash, auth, last_time: AtomicU64::new(0) }];
    homes(&cluster, device).await;
    let (hers, his) = (&ann.phones[0], &ben.phones[0]);
    assert!(hers.inbox(&cluster.urls[0], 0).await.items.is_empty());
    assert_eq!(inbox(his, &cluster.urls[1], OLD, 0).await.len(), 0);
    tokio::time::sleep(Duration::from_secs(2)).await;
    cluster.group_send = Some("ios = 202612240000");
    for i in 0..3 {
        cluster.restart(i).await;
    }
    all_on(&cluster).await;
    let builds = |i: usize| -> i64 {
        cluster.db(i, "app").query_row("SELECT count(*) FROM device_build", [], |r| r.get(0)).unwrap()
    };
    assert_eq!([builds(0), builds(1), builds(2)], [0; 3], "no build is known by a fetch");
    let (users, all, mut sender) = ([ann.user(), ben.user()], [to(&ann), to(&ben)], Sender::new());
    let body = sender.seal(&all, b"one", SIZE).await;
    let back = sent(&cluster.urls[2], &token(&users), body).await;
    assert_eq!(reasons(&back), [(ann.user(), api::BACK_OLD)], "one by one to her");
    let one_by_one = async |phone: &Phone| {
        let status = definite(async || deliver_status(&cluster.urls[2], &phone.user, &phone.hash, 1).await).await;
        assert_eq!(status, 202);
    };
    one_by_one(hers).await;
    // His old app is not handed it, wherever it asks; and that it asked is known.
    for url in &cluster.urls {
        assert_eq!(inbox(his, url, OLD, 1).await.len(), 0, "his app cannot read it");
    }
    known_build(&cluster, his, OLD).await;
    // Hers names a build now, and reads the one that came one by one.
    let got = gets(hers, &cluster.urls[0], 1).await;
    hers.ack(&cluster.urls[0], vec![got[0].id]).await;
    known_build(&cluster, hers, NEW).await;
    wait_for("her app at every hub", Duration::from_secs(20), || {
        (0..3).all(|i| {
            let sql = "SELECT app FROM device_seen WHERE id=?1";
            let seen = cluster.db(i, "app").query_row(sql, [hers.device], |r| r.get::<_, Option<String>>(0));
            seen.is_ok_and(|app| app.as_deref() == Some(NEW))
        })
    })
    .await;
    let body = sender.seal(&all, b"two", SIZE).await;
    let back = sent(&cluster.urls[2], &token(&users), body).await;
    assert_eq!(reasons(&back), [(ben.user(), api::BACK_OLD)], "now she gets it, and he one by one");
    one_by_one(his).await;
    let got = gets(hers, &cluster.urls[0], 1).await;
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"two");
    wait_until_async(Duration::from_secs(20), async || inbox(his, &cluster.urls[1], OLD, 0).await.len() == 1).await;
    let got = inbox(his, &cluster.urls[1], OLD, 0).await;
    assert_eq!(got[0].envelope.as_slice()[0], oyip::seal::envelope::SEALED);
    his.ack(&cluster.urls[1], vec![got[0].id]).await;
    // New again: what waited, once.
    let got = gets(his, &cluster.urls[1], 1).await;
    assert_eq!(open(&ben, got[0].envelope.as_slice()).await, b"one");
    his.ack(&cluster.urls[1], vec![got[0].id]).await;
    for url in &cluster.urls {
        assert_eq!(inbox(his, url, NEW, 0).await.len(), 0, "once");
    }
}

/// The living rows of `phone` at hub `i`.
fn rows_at(cluster: &MurmCluster, i: usize, phone: &Phone) -> i64 {
    let sql = "SELECT count(*) FROM group_message m WHERE device=?1 AND NOT EXISTS
               (SELECT 1 FROM records r WHERE r.id='group_message'||char(0)||m.id AND r.deleted IS NOT NULL)";
    cluster.db(i, "stray").query_row(sql, [&hex(&phone.device)], |r| r.get(0)).unwrap()
}

/// Four messages, taken at `taken`, lie there and at hub 1, where the phone fetched; hub 1 goes, and the phone takes and
/// acknowledges them at hub 2. No delete is owed to hub 1, which is still down. The ids.
async fn had_while_hub_1_was_down(
    cluster: &mut MurmCluster,
    ann: &Member,
    sender: &mut Sender,
    taken: usize,
) -> Vec<u64> {
    let phone = &ann.phones[0];
    for n in 0..4u8 {
        let body = sender.seal(&[to(ann)], &[n], SIZE).await;
        assert_eq!(sent(&cluster.urls[taken], &token(&[ann.user()]), body).await, []);
    }
    wait_for("at both", Duration::from_secs(10), || {
        rows_at(cluster, taken, phone) == 4 && rows_at(cluster, 1, phone) == 4
    })
    .await;
    cluster.kill(1);
    let (mut had, until) = (std::collections::BTreeSet::new(), std::time::Instant::now() + Duration::from_secs(40));
    while had.len() < 4 {
        assert!(std::time::Instant::now() < until, "all of them at hub 2, acknowledged: {had:?}");
        let ids: Vec<u64> = inbox(phone, &cluster.urls[2], NEW, 1).await.iter().map(|i| i.id).collect();
        if !ids.is_empty() && ack_status(phone, &cluster.urls[2], ids.clone()).await == 204 {
            had.extend(ids);
        }
    }
    assert_eq!(rows_at(cluster, taken, phone), 0);
    owe_no_delete(cluster).await;
    assert_eq!(rows_at(cluster, 1, phone), 4, "it comes back with them");
    had.into_iter().collect()
}

/// `a_node_that_was_down_brings_back_nothing_acknowledged`, for these: neither a phone that waits meanwhile is woken by
/// what the hub that is back still holds, nor is a fetch handed it, and it is deleted there. A new one comes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_that_was_down_brings_back_no_message_for_many() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "downann", &[1], NEW).await;
    let (phone, mut sender) = (&ann.phones[0], Sender::new());
    // Taken at hub 2, which so keeps the deletes itself.
    let had = had_while_hub_1_was_down(&mut cluster, &ann, &mut sender, 2).await;
    let url = cluster.urls[2].clone();
    let polls = async {
        let until = std::time::Instant::now() + Duration::from_secs(22);
        let mut polls = 0;
        while std::time::Instant::now() < until {
            let got = inbox(phone, &url, NEW, 25).await;
            assert!(got.iter().all(|i| !had.contains(&i.id)), "acknowledged, handed out again");
            polls += 1;
            if !got.is_empty() {
                return (got, polls);
            }
        }
        (Vec::new(), polls)
    };
    let back = async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        cluster.restart(1).await;
        // Past the rest a node is given that did not answer.
        tokio::time::sleep(Duration::from_secs(18)).await;
        all_on(&cluster).await;
        let body = sender.seal(&[to(&ann)], b"new", SIZE).await;
        assert_eq!(sent(&cluster.urls[1], &token(&[ann.user()]), body).await, []);
    };
    let ((got, polls), ()) = tokio::join!(polls, back);
    assert!(polls <= 3, "woken for nothing: {polls} polls");
    let got = if got.is_empty() { gets(phone, &url, 1).await } else { got };
    assert_eq!(got.len(), 1);
    assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"new");
    wait_until_async(Duration::from_secs(20), async || {
        assert!(inbox(phone, &url, NEW, 0).await.iter().all(|i| i.id == got[0].id));
        rows_at(&cluster, 1, phone) == 1
    })
    .await;
}

/// `acknowledged_again_deletes_the_copy_of_a_node_that_was_down`, for these.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn acknowledged_again_a_message_for_many_goes_where_it_still_lies() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let (ann, ben) = (member(&cluster, "againann", &[1], NEW).await, member(&cluster, "againben", &[1], NEW).await);
    let mut sender = Sender::new();
    let had = had_while_hub_1_was_down(&mut cluster, &ann, &mut sender, 0).await;
    cluster.restart(1).await;
    let (hers, his) = (&ann.phones[0], &ben.phones[0]);
    assert_eq!(rows_at(&cluster, 1, hers), 4);
    all_on(&cluster).await;
    let body = sender.seal(&[to(&ben)], b"his", SIZE).await;
    assert_eq!(sent(&cluster.urls[1], &token(&[ben.user()]), body).await, []);
    let theirs = gets(his, &cluster.urls[1], 1).await[0].id;
    let ids = had.iter().copied().chain([theirs]).collect();
    assert_eq!(ack_status(hers, &cluster.urls[2], ids).await, 204);
    assert_eq!(rows_at(&cluster, 1, hers), 0, "deleted at hub 1 with this acknowledgement");
    assert_eq!(gets(his, &cluster.urls[1], 1).await[0].id, theirs, "another's stays");
}

/// A new first hub `i` of a mesh of its own, made of a backup: `oy migrate` of `export`, then started.
async fn restored(cluster: &mut MurmCluster, i: usize, export: &str) {
    let config = fs::read_to_string(cluster.root.join("config-0/murmur.toml")).unwrap();
    let config: toml::Table = toml::from_str(&config).unwrap();
    cluster.configure(i, REGIONS[0], config["cluster"]["operator_keys"][0].as_str().unwrap());
    oy(cluster, i, &["migrate", "--from", &format!("{export}/yo-hub.sqlite")]);
    let (hub, url) = cluster.spawn(i, Launch::Again).await;
    cluster.hubs.push(hub);
    cluster.urls.push(url);
    cluster.wait_serving(i).await;
}

/// `oy` with hub `i`'s murmur.toml, as the backup script calls it: what it printed.
pub(super) fn oy(cluster: &MurmCluster, i: usize, args: &[&str]) -> String {
    let dir = cluster.root.join(format!("config-{i}"));
    let mut command = Command::new(env!("CARGO_BIN_EXE_oy"));
    command.env_clear().current_dir(&dir).env("MURMUR_CONFIG", dir.join("murmur.toml"));
    let output = command.args(args).output().unwrap();
    assert!(output.status.success(), "{args:?}: {}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stdout).unwrap()
}

/// A backup of one hub with messages to several accounts waiting, restored with the section and without: each comes once,
/// beside the ordinary ones and as they do, also those acknowledged since the backup; to an app that cannot read them
/// none, from the first fetch on, and to one that can its own. A row whose body the backup does not have, and a body
/// without a row, are left out and hold up nothing. With the section group sending comes on by itself; without it the
/// hub says that it is off, not that it never was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_backup_hands_out_once_what_waited() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    let ann = member(&cluster, "restoreann", &[0], NEW).await;
    let ben = member(&cluster, "restoreben", &[0], NEW).await;
    let (hers, his) = (&ann.phones[0], &ben.phones[0]);
    let (users, all, mut sender) = ([ann.user(), ben.user()], [to(&ann), to(&ben)], Sender::new());
    // For both: one that waits, one she acknowledges after the backup, one whose body goes, one whose rows go; an ordinary Yo
    // after each of the first two.
    let url = cluster.urls[0].clone();
    for (n, text) in [&b"waits"[..], b"acknowledged", b"no body", b"no row"].into_iter().enumerate() {
        let body = sender.seal(&all, text, SIZE).await;
        assert_eq!(sent(&url, &token(&users), body).await, []);
        if n > 1 {
            continue;
        }
        for phone in [hers, his] {
            assert_eq!(definite(async || deliver_status(&url, &phone.user, &phone.hash, 1).await).await, 202);
        }
    }
    let before = [gets(hers, &url, 6).await, gets(his, &url, 6).await];
    let mut kinds = Vec::new();
    for (whose, got) in [(&ann, &before[0]), (&ben, &before[1])] {
        let mut texts = Vec::new();
        for one in got {
            let envelope = one.envelope.as_slice();
            texts.push(match envelope[0] {
                oyip::seal::envelope::KEPT_ONCE => String::from_utf8(open(whose, envelope).await).unwrap(),
                _ => "ordinary".into(),
            });
        }
        kinds.push(texts);
    }
    assert_eq!(kinds[0], ["waits", "ordinary", "acknowledged", "ordinary", "no body", "no row"].map(String::from));
    assert_eq!(kinds[0], kinds[1]);
    // His app is put back to one that cannot read them: withheld from now on.
    assert_eq!(inbox(his, &url, OLD, 0).await.len(), 2);
    known_build(&cluster, his, OLD).await;

    let at = |name: &str| cluster.root.join(name).to_str().unwrap().to_owned();
    let (snapshot, export) = (at("snapshot"), at("export"));
    oy(&cluster, 0, &["backup", "snapshot", &snapshot]);
    // Between backup and restore she has one of each kind.
    hers.ack(&url, vec![before[0][2].id, before[0][3].id]).await;
    assert_eq!(gets(hers, &url, 4).await.len(), 4);
    for i in 0..3 {
        cluster.kill(i);
    }
    let stray = rusqlite::Connection::open(format!("{snapshot}/stray.db")).unwrap();
    let count = |sql: &str| stray.query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap();
    let held = ["message", "group_message", "group_body"].map(|t| count(&format!("SELECT count(*) FROM {t}")));
    assert_eq!(held, [4, 8, 4], "what the backup holds: ordinary ones, rows, bodies");
    let id = |n: usize| before[0][n].id.to_string();
    let body = |n: usize| -> String {
        stray.query_row("SELECT body FROM group_message WHERE id=?1", [id(n)], |r| r.get(0)).unwrap()
    };
    let (no_body, no_row) = (body(4), body(5));
    let gone = |table: &str, column: &str, value: &str| {
        let ids = format!("SELECT '{table}'||char(0)||id FROM {table} WHERE {column}=?1");
        stray.execute(&format!("DELETE FROM records WHERE id IN ({ids})"), [value]).unwrap();
        stray.execute(&format!("DELETE FROM {table} WHERE {column}=?1"), [value]).unwrap()
    };
    assert_eq!((gone("group_body", "id", &no_body), gone("group_message", "body", &no_row)), (1, 2));
    // A hub that left the old mesh long ago took them from an earlier build on: the highest is what counts.
    let app = rusqlite::Connection::open(format!("{snapshot}/app.db")).unwrap();
    let left = "INSERT INTO group_first_build(app,platform,node,build) VALUES('yo','ios','hub-9',2)";
    assert_eq!(app.execute(left, []).unwrap(), 1);
    drop(app);
    let said: serde_json::Value =
        serde_json::from_str(&oy(&cluster, 0, &["backup", "export", &snapshot, &export])).unwrap();
    assert_eq!((&said["messages"], &said["skipped"]), (&8.into(), &2.into()), "{said}");

    for (i, section) in [(3, Some("ios = 202612240000")), (4, None)] {
        cluster.group_send = section;
        restored(&mut cluster, i, &export).await;
        let url = cluster.urls[i].clone();
        let what = format!("section {section:?}");
        let [ordinary, others] = [[1, 3], [0, 2]].map(|at| at.map(|n| before[1][n].clone()));
        // His first fetch at the new hub, whose minutes have hardly begun, and later ones: the ordinary ones alone.
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_secs(3) {
            let got = inbox(his, &url, OLD, 0).await;
            assert_eq!(got, ordinary, "{what}: his app cannot read the others");
        }
        his.ack(&url, ordinary.iter().map(|i| i.id).collect()).await;
        // Hers gets all that waited as the backup was made, each once, in order and as they were.
        let got = inbox(hers, &url, NEW, 0).await;
        assert_eq!(got, before[0][..4], "{what}: she reads them");
        hers.ack(&url, got.iter().map(|i| i.id).collect()).await;
        // Nothing is left that would hold up a fetch or end it: the wait lasts.
        for (phone, app) in [(hers, NEW), (his, OLD)] {
            let started = std::time::Instant::now();
            assert_eq!(inbox(phone, &url, app, 3).await, [], "{what}");
            assert!(started.elapsed() > Duration::from_millis(2500), "{what}: {:?}", started.elapsed());
        }
        // New again, he gets his.
        let got = inbox(his, &url, NEW, 0).await;
        assert_eq!(got, others, "{what}: and he, once his app does");
        his.ack(&url, got.iter().map(|i| i.id).collect()).await;
        assert_eq!(inbox(his, &url, NEW, 0).await, []);
        let word =
            if section.is_some() { "group sending is on" } else { "group sending is off: no app here has the section" };
        wait_for(word, Duration::from_secs(20), || says(&cluster, i) == (word.to_owned(), Vec::new())).await;
        assert_eq!(on(&cluster, i).await, section.is_some(), "{what}");
        if section.is_some() {
            wait_until_async(Duration::from_secs(20), async || {
                let body = sender.seal(&[to(&ann)], b"after", SIZE).await;
                sent(&url, &token(&[ann.user()]), body).await.is_empty()
            })
            .await;
            let got = gets(hers, &url, 1).await;
            assert_eq!(open(&ann, got[0].envelope.as_slice()).await, b"after");
            hers.ack(&url, vec![got[0].id]).await;
        }
        cluster.kill(i);
    }
}

/// No leader answers as a hub looks for a push token it lacks, so it looks up to four times, while a message to several
/// accounts is withheld from the device: no push for that one, however often it looks. For an ordinary one that waits too
/// exactly one, also when it comes between two looks; none once the device has the ordinary one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_push_token_brings_no_push_for_what_is_withheld() {
    let mut cluster = cluster(|c| c.push_log = true).await;
    all_on(&cluster).await;
    let log = cluster.root.join("asked-2").to_str().unwrap().to_owned();
    let looks = || fs::read_to_string(&log).unwrap_or_default().lines().filter(|l| *l == "push_token 1").count();
    // How many looks fail, when the ordinary ones come (seconds), whether the device fetches meanwhile; the pushes and
    // the looks it takes. The first: its app is put back between the second look and the third, which
    // ends it. The fourth: comes as the first look has ended that of the withheld one.
    for (n, fails, yos, fetched, want, looked) in [
        (0, 3, &[][..], false, 0, 3),
        (1, 3, &[0.0], false, 1, 4),
        (2, 2, &[0.0, 3.0], false, 1, 3),
        (3, 2, &[0.7], false, 1, 4),
        (4, 2, &[0.0], true, 0, 3),
    ] {
        let _ = fs::remove_file(&log);
        let fails = fails.to_string();
        let env = [("YO_TEST_STALE_PUSH", ""), ("YO_TEST_LATE_LOOKS", &fails[..]), ("YO_TEST_ASK_LOG", &log[..])];
        cluster.restart_with(2, &env).await;
        cluster.three_voters().await;
        all_on(&cluster).await;
        let name = format!("withheldlook{n}");
        let ann = member(&cluster, &name, &[0], NEW).await;
        let (phone, url) = (&ann.phones[0], cluster.urls[2].clone());
        let push = oyip::encode(&unifiedpush(&name));
        assert_eq!(phone.signed(&cluster.urls[0], reqwest::Method::PUT, api::PUSH, push).await.status(), 204);
        push_known(&cluster, phone.device).await;
        known_build(&cluster, phone, NEW).await;
        // Taken at the hub without the token; the app is put back before the first look or right after it.
        let mut sender = Sender::new();
        let body = sender.seal(&[to(&ann)], b"withheld", SIZE).await;
        let started = tokio::time::Instant::now();
        assert_eq!(sent(&url, &token(&[ann.user()]), body).await, []);
        if n == 0 {
            tokio::time::sleep_until(started + Duration::from_secs(3)).await;
            assert_eq!(looks(), 2);
        }
        assert_eq!(inbox(phone, &cluster.urls[0], OLD, 0).await, []);
        known_build(&cluster, phone, OLD).await;
        eprintln!("LOOK {n}: put back known after {:?}, {} looks", started.elapsed(), looks());
        if !yos.is_empty() && yos != [0.7] {
            // Withheld since long: the hub starts anew, and the looks count from here.
            cluster.restart_with(2, &env).await;
            cluster.three_voters().await;
            let _ = fs::remove_file(&log);
        }
        let url = cluster.urls[2].clone();
        let from = if yos.is_empty() || yos == [0.7] { started } else { tokio::time::Instant::now() };
        for at in yos {
            tokio::time::sleep_until(from + Duration::from_secs_f64(*at)).await;
            let status = definite(async || deliver_status(&url, &phone.user, &phone.hash, 1).await).await;
            assert_eq!(status, 202);
        }
        if fetched {
            tokio::time::sleep(Duration::from_secs(2)).await;
            let got = inbox(phone, &url, OLD, 0).await;
            assert_eq!(got.len(), 1);
            phone.ack(&url, vec![got[0].id]).await;
        }
        // Past every look, and the pause after them.
        tokio::time::sleep_until(from + Duration::from_secs(if fails == "2" { 11 } else { 32 })).await;
        eprintln!("LOOK {n}: {} pushes, {} looks", pushes(&cluster, &name), looks());
        assert_eq!(pushes(&cluster, &name), want, "{name}");
        assert_eq!(looks(), looked, "{name}: looks");
        let got = inbox(phone, &url, OLD, 0).await;
        assert_eq!(got.len(), if fetched { 0 } else { yos.len() }, "{name}: withheld still");
        assert_eq!(gets(phone, &url, got.len() + 1).await.len(), got.len() + 1, "{name}: and there");
    }
}

/// What `oy status --json` answered at one hub while another was removed: only what is checked, however often it was asked.
#[derive(Debug, Default)]
struct Told {
    asked: usize,
    longest: Duration,
    /// How many were no answer, the first and the last of them: when, and why.
    failed: usize,
    failures: [Option<(Duration, String)>; 2],
    /// How many had the removed one retired and still listed.
    retired: usize,
    /// How many were wrong, and the first of them.
    wrong: usize,
    first_wrong: Option<String>,
}

/// How long a hub may take to be removed: far more than it takes (half a second), and than Murmur gives one that hands
/// over nothing more (a minute).
const REMOVED_WITHIN: Duration = Duration::from_secs(120);

/// `oy status --json` over and over at each hub, with a pause, from before `name` is removed by `via` until `after` it is
/// out: what each told, by `check` of an answer or of why there was none, whether the remove had begun; whether it had
/// the removed one retired and still listed, or what is wrong. And how long the remove took. An error, if it is not
/// done `within`: what it said, asked again as an operator would.
fn asked_while_removed(
    cluster: &MurmCluster,
    via: usize,
    name: &str,
    [after, within]: [Duration; 2],
    check: impl Fn(usize, &Result<serde_json::Value, String>, bool) -> Result<bool, String> + Sync,
) -> Result<(Vec<Told>, Duration), String> {
    /// Ends the questions however the remove ends, a panic too: the scope waits for them.
    struct Done<'a>(&'a std::sync::atomic::AtomicBool);
    impl Drop for Done<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let (done, begun) = (std::sync::atomic::AtomicBool::new(false), std::sync::atomic::AtomicBool::new(false));
    let started = std::time::Instant::now();
    std::thread::scope(|scope| {
        let ending = Done(&done);
        let (done, begun, check) = (&done, &begun, &check);
        let ask = move |i: usize| {
            let mut told = Told::default();
            while !done.load(Ordering::SeqCst) {
                let at = started.elapsed();
                let said = match cluster.command_within(i, &["status", "--json"], Duration::from_secs(40)) {
                    Ok((Some(0), out, _)) => Ok(serde_json::from_str(&out).unwrap()),
                    Ok((code, _, error)) => Err(format!("{code:?} {}", error.trim())),
                    Err(no_end) => Err(no_end),
                };
                let took = started.elapsed() - at;
                (told.asked, told.longest) = (told.asked + 1, told.longest.max(took));
                match check(i, &said, begun.load(Ordering::SeqCst)) {
                    Ok(retired) => told.retired += usize::from(retired),
                    Err(wrong) => {
                        told.wrong += 1;
                        told.first_wrong.get_or_insert(format!("at {at:?}: {wrong}"));
                    }
                }
                if let Err(why) = said {
                    told.failed += 1;
                    told.failures[usize::from(told.failed > 1)] = Some((at, why));
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            told
        };
        let asking: Vec<_> = (0..3).map(|i| scope.spawn(move || ask(i))).collect();
        std::thread::sleep(Duration::from_secs(2));
        begun.store(true, Ordering::SeqCst);
        let began = std::time::Instant::now();
        let mut words = Vec::new();
        loop {
            let left = within.saturating_sub(began.elapsed());
            // The word is asked for only where it is down.
            match cluster.command_within(via, &["remove", name, "--accept-loss"], left) {
                Ok((Some(0), ..)) => break,
                Ok((code, _, error)) => words.push(format!("after {:?}: {code:?} {}", began.elapsed(), error.trim())),
                Err(no_end) => words.push(no_end),
            }
            if began.elapsed() + Duration::from_secs(1) >= within {
                let last = words.split_off(words.len().saturating_sub(3));
                return Err(format!(
                    "{name} is not removed within {within:?}; `oy remove {name}` said last: {last:#?}"
                ));
            }
            std::thread::sleep(Duration::from_secs(1));
        }
        let took = began.elapsed();
        std::thread::sleep(after);
        drop(ending);
        Ok((asking.into_iter().map(|asking| asking.join().unwrap()).collect(), took))
    })
}

/// `oy status --json` while a hub is removed, asked over and over at it, at the leader and at the third: each answers, and
/// soon; none says that group sending waits for the one that is removed once the mesh has retired it. Also where the mesh
/// waits for just that one, up or down: then group sending comes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn status_answers_while_a_hub_is_removed() {
    // One waited for and up is not removed before it has this release again (`REFUSED`'s test).
    for case in ["on", "waited for and down"] {
        let mut cluster = cluster(|_| {}).await;
        all_on(&cluster).await;
        cluster.three_voters().await;
        let leader = cluster.leader().await;
        let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
        let name = format!("hub-{gone}");
        let ann = member(&cluster, "removedann", &[gone], NEW).await;
        let mut sender = Sender::new();
        // What it has to hand over: rows, bodies and ordinary ones.
        for n in 0..40u8 {
            let body = sender.seal(&[to(&ann)], &[b'a', n], SIZE).await;
            assert_eq!(sent(&cluster.urls[gone], &token(&[ann.user()]), body).await, []);
            let phone = &ann.phones[0];
            let status =
                definite(async || deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1).await).await;
            assert_eq!(status, 202);
        }
        if case != "on" {
            put_back(&mut cluster, gone).await;
            cluster.kill(gone);
            let why = "away";
            wait_for("both wait for it", Duration::from_secs(40), || {
                [leader, third].iter().all(|i| says(&cluster, *i).1 == [(name.clone(), why.to_owned())])
            })
            .await;
        }
        let check = |i: usize, said: &Result<serde_json::Value, String>, begun: bool| match said {
            Ok(said) => {
                let listed = said["members"].as_array().unwrap().iter().find(|m| m["id"] == name);
                let waits = &said["group_send"]["waits_for"];
                let named = waits.as_array().is_none_or(|waits| waits.iter().any(|w| w["node"] == name));
                match listed.is_none_or(|m| m["retired"] == true) {
                    true if named => Err(format!("it is out, and waited for: {waits}")),
                    out => Ok(out && listed.is_some()),
                }
            }
            // Only the removed one has nobody to answer: down before, or gone once it is out.
            Err(_) if i == gone && (case == "waited for and down" || begun) => Ok(false),
            Err(why) => Err(why.clone()),
        };
        let times = [Duration::from_secs(6), REMOVED_WITHIN];
        let asked = tokio::task::block_in_place(|| asked_while_removed(&cluster, leader, &name, times, check));
        let (told, took) = asked.unwrap_or_else(|not| panic!("{case}: {not}"));
        for (i, told) in told.iter().enumerate() {
            eprintln!(
                "STATUS {case}: hub-{i}{}: {} asked, the longest {:?}, removed in {took:?}, {} failed {:?}",
                if i == gone { " (removed)" } else { "" },
                told.asked,
                told.longest,
                told.failed,
                told.failures
            );
            assert!(told.longest < Duration::from_secs(30), "{case}: hub-{i} took {:?}", told.longest);
            assert_eq!(told.wrong, 0, "{case}: hub-{i} {}", told.first_wrong.as_deref().unwrap_or_default());
        }
        let retired: usize = told.iter().map(|told| told.retired).sum();
        eprintln!("STATUS {case}: {retired} answers with it retired and still listed");
        wait_for("on without it", Duration::from_secs(40), || {
            [leader, third].iter().all(|i| says(&cluster, *i) == ("group sending is on".to_owned(), Vec::new()))
        })
        .await;
        assert!(on(&cluster, leader).await && on(&cluster, third).await, "{case}");
        // Nothing went with it.
        let phone = &ann.phones[0];
        wait_until_async(Duration::from_secs(20), async || {
            inbox(phone, &cluster.urls[third], NEW, 0).await.len() == 80
        })
        .await;
    }
}

/// What `oy remove` says of a hub of a release before that may hold rows of these messages.
const REFUSED: &str = "runs a release that does not know group messages, nothing done";

/// `phone` is handed `n` at `url`, each once.
async fn handed_each_once(phone: &Phone, url: &str, n: usize) {
    let ids: std::collections::BTreeSet<u64> = gets(phone, url, n).await.iter().map(|item| item.id).collect();
    assert_eq!(ids.len(), n);
}

/// Hubs `these`, stopped, start again together (one alone has nobody to serve with), without the section; before, what is
/// deleted there was deleted 25 hours earlier. `old`: the one of them on the release before.
async fn a_day_later(cluster: &mut MurmCluster, these: &[usize], old: Option<usize>) {
    for &i in these {
        cluster.kill(i);
        let sql = "UPDATE records SET deleted=deleted-90000 WHERE deleted IS NOT NULL";
        stopped(cluster, i).execute(sql, []).unwrap();
    }
    cluster.group_send = None;
    for &i in these {
        let bin = std::env::var("OY_OLD_BIN").ok();
        let before = bin.as_deref().map_or(("YO_TEST_OLD_GROUP_SEND", "1"), |bin| ("YO_TEST_BIN", bin));
        let env: Vec<(&str, &str)> = (old == Some(i)).then_some(before).into_iter().collect();
        (cluster.hubs[i], cluster.urls[i]) = cluster.spawn_with(i, Launch::Again, &env).await;
    }
    for &i in these {
        cluster.wait_serving(i).await;
    }
}

/// A hub that went back to a release before (`OY_OLD_BIN`, else the stand-in, without the case only a real one has) with rows of these messages on it, waiting, only deleted, or the only ones there are: not removed, said at
/// once and nothing begun; with this release on it again it is, and each message comes once. Also a day
/// later, when none lie there any more but nobody can tell, and one whose remove a hub of the release before began, which
/// failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hub_of_a_release_before_is_not_removed_with_messages_for_many() {
    let old = std::env::var("OY_OLD_BIN").ok();
    for case in ["waiting", "deleted", "a day later", "only there", "begun before"] {
        if case == "begun before" && old.is_none() {
            continue;
        }
        let mut cluster = cluster(|_| {}).await;
        all_on(&cluster).await;
        cluster.three_voters().await;
        let leader = cluster.leader().await;
        let (gone, third) = ((leader + 1) % 3, (leader + 2) % 3);
        let name = format!("hub-{gone}");
        let ann = member(&cluster, "refusedann", &[gone], NEW).await;
        let (phone, mut sender, mut taken) = (&ann.phones[0], Sender::new(), 0);
        for n in 0..10u8 {
            let body = sender.seal(&[to(&ann)], &[n], SIZE).await;
            assert_eq!(sent(&cluster.urls[gone], &token(&[ann.user()]), body).await, []);
            let plain = deliver_status(&cluster.urls[gone], &phone.user, &phone.hash, 1);
            assert_eq!(plain.await, 202);
            taken += 2;
        }
        handed_each_once(phone, &cluster.urls[third], taken).await;
        if ["deleted", "a day later"].contains(&case) {
            known_build(&cluster, phone, NEW).await;
            let done = cluster.command(gone, &["group-send-back"]);
            assert!(done.starts_with("ok: 10 waiting"), "{done}");
        }
        if case == "only there" {
            for i in [leader, third] {
                cluster.signal(i, "-STOP");
            }
            let body = sender.seal(&[to(&ann)], b"only there", SIZE).await;
            let accounts = token(&[ann.user()]);
            let only = send(&cluster.urls[gone], &accounts, body);
            let only = tokio::time::timeout(Duration::from_secs(20), only).await.map(|a| a.status().as_u16());
            cluster.kill(gone);
            for i in [leader, third] {
                cluster.signal(i, "-CONT");
            }
            assert_eq!(only, Ok(202));
            taken += 1;
        }
        put_back(&mut cluster, gone).await;
        if case == "a day later" {
            a_day_later(&mut cluster, &[0, 1, 2], Some(gone)).await;
            wait_for("nothing left there", Duration::from_secs(150), || {
                let sql = "SELECT count(*) FROM records WHERE id<'message'";
                cluster.db(gone, "stray").query_row(sql, [], |r| r.get::<_, i64>(0)).unwrap() == 0
            })
            .await;
        }
        let mut via = leader;
        if case == "begun before" {
            put_back(&mut cluster, leader).await;
            cluster.three_voters().await;
            // Whoever leads, a release before asks for nothing, begins, and fails.
            let said = Command::new(old.as_ref().unwrap())
                .env_clear()
                .args(["remove", &name, "--config"])
                .arg(cluster.root.join(format!("config-{leader}")))
                .output()
                .unwrap();
            let said = String::from_utf8_lossy(&said.stderr).into_owned();
            assert!(said.contains("hands over nothing more"), "{said}");
            via = third;
            cluster.kill(gone);
            let (code, _, err) = cluster.command_within(via, &["remove", &name], Duration::from_secs(20)).unwrap();
            assert!(code != Some(0) && err.contains("does not answer"), "{code:?} {err}");
            put_back(&mut cluster, gone).await;
        } else {
            cluster.three_voters().await;
        }
        let member = cluster.status(via)["members"].as_array().unwrap().iter().find(|m| m["id"] == name).cloned();
        let member = member.unwrap();
        let (id, generation) = (member["member_id"].as_str().unwrap(), member["generation"].as_str().unwrap());
        let by_id = ["remove", "--id", id, "--generation", generation];
        // Down a moment ago, it may not be heard yet: that is said, and is not this.
        wait_for("it answers", Duration::from_secs(20), || {
            let status = cluster.status(via);
            status["members"].as_array().unwrap().iter().any(|m| m["id"] == name && m["reachable"] == true)
        })
        .await;
        for args in [&["remove", &name][..], &by_id, &["remove", &name, "--accept-loss"]] {
            let began = std::time::Instant::now();
            let (code, _, err) = cluster.command_within(via, args, Duration::from_secs(20)).unwrap();
            assert!(code != Some(0) && err.contains(REFUSED), "{case}: {args:?}: {code:?} {err}");
            assert!(began.elapsed() < Duration::from_secs(12), "{case}: {:?}", began.elapsed());
        }
        let members = cluster.status(via)["members"].clone();
        let still = members.as_array().unwrap().iter().find(|m| m["id"] == name).unwrap();
        assert_eq!(still["retired"], case == "begun before", "{case}: {still}");
        cluster.restart(gone).await;
        cluster.three_voters().await;
        remove_where_it_leads(&cluster, gone).await;
        if case == "begun before" {
            cluster.restart(leader).await;
        }
        handed_each_once(phone, &cluster.urls[third], taken).await;
        handed_each_once(phone, &cluster.urls[leader], taken).await;
    }
}

/// `group_send.remains` of hub `i`: what waits there and what is deleted.
fn remains(cluster: &MurmCluster, i: usize) -> (i64, i64) {
    let said = &cluster.status(i)["group_send"]["remains"];
    (said["waiting"].as_i64().unwrap(), said["deleted"].as_i64().unwrap())
}

/// The way back with nothing left behind: `oy group-send-back` says what still lies there, and a day later that it is
/// clear. Not while a hub is away: that one still has what was acknowledged meanwhile, and only the deletes keep it from
/// handing it out. Clear, every hub on the release before, one is removed like any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_way_back_says_when_nothing_is_left_of_messages_for_many() {
    let mut cluster = cluster(|_| {}).await;
    all_on(&cluster).await;
    cluster.three_voters().await;
    let leader = cluster.leader().await;
    let (away, third) = ((leader + 1) % 3, (leader + 2) % 3);
    let ann = member(&cluster, "clearann", &[away], NEW).await;
    let (phone, mut sender) = (&ann.phones[0], Sender::new());
    for n in 0..6u8 {
        let body = sender.seal(&[to(&ann)], &[n], SIZE).await;
        assert_eq!(sent(&cluster.urls[away], &token(&[ann.user()]), body).await, []);
    }
    // Her app is put back: they are kept.
    assert_eq!(inbox(phone, &cluster.urls[away], OLD, 0).await.len(), 0);
    known_build(&cluster, phone, OLD).await;
    let done = cluster.command(leader, &["group-send-back"]);
    assert!(done.starts_with("ok: 0 waiting") && done.contains("6 kept"), "{done}");
    assert_eq!(remains(&cluster, away), (12, 0));
    let done = cluster.command(away, &["group-send-back"]);
    assert!(done.contains("not clear yet: 12 rows wait here for apps"), "{done}");
    // The hub goes away with them; her app is new again, and she has them, acknowledged, at another.
    cluster.kill(away);
    let had: Vec<u64> = gets(phone, &cluster.urls[third], 6).await.iter().map(|item| item.id).collect();
    assert_eq!(definite(async || ack_status(phone, &cluster.urls[third], had.clone()).await.as_u16()).await, 204);
    wait_for("the rows deleted at both", Duration::from_secs(20), || {
        [leader, third].iter().all(|i| rows_at(&cluster, *i, phone) == 0)
    })
    .await;
    // A day goes by without it: they stay (Murmur looks every 2 s, a minute after a start).
    a_day_later(&mut cluster, &[leader, third], None).await;
    tokio::time::sleep(Duration::from_secs(80)).await;
    let there: Vec<i64> = [leader, third].iter().map(|i| remains(&cluster, *i).1).collect();
    assert!(there.iter().sum::<i64>() >= 6, "gone while a hub was away: {there:?}");
    // Back, it hands out none of them, and gets the deletes. Asked itself in the first moments, before it heard of them, it
    // hands out its copies, of ordinary messages just the same (measured: up to 134 ms). Never after that.
    cluster.restart(away).await;
    let caught_up = std::time::Instant::now() + Duration::from_secs(5);
    while !inbox(phone, &cluster.urls[away], NEW, 0).await.is_empty() {
        assert!(std::time::Instant::now() < caught_up, "it does not hear that they were acknowledged");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let until = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < until {
        assert_eq!(inbox(phone, &cluster.urls[away], NEW, 0).await.len(), 0, "acknowledged, and handed out again");
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    wait_for("the rows deleted there too", Duration::from_secs(30), || rows_at(&cluster, away, phone) == 0).await;
    cluster.three_voters().await;
    // The bodies no row names any more go with the command, and their deletes a day after.
    let done = cluster.command(away, &["group-send-back"]);
    assert!(done.contains("deleted rows lie here for"), "{done}");
    a_day_later(&mut cluster, &[0, 1, 2], None).await;
    wait_for("clear at every hub", Duration::from_secs(400), || {
        std::thread::sleep(Duration::from_secs(1));
        (0..3).all(|i| remains(&cluster, i) == (0, 0))
    })
    .await;
    let done = cluster.command(away, &["group-send-back"]);
    assert!(done.ends_with("clear: nothing of them lies here any more\n"), "{done}");
    assert_eq!(deliver_status(&cluster.urls[away], &phone.user, &phone.hash, 1).await, 202);
    for i in 0..3 {
        put_back(&mut cluster, i).await;
    }
    cluster.three_voters().await;
    // Theirs refuse nothing. The stand-in for one does, being this release: then it is this release that removes.
    if std::env::var("OY_OLD_BIN").is_err() {
        for i in 0..3 {
            cluster.restart(i).await;
        }
        cluster.three_voters().await;
    }
    remove_where_it_leads(&cluster, away).await;
    handed_each_once(phone, &cluster.urls[third], 1).await;
}

/// The real rollout: a mesh founded by a real release before (`OY_OLD_BIN`), group sending never on, updated hub by hub.
/// A hub of the release before removed by one of this, and one of this by one of that: each says what it always said, at
/// once, nothing of group messages is written or asked, and each Yo comes once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn never_switched_on_a_mesh_is_updated_and_hubs_are_removed_as_before() {
    let Ok(old) = std::env::var("OY_OLD_BIN") else {
        return eprintln!("not run: OY_OLD_BIN names no release before");
    };
    // Who is updated, one after the other, and who may lead then: the leader does the removing of hub 1.
    let ways: [(&str, &[usize], &[usize]); 3] = [
        ("an old one by a new leader", &[0, 2], &[0, 2]),
        ("a new one by an old leader", &[2, 1], &[0]),
        ("an old one by an old leader", &[2], &[0]),
    ];
    for (way, updates, leaders) in ways {
        let mut cluster =
            MurmCluster::start_prepared(false, false, false, None, false, false, false, None, None, |cluster| {
                cluster.bin = Some(old.clone());
            })
            .await;
        cluster.three_voters().await;
        let gone = 1;
        let phone = Phone::register_with_prekeys(&cluster.urls[gone], "rolloutann", [92; 16], 1).await;
        let mut taken = 0;
        cluster.bin = None;
        for step in std::iter::once(None).chain(updates.iter().map(Some)) {
            if let Some(&i) = step {
                cluster.restart(i).await;
                cluster.three_voters().await;
            }
            for url in &cluster.urls {
                for _ in 0..3 {
                    assert_eq!(definite(async || deliver_status(url, &phone.user, &phone.hash, 1).await).await, 202);
                    taken += 1;
                }
            }
        }
        for _ in 0..30 {
            let leads = cluster.leader().await;
            if leaders.contains(&leads) {
                break;
            }
            cluster.command(leads, &["leader-handoff"]);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        let via = cluster.leader().await;
        assert!(leaders.contains(&via), "{way}: hub-{via} leads");
        let new_leads = updates.contains(&via);
        let member = cluster.status(gone);
        let (id, generation) = (member["member_id"].as_str().unwrap(), member["generation"].as_str().unwrap());
        // Asked at a new one that does not lead, which so sends to the leader, of whichever release.
        for at in updates.iter().filter(|i| **i != gone && **i != via) {
            let (code, _, err) = cluster.try_command(*at, &["remove", &format!("hub-{gone}")]);
            assert!(code != Some(0) && err.contains(&format!("hub-{via} leads the mesh")), "{way}: {err}");
            assert!(!err.contains("group"), "{way}: {err}");
        }
        let bin = if new_leads { env!("CARGO_BIN_EXE_oy") } else { &old };
        let began = std::time::Instant::now();
        let said = Command::new(bin)
            .env_clear()
            .args(["remove", &format!("hub-{gone}"), "--config"])
            .arg(cluster.root.join(format!("config-{via}")))
            .output()
            .unwrap();
        assert_eq!(
            (String::from_utf8_lossy(&said.stdout).into_owned(), String::from_utf8_lossy(&said.stderr).into_owned()),
            (format!("ok: removed hub-{gone} (member id {id}, generation {generation})\n"), String::new()),
            "{way}"
        );
        assert!(began.elapsed() < Duration::from_secs(10), "{:?}", began.elapsed());
        for i in [0, 2] {
            handed_each_once(&phone, &cluster.urls[i], taken).await;
            assert!(cluster.status(i)["group_send"].is_null(), "{way}");
        }
        for &i in updates.iter().filter(|i| **i != gone) {
            for table in ["group_look", "group_first_build"] {
                let sql = format!("SELECT count(*) FROM {table}");
                assert_eq!(cluster.db(i, "app").query_row(&sql, [], |r| r.get::<_, i64>(0)).unwrap(), 0, "{table}");
            }
        }
    }
}
