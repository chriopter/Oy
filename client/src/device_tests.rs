//! Exercise the real session stores and payloads without a network or device.
use super::*;
type C = crate::demo::Demo;
#[allow(dead_code)]
pub(crate) type Client<X = C> = crate::Client<X>;
#[allow(dead_code)]
type State<X = C> = crate::state::State<X>;
#[allow(dead_code)]
type Event<X = C> = crate::Event<X>;
#[allow(dead_code)]
type Message<X = C> = crate::Message<X>;
#[allow(unused_imports)]
use crate::demo::Demo;
#[allow(unused_imports)]
use oyip::seal::control::Control;
use oyip::seal::control::{Read, SyncMessage};

pub(super) struct NoNetwork;
impl Transport for NoNetwork {
    fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
        Err("offline".into())
    }
}

pub(crate) fn phone(account: u8, number: u8) -> Client {
    let mut state = State::<C>::default();
    state.user_id = hex(&[account; 16]);
    state.account_secret = [account; 32];
    state.device_key = [number; 32];
    state.device_number = number;
    state.registration_id = 100;
    state.requests_open = true;
    let records = Records::new(&Default::default(), &state.account_secret, 100).unwrap();
    Client::<C>::with(Arc::new(NoNetwork), records, state)
}

pub(crate) fn rostered(c: &Client) -> api::Device {
    api::Device { key: c.state.device_key, id: c.state.device_number }
}

pub(crate) fn bundle(c: &mut Client) -> api::Bundle {
    let mut p = c.make_prekeys(1, true).unwrap();
    api::Bundle {
        device_key: c.state.device_key,
        registration_id: c.state.registration_id,
        signed: p.signed.unwrap(),
        kyber: p.kyber.pop().unwrap(),
        one_time: p.one_time.pop(),
    }
}

pub(crate) fn plaintext(to: Option<UserId>, content: C) -> Vec<u8> {
    encode(&Plain { to, content: Message { sent_at_ms: 100, group: None, content }.encode().unwrap().into() })
}

pub(crate) fn receive(c: &mut Client, payload: &[u8]) -> Result<()> {
    c.receive(&[&[0; 16][..], payload].concat(), &mut Default::default(), &mut false)
}

/// The payload made for `c` among one per device.
pub(crate) fn for_device(payloads: &[state::DevicePayload], device: u8) -> &[u8] {
    &payloads.iter().find(|p| p.device == device).expect("a payload for the device").payload
}

fn sibling_pair() -> (Client, Client) {
    let mut a = phone(1, 1);
    let mut b = phone(1, 2);
    let user = a.user_id().to_owned();
    let roster = [rostered(&a), rostered(&b)];
    for phone in [&mut a, &mut b] {
        phone.take_devices(&user, phone.my_account_key(), &roster, None).unwrap();
    }
    a.take_bundles(&user, b.my_account_key(), &[bundle(&mut b)]).unwrap();
    (a, b)
}

#[test]
fn a_stranger_only_has_a_chat_after_a_visible_yo() {
    let mut client = phone(1, 1);
    let user = hex(&[2; 16]);
    client.state.contacts.insert(user.clone(), Contact::default());
    let yo = Message { sent_at_ms: 1, group: None, content: Demo::Ping };
    client.state.requests_open = false;
    client.received(&user, &[3; 32], b"first", yo.clone()).unwrap();
    assert!(!client.has_direct_chat(&user));
    assert!(client.state.events.is_empty());
    client.state.requests_open = true;
    client.received(&user, &[3; 32], b"second", yo.clone()).unwrap();
    assert!(client.has_direct_chat(&user));
    client.decline(&user).unwrap();
    assert!(!client.has_direct_chat(&user));
    client.received(&user, &[3; 32], b"third", yo).unwrap();
    assert!(client.has_direct_chat(&user));
}

/// Only a request the person has not answered is open; `request_users` goes on naming all not said yes to.
#[test]
fn only_an_unanswered_request_is_open() {
    let mut client = phone(1, 1);
    client.state.requests_open = true;
    let users: Vec<String> = (2..=8).map(|n| hex(&[n; 16])).collect();
    let [open, declined, removed, blocked, gone, accepted, silent] = &users[..] else { panic!() };
    for (n, user) in (2u8..).zip(&users) {
        client.state.contacts.insert(user.clone(), Contact { account_key: [n; 32], ..Default::default() });
    }
    let yo = |client: &mut Client, user: &String, hash: &[u8]| {
        let yo = Message { sent_at_ms: 1, group: None, content: Demo::Ping };
        client.received(user, &[3; 32], hash, yo).unwrap();
    };
    for (n, user) in (2u8..).zip(users.iter().filter(|user| *user != silent)) {
        yo(&mut client, user, &[n]);
    }
    client.decline(declined).unwrap();
    client.set_friend(removed, None, None).unwrap();
    client.remove_friend(removed).unwrap();
    client.state.contacts.get_mut(blocked).unwrap().blocked = true;
    client.state.contacts.get_mut(gone).unwrap().gone = true;
    client.set_friend(accepted, None, None).unwrap();
    assert_eq!(client.open_request_users(), std::slice::from_ref(open));
    let listed: Vec<String> = users.iter().filter(|user| *user != accepted).cloned().collect();
    assert_eq!(client.request_users(), listed, "as before");
    // They write again after the no: a request again.
    yo(&mut client, declined, b"again");
    assert_eq!(client.open_request_users(), [open.clone(), declined.clone()]);
}

#[test]
fn sixteen_devices_get_a_payload_each_and_every_device_can_answer() {
    use libsignal_protocol::{Aci, KeyPair, SenderCertificate, ServerCertificate};
    let mut sender = phone(33, 17);
    let mut peers: Vec<_> = (1..=16).map(|i| phone(44, i)).collect();
    let user = peers[0].user_id().to_owned();
    let key = peers[0].my_account_key();
    let roster: Vec<_> = peers.iter().map(rostered).collect();
    sender.take_devices(&user, key, &roster, Some("Peer".into())).unwrap();
    sender.take_bundles(&user, key, &peers.iter_mut().map(bundle).collect::<Vec<_>>()).unwrap();
    let yo = plaintext(None, Demo::Ping);
    let (first, _) = sender.encrypt_for(&user, &yo, false, &[]).unwrap();
    assert_eq!(first.len(), 16);
    for p in &first {
        let payload: Payload = decode(&p.payload).unwrap();
        assert_eq!(payload.copies.len(), 1, "one copy each: nothing stored for every device");
        assert_eq!(payload.copies[0].kind, KIND_PREKEY);
    }
    for peer in &mut peers {
        peer.take_devices(sender.user_id(), sender.my_account_key(), &[rostered(&sender)], Some("Sender".into()))
            .unwrap();
        let mine = for_device(&first, peer.state.device_number).to_vec();
        receive(peer, &mine).unwrap();
        let (answer, _) = peer.encrypt_for(sender.user_id(), &yo, false, &[]).unwrap();
        receive(&mut sender, &answer[0].payload).unwrap();
    }
    assert_eq!(sender.state.events.iter().filter(|e| matches!(e, Event::Message { .. })).count(), 16);
    let (ordinary, _) = sender.encrypt_for(&user, &yo, false, &[]).unwrap();
    assert!(ordinary.iter().all(|p| decode::<Payload>(&p.payload).unwrap().copies[0].kind == KIND_MESSAGE));
    let own = identity::account_pair(&sender.state.account_secret).unwrap();
    let root = KeyPair::generate(&mut rand::rng());
    let server = KeyPair::generate(&mut rand::rng());
    let signer = ServerCertificate::new(1, server.public_key, &root.private_key, &mut rand::rng()).unwrap();
    let cert = SenderCertificate::new(
        Aci::from_uuid_bytes([33; 16]).service_id_string(),
        None,
        *own.public_key(),
        DeviceId::new(17).unwrap(),
        Timestamp::from_epoch_millis(10_000),
        signer,
        &server.private_key,
        &mut rand::rng(),
    )
    .unwrap();
    let copies: Vec<api::CopyFor> = first
        .iter()
        .chain(&ordinary)
        .map(|p| {
            let envelope = sealed::seal(&cert, &own, &signal::identity_of(&key).unwrap(), &p.payload, false).unwrap();
            // A Yo per device: a small envelope each (a first message carries the PQXDH prekey material).
            assert!(envelope.len() <= oyip::seal::envelope::BUCKETS[1]);
            api::CopyFor { device: p.device, envelope: envelope.into() }
        })
        .collect();
    assert!(encode(&api::Copies { copies }).len() <= oyip::net::limits::MAX_DELIVERY_BODY);

    let (misdirected, _) = sender.encrypt_for(&user, &plaintext(Some([5; 16]), Demo::Ping), false, &[]).unwrap();
    assert_eq!(receive(&mut peers[0], &misdirected[0].payload), Err(Error::Protocol("a copy for another")));
    let seen = Demo::Control(Control::Sync(SyncMessage::Read(vec![Read {
        user: Some([7; 16]),
        group: None,
        through_sent_at: 90,
    }])));
    let (contact_seen, _) = sender.encrypt_for(&user, &plaintext(None, seen), false, &[]).unwrap();
    receive(&mut peers[0], &contact_seen[0].payload).unwrap();
    assert!(peers[0].state.seen_through.is_empty());

    // Removing a member of the roster deletes only its session.
    sender.take_devices(&user, key, &roster[1..], None).unwrap();
    assert!(!sender.records.usable(&sender.address(&user, 1).unwrap()));
    assert!(!sender.no_session(&user));
}

#[test]
fn invalid_rosters_do_not_change_pins_or_devices() {
    let mut c = phone(1, 1);
    let user = hex(&[2; 16]);
    let good = api::Device { key: [2; 32], id: 1 };
    c.take_devices(&user, [3; 32], &[good], None).unwrap();
    for bad in [
        vec![good, api::Device { id: 2, ..good }],
        vec![good, api::Device { key: [4; 32], ..good }],
        vec![api::Device { id: 0, ..good }],
        vec![api::Device { id: 128, ..good }],
        (1..=17).map(|id| api::Device { key: [id; 32], id }).collect(),
    ] {
        assert!(matches!(c.take_devices(&user, [9; 32], &bad, None), Err(Error::Protocol(_))));
        assert_eq!(c.state.contacts[&user].account_key, [3; 32]);
        assert_eq!(c.roster_keys(&user), [[2; 32]]);
    }
}

#[test]
fn siblings_take_reads_and_skip_sent_copies_without_an_event_or_response() {
    let (mut a, mut b) = sibling_pair();
    let user = a.user_id().to_owned();
    let direct = [3; 16];
    let group = [4; 32];
    let mut messages = vec![plaintext(Some(direct), Demo::Ping)];
    for at in [18, 8] {
        let read = Read { user: None, group: Some(group), through_sent_at: at };
        messages.push(plaintext(None, Demo::Control(Control::Sync(SyncMessage::Read(vec![read])))));
    }
    for plain in messages {
        let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
        let mine = for_device(&payloads, 2).to_vec();
        receive(&mut b, &mine).unwrap();
        receive(&mut b, &mine).unwrap();
    }
    // A sent copy is not taken yet: no contact made of it.
    assert!(!b.state.contacts.contains_key(&hex(&direct)));
    assert_eq!(b.state.seen_through[&hex(&group)], 18);
    // Handed to the app once, for its notifications (`take_seen`).
    assert_eq!(b.state.seen_due.get(&hex(&group)), Some(&18));
    assert!(b.state.events.is_empty() && b.state.outbox.is_empty());
}

/// A 1:1 message sent from one device goes to the account's other devices as a sent transcript: there the thread
/// shows it as sent and the contact is accepted; one to someone unknown there, or none to a held device, makes nothing.
#[test]
fn a_sent_message_is_a_transcript_on_the_sibling() {
    let (mut a, mut b) = sibling_pair();
    let user = a.user_id().to_owned();
    let peer = hex(&[5; 16]);
    for phone in [&mut a, &mut b] {
        phone.take_devices(&peer, [6; 32], &[api::Device { key: [7; 32], id: 1 }], None).unwrap();
    }
    assert!(!b.state.contacts[&peer].accepted);
    a.queue(std::slice::from_ref(&peer), None, Demo::Ping).unwrap();
    let copy = a.state.outbox.iter().find(|o| o.user == user).expect("a transcript").clone();
    assert_eq!(copy.audience, [b.state.device_key]);
    let plain: Plain = decode(&copy.plain).unwrap();
    assert_eq!(plain.to, Some([5; 16]));
    let sent_at_ms = Message::<C>::decode(plain.content.as_slice()).unwrap().sent_at_ms;
    let (payloads, _) = a.encrypt_for(&user, &copy.plain, false, &[]).unwrap();
    receive(&mut b, for_device(&payloads, 2)).unwrap();
    assert_eq!(b.state.events, [Event::Sent { user: peer.clone(), sent_at_ms, content: Demo::Ping }]);
    assert!(b.state.contacts[&peer].accepted && b.state.contacts[&peer].chat);
    assert!(b.state.outbox.is_empty(), "nothing goes back for it");

    // Someone b does not know: nothing made of it.
    let stranger = [8; 16];
    let (payloads, _) = a.encrypt_for(&user, &plaintext(Some(stranger), Demo::Ping), false, &[]).unwrap();
    b.state.events.clear();
    receive(&mut b, for_device(&payloads, 2)).unwrap();
    assert!(b.state.events.is_empty() && !b.state.contacts.contains_key(&hex(&stranger)));

    // A sibling the roster dropped before gets none.
    a.state.outbox.clear();
    a.state.siblings_retired = vec![b.state.device_key];
    a.queue(std::slice::from_ref(&peer), None, Demo::Ping).unwrap();
    assert!(a.state.outbox.iter().all(|o| o.user != user));
}

/// A transcript carries the contact's name, sealed with it (spec 3.2), for a contact accepted here: a sibling that
/// does not know the contact keeps it until the storage brings the contact, one that knows it without a name takes it,
/// one that knows its name keeps that. Never for a stranger's request not said yes to; a malformed name is not taken.
#[test]
fn a_transcript_names_the_contact_to_a_sibling_that_does_not_know_it() {
    let (mut a, mut b) = sibling_pair();
    let user = a.user_id().to_owned();
    let peer = hex(&[5; 16]);
    a.take_devices(&peer, [6; 32], &[api::Device { key: [7; 32], id: 1 }], Some("Peer".into())).unwrap();
    let transcript = |a: &mut Client| {
        a.state.outbox.clear();
        a.queue(std::slice::from_ref(&peer), None, Demo::Ping).unwrap();
        a.state.outbox.iter().find(|o| o.user == user).expect("a transcript").plain.clone()
    };
    let name_of = |plain: &[u8]| oyip::seal::control::name_in(decode::<Plain>(plain).unwrap().content.as_slice());

    // A stranger's request, not said yes to: no name.
    assert!(!a.state.contacts[&peer].accepted);
    assert_eq!(name_of(&transcript(&mut a)), None);
    a.state.contacts.get_mut(&peer).unwrap().accepted = true;
    let plain = transcript(&mut a);
    assert_eq!(name_of(&plain).as_deref(), Some("Peer"));
    // What goes to the contact itself carries none.
    let theirs = a.state.outbox.iter().find(|o| o.user == peer).expect("the Yo").plain.clone();
    assert_eq!(name_of(&theirs), None);

    // Not known on b: no contact, no event, the name kept; the storage's contact takes it.
    let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
    receive(&mut b, for_device(&payloads, 2)).unwrap();
    assert!(!b.state.contacts.contains_key(&peer) && b.state.events.is_empty());
    assert_eq!(b.state.sibling_names, [(peer.clone(), "Peer".to_owned())]);
    b.state.contacts.insert(peer.clone(), Contact { accepted: true, key_due: true, ..Contact::default() });
    b.named_from_sibling(&peer);
    assert_eq!(b.state.contacts[&peer].handles, ["Peer"]);
    assert!(b.state.sibling_names.is_empty());
    assert!(b.contacts().iter().any(|c| c.user == peer && c.handles == ["Peer"]));

    // Known without a name: taken at once. Known with one: kept.
    let mut c = phone(1, 3);
    c.state.contacts.insert(peer.clone(), Contact::default());
    let address_of_c = rostered(&c);
    let roster = [rostered(&a), rostered(&b), address_of_c];
    a.take_devices(&user, a.my_account_key(), &roster, None).unwrap();
    c.take_devices(&user, c.my_account_key(), &roster, None).unwrap();
    a.take_bundles(&user, c.my_account_key(), &[bundle(&mut c)]).unwrap();
    let plain = transcript(&mut a);
    let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
    receive(&mut c, for_device(&payloads, 3)).unwrap();
    assert_eq!(c.state.contacts[&peer].handles, ["Peer"]);
    a.state.contacts.get_mut(&peer).unwrap().handles = vec!["Renamed".into()];
    let plain = transcript(&mut a);
    let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
    receive(&mut c, for_device(&payloads, 3)).unwrap();
    assert_eq!(c.state.contacts[&peer].handles, ["Peer"], "a name known here stays");

    // A name another contact has here stays that one's (a late transcript with a name given up since): neither at
    // once nor from the storage.
    let bob = hex(&[10; 16]);
    c.state.contacts.insert(bob.clone(), Contact { handles: vec!["Peer".into()], ..Contact::default() });
    c.state.contacts.get_mut(&peer).unwrap().handles.clear();
    a.state.contacts.get_mut(&peer).unwrap().handles = vec!["Peer".into()];
    let plain = transcript(&mut a);
    let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
    receive(&mut c, for_device(&payloads, 3)).unwrap();
    assert!(c.state.contacts[&peer].handles.is_empty());
    assert_eq!(c.state.contacts[&bob].handles, ["Peer"]);
    c.state.contacts.remove(&peer);
    let plain = transcript(&mut a);
    let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
    receive(&mut c, for_device(&payloads, 3)).unwrap();
    assert_eq!(c.state.sibling_names, [(peer.clone(), "Peer".to_owned())]);
    c.state.contacts.insert(peer.clone(), Contact::default());
    c.named_from_sibling(&peer);
    assert!(c.state.contacts[&peer].handles.is_empty() && c.state.sibling_names.is_empty());
    assert_eq!(c.state.contacts[&bob].handles, ["Peer"]);

    // A name that is no username (a user id, spaces) is not taken.
    for bad in [hex(&[6; 16]), "two words".to_owned()] {
        let message = Message { sent_at_ms: 100, group: None, content: Demo::Ping }.encode().unwrap();
        let named = oyip::seal::control::with_name(&message, &bad).unwrap();
        let stranger = [9; 16];
        let plain = encode(&Plain { to: Some(stranger), content: named.into() });
        let (payloads, _) = a.encrypt_for(&user, &plain, false, &[]).unwrap();
        receive(&mut c, for_device(&payloads, 3)).unwrap();
        assert!(c.state.sibling_names.is_empty(), "{bad}");
    }
}

/// A device the hub lists for this account after this one joined is told to the app and gets syncs at once, before
/// it has written here; one the roster dropped gets none even when the hub lists it again.
#[test]
fn a_later_sibling_is_announced_and_served_a_dropped_one_never() {
    let mut a = phone(1, 1);
    let mut b = phone(1, 2);
    let user = a.user_id().to_owned();
    a.state.own_roster_known = true;
    a.take_devices(&user, a.my_account_key(), &[rostered(&a)], None).unwrap();
    a.take_devices(&user, a.my_account_key(), &[rostered(&a), rostered(&b)], None).unwrap();
    assert_eq!(a.state.events, [Event::DeviceAdded { user: user.clone() }]);
    assert!(a.state.siblings_retired.is_empty());
    assert!(a.queue_sync(SyncMessage::StorageChanged).unwrap());
    assert_eq!(a.state.outbox.len(), 1);
    assert_eq!(a.state.outbox[0].audience, [b.state.device_key]);
    a.state.outbox.clear();

    // B joined with A listed: A is trusted there too, no event.
    b.take_devices(&user, b.my_account_key(), &[rostered(&a), rostered(&b)], None).unwrap();
    assert!(b.state.siblings_retired.is_empty() && b.state.events.is_empty());
    b.take_bundles(&user, a.my_account_key(), &[bundle(&mut a)]).unwrap();
    let (payloads, _) = b
        .encrypt_for(&user, &plaintext(None, Demo::Control(Control::Sync(SyncMessage::StorageChanged))), false, &[])
        .unwrap();
    receive(&mut a, for_device(&payloads, 1)).unwrap();
    assert!(!a.state.storage_fetched, "the storage is read after the batch, not in it");

    // B is dropped, then listed again: told again, and nothing goes to it.
    a.state.events.clear();
    a.take_devices(&user, a.my_account_key(), &[rostered(&a)], None).unwrap();
    assert_eq!(a.state.siblings_retired, [b.state.device_key]);
    a.take_devices(&user, a.my_account_key(), &[rostered(&a), rostered(&b)], None).unwrap();
    assert_eq!(a.state.events, [Event::DeviceAdded { user: user.clone() }]);
    assert!(!a.queue_sync(SyncMessage::StorageChanged).unwrap());
    assert!(a.state.outbox.is_empty(), "nothing for a dropped device");
    let to_it = a.encrypt_for(&user, &plaintext(None, Demo::Text("late".into())), false, &[b.state.device_key]);
    assert_eq!(to_it.unwrap_err(), Error::Protocol("no devices"), "nor is anything encrypted for it");

    // A contact's roster that grows, or one device in place of another, is no event: only this account's own.
    let peer = hex(&[2; 16]);
    a.state.events.clear();
    let one = api::Device { key: [2; 32], id: 1 };
    a.take_devices(&peer, [3; 32], &[one], None).unwrap();
    a.take_devices(&peer, [3; 32], &[api::Device { key: [5; 32], id: 2 }], None).unwrap();
    assert!(a.state.events.is_empty());
    a.take_devices(&peer, [3; 32], &[one, api::Device { key: [5; 32], id: 2 }], None).unwrap();
    assert!(a.state.events.is_empty());
}

#[test]
fn lookup_and_conflict_keep_usable_sessions_and_reencrypt() {
    use std::sync::Mutex;
    struct LookupHub {
        current: Mutex<api::LookupResult>,
        requests: Mutex<Vec<api::Lookup>>,
    }
    impl Transport for LookupHub {
        fn request(
            &self,
            _: &str,
            path: &str,
            _: &[(String, String)],
            body: &[u8],
        ) -> std::result::Result<Response, String> {
            if path == receive::inbox_path(0, true) {
                return Ok(Response { status: 200, body: encode(&api::Inbox { items: vec![], prekeys_left: 10 }) });
            }
            assert_eq!(path, api::LOOKUP);
            let lookup: api::Lookup = decode(body).unwrap();
            let mut found = self.current.lock().unwrap().clone();
            found.bundles.retain(|b| !lookup.except.contains(&b.device_key));
            self.requests.lock().unwrap().push(lookup);
            let answer = encode(&api::LookupNamed { found, username: Some(b"Peer".as_slice().into()) });
            Ok(Response { status: 200, body: answer })
        }
    }
    let mut c = phone(1, 1);
    c.state.storage_fetched = true;
    let (mut p, mut q, mut r) = (phone(2, 2), phone(2, 3), phone(2, 4));
    let key = p.my_account_key();
    let user = p.user_id().to_owned();
    let hub = Arc::new(LookupHub {
        current: Mutex::new(api::LookupResult {
            user_id: [2; 16],
            account_key: key,
            devices: vec![rostered(&p), rostered(&q)],
            bundles: vec![bundle(&mut p), bundle(&mut q)],
        }),
        requests: Mutex::default(),
    });
    c.transport = hub.clone();
    c.start_chat(&Handle::user(&[2; 16])).unwrap();
    c.enqueue(&user, plaintext(None, Demo::Ping));
    let deliveries = c.deliveries().unwrap();
    let devices = vec![rostered(&q), rostered(&r)];
    let body = encode(&api::Devices { account_key: key, devices: devices.clone() });
    assert!(c.delivered(&deliveries, vec![Some(Ok(Response { status: 409, body }))]).unwrap());
    assert!(c.state.outbox[0].payloads.is_empty());
    assert!(!c.records.usable(&c.address(&user, 2).unwrap()));
    assert!(c.records.usable(&c.address(&user, 3).unwrap()));
    {
        let mut current = hub.current.lock().unwrap();
        current.devices = devices;
        current.bundles = vec![bundle(&mut r)];
    }
    c.prepare().unwrap();
    let retried = c.deliveries().unwrap();
    let body: api::Copies = decode(&retried.items[0].envelope).unwrap();
    let keys: Vec<_> = body
        .copies
        .iter()
        .map(|copy| {
            let payload =
                oyip::seal::envelope::unpad(copy.envelope.as_slice(), &oyip::seal::envelope::BUCKETS).unwrap();
            decode::<Payload>(payload).unwrap().copies[0].device_key
        })
        .collect();
    assert_eq!(keys, [q.state.device_key, r.state.device_key]);
    let requests = hub.requests.lock().unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests.iter().all(|r| r.flags & api::LOOKUP_PREKEYS != 0));
    assert_eq!(requests[1].except, [q.state.device_key]);
    assert!(requests[1].flags & api::LOOKUP_REMOVED != 0);
}

#[test]
fn sibling_storage_changed_is_read_after_the_batch_and_merges_dirty_fields() {
    struct StorageRead(Vec<u8>);
    impl Transport for StorageRead {
        fn request(
            &self,
            method: &str,
            path: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            // A hub of before the pages: none.
            if path.starts_with(api::STORAGE_PAGES) {
                return Ok(Response { status: 404, body: Vec::new() });
            }
            assert_eq!((method, path), ("GET", api::STORAGE));
            Ok(Response { status: 200, body: self.0.clone() })
        }
    }
    let mut b = phone(1, 2);
    b.state.storage_fetched = true;
    b.set_left_handed(true).unwrap();
    let remote = storage::Storage { version: 3, icon: (Some("Original".into()), 19).into(), ..Default::default() };
    let data = storage::seal(&b.account_secret(), &[1; 16], &remote).unwrap().into();
    b.transport = Arc::new(StorageRead(encode(&api::Storage { version: 3, data })));
    let plain: Plain = decode(&plaintext(None, Demo::Control(Control::Sync(SyncMessage::StorageChanged)))).unwrap();
    let message = Message::<C>::decode(plain.content.as_slice()).unwrap();
    b.receive_sibling(plain, message).unwrap();
    assert!(!b.state.storage_fetched && b.after_due);
    b.read_storage().unwrap();
    assert_eq!(b.app_icon().as_deref(), Some("Original"));
    assert_eq!(b.left_handed(), Some(true));
    assert_eq!(b.state.storage_version, 3);
    assert!(b.state.storage_dirty);
    assert!(b.state.events.is_empty() && b.state.outbox.is_empty());
}

#[test]
fn an_envelope_too_large_is_dropped() {
    let mut sender = phone(1, 1);
    let peer = phone(2, 2);
    let user = peer.user_id();
    sender.take_devices(user, peer.my_account_key(), &[rostered(&peer)], None).unwrap();
    sender.enqueue(user, plaintext(None, Demo::Ping));
    let item = sender.state.outbox.back_mut().unwrap();
    item.payloads = vec![state::DevicePayload { device: 2, payload: vec![5; 65536] }];
    item.made_for = vec![peer.state.device_key];
    let deliveries = sender.deliveries().unwrap();
    assert!(deliveries.items.is_empty());
    assert!(sender.state.outbox.is_empty());
    assert_eq!(sender.dropped(), 1);
}

#[test]
fn a_contacts_pinned_name_is_sent_to_without_asking_the_hub() {
    let mut a = phone(1, 1);
    let mut b = phone(2, 1);
    let user = b.user_id().to_owned();
    let key = b.my_account_key();
    a.take_devices(&user, key, &[rostered(&b)], Some("Bee".into())).unwrap();
    a.take_bundles(&user, key, &[bundle(&mut b)]).unwrap();
    // Offline: an answer at all means the hub was not asked.
    for typed in ["Bee", "bee", "B\u{65}e"] {
        assert_eq!(a.send_target(&Handle::parse(typed).unwrap()).unwrap(), Some(user.clone()), "{typed}");
    }
    assert!(matches!(a.send_target(&Handle::parse("Stranger").unwrap()), Err(Error::Network(_))), "looked up");
}

#[test]
fn photo_can_be_reencrypted_for_a_replacement_device() {
    let mut sender = phone(35, 1);
    let mut old = phone(46, 1);
    let mut replacement = phone(46, 2);
    let user = old.user_id().to_owned();
    let key = old.my_account_key();
    sender.take_devices(&user, key, &[rostered(&old)], None).unwrap();
    sender.take_bundles(&user, key, &[bundle(&mut old)]).unwrap();
    let (photo, _) = media::seal(b"photo", 1, 1).unwrap();
    let _ = sender.upload(&photo, 1).unwrap();
    let plain = plaintext(None, Demo::Media(photo.clone()));
    let _ = sender.encrypt_for(&user, &plain, false, &[]).unwrap();

    // Recipient replaces its phone before the delivery is accepted (409 Devices).
    sender.take_devices(&user, key, &[rostered(&replacement)], None).unwrap();
    sender.take_bundles(&user, key, &[bundle(&mut replacement)]).unwrap();
    let (payloads, made_for) = sender.encrypt_for(&user, &plain, false, &[]).unwrap();
    assert_eq!(made_for, vec![replacement.state.device_key]);
    replacement.take_devices(sender.user_id(), sender.my_account_key(), &[rostered(&sender)], None).unwrap();
    let slot = replacement.state.device_number;
    receive(&mut replacement, for_device(&payloads, slot)).unwrap();
    assert!(replacement
        .state
        .events
        .iter()
        .any(|event| matches!(event, Event::Message { content: Demo::Media(media), .. } if media == &photo)));
}

#[test]
fn outbox_drops_a_photo_with_no_remaining_sibling() {
    let mut sender = phone(36, 1);
    let mut peer = phone(48, 1);
    let user = peer.user_id().to_owned();
    sender.take_devices(&user, peer.my_account_key(), &[rostered(&peer)], None).unwrap();
    sender.take_bundles(&user, peer.my_account_key(), &[bundle(&mut peer)]).unwrap();

    let (photo, _) = media::seal(b"photo", 1, 1).unwrap();
    let own = sender.user_id().to_owned();
    sender.enqueue(&own, plaintext(None, Demo::Media(photo)));
    sender.enqueue(&user, plaintext(None, Demo::Ping));
    assert_eq!(sender.deliveries().unwrap().items.len(), 1);
    assert_eq!(sender.state.outbox.len(), 1);
    assert_eq!(sender.state.outbox[0].user, user);
}

/// A copy encrypted for own devices goes to none the signed roster does not list by the time it is sent: the vault
/// enforced since, or the device off the roster. With others that are listed, theirs goes, made anew without it.
#[test]
fn a_copy_made_before_goes_to_no_device_off_the_roster() {
    for enforced_before in [false, true] {
        for (others, listed) in [(1, 0), (2, 0), (2, 1)] {
            let what = format!("enforced before: {enforced_before}, {listed} of {others} listed");
            let mut a = phone(1, 1);
            let (user, key) = (a.user_id().to_owned(), a.my_account_key());
            let mut theirs: Vec<Client> = (0..others).map(|n| phone(1, 2 + n)).collect();
            let roster: Vec<_> = [&a].into_iter().chain(&theirs).map(rostered).collect();
            a.take_devices(&user, key, &roster, None).unwrap();
            let bundles: Vec<_> = theirs.iter_mut().map(bundle).collect();
            a.take_bundles(&user, key, &bundles).unwrap();
            let all: Vec<(Key, u8)> = theirs.iter().map(|c| (c.state.device_key, c.state.device_number)).collect();
            let contents = Default::default();
            a.state.vault = Some(vault::Held { key: [0; 32], serial: 1, contents, admitting: vec![] });
            (a.state.vault_enforced, a.state.roster_devices) = (enforced_before, all.clone());
            // Whom each copy that goes now is for.
            let goes = |a: &mut Client| -> Vec<Vec<u8>> {
                let deliveries = a.deliveries().unwrap();
                a.forget_deliveries(&deliveries);
                let copies = |d: &Delivery| decode::<api::Copies>(&d.envelope).unwrap().copies;
                deliveries.items.iter().map(|d| copies(d).iter().map(|c| c.device).collect()).collect()
            };
            assert!(a.queue_own(Demo::Control(Control::Sync(SyncMessage::StorageChanged))).unwrap());
            let numbers = |of: &[(Key, u8)]| of.iter().map(|(_, n)| *n).collect::<Vec<u8>>();
            assert_eq!(goes(&mut a), [numbers(&all)], "{what}: the answer is lost");

            (a.state.vault_enforced, a.state.roster_devices) = (true, all[..listed].to_vec());
            let now: Vec<_> = [numbers(&all[..listed])].into_iter().filter(|n| !n.is_empty()).collect();
            assert_eq!(goes(&mut a), now, "{what}: only to who is listed");
            assert_eq!(goes(&mut a), now, "{what}: as often as asked");
            assert_eq!(a.state.outbox.len(), 1 + listed, "{what}: the others' waits");
            // Listed again: to each once.
            a.state.roster_devices = all.clone();
            let mut later = goes(&mut a).concat();
            later.sort();
            assert_eq!(later, numbers(&all), "{what}");
        }
    }
}

fn attach_store(c: &mut Client) -> Arc<Memory<C>> {
    let store = Arc::new(Memory::<C>::default());
    c.keep_in(store.clone(), [0; 32]);
    store
}

fn unread(older: u32, at: &[u64]) -> state::Unread {
    state::Unread { older, at: at.to_vec() }
}

fn receive_yo(c: &mut Client, user: &str, sent_at_ms: u64) {
    c.state.contacts.entry(user.to_owned()).or_default();
    let yo = Message { sent_at_ms, group: None, content: Demo::Ping };
    let raw = yo.encode().unwrap();
    c.received(user, &[3; 32], &raw, yo).unwrap();
}

fn send_read(from: &mut Client, to: &mut Client, thread: UserId, through_sent_at: u64) {
    let user = from.user_id().to_owned();
    let read = Read { user: Some(thread), group: None, through_sent_at };
    let content = Demo::Control(Control::Sync(SyncMessage::Read(vec![read])));
    let msg = Message { sent_at_ms: from.next_sent_at(), group: None, content }.encode().unwrap();
    let plain = encode(&Plain { to: None, content: msg.into() });
    let (payloads, _) = from.encrypt_for(&user, &plain, false, &[]).unwrap();
    let slot = to.state.device_number;
    receive(to, for_device(&payloads, slot)).unwrap();
}

/// A sibling's `Read` lowers `unread` only by the Yos of that thread through its time, leaving newer Yos and other
/// threads counted, while `take_seen` still reports the read to the app.
#[test]
fn sibling_read_lowers_unread_for_that_thread_through_its_time_only() {
    let (mut a, mut b) = sibling_pair();
    let t1 = [10; 16];
    let t2 = [20; 16];
    let (h1, h2) = (hex(&t1), hex(&t2));
    receive_yo(&mut b, &h1, 100);
    receive_yo(&mut b, &h1, 200);
    receive_yo(&mut b, &h1, 300);
    receive_yo(&mut b, &h2, 150);
    assert_eq!(b.unread(), 4);

    // Partial read on t1 through 200: drops 100 and 200, leaves 300 on t1 and 150 on t2.
    send_read(&mut a, &mut b, t1, 200);
    assert_eq!(b.unread(), 2);
    assert_eq!(b.state.unread_at.get(&h1), Some(&unread(0, &[300])));
    assert_eq!(b.state.unread_at.get(&h2), Some(&unread(0, &[150])));
    assert_eq!(b.take_seen().unwrap(), vec![(h1.clone(), 200)]);
    assert!(b.take_seen().unwrap().is_empty());

    // A later Yo whose sender clock is behind seen_through still counts and lowers seen_through below it.
    receive_yo(&mut b, &h1, 180);
    assert_eq!(b.unread(), 3);
    assert_eq!(b.state.seen_through.get(&h1), Some(&179));
    // Re-reading through 200 takes off 180 and raises seen_through back to 200, notifying the app so its notification
    // for the late Yo goes too.
    send_read(&mut a, &mut b, t1, 200);
    assert_eq!(b.unread(), 2);
    assert_eq!(b.take_seen().unwrap(), vec![(h1.clone(), 200)]);

    // Reading the rest of t1 removes its unread_at entry; t2 is untouched.
    send_read(&mut a, &mut b, t1, 300);
    assert_eq!(b.unread(), 1);
    assert!(!b.state.unread_at.contains_key(&h1));
    assert_eq!(b.state.unread_at.get(&h2), Some(&unread(0, &[150])));
    assert_eq!(b.take_seen().unwrap(), vec![(h1, 300)]);
}

/// A read for a thread with no tracked times, or an older state with `unread` but no `unread_at`, leaves the
/// untracked count alone until `mark_read`, which clears both and persists.
#[test]
fn sibling_read_keeps_untracked_or_legacy_unread_until_mark_read() {
    let (mut a, mut b) = sibling_pair();
    let store = attach_store(&mut b);
    // State saved by an older build: unread count without unread_at times.
    b.state.unread = 3;
    let other = [11; 16];
    let tracked = [12; 16];
    let tracked_hex = hex(&tracked);
    receive_yo(&mut b, &tracked_hex, 500);
    assert_eq!(b.unread(), 4);

    // Read on a thread with no counted Yos changes nothing in unread.
    send_read(&mut a, &mut b, other, 999);
    assert_eq!(b.unread(), 4);

    // Read on the tracked thread removes only its tracked Yo; the legacy 3 stay.
    send_read(&mut a, &mut b, tracked, 500);
    assert_eq!(b.unread(), 3);
    assert!(b.state.unread_at.is_empty());

    // mark_read clears both unread and unread_at and persists.
    receive_yo(&mut b, &tracked_hex, 600);
    assert_eq!(b.unread(), 4);
    assert!(!b.state.unread_at.is_empty());
    b.mark_read().unwrap();
    assert_eq!(b.unread(), 0);
    assert!(b.state.unread_at.is_empty());
    let saved = store.last().expect("mark_read persisted");
    assert_eq!(saved.state.unread, 0);
    assert!(saved.state.unread_at.is_empty());

    // mark_read also persists when unread is already 0 but unread_at is non-empty.
    let store2 = attach_store(&mut b);
    b.state.unread_at.insert(tracked_hex, unread(0, &[700]));
    b.mark_read().unwrap();
    assert!(b.state.unread_at.is_empty());
    assert!(store2.last().expect("mark_read persisted leftover unread_at").state.unread_at.is_empty());
}

/// `mark_seen` on a device without siblings lowers its own badge for that thread and persists, with no outbox entry.
#[test]
fn mark_seen_without_siblings_lowers_own_unread_and_persists() {
    let mut c = phone(1, 1);
    // Own roster current so refresh_own_roster does not persist on its own.
    c.state.own_roster_at = (c.clock)().max(1);
    let store = attach_store(&mut c);

    let t1 = hex(&[10; 16]);
    let t2 = hex(&[20; 16]);
    receive_yo(&mut c, &t1, 100);
    receive_yo(&mut c, &t1, 200);
    receive_yo(&mut c, &t2, 150);
    assert_eq!(c.unread(), 3);
    assert!(store.last().is_none());

    c.mark_seen(&[t1.to_ascii_uppercase()]).unwrap();
    assert_eq!(c.unread(), 1);
    assert!(!c.state.unread_at.contains_key(&t1));
    assert_eq!(c.state.unread_at.get(&t2), Some(&unread(0, &[150])));
    assert!(c.state.outbox.is_empty());
    assert!(c.state.seen_through.is_empty(), "seen_through is noted only once a Read goes");
    let saved = store.last().expect("mark_seen persisted the lowered badge");
    assert_eq!(saved.state.unread, 1);
    assert!(!saved.state.unread_at.contains_key(&t1));
    assert_eq!(saved.state.unread_at.get(&t2), Some(&unread(0, &[150])));

    // Calling mark_seen again for the already-cleared thread does nothing and does not persist again.
    let store2 = attach_store(&mut c);
    c.mark_seen(&[t1]).unwrap();
    assert!(store2.last().is_none());
    assert_eq!(c.unread(), 1);
}

/// Past `UNREAD_KEPT` Yos in one thread, `unread_at` keeps the newest `UNREAD_KEPT` times and counts the dropped
/// ones in `older`: a read that removes no kept time leaves `older` alone, and one that covers any kept time drops
/// `older` too (so reading through all of them lowers `unread` to 0).
#[test]
fn unread_at_counts_older_past_cap_so_a_read_lowers_unread_to_zero() {
    let (mut a, mut b) = sibling_pair();
    let extra: u32 = 5;
    let total = siblings::UNREAD_KEPT as u32 + extra;
    let peer = [15; 16];
    let peer_hex = hex(&peer);
    for i in 1..=total {
        receive_yo(&mut b, &peer_hex, u64::from(i) * 10);
    }
    assert_eq!(b.unread(), total);
    let kept = &b.state.unread_at[&peer_hex];
    assert_eq!(kept.older, extra);
    assert_eq!(kept.at.len(), siblings::UNREAD_KEPT);
    assert_eq!(kept.at.first(), Some(&(u64::from(extra + 1) * 10)));
    assert_eq!(kept.at.last(), Some(&(u64::from(total) * 10)));

    // A partial read below every kept time removes nothing and leaves `older` alone.
    send_read(&mut a, &mut b, peer, u64::from(extra) * 10);
    assert_eq!(b.unread(), total);
    assert_eq!(b.state.unread_at[&peer_hex].older, extra);
    assert_eq!(b.state.unread_at[&peer_hex].at.len(), siblings::UNREAD_KEPT);

    // Reading through all of them drops the kept times and `older` together, lowering unread to 0.
    send_read(&mut a, &mut b, peer, u64::from(total) * 10);
    assert_eq!(b.unread(), 0);
    assert!(!b.state.unread_at.contains_key(&peer_hex));

    // A partial read that removes the smallest kept time also clears `older`, leaving only the newer kept times.
    let peer2 = [16; 16];
    let peer2_hex = hex(&peer2);
    for i in 1..=total {
        receive_yo(&mut b, &peer2_hex, u64::from(i) * 10);
    }
    send_read(&mut a, &mut b, peer2, u64::from(extra + 1) * 10);
    assert_eq!(b.unread(), siblings::UNREAD_KEPT as u32 - 1);
    assert_eq!(b.state.unread_at[&peer2_hex].older, 0);
    assert_eq!(b.state.unread_at[&peer2_hex].at.len(), siblings::UNREAD_KEPT - 1);
    send_read(&mut a, &mut b, peer2, u64::from(total) * 10);
    assert_eq!(b.unread(), 0);
    assert!(!b.state.unread_at.contains_key(&peer2_hex));
}

/// The badge is in step between two devices over several hundred chats: what one showed goes from the other's count.
#[test]
fn the_unread_count_follows_a_siblings_reads_over_many_chats() {
    let mut c = phone(1, 1);
    let id_of = |i: u16| {
        let mut bytes = [0u8; 16];
        bytes[..2].copy_from_slice(&i.to_be_bytes());
        bytes
    };
    let chats = 600;
    for i in 1..=chats {
        c.push_event(Event::Message { user: hex(&id_of(i)), sent_at_ms: u64::from(i), content: Demo::Ping });
    }
    let reads: Vec<Read> =
        (1..=chats).map(|i| Read { user: Some(id_of(i)), group: None, through_sent_at: u64::from(i) }).collect();
    for (n, chunk) in reads.chunks(oyip::seal::control::MAX_READ).enumerate() {
        assert_eq!(c.unread() as usize, usize::from(chats) - n * oyip::seal::control::MAX_READ);
        let plain = Plain { to: None, content: Vec::new().into() };
        let content = Demo::Control(Control::Sync(SyncMessage::Read(chunk.to_vec())));
        c.receive_sibling(plain, Message { sent_at_ms: 1, group: None, content }).unwrap();
    }
    assert_eq!(c.unread(), 0);
}

/// `unread_at` stays bounded to `UNREAD_THREADS` while `last_in` and `seen_through` stay bounded to `KEPT_THREADS`,
/// each dropping the thread with the oldest newest time while `unread` keeps the full count.
#[test]
fn unread_at_and_seen_through_stay_within_their_thread_bounds() {
    let mut c = phone(1, 1);
    let id_of = |i: usize| {
        let mut bytes = [0u8; 16];
        bytes[..8].copy_from_slice(&(i as u64).to_be_bytes());
        bytes
    };
    let deliver_reads = |c: &mut Client, range: std::ops::RangeInclusive<usize>| {
        let reads: Vec<Read> =
            range.map(|i| Read { user: Some(id_of(i)), group: None, through_sent_at: i as u64 * 10 }).collect();
        for chunk in reads.chunks(oyip::seal::control::MAX_READ) {
            let plain = Plain { to: None, content: Vec::new().into() };
            let message = Message {
                sent_at_ms: 1,
                group: None,
                content: Demo::Control(Control::Sync(SyncMessage::Read(chunk.to_vec()))),
            };
            c.receive_sibling(plain, message).unwrap();
        }
    };

    let unread_count = siblings::UNREAD_THREADS + 2;
    for i in 1..=unread_count {
        c.push_event(Event::Message { user: hex(&id_of(i)), sent_at_ms: i as u64 * 10, content: Demo::Ping });
    }
    assert_eq!(c.unread(), unread_count as u32);
    assert_eq!(c.state.unread_at.len(), siblings::UNREAD_THREADS);
    assert_eq!(c.state.last_in.len(), siblings::KEPT_THREADS);
    assert!(!c.state.unread_at.contains_key(&hex(&id_of(1))));
    assert!(!c.state.unread_at.contains_key(&hex(&id_of(2))));
    assert!(c.state.unread_at.contains_key(&hex(&id_of(3))));
    assert!(c.state.unread_at.contains_key(&hex(&id_of(unread_count))));

    deliver_reads(&mut c, 1..=unread_count);
    // Threads 1 and 2 were evicted from unread_at, so reading all threads left those 2 counted.
    assert_eq!(c.unread(), 2);
    assert!(c.state.unread_at.is_empty());
    assert_eq!(c.state.seen_through.len(), siblings::KEPT_THREADS);

    let kept_count = siblings::KEPT_THREADS + 2;
    for i in (unread_count + 1)..=kept_count {
        c.note_in(&hex(&id_of(i)), i as u64 * 10);
    }
    deliver_reads(&mut c, (unread_count + 1)..=kept_count);
    assert_eq!(c.state.last_in.len(), siblings::KEPT_THREADS);
    assert!(!c.state.last_in.contains_key(&hex(&id_of(1))));
    assert!(!c.state.last_in.contains_key(&hex(&id_of(2))));
    assert_eq!(c.state.seen_through.len(), siblings::KEPT_THREADS);
    assert!(!c.state.seen_through.contains_key(&hex(&id_of(1))));
    assert!(!c.state.seen_through.contains_key(&hex(&id_of(2))));
    assert_eq!(c.state.seen_through.get(&hex(&id_of(3))), Some(&30));
    assert_eq!(c.state.seen_through.get(&hex(&id_of(kept_count))), Some(&(kept_count as u64 * 10)));
}

/// A late Yo with `sent_at <= seen_through` lowers `seen_through` below it, so `mark_seen` on one sibling sends
/// `Read` again and the other lowers its badge and reports the thread via `take_seen`.
#[test]
fn late_yo_lowers_seen_through_so_mark_seen_syncs_read_again() {
    let (mut a, mut b) = sibling_pair();
    a.state.own_roster_at = (a.clock)().max(1);
    let peer = [10; 16];
    let h = hex(&peer);
    for at in [100, 200] {
        receive_yo(&mut a, &h, at);
        receive_yo(&mut b, &h, at);
    }
    assert_eq!(a.unread(), 2);
    assert_eq!(b.unread(), 2);

    // A marks seen through 200: Read goes to B and clears B's badge.
    a.mark_seen(std::slice::from_ref(&h)).unwrap();
    assert_eq!(a.unread(), 0);
    assert_eq!(a.state.seen_through.get(&h), Some(&200));
    assert_eq!(a.state.outbox.len(), 1);
    let slot = b.state.device_number;
    let item = a.state.outbox.pop_front().unwrap();
    receive(&mut b, for_device(&item.payloads, slot)).unwrap();
    assert_eq!(b.unread(), 0);
    assert_eq!(b.state.seen_through.get(&h), Some(&200));
    assert_eq!(b.take_seen().unwrap(), vec![(h.clone(), 200)]);

    // A late Yo at 180 arrives on both siblings: both count it and lower seen_through below 180.
    receive_yo(&mut a, &h, 180);
    receive_yo(&mut b, &h, 180);
    assert_eq!(a.unread(), 1);
    assert_eq!(b.unread(), 1);
    assert_eq!(a.state.seen_through.get(&h), Some(&179));
    assert_eq!(b.state.seen_through.get(&h), Some(&179));

    // A marks seen again: since last_in (200) > seen_through (179), Read(200) goes again and clears B's badge and
    // notifies B's app via take_seen.
    a.mark_seen(std::slice::from_ref(&h)).unwrap();
    assert_eq!(a.unread(), 0);
    assert_eq!(a.state.seen_through.get(&h), Some(&200));
    assert_eq!(a.state.outbox.len(), 1);
    let item = a.state.outbox.pop_front().unwrap();
    receive(&mut b, for_device(&item.payloads, slot)).unwrap();
    assert_eq!(b.unread(), 0);
    assert_eq!(b.state.seen_through.get(&h), Some(&200));
    assert_eq!(b.take_seen().unwrap(), vec![(h.clone(), 200)]);

    // Marking seen again with no further Yo sends nothing.
    a.mark_seen(&[h]).unwrap();
    assert!(a.state.outbox.is_empty());
}

/// Reads waiting for the app (`seen_due`) keep the furthest: a read through less, after a late Yo lowered the
/// watermark, does not shrink what the app clears when it next asks.
#[test]
fn a_waiting_clear_keeps_the_furthest_read() {
    let (mut a, mut b) = sibling_pair();
    let peer = [10; 16];
    let h = hex(&peer);
    receive_yo(&mut b, &h, 200);
    send_read(&mut a, &mut b, peer, 200);
    receive_yo(&mut b, &h, 100);
    send_read(&mut a, &mut b, peer, 150);
    assert_eq!(b.take_seen().unwrap(), vec![(h, 200)]);
    assert_eq!(b.unread(), 0);
}

/// A stateless account sends neither delivery receipts nor sent-transcripts to its other devices (spec 4.3); a
/// normal account still sends both, and a silent stateless sibling still decrypts repeated messages from the same
/// sender without ever replying.
#[test]
fn stateless_account_skips_receipts_and_transcripts_while_normal_keeps_both() {
    for stateless in [true, false] {
        let (mut a, mut b) = sibling_pair();
        let mut sender = phone(7, 17);
        let bot_id = a.user_id().to_owned();
        let bot_key = a.my_account_key();
        let sender_id = sender.user_id().to_owned();
        let sender_key = sender.my_account_key();
        sender.take_devices(&bot_id, bot_key, &[rostered(&a), rostered(&b)], Some("PING".into())).unwrap();
        sender.take_bundles(&bot_id, bot_key, &[bundle(&mut a), bundle(&mut b)]).unwrap();
        for inst in [&mut a, &mut b] {
            inst.take_devices(&sender_id, sender_key, &[rostered(&sender)], Some("Alice".into())).unwrap();
            inst.take_bundles(&sender_id, sender_key, &[bundle(&mut sender)]).unwrap();
            inst.state.contacts.get_mut(&sender_id).unwrap().accepted = true;
            inst.state.stateless = stateless;
        }

        // Five messages from sender to both bot devices; b never replies.
        for step in 1..=5u64 {
            let plain = encode(&Plain {
                to: None,
                content: Message { sent_at_ms: 100 + step, group: None, content: Demo::Ping }.encode().unwrap().into(),
            });
            let (copies, _) = sender.encrypt_for(&bot_id, &plain, false, &[]).unwrap();
            let (a_dev, b_dev) = (a.state.device_number, b.state.device_number);
            receive(&mut a, for_device(&copies, a_dev)).unwrap();
            receive(&mut b, for_device(&copies, b_dev)).unwrap();
        }
        let a_msgs = a.state.events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
        let b_msgs = b.state.events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
        assert_eq!((a_msgs, b_msgs), (5, 5), "both bot devices opened all 5 messages (stateless={stateless})");
        assert_eq!(a.state.contacts[&sender_id].receipt_due, !stateless, "a receipt_due (stateless={stateless})");
        assert_eq!(b.state.contacts[&sender_id].receipt_due, !stateless, "b receipt_due (stateless={stateless})");
        a.answer_due().unwrap();
        b.answer_due().unwrap();
        let a_receipts = a.state.outbox.iter().filter(|m| m.user == sender_id).count();
        let b_receipts = b.state.outbox.iter().filter(|m| m.user == sender_id).count();
        assert_eq!(a_receipts, usize::from(!stateless), "a receipts (stateless={stateless})");
        assert_eq!(b_receipts, usize::from(!stateless), "b receipts (stateless={stateless})");

        // Sending a 1:1 reply queues a sent-transcript to siblings only on a normal account.
        a.state.outbox.clear();
        a.queue(std::slice::from_ref(&sender_id), None, Demo::Ping).unwrap();
        let to_peer = a.state.outbox.iter().filter(|m| m.user == sender_id).count();
        let transcripts = a.state.outbox.iter().filter(|m| m.user == bot_id).count();
        assert_eq!(to_peer, 1, "reply to sender (stateless={stateless})");
        assert_eq!(transcripts, usize::from(!stateless), "sent-transcript (stateless={stateless})");

        // Group messages also set receipt_due only on a normal account.
        let group_key = [9u8; 32];
        let gid = groups::group_id_of(&group_key);
        a.state.groups.insert(
            gid,
            state::Group {
                key: oyip::b64(&group_key),
                revision: 1,
                name: "G".into(),
                members: vec![bot_id.clone(), sender_id.clone()],
                accepted: true,
                left: false,
                ..Default::default()
            },
        );
        a.state.contacts.get_mut(&sender_id).unwrap().receipt_due = false;
        a.group_yo(
            &sender_id,
            &[17; 32],
            oyip::seal::control::GroupTag { key: group_key, revision: 1 },
            500,
            Demo::Ping,
        )
        .unwrap();
        assert_eq!(a.state.contacts[&sender_id].receipt_due, !stateless, "group receipt_due (stateless={stateless})");
    }

    // Turning stateless clears any receipt already due from before, while reapplying it keeps a healing receipt
    // due from a decryption error, and a subsequent message on a stateless device does not clear it either.
    let mut c = phone(8, 1);
    let peer = hex(&[9; 16]);
    c.state.contacts.insert(peer.clone(), Contact { accepted: true, receipt_due: true, ..Default::default() });
    c.set_stateless().unwrap();
    assert!(!c.state.contacts[&peer].receipt_due);
    c.state.contacts.get_mut(&peer).unwrap().receipt_due = true;
    c.set_stateless().unwrap();
    assert!(c.state.contacts[&peer].receipt_due, "reapplying set_stateless keeps healing receipt");
    let yo = Message { sent_at_ms: 900, group: None, content: Demo::Ping };
    c.received(&peer, &[19; 32], b"after-heal", yo).unwrap();
    assert!(c.state.contacts[&peer].receipt_due, "subsequent message keeps healing receipt");
}

/// An envelope that names a contact without a name but does not open asks the hub nothing: a forger does not make this
/// device look anyone up, and the contact's own next one still learns the name.
#[test]
fn a_name_is_asked_only_for_a_message_that_opened() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct Counting(AtomicUsize);
    impl Transport for Counting {
        fn request(&self, _: &str, _: &str, _: &[(String, String)], _: &[u8]) -> std::result::Result<Response, String> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(Response { status: status::NOT_FOUND, body: vec![] })
        }
    }
    let (mut from, mut to) = (phone(1, 1), phone(2, 2));
    let (user, me) = (from.user_id().to_owned(), to.user_id().to_owned());
    to.take_devices(&user, from.my_account_key(), &[rostered(&from)], None).unwrap();
    from.take_devices(&me, to.my_account_key(), &[rostered(&to)], None).unwrap();
    from.take_bundles(&me, to.my_account_key(), &[bundle(&mut to)]).unwrap();
    let asked = Arc::new(Counting(AtomicUsize::new(0)));
    to.transport = asked.clone();
    let (made, _) = from.encrypt_for(&me, &plaintext(None, Demo::Ping), false, &[]).unwrap();
    let mut forged: Payload = decode(&made[0].payload).unwrap();
    forged.copies[0].kind = 99;
    let _ = receive(&mut to, &encode(&forged));
    assert!(to.state.events.is_empty());
    assert_eq!((asked.0.load(Ordering::SeqCst), to.names_asked.len()), (0, 0));
    receive(&mut to, &made[0].payload).unwrap();
    assert_eq!(asked.0.load(Ordering::SeqCst), 1, "asked with the one that opened");
}

/// What the hub says of a device of one account says nothing of another's with the same key, and does not end it here.
#[test]
fn a_removed_device_is_its_accounts_alone() {
    struct Hub(api::LookupResult);
    impl Transport for Hub {
        fn request(
            &self,
            _: &str,
            path: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<Response, String> {
            let body = match path == api::LOOKUP {
                true => encode(&api::LookupNamed { found: self.0.clone(), username: Some(b"Peer".as_slice().into()) }),
                false => encode(&api::Inbox { items: vec![], prekeys_left: 10 }),
            };
            Ok(Response { status: 200, body })
        }
    }
    let (mut c, mut p) = (phone(1, 1), phone(2, 2));
    c.state.storage_fetched = true;
    let (user, other, key) = (p.user_id().to_owned(), hex(&[9; 16]), p.state.device_key);
    c.transport = Arc::new(Hub(api::LookupResult {
        user_id: [2; 16],
        account_key: p.my_account_key(),
        devices: vec![rostered(&p)],
        bundles: vec![bundle(&mut p)],
    }));
    c.start_chat(&Handle::user(&[2; 16])).unwrap();
    c.enqueue(&user, plaintext(None, Demo::Ping));
    c.deliveries().unwrap();
    let device = crate::state::Slot { key, slot: p.state.device_number };
    assert!(c.records.usable(&c.address(&user, device.slot).unwrap()));
    c.told_removed(&other, &[api::RemovedDevice { key, at_ms: u64::MAX }]);
    c.device_gone(&user, device).unwrap();
    assert!(c.is_gone(&user, &device));
    assert_eq!(c.state.gone_devices[0].removed, None);
    c.told_removed(&user, &[api::RemovedDevice { key, at_ms: 7 }]);
    c.told_removed(&other, &[api::RemovedDevice { key, at_ms: u64::MAX }]);
    // The other account's device, in a session of its own.
    let mut o = phone(9, 2);
    o.state.device_key = key;
    c.take_devices(&other, o.my_account_key(), &[rostered(&o)], None).unwrap();
    c.take_bundles(&other, o.my_account_key(), &[bundle(&mut o)]).unwrap();
    let at = c.address(&other, device.slot).unwrap();
    assert_eq!(o.state.device_number, device.slot);
    c.encrypt_for(&other, &plaintext(None, Demo::Ping), false, &[]).unwrap();
    assert!(c.records.usable(&at));
    c.device_gone(&other, device).unwrap();
    assert_eq!(c.state.gone_devices.iter().map(|g| g.removed).collect::<Vec<_>>(), [Some(7), Some(u64::MAX)]);
    c.device_back(&other, device).unwrap();
    assert!(c.records.usable(&at) && !c.is_gone(&other, &device));
    assert!(c.is_gone(&user, &device));
    assert_eq!(c.state.gone_devices[0].removed, Some(7));
    let back = c.address(&user, device.slot).unwrap();
    assert!(!c.records.usable(&back));
    c.device_back(&user, device).unwrap();
    assert!(c.records.usable(&back), "its own session");
}

/// The device whose message makes this one ask the hub is asked after, whatever else is known of its account.
#[test]
fn the_device_that_wrote_is_asked_after_first() {
    struct Asked(Mutex<Vec<api::Lookup>>);
    impl Transport for Asked {
        fn request(
            &self,
            _: &str,
            path: &str,
            _: &[(String, String)],
            body: &[u8],
        ) -> std::result::Result<Response, String> {
            if path == api::LOOKUP {
                self.0.lock().unwrap().push(decode(body).unwrap());
            }
            Ok(Response { status: status::NOT_FOUND, body: vec![] })
        }
    }
    let (mut from, mut to) = (phone(1, 1), phone(2, 2));
    let (user, me) = (from.user_id().to_owned(), to.user_id().to_owned());
    to.take_devices(&user, from.my_account_key(), &[rostered(&from)], None).unwrap();
    from.take_devices(&me, to.my_account_key(), &[rostered(&to)], None).unwrap();
    from.take_bundles(&me, to.my_account_key(), &[bundle(&mut to)]).unwrap();
    let (made, _) = from.encrypt_for(&me, &plaintext(None, Demo::Ping), false, &[]).unwrap();
    to.state.contacts.get_mut(&user).unwrap().devices =
        (1..=16).map(|n| crate::state::Slot { key: [100 + n; 32], slot: n }).collect();
    let hub = Arc::new(Asked(Mutex::default()));
    to.transport = hub.clone();
    let _ = receive(&mut to, &made[0].payload);
    let key = from.state.device_key;
    let asked_for_it = || {
        let asked = std::mem::take(&mut *hub.0.lock().unwrap());
        assert_eq!(asked.len(), 1);
        assert!(asked[0].except.contains(&key) && asked[0].except.len() == 16);
    };
    asked_for_it();

    // So also when what it sent does not open.
    let payload: Payload = decode(&made[0].payload).unwrap();
    assert!(!to.hub_lists(&user, &payload, None).unwrap());
    asked_for_it();

    // And when it is gone, among more that are than one lookup names.
    let (mut from, mut to) = (phone(1, 1), phone(2, 2));
    from.take_devices(&me, to.my_account_key(), &[rostered(&to)], None).unwrap();
    to.take_devices(&user, from.my_account_key(), &[rostered(&from)], None).unwrap();
    to.take_bundles(&user, from.my_account_key(), &[bundle(&mut from)]).unwrap();
    let (made, _) = to.encrypt_for(&user, &plaintext(None, Demo::Ping), false, &[]).unwrap();
    receive(&mut from, &made[0].payload).unwrap();
    let (made, _) = from.encrypt_for(&me, &plaintext(None, Demo::Ping), false, &[]).unwrap();
    to.take_devices(&user, from.my_account_key(), &[], None).unwrap();
    let gone = to.state.gone_devices[0].clone();
    for n in 1..=16 {
        let mut other = gone.clone();
        other.device = crate::state::Slot { key: [100 + n; 32], slot: 1 + n };
        to.state.gone_devices.insert(0, other);
    }
    to.transport = hub.clone();
    let opened = [&user_bytes(&user).unwrap()[..], &made[0].payload].concat();
    let _ = to.receive(&opened, &mut Default::default(), &mut false);
    asked_for_it();
}

/// What comes again while it waits has one time, the first.
#[test]
fn a_payload_parked_again_keeps_one_time() {
    let mut c = phone(1, 1);
    for at in [5, 6, 7] {
        c.park(vec![1; 40], at);
    }
    assert_eq!(c.state.deferred_at.iter().map(|(_, at)| *at).collect::<Vec<_>>(), [5]);
    assert_eq!(c.parked_at(&[1; 40]), Some(5));
}

/// A Yo with which a device began its session, read only after its account removed it: shown like any other the hub took
/// well before, and never one it took later, which uses up none of this device's prekeys.
#[test]
fn the_first_yo_of_a_device_removed_meanwhile_is_shown() {
    let one_time = |c: &Client| c.records.export().unwrap().keys().filter(|k| k.starts_with("p/")).count();
    let shown = |taken: u64| {
        let (mut from, mut to) = (phone(2, 2), phone(1, 1));
        let (user, me) = (from.user_id().to_owned(), to.user_id().to_owned());
        from.take_devices(&me, to.my_account_key(), &[rostered(&to)], None).unwrap();
        from.take_bundles(&me, to.my_account_key(), &[bundle(&mut to)]).unwrap();
        let (made, _) = from.encrypt_for(&me, &plaintext(None, Demo::Ping), false, &[]).unwrap();
        // Known here by a session this device began, as after a delivery answered with their list.
        to.take_devices(&user, from.my_account_key(), &[rostered(&from)], None).unwrap();
        to.take_bundles(&user, from.my_account_key(), &[bundle(&mut from)]).unwrap();
        to.encrypt_for(&user, &plaintext(None, Demo::Ping), false, &[]).unwrap();
        let device = crate::state::Slot { key: from.state.device_key, slot: from.state.device_number };
        to.told_removed(&user, &[api::RemovedDevice { key: device.key, at_ms: 20_000 }]);
        to.take_devices(&user, from.my_account_key(), &[], None).unwrap();
        let prekeys = one_time(&to);
        to.received_ms = Some(taken);
        let opened = [&user_bytes(&user).unwrap()[..], &made[0].payload].concat();
        to.receive(&opened, &mut Default::default(), &mut false).unwrap();
        let again = to.receive(&opened, &mut Default::default(), &mut false);
        assert!(again.is_ok());
        assert!(!to.records.usable(&to.address(&user, device.slot).unwrap()), "nothing goes to it");
        let yos = to.state.events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
        (yos, prekeys - one_time(&to))
    };
    assert_eq!(shown(10_000), (1, 1));
    assert_eq!(shown(15_000), (0, 0), "within the margin");
    assert_eq!(shown(30_000), (0, 0), "after its removal");
}

/// Many strangers wrote while the app was closed: a guest past its limit lets the oldest Yos go, never who they are from
/// (told once only), and keeps the newest Yo, which it is about to show.
#[test]
fn past_the_limit_a_guest_lets_yos_go_and_no_new_chat() {
    let mut c = phone(1, 1);
    c.guest_events = Some(0);
    let yo = |user: String, sent_at_ms| Event::Message { user, sent_at_ms, content: Demo::Ping };
    let (mut told, mut shown) = (0, 0);
    let strangers = GUEST_EVENTS as u64 / 2 + 26;
    for at in 0..strangers {
        let user = format!("{at:032x}");
        c.state.events.extend([Event::NewChat { user: user.clone() }, yo(user, at)]);
        c.bound_guest_events();
        // Each call hands out what came since the last one, however much went before it.
        let new = &c.state.events[c.guest_events.unwrap()..];
        told += new.iter().filter(|e| matches!(e, Event::NewChat { .. })).count() as u64;
        shown += new.iter().filter(|e| matches!(e, Event::Message { .. })).count() as u64;
        c.guest_events = Some(c.state.events.len());
    }
    assert_eq!((told, shown), (strangers, strangers));
    let count = |c: &Client, yos| c.state.events.iter().filter(|e| matches!(e, Event::Message { .. }) == yos).count();
    assert_eq!((c.state.events.len(), count(&c, false) as u64), (GUEST_EVENTS, strangers));
    assert!(matches!(
        c.state.events.iter().find(|e| matches!(e, Event::Message { .. })),
        Some(Event::Message { sent_at_ms: 52, .. })
    ));
    assert_eq!(c.dropped, 52);
    // Nothing but new chats left to go: still bounded, and the newest Yo stays.
    for at in 0..GUEST_EVENTS as u64 {
        c.state.events.extend([Event::NewChat { user: format!("{at:032x}") }, yo("ab".repeat(16), at)]);
    }
    c.bound_guest_events();
    assert_eq!((c.state.events.len(), count(&c, true)), (GUEST_EVENTS, 1));
    assert!(
        matches!(c.state.events.last(), Some(Event::Message { sent_at_ms, .. }) if *sent_at_ms == GUEST_EVENTS as u64 - 1)
    );
}

/// A hub with one envelope at two of its nodes, whose copies do not know of each other: each answer of the inbox as
/// scripted, by the ids it hands out, and what was acknowledged.
struct Doubled {
    envelope: Vec<u8>,
    answers: Mutex<std::collections::VecDeque<(u16, Vec<u64>)>>,
    acked: Mutex<Vec<Vec<u64>>>,
}

impl Transport for Doubled {
    fn request(
        &self,
        method: &str,
        path: &str,
        _: &[(String, String)],
        body: &[u8],
    ) -> std::result::Result<Response, String> {
        match (method, path) {
            ("GET", path) if path.starts_with("/v1/inbox?") => {
                let (status, ids) = self.answers.lock().unwrap().pop_front().unwrap_or((200, Vec::new()));
                let item = |id| api::InboxItem { id, received_ms: 5_000, envelope: self.envelope.clone().into() };
                let items = ids.into_iter().map(item).collect();
                Ok(Response { status, body: encode(&api::Inbox { items, prekeys_left: 100 }) })
            }
            ("POST", api::INBOX_ACK) => {
                self.acked.lock().unwrap().push(decode::<api::Ack>(body).unwrap().ids);
                Ok(Response { status: status::NO_CONTENT, body: Vec::new() })
            }
            _ => Err("offline".into()),
        }
    }
}

/// `payload` as a device gets a message to several accounts (`envelope::KEPT_ONCE`), and the root it is checked
/// against.
fn kept_once(from: &Client, to: &Client, payload: &[u8]) -> (Vec<u8>, Key) {
    use libsignal_protocol::{
        sealed_sender_multi_recipient_encrypt, Aci, CiphertextMessageType, ContentHint, KeyPair,
        SealedSenderV2SentMessage, SenderCertificate, ServerCertificate, SessionStore,
        UnidentifiedSenderMessageContent,
    };
    let [root, server] = [0; 2].map(|_| KeyPair::generate(&mut rand::rng()));
    let signer = ServerCertificate::new(1, server.public_key, &root.private_key, &mut rand::rng()).unwrap();
    let own = identity::account_pair(&from.state.account_secret).unwrap();
    let certificate = SenderCertificate::new(
        Aci::from_uuid_bytes(user_bytes(from.user_id()).unwrap()).service_id_string(),
        None,
        *own.public_key(),
        DeviceId::new(from.state.device_number).unwrap(),
        Timestamp::from_epoch_millis(10_000),
        signer,
        &server.private_key,
        &mut rand::rng(),
    )
    .unwrap();
    let at = from.address(to.user_id(), to.state.device_number).unwrap();
    let session = signal::now(from.records.sessions.load_session(&at)).unwrap().unwrap();
    let make = |size: usize| {
        let contents = oyip::seal::envelope::pad(payload, &[size]).map_err(|_| Error::Protocol("too large"))?;
        let kind = CiphertextMessageType::Plaintext;
        let content =
            UnidentifiedSenderMessageContent::new(kind, certificate.clone(), contents, ContentHint::Default, None);
        let sent = signal::now(sealed_sender_multi_recipient_encrypt(
            &[&at],
            &[&session],
            [],
            &content.unwrap(),
            &from.records.identities,
            &mut rand::rng(),
        ))
        .map_err(signal::signal)?;
        let sent = SealedSenderV2SentMessage::parse(&sent).map_err(signal::signal)?;
        let received = sent.received_message_parts_for_recipient(&sent.recipients[0]).as_ref().concat();
        Ok(received)
    };
    let envelope =
        oyip::seal::sealed::seal(&oyip::seal::envelope::BUCKETS, payload.len(), make, Error::Protocol("too large"))
            .unwrap();
    assert_eq!(envelope[0], oyip::seal::envelope::KEPT_ONCE);
    (envelope, root.public_key.public_key_bytes().try_into().unwrap())
}

/// One envelope that lies at two nodes of the hub under one id, so that it comes twice in one answer, in the two halves
/// of one, in a later answer, and after the app was closed and opened again: the app is told of it once, and each
/// answer that has it is acknowledged once, which ends it wherever it came from.
#[test]
fn an_envelope_that_lies_twice_at_the_hub_is_one_message() {
    const ID: u64 = 7;
    // Each a sync: the answers of the inbox it reads, and whether the app is closed and opened again before it.
    type Syncs<'a> = &'a [(&'a [(u16, &'a [u64])], bool)];
    let (one, both, none): (&[u64], &[u64], &[u64]) = (&[ID], &[ID, ID], &[]);
    let cases: [(&str, Syncs); 6] = [
        ("in one answer", &[(&[(200, both)], false)]),
        ("in the halves of one", &[(&[(206, one), (200, one)], false)]),
        ("in a later one", &[(&[(200, one)], false), (&[(200, none)], false), (&[(200, one)], false)]),
        ("in a later one, opened again", &[(&[(200, one)], false), (&[(200, one)], true)]),
        ("twice, then twice opened again", &[(&[(200, both)], false), (&[(200, both)], true)]),
        (
            "in halves, then again and opened again",
            &[(&[(206, one), (200, one)], false), (&[(200, one)], false), (&[(206, both), (200, one)], true)],
        ),
    ];
    for (case, syncs) in cases {
        let (mut from, mut to) = (phone(2, 2), phone(1, 1));
        let (user, me) = (from.user_id().to_owned(), to.user_id().to_owned());
        from.take_devices(&me, to.my_account_key(), &[rostered(&to)], None).unwrap();
        from.take_bundles(&me, to.my_account_key(), &[bundle(&mut to)]).unwrap();
        to.take_devices(&user, from.my_account_key(), &[rostered(&from)], None).unwrap();
        let (made, _) = from.encrypt_for(&me, &plaintext(None, Demo::Ping), false, &[]).unwrap();
        let (envelope, root) = kept_once(&from, &to, &made[0].payload);
        let hub = Arc::new(Doubled { envelope, answers: Mutex::default(), acked: Mutex::default() });
        let ready = |c: &mut Client| {
            c.set_trust_roots(vec![root]);
            c.state.storage_fetched = true;
            c.state.own_roster_at = wall_ms();
        };
        let store = attach_store(&mut to);
        to.transport = hub.clone();
        ready(&mut to);

        let (mut shown, mut acks) = (0, 0);
        for (answers, opened_again) in syncs {
            if *opened_again {
                to = Client::restore(hub.clone(), &store.last().expect("saved")).unwrap();
                to.keep_in(store.clone(), [0; 32]);
                ready(&mut to);
            }
            hub.answers.lock().unwrap().extend(answers.iter().map(|(status, ids)| (*status, ids.to_vec())));
            let events = to.sync(0).unwrap();
            shown += events.iter().filter(|e| matches!(e, Event::Message { .. })).count();
            to.acknowledge_events();
            // The acknowledgement is part of what follows a sync; the rest of that needs a network.
            let _ = to.after_sync();
            assert!(hub.answers.lock().unwrap().is_empty(), "{case}: all of it was read");
            acks += usize::from(answers.iter().any(|(_, ids)| !ids.is_empty()));
            let acked = hub.acked.lock().unwrap();
            assert_eq!(acked.len(), acks, "{case}: one acknowledgement for each sync that had it: {acked:?}");
            assert!(acked.iter().all(|ids| !ids.is_empty() && ids.iter().all(|id| *id == ID)), "{case}: {acked:?}");
        }
        assert_eq!((shown, to.dropped()), (1, 0), "{case}: one message, nothing dropped");
    }
}
