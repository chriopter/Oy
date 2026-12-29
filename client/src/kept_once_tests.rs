//! A group's messages encrypted once (spec 3.4) as they are received, without a network: made as a sender makes them.
use super::device_tests::{bundle, for_device, phone, rostered, Client};
use super::*;
use crate::demo::Demo;
use crate::receipts::Receipts;
use crate::state::Waiting;
use libsignal_protocol::{
    KeyPair, PrivateKey, SealedSenderV2SentMessage, SenderCertificate, ServerCertificate, SessionStore,
};
use oyip::seal::control::{self, GroupTag};
use oyip::seal::envelope::{GroupPayload, GROUP_PAYLOAD};
use std::sync::atomic::{AtomicU64, Ordering};

const GROUP: [u8; 32] = [9; 32];
const START: u64 = 1_800_000_000_000;

pub(super) fn group_id() -> String {
    groups::group_id_of(&GROUP)
}

pub(super) fn tag(revision: u32) -> GroupTag {
    GroupTag { key: GROUP, revision }
}

/// One that receives, and those who write to the same group, each with a session with it.
pub(super) struct World {
    pub(super) me: Client,
    pub(super) them: Vec<Client>,
    clock: Arc<AtomicU64>,
    inbox: u64,
}

fn certificate(of: &Client) -> SenderCertificate {
    let rng = &mut rand::rng();
    let root = PrivateKey::deserialize(&oyip::seal::envelope::TEST_TRUST_ROOT).unwrap();
    let server = KeyPair::generate(rng);
    let signer = ServerCertificate::new(1, server.public_key, &root, rng).unwrap();
    let own = identity::account_pair(&of.state.account_secret).unwrap();
    let address = of.local_address().unwrap();
    let until = libsignal_protocol::Timestamp::from_epoch_millis(START * 2);
    let (name, device) = (address.name().to_owned(), address.device_id());
    SenderCertificate::new(name, None, *own.public_key(), device, until, signer, &server.private_key, rng).unwrap()
}

/// `them`: account and device number of each writer.
pub(super) fn world(them: &[(u8, u8)]) -> World {
    let clock = Arc::new(AtomicU64::new(START));
    let timed = |mut c: Client| {
        let clock = clock.clone();
        c.clock = Arc::new(move || clock.load(Ordering::SeqCst));
        let root = PrivateKey::deserialize(&oyip::seal::envelope::TEST_TRUST_ROOT).unwrap();
        c.trust_roots = vec![root.public_key().unwrap().public_key_bytes().try_into().unwrap()];
        c.state.storage_fetched = true;
        c
    };
    let mut me = timed(phone(1, 1));
    let mut them: Vec<Client> = them.iter().map(|(account, number)| timed(phone(*account, *number))).collect();
    let my_id = me.user_id().to_owned();
    let mut members: Vec<String> = them.iter().map(|t| t.user_id().to_owned()).chain([my_id.clone()]).collect();
    members.sort();
    members.dedup();
    let group = state::Group {
        key: hex(&GROUP),
        revision: 1,
        named: 1,
        name: "G".into(),
        members: members.clone(),
        accepted: true,
        ..Default::default()
    };
    me.state.groups.insert(group_id(), group.clone());
    for user in members.iter().filter(|m| **m != my_id) {
        let theirs: Vec<&Client> = them.iter().filter(|t| t.user_id() == user).collect();
        let roster: Vec<_> = theirs.iter().map(|t| rostered(t)).collect();
        me.take_devices(user, theirs[0].my_account_key(), &roster, None).unwrap();
        me.state.contacts.get_mut(user).unwrap().accepted = true;
    }
    for t in &mut them {
        t.take_devices(&my_id, me.my_account_key(), &[rostered(&me)], None).unwrap();
        let bundle = bundle(&mut me);
        t.take_bundles(&my_id, me.my_account_key(), &[bundle]).unwrap();
        t.state.contacts.get_mut(&my_id).unwrap().accepted = true;
        t.state.groups.insert(group_id(), group.clone());
    }
    World { me, them, clock, inbox: 0 }
}

impl World {
    fn now(&self) -> u64 {
        self.clock.load(Ordering::SeqCst)
    }

    pub(super) fn pass(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    fn text(&self, text: &str) -> Message<Demo> {
        Message { sent_at_ms: self.now(), group: Some(tag(1)), content: Demo::Text(text.into()) }
    }

    /// The writer's sender key as it stands.
    pub(super) fn key(&mut self, who: usize) -> Vec<u8> {
        let them = &mut self.them[who];
        let name = signal::distribution(&group_id(), &them.state.device_key);
        signal::chain_key(&them.own_chain(&group_id()).unwrap().record, name).unwrap()
    }

    /// A message encrypted with the writer's chain, one place on.
    fn encrypted(&mut self, who: usize, plain: &[u8]) -> (Vec<u8>, Key) {
        let them = &mut self.them[who];
        let name = signal::distribution(&group_id(), &them.state.device_key);
        let chain = them.own_chain(&group_id()).unwrap();
        let step = signal::chain_encrypt(&chain.record, name, plain).unwrap();
        chain.record = step.record.clone();
        (step.message.clone(), step.key_commit)
    }

    /// The envelope of a `SenderKeyMessage` as this device receives it.
    fn sealed(&self, who: usize, message: &(Vec<u8>, Key), sent_at: u64) -> Vec<u8> {
        self.sealed_as(who, message, sent_at, |_| {})
    }

    fn sealed_as(
        &self,
        who: usize,
        (message, key_commit): &(Vec<u8>, Key),
        sent_at: u64,
        change: impl Fn(&mut GroupPayload),
    ) -> Vec<u8> {
        let them = &self.them[who];
        let device_key = them.state.device_key;
        let mut payload = GroupPayload {
            version: GROUP_PAYLOAD,
            device_key,
            sent_at,
            key_commit: *key_commit,
            message: message.clone().into(),
        };
        change(&mut payload);
        let to = them.address(self.me.user_id(), 1).unwrap();
        let session = signal::now(them.records.sessions.load_session(&to)).unwrap().unwrap();
        let identity = signal::identity_of(&self.me.my_account_key()).unwrap();
        let own = identity::account_pair(&them.state.account_secret).unwrap();
        let group = unhex(&group_id()).unwrap();
        let sent = sealed::seal_once(&certificate(them), &own, &group, &[(to, identity, session)], &encode(&payload));
        let sent = sent.unwrap();
        let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
        let one = parsed.recipients.values().next().unwrap();
        let received = parsed.received_message_parts_for_recipient(one).as_ref().concat();
        received
    }

    /// A text encrypted once; the envelope, its time.
    pub(super) fn once(&mut self, who: usize, text: &str) -> Vec<u8> {
        self.pass(1);
        let (plain, at) = (self.text(text).encode().unwrap(), self.now());
        let message = self.encrypted(who, &plain);
        self.sealed(who, &message, at)
    }

    /// The same over the session; with the writer's sender key, or without.
    pub(super) fn alone(&mut self, who: usize, text: &str, key: Option<Vec<u8>>) -> Vec<u8> {
        self.pass(1);
        let message = self.text(text).encode().unwrap();
        let message = match key {
            Some(key) => control::with_sender_key(&message, &key).unwrap(),
            None => message,
        };
        self.over_session(who, &message)
    }

    pub(super) fn over_session(&mut self, who: usize, message: &[u8]) -> Vec<u8> {
        let plain = encode(&oyip::seal::envelope::Plain { to: None, content: message.to_vec().into() });
        let my_id = self.me.user_id().to_owned();
        let (copies, _) = self.them[who].encrypt_for(&my_id, &plain, false, &[]).unwrap();
        self.enveloped(who, for_device(&copies, 1))
    }

    fn enveloped(&self, who: usize, payload: &[u8]) -> Vec<u8> {
        let them = &self.them[who];
        let own = identity::account_pair(&them.state.account_secret).unwrap();
        let to = signal::identity_of(&self.me.my_account_key()).unwrap();
        sealed::seal(&certificate(them), &own, &to, payload, false).unwrap()
    }

    /// The hub's answer with these, taken in; whether all of them were saved for the acknowledgement.
    pub(super) fn gets(&mut self, envelopes: &[Vec<u8>]) -> Result<()> {
        let received_ms = self.now();
        let items = envelopes.iter().map(|envelope| {
            self.inbox += 1;
            api::InboxItem { id: self.inbox, received_ms, envelope: envelope.clone().into() }
        });
        let inbox = api::Inbox { prekeys_left: 100, items: items.collect() };
        let answer = Response { status: status::OK, body: encode(&inbox) };
        self.me.inbox(answer, 1, false).map(drop)
    }

    /// The texts shown since the last look.
    pub(super) fn shown(&mut self) -> Vec<String> {
        let texts = std::mem::take(&mut self.me.state.events).into_iter().filter_map(|event| match event {
            Event::GroupMessage { content: Demo::Text(text), .. } => Some(text),
            _ => None,
        });
        texts.collect()
    }

    /// Everything but what is saved is gone.
    fn restarts(&mut self) {
        let saved = Saved::of(&self.me.state, &self.me.records.export().unwrap());
        let mut again = Client::restore(self.me.transport.clone(), &saved).unwrap();
        (again.clock, again.trust_roots) = (self.me.clock.clone(), self.me.trust_roots.clone());
        self.me = again;
    }

    /// What this device has due for the writer, given to it; what the writer then sends again.
    pub(super) fn asks(&mut self, who: usize) -> Vec<Vec<u8>> {
        let asks = self.asks_sent(who);
        self.answers(who, &asks)
    }

    /// The envelopes of what this device asks the writer for now.
    fn asks_sent(&mut self, who: usize) -> Vec<Vec<u8>> {
        self.me.answer_due().unwrap();
        let (user, device) = (self.them[who].user_id().to_owned(), self.them[who].state.device_key);
        let asks: Vec<Vec<u8>> = (std::mem::take(&mut self.me.state.outbox).into_iter())
            .filter(|o| o.user == user && o.device == Some(device))
            .map(|o| o.plain)
            .collect();
        asks.iter().map(|ask| self.asking(who, ask)).collect()
    }

    fn asking(&mut self, who: usize, ask: &[u8]) -> Vec<u8> {
        // An ask is of the time the phone shows (`Client::wall`): this world's.
        self.me.skew_ms = self.now() as i64 - wall_ms() as i64;
        let (user, device) = (self.them[who].user_id().to_owned(), self.them[who].state.device_key);
        let (copies, _) = self.me.encrypt_for(&user, ask, true, &[device]).unwrap();
        let own = identity::account_pair(&self.me.state.account_secret).unwrap();
        let to = signal::identity_of(&self.them[who].my_account_key()).unwrap();
        sealed::seal(&certificate(&self.me), &own, &to, for_device(&copies, self.them[who].state.device_number), false)
            .unwrap()
    }

    /// What the writer sends this device after these envelopes of its.
    fn answers(&mut self, who: usize, asks: &[Vec<u8>]) -> Vec<Vec<u8>> {
        let (my_id, received_ms) = (self.me.user_id().to_owned(), self.now());
        let items = asks.iter().map(|envelope| {
            self.inbox += 1;
            api::InboxItem { id: self.inbox, received_ms, envelope: envelope.clone().into() }
        });
        let inbox = api::Inbox { prekeys_left: 100, items: items.collect() };
        self.them[who].inbox(Response { status: status::OK, body: encode(&inbox) }, 1, false).unwrap();
        let again: Vec<Vec<u8>> =
            std::mem::take(&mut self.them[who].state.outbox).into_iter().map(|o| o.plain).collect();
        let each = again.iter().map(|plain| {
            let (copies, _) = self.them[who].encrypt_for(&my_id, plain, false, &[]).unwrap();
            for_device(&copies, 1).to_vec()
        });
        let each: Vec<Vec<u8>> = each.collect();
        each.iter().map(|payload| self.enveloped(who, payload)).collect()
    }

    /// An app of before reads one that came over the session, and saves the state; how many it shows. It knows a message
    /// only as it came, and none of keys, of what is encrypted once or of what waits for one.
    fn read_by_a_build_of_before(&mut self, envelope: &[u8], message: &[u8]) -> usize {
        let id = sha256(&[self.them[0].user_id().as_bytes(), &self.them[0].state.device_key, message].concat());
        let (known, seen) = (self.me.state.received.clone(), self.me.state.seen.clone());
        self.gets(&[envelope.to_vec()]).unwrap();
        self.shown();
        let shows = !known.contains(&id);
        self.me.state.received = known;
        self.me.state.received.extend(shows.then_some(id));
        self.me.state.seen = seen;
        self.me.state.waiting.clear();
        self.me.state.asked_again.clear();
        self.me.records.sender_keys.keep(|_| false).unwrap();
        (self.me.state.epoch, self.me.state.chains_in) = (None, None);
        shows.into()
    }

    /// One of the writer's that waits here, kept there to be sent again.
    pub(super) fn waits(&mut self, who: usize, text: &str) {
        let one = self.once(who, text);
        let message = self.text(text).encode().unwrap();
        self.keeps(who, message);
        self.gets(&[one]).unwrap();
    }

    /// The writer keeps a message to send it again, as any it sent.
    fn keeps(&mut self, who: usize, message: Vec<u8>) {
        let (my_id, at) = (self.me.user_id().to_owned(), self.now());
        let contact = self.them[who].state.contacts.get_mut(&my_id).unwrap();
        contact.sent.push_back(message);
        contact.sent_devices.insert(at, vec![self.me.state.device_key]);
    }
}

/// With its key, a message encrypted once is shown once: also when its envelope comes again, in the same answer, a later
/// one, after a restart, or its bytes over the session, before or after it. No receipt is owed for it, as no session
/// carried it, and nothing is sent back.
#[test]
fn a_message_encrypted_once_is_read_once() {
    let mut w = world(&[(7, 17)]);
    w.me.set_receipts(Receipts::Every, Receipts::Every).unwrap();
    let key = w.key(0);
    let first = w.alone(0, "first", Some(key));
    let one = w.once(0, "one");
    w.gets(&[first, one.clone(), one.clone()]).unwrap();
    assert_eq!(w.shown(), ["first", "one"]);
    let user = w.them[0].user_id().to_owned();
    w.me.state.contacts.get_mut(&user).unwrap().receipt_due = false;
    let two = w.once(0, "two");
    w.gets(&[one.clone(), two.clone()]).unwrap();
    assert_eq!(w.shown(), ["two"]);
    assert!(!w.me.state.contacts[&user].receipt_due);
    w.restarts();
    w.gets(&[two, one]).unwrap();
    assert_eq!(w.shown(), [""; 0]);
    // Sent again over the session all the same, with a key beside it: it is the one read.
    let message = w.text("two").encode().unwrap();
    let key = w.key(0);
    let again = w.over_session(0, &control::with_sender_key(&message, &key).unwrap());
    w.gets(&[again]).unwrap();
    assert_eq!(w.shown(), [""; 0]);
    // The hub made some accounts' of it ordinary: the same bytes both ways.
    let message = w.text("three").encode().unwrap();
    let (once, alone) = (w.encrypted(0, &message), w.over_session(0, &message));
    let once = w.sealed(0, &once, w.now());
    w.gets(&[alone, once]).unwrap();
    w.pass(1);
    let message = w.text("four").encode().unwrap();
    let (once, alone) = (w.encrypted(0, &message), w.over_session(0, &message));
    let once = w.sealed(0, &once, w.now());
    w.gets(&[once, alone]).unwrap();
    assert_eq!(w.shown(), ["three", "four"]);
    assert_eq!((w.me.dropped(), w.me.state.waiting.len()), (0, 0));
    assert!(w.me.state.contacts[&user].decryption_errors.is_empty());
}

/// The chain's place, the message and the mark that it was read stand together or not at all.
#[test]
fn a_step_taken_back_reads_it_the_next_time() {
    let mut w = world(&[(7, 17)]);
    let key = w.key(0);
    let first = w.alone(0, "first", Some(key));
    w.gets(&[first]).unwrap();
    let (one, two) = (w.once(0, "one"), w.once(0, "two"));
    let chain = signal::chain_name(&group_id(), w.them[0].user_id(), &w.them[0].state.device_key);
    let before = (w.me.state.seen.len(), w.me.records.sender_keys.stand(&chain).unwrap());
    w.shown();
    w.me.failing_receives = 1;
    assert!(w.gets(&[one.clone(), two.clone()]).is_err(), "it stays at the hub");
    assert_eq!((w.me.state.seen.len(), w.me.records.sender_keys.stand(&chain).unwrap()), before);
    assert_eq!(w.shown(), [""; 0]);
    w.gets(&[one, two]).unwrap();
    assert_eq!(w.shown(), ["one", "two"]);
}

/// One whose key is not here yet waits for it, saved, and holds up nothing: the key behind it in the same answer, in a
/// later one, or after a restart opens it, and nobody is asked for anything.
#[test]
fn what_comes_before_its_key_waits_for_it() {
    for restarts in [false, true] {
        let mut w = world(&[(7, 17), (8, 18)]);
        let key = w.key(0);
        let (one, two) = (w.once(0, "one"), w.once(0, "two"));
        let behind = w.alone(0, "key", Some(key));
        w.gets(&[one.clone(), two, behind]).unwrap();
        assert_eq!(w.shown(), ["key", "one", "two"]);
        let key = w.key(1);
        let (three, other) = (w.once(1, "three"), w.once(0, "other"));
        w.gets(&[three.clone(), other]).unwrap();
        assert_eq!(w.shown(), ["other"]);
        assert_eq!(w.me.state.waiting.len(), 1);
        w.gets(&[three]).unwrap();
        assert_eq!(w.me.state.waiting.len(), 1, "the same again");
        if restarts {
            w.restarts();
        }
        let behind = w.alone(1, "key", Some(key));
        w.gets(&[behind]).unwrap();
        assert_eq!(w.shown(), ["key", "three"]);
        assert!(w.me.state.waiting.is_empty() && w.me.records.export().unwrap().keys().all(|k| !k.starts_with("w/")));
        w.me.answer_due().unwrap();
        assert!(w.me.state.outbox.iter().all(|o| o.device.is_none()), "nobody asked");
        assert_eq!(w.me.dropped(), 0);
    }
}

/// Without its key, its device is asked to send it again, once: not before the inbox was read once more or a minute
/// passed, though it is noted with it (a build of before asks at once). It comes over the session and is shown once; the
/// key it carries opens the next.
#[test]
fn what_no_key_comes_for_is_sent_again() {
    for minute in [false, true] {
        let mut w = world(&[(7, 17)]);
        let device = w.me.state.device_key;
        w.them[0].own_chain(&group_id()).unwrap();
        w.them[0].state.chains_given.entry(group_id()).or_default().0.insert(device, [1; 8]);
        w.pass(1);
        let key = w.key(0);
        let plain = control::with_sender_key(&w.text("one").encode().unwrap(), &key).unwrap();
        let step = w.encrypted(0, &plain);
        let one = w.sealed(0, &step, w.now());
        w.keeps(0, plain);
        w.gets(std::slice::from_ref(&one)).unwrap();
        assert_eq!(w.asks(0).len(), 0, "its key may lie right behind it");
        assert!(w.me.deferred_due().is_some_and(|ms| ms <= 60_000));
        match minute {
            true => w.pass(60_000),
            false => w.gets(&[]).unwrap(),
        }
        w.restarts();
        let again = w.asks(0);
        assert_eq!(again.len(), 1);
        assert_eq!(w.them[0].state.chains_given[&group_id()].0[&device], group_keys::MAY_HAVE, "it needs it anew");
        assert_eq!(w.asks(0).len(), 0, "once");
        w.gets(&again).unwrap();
        assert_eq!(w.shown(), ["one"]);
        assert!(w.me.state.waiting.is_empty());
        let two = w.once(0, "two");
        w.gets(&[two, one]).unwrap();
        assert_eq!(w.shown(), ["two"]);
        assert_eq!((w.me.dropped(), w.me.state.waiting.len()), (0, 0));
    }
    // One step alone, as a save may come right after it.
    let mut w = world(&[(7, 17)]);
    let (one, now) = (w.once(0, "one"), w.now());
    w.me.receive_once(&one, now).unwrap();
    assert_eq!(w.me.state.contacts[&w.them[0].state.user_id].decryption_errors.len(), 1, "in the save with it");
}

/// Of who may not write here nothing is shown, kept or answered; what says something else than its envelope is dropped.
#[test]
fn only_a_members_listed_device_is_read() {
    let fresh = || {
        let mut w = world(&[(7, 17)]);
        let key = w.key(0);
        let first = w.alone(0, "first", Some(key));
        w.gets(&[first]).unwrap();
        w.shown();
        w
    };
    let silent = |w: &mut World, dropped: u64, waits: usize, what: &str| {
        assert_eq!(w.shown(), [""; 0], "{what}");
        assert_eq!((w.me.dropped(), w.me.state.waiting.len()), (dropped, waits), "{what}");
        let user = w.them[0].user_id().to_owned();
        assert!(w.me.state.contacts[&user].decryption_errors.is_empty(), "{what}");
    };
    // Not even opened: what they encrypted moves nothing here.
    let stands = |w: &World| {
        let them = &w.them[0];
        w.me.records
            .sender_keys
            .stand(&signal::chain_name(&group_id(), them.user_id(), &them.state.device_key))
            .unwrap()
    };
    type Change = fn(&mut state::Group, &str);
    let out: [(&str, Change); 2] =
        [("no member", |g, user| g.members.retain(|m| m != user)), ("left", |g, _| g.left = true)];
    for (what, change) in out {
        let mut w = fresh();
        let user = w.them[0].user_id().to_owned();
        change(w.me.state.groups.get_mut(&group_id()).unwrap(), &user);
        let (one, before) = (w.once(0, "one"), stands(&w));
        w.gets(&[one]).unwrap();
        silent(&mut w, 0, 0, what);
        assert_eq!(stands(&w), before, "{what}");
    }
    let mut w = fresh();
    let user = w.them[0].user_id().to_owned();
    w.me.state.contacts.get_mut(&user).unwrap().blocked = true;
    let (one, before) = (w.once(0, "one"), stands(&w));
    w.gets(&[one]).unwrap();
    silent(&mut w, 0, 0, "blocked");
    assert_eq!(stands(&w), before, "blocked");
    // Another device under its number and one not listed: they wait unanswered, as the device may be new and its first
    // message on its way. Another account under its name does not.
    type Other = fn(&mut World);
    let others: [(Other, u64, usize); 3] = [
        (|w| w.them[0].state.device_key = [77; 32], 0, 1),
        (|w| w.them[0].state.device_number = 18, 0, 1),
        (|w| w.them[0].state.account_secret = [78; 32], 1, 0),
    ];
    for (change, dropped, waits) in others {
        let mut w = fresh();
        let (plain, at) = (w.text("one").encode().unwrap(), w.now());
        let message = w.encrypted(0, &plain);
        change(&mut w);
        let one = w.sealed(0, &message, at);
        w.gets(&[one]).unwrap();
        silent(&mut w, dropped, waits, "not listed");
    }
    // What it holds is not what it says.
    type Says = fn(&World) -> Vec<u8>;
    let bad: [(&str, Says); 4] = [
        ("another time", |w| Message { sent_at_ms: 5, ..w.text("one") }.encode().unwrap()),
        ("another group", |w| {
            Message { group: Some(GroupTag { key: [8; 32], revision: 1 }), ..w.text("one") }.encode().unwrap()
        }),
        ("no group", |w| Message { group: None, ..w.text("one") }.encode().unwrap()),
        ("a control message", |w| {
            let content = Demo::Control(oyip::seal::control::Control::Group(tag(9)));
            Message { group: None, content, ..w.text("") }.encode().unwrap()
        }),
    ];
    for (what, plain) in bad {
        let mut w = fresh();
        let (plain, at) = (plain(&w), w.now());
        let message = w.encrypted(0, &plain);
        let one = w.sealed(0, &message, at);
        w.gets(&[one]).unwrap();
        silent(&mut w, 1, 0, what);
    }
    let mut w = fresh();
    let plain = w.text("one").encode().unwrap();
    let message = w.encrypted(0, &plain);
    let one = w.sealed_as(0, &message, w.now(), |payload| payload.version = 2);
    w.gets(&[one]).unwrap();
    silent(&mut w, 1, 0, "another version");
}

/// A device removed since: what the hub took from it before is read as ever, nothing it took later.
#[test]
fn what_a_removed_device_sent_before_is_read() {
    for before in [true, false] {
        let mut w = world(&[(7, 17), (7, 18)]);
        let key = w.key(1);
        let first = w.alone(1, "first", Some(key));
        w.gets(&[first]).unwrap();
        w.shown();
        let (user, account, stays) = (w.them[0].user_id().to_owned(), w.them[0].my_account_key(), rostered(&w.them[0]));
        let device = w.them[1].state.device_key;
        let at_ms = if before { w.now() + 10_000 } else { w.now() };
        w.me.told_removed(&user, &[api::RemovedDevice { key: device, at_ms }]);
        w.me.take_devices(&user, account, &[stays], None).unwrap();
        let one = w.once(1, "one");
        w.gets(std::slice::from_ref(&one)).unwrap();
        assert_eq!(w.shown(), if before { vec!["one"] } else { vec![] });
        assert_eq!(w.me.dropped(), u64::from(!before));
        // An hour later its key is gone too.
        w.pass(HOUR_MS);
        w.me.forget_gone_in_time();
        let chain = signal::chain_name(&group_id(), &user, &device);
        assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap(), None);
    }
}

/// A build of before had this state and left others' keys: they still open what waits at the hub, once, from whom may
/// write now. The keys of who was taken out, blocked or replaced under that build go.
#[test]
fn a_build_of_before_leaves_what_others_gave() {
    type Change = fn(&mut World, &str);
    let cases: [(&str, Change, bool); 6] = [
        ("nothing", |_, _| {}, true),
        ("taken out", |w, user| w.me.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != user), false),
        ("blocked", |w, user| w.me.state.contacts.get_mut(user).unwrap().blocked = true, false),
        (
            "replaced",
            |w, user| {
                let roster = [rostered(&phone(7, 18))];
                w.me.take_devices(user, phone(7, 18).my_account_key(), &roster, None).unwrap();
            },
            false,
        ),
        ("left", |w, _| w.me.state.groups.get_mut(&group_id()).unwrap().left = true, false),
        ("the group gone", |w, _| drop(w.me.state.groups.remove(&group_id())), false),
    ];
    for (what, change, stays) in cases {
        let mut w = world(&[(7, 17), (8, 18)]);
        let (key, other) = (w.key(0), w.key(1));
        let first = [w.alone(0, "first", Some(key)), w.alone(1, "other", Some(other))];
        w.gets(&first).unwrap();
        let read = w.once(0, "read");
        w.gets(std::slice::from_ref(&read)).unwrap();
        w.shown();
        let waits = w.once(0, "waits");
        let user = w.them[0].user_id().to_owned();
        let chain = signal::chain_name(&group_id(), &user, &w.them[0].state.device_key);
        change(&mut w, &user);
        (w.me.state.epoch, w.me.state.chains_in) = (None, None);
        w.gets(&[read.clone(), waits.clone(), waits, read]).unwrap();
        assert_eq!(w.shown(), if stays { vec!["waits"] } else { vec![] }, "{what}");
        assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap().is_some(), stays, "{what}");
        let other = signal::chain_name(&group_id(), w.them[1].user_id(), &w.them[1].state.device_key);
        let in_group = !matches!(what, "left" | "the group gone");
        assert_eq!(w.me.records.sender_keys.stand(&other).unwrap().is_some(), in_group, "{what}: another's");
    }
}

/// A build of before notes a message as it came, with the key beside it: read there, or here first, it is one message.
#[test]
fn a_message_with_a_key_is_one_for_a_build_of_before_too() {
    let mut w = world(&[(7, 17)]);
    let (user, device) = (w.them[0].user_id().to_owned(), w.them[0].state.device_key);
    let as_before = |message: &[u8]| sha256(&[user.as_bytes(), &device, message].concat());
    let key = w.key(0);
    let first = w.alone(0, "first", Some(key.clone()));
    w.gets(&[first]).unwrap();
    for there_first in [true, false] {
        w.pass(1);
        let message = control::with_sender_key(&w.text("one").encode().unwrap(), &key).unwrap();
        let once = w.encrypted(0, &message);
        let once = w.sealed(0, &once, w.now());
        w.shown();
        if there_first {
            w.me.state.received.push_back(as_before(&message));
        }
        w.gets(&[once]).unwrap();
        assert_eq!(w.shown().len(), usize::from(!there_first));
        assert!(w.me.state.received.contains(&as_before(&message)));
    }
}

/// What asks for a message says nothing of who asks: of two people who ask for the same one each gets it, once.
#[test]
fn whoever_asks_for_the_same_is_answered() {
    let mut w = world(&[(7, 17), (8, 18)]);
    w.pass(1);
    let (message, at) = (w.text("mine").encode().unwrap(), w.now());
    let mut asks = Vec::new();
    for who in 0..2 {
        let (user, device) = (w.them[who].user_id().to_owned(), w.them[who].state.device_key);
        let contact = w.me.state.contacts.get_mut(&user).unwrap();
        contact.sent.push_back(message.clone());
        contact.sent_devices.insert(at, vec![device]);
        let about = Waiting { number: w.me.state.device_number, sent_at: at, ..about(0, 1, 1, 0) };
        let ask = kept_once::ask_for(&about).unwrap();
        let my_id = w.me.user_id().to_owned();
        let (copies, _) = w.them[who].encrypt_for(&my_id, &ask, true, &[w.me.state.device_key]).unwrap();
        asks.push(w.enveloped(who, for_device(&copies, 1)));
    }
    for _ in 0..2 {
        w.gets(&asks).unwrap();
        for them in &w.them {
            let to = |o: &&state::Outgoing| o.user == them.user_id() && o.audience == [them.state.device_key];
            assert_eq!(w.me.state.outbox.iter().filter(to).count(), 1);
        }
    }
}

/// An ask that ended before it went, its sender's new key not come in a day, say, is made anew.
#[test]
fn an_ask_that_never_went_is_made_again() {
    let mut w = world(&[(7, 17)]);
    w.waits(0, "one");
    w.pass(60_000);
    w.me.answer_due().unwrap();
    let ask = w.me.state.outbox.iter().find(|o| o.device.is_some()).unwrap().seq;
    w.pass(24 * HOUR_MS);
    w.gets(&[]).unwrap();
    w.me.answer_due().unwrap();
    assert_eq!(w.me.state.outbox.iter().filter(|o| o.device.is_some()).count(), 1, "not twice at a time");
    w.me.end_waiting(ask, "a friend's new key did not come");
    w.gets(&[]).unwrap();
    let again = w.asks(0);
    assert_eq!(again.len(), 1);
    w.gets(&again).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (vec!["one".to_owned()], 0));
}

/// The day until the next begins once the hub took it, however long it waited here.
#[test]
fn an_ask_counts_from_when_it_went() {
    let mut w = world(&[(7, 17)]);
    w.waits(0, "one");
    w.pass(60_000);
    w.me.answer_due().unwrap();
    w.pass(23 * HOUR_MS);
    let ask = w.me.state.outbox.pop_front().unwrap();
    w.me.ask_went(&ask);
    for (hours, asks) in [(23, 0), (1, 1)] {
        w.pass(hours * HOUR_MS);
        w.gets(&[]).unwrap();
        assert_eq!(w.asks(0).len(), asks);
    }
}

/// What was asked for and still waits is asked for once more after a day, for its answer may be lost: shown once, also if
/// both come. No app wakes for that, and it ends with who may not be asked any more.
#[test]
fn an_answer_that_is_lost_is_asked_for_again() {
    for late in [false, true] {
        let mut w = world(&[(7, 17)]);
        w.waits(0, "one");
        w.pass(60_000);
        w.gets(&[]).unwrap();
        let first = w.asks(0);
        assert_eq!(first.len(), 1);
        assert_eq!(w.me.waiting_due(), None, "nothing to wake for");
        w.pass(23 * HOUR_MS);
        w.gets(&[]).unwrap();
        assert_eq!(w.asks(0).len(), 0, "within the day");
        w.pass(HOUR_MS);
        assert_eq!(w.me.waiting_due(), None, "nor now");
        w.gets(&[]).unwrap();
        w.restarts();
        let second = w.asks(0);
        assert_eq!(second.len(), 1, "the second is no repeat of the first");
        if late {
            w.gets(&first).unwrap();
        }
        w.gets(&second).unwrap();
        w.gets(&first).unwrap();
        assert_eq!((w.shown(), w.me.state.waiting.len()), (vec!["one".to_owned()], 0));
        w.pass(24 * HOUR_MS);
        w.gets(&[]).unwrap();
        assert_eq!(w.asks(0).len(), 0, "it came");
        w.waits(0, "two");
        w.gets(&[]).unwrap();
        assert_eq!(w.asks(0).len(), 1);
        let user = w.them[0].user_id().to_owned();
        w.me.state.contacts.get_mut(&user).unwrap().blocked = true;
        w.pass(24 * HOUR_MS);
        w.gets(&[]).unwrap();
        assert!(w.me.state.contacts[&user].decryption_errors.is_empty(), "blocked");
    }
}

/// The hub hands out an envelope again until it is acknowledged: the same ask is answered once.
#[test]
fn the_same_ask_handed_out_again_is_answered_once() {
    let mut w = world(&[(7, 17)]);
    w.waits(0, "one");
    w.pass(60_000);
    let ask = w.asks_sent(0);
    assert_eq!(w.answers(0, &ask).len(), 1);
    w.pass(24 * HOUR_MS);
    assert_eq!(w.answers(0, &ask).len(), 0);
}

/// Asked again they count as any: ten an hour, and those never asked for go first.
#[test]
fn asking_again_counts_in_the_hour() {
    let mut w = world(&[(7, 17)]);
    (0..10).for_each(|n| w.waits(0, &format!("old {n}")));
    w.gets(&[]).unwrap();
    assert_eq!(w.asks(0).len(), 10);
    w.pass(23 * HOUR_MS);
    (0..12).for_each(|n| w.waits(0, &format!("new {n}")));
    w.gets(&[]).unwrap();
    assert_eq!(w.asks(0).len(), 10);
    // The day of the old ones is over, and two new ones found no room in the hour.
    w.pass(HOUR_MS);
    w.gets(&[]).unwrap();
    let again = w.asks(0);
    assert_eq!(again.len(), 10, "of twelve");
    w.gets(&again).unwrap();
    let shown = w.shown();
    assert_eq!(shown.iter().filter(|text| text.starts_with("new")).count(), 2, "{shown:?}");
}

/// An ask as 1.1 sends it: marked (`99 = 1` before the `0x80`) that its device holds the encrypted message.
fn as_1_1_asks(ask: &[u8]) -> Vec<u8> {
    let (last, body) = ask.split_last().unwrap();
    [body, &[0x98, 0x06, 0x01, *last]].concat()
}

/// Asked for by who may not have it now: held back until that ends, or nothing at all. Who it once went to gets the
/// whole message, to the byte as it first went, also after either side left, whether the ask is one of now or of 1.1;
/// a device it never went to gets nothing.
#[test]
fn who_may_not_have_it_is_sent_nothing_again() {
    type Change = fn(&mut Client, &str);
    // (what, change, [kept, goes])
    let cases: [(&str, Change, [bool; 2]); 9] = [
        ("a member", |_, _| {}, [true, true]),
        ("blocked", |c, me| c.state.contacts.get_mut(me).unwrap().blocked = true, [true, false]),
        ("unconfirmed", |c, me| c.state.contacts.get_mut(me).unwrap().unconfirmed = true, [true, false]),
        ("taken out", |c, me| c.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != me), [true, true]),
        ("the writer left", |c, _| c.state.groups.get_mut(&group_id()).unwrap().left = true, [true, true]),
        (
            "taken out and blocked",
            |c, me| {
                c.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != me);
                c.state.contacts.get_mut(me).unwrap().blocked = true;
            },
            [true, false],
        ),
        (
            "taken out, sent to another device of theirs",
            |c, me| {
                c.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != me);
                let contact = c.state.contacts.get_mut(me).unwrap();
                contact.sent_devices.values_mut().for_each(|devices| *devices = vec![[99; 32]]);
            },
            [false, false],
        ),
        (
            "a member, sent to another device of theirs",
            |c, me| {
                let contact = c.state.contacts.get_mut(me).unwrap();
                contact.sent_devices.values_mut().for_each(|devices| *devices = vec![[99; 32]]);
            },
            [false, false],
        ),
        (
            "taken out before it went",
            |c, me| {
                c.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != me);
                c.state.contacts.get_mut(me).unwrap().sent_devices.clear();
            },
            [false, false],
        ),
    ];
    let ways = [(false, false), (false, true), (true, false), (true, true)];
    for ((what, change, [kept, goes]), (of_1_1, next)) in cases.into_iter().flat_map(|c| ways.map(|way| (c, way))) {
        let mut w = world(&[(7, 17)]);
        w.waits(0, "one");
        let first_went = w.text("one").encode().unwrap();
        w.pass(60_000);
        w.me.answer_due().unwrap();
        let mut ask = w.me.state.outbox.iter().find(|o| o.device.is_some()).expect("asked").plain.clone();
        assert!(!ask.ends_with(&[0x98, 0x06, 0x01, 0x80]), "{what}: asks as Signal does");
        if of_1_1 {
            ask = as_1_1_asks(&ask);
        }
        if next {
            let first = w.asking(0, &ask);
            assert_eq!(w.answers(0, &[first]).len(), 1);
            w.pass(24 * HOUR_MS);
        }
        let again = w.asking(0, &ask);
        let items = vec![api::InboxItem { id: 100, received_ms: w.now(), envelope: again.into() }];
        let (my_id, them) = (w.me.user_id().to_owned(), &mut w.them[0]);
        change(them, &my_id);
        let answer = Response { status: status::OK, body: encode(&api::Inbox { prekeys_left: 100, items }) };
        them.inbox(answer, 1, false).unwrap();
        let how = format!("{what}, of 1.1: {of_1_1}, again: {next}");
        let item = them.state.outbox.iter().find(|o| o.user == my_id);
        assert_eq!(item.is_some(), kept, "{how}");
        if let Some(item) = item {
            let plain = decode::<oyip::seal::envelope::Plain>(&item.plain).unwrap();
            assert_eq!(plain.content.as_slice(), first_went, "{how}: the whole message, to the byte");
        }
        let _ = them.deliveries();
        assert_eq!(them.state.outbox.iter().any(|o| !o.payloads.is_empty()), goes, "{how}: encrypted for them");
    }
}

/// A sender of 1.1 that was asked before this device was updated answers with that step's key alone. It opens nothing
/// here any more: the message is asked for anew at once, not a day later, and no loss is told.
#[test]
fn a_key_alone_from_1_1_has_the_message_asked_for_anew() {
    let mut w = world(&[(7, 17)]);
    w.waits(0, "one");
    w.pass(60_000);
    w.gets(&[]).unwrap();
    assert_eq!(w.asks_sent(0).len(), 1, "before the update");
    w.pass(60_000);
    let key = [&1u64.to_be_bytes()[..], &[5; 64]].concat();
    let frame = control::Frame::new(w.now(), control::TYPE_MESSAGE_KEY, key).encode();
    let key_alone = w.over_session(0, &frame);
    w.gets(std::slice::from_ref(&key_alone)).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len(), w.me.dropped()), (vec![], 1, 0));
    let again = w.asks(0);
    assert_eq!(again.len(), 1);
    w.gets(&again).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len(), w.me.dropped()), (vec!["one".to_owned()], 0, 0));
    w.gets(&[key_alone]).unwrap();
    assert_eq!((w.asks(0).len(), w.me.dropped()), (0, 0));
}

/// Asked for, then opened by its key after all; its sender, long offline, answers with the whole message once more came
/// than `received` remembers. That second copy, of the same sender and time in other bytes, is not shown.
#[test]
fn a_copy_long_after_its_key_is_not_shown_again() {
    for (carries, restarts) in [(false, false), (false, true), (true, false), (true, true)] {
        let mut w = world(&[(7, 17)]);
        w.pass(1);
        let key = w.key(0);
        let mut message = w.text("one").encode().unwrap();
        if carries {
            message = control::with_sender_key(&message, &key).unwrap();
        }
        w.keeps(0, message.clone());
        let step = w.encrypted(0, &message);
        let once = w.sealed(0, &step, w.now());
        w.gets(&[once]).unwrap();
        w.pass(60_000);
        w.gets(&[]).unwrap();
        let asks = w.asks_sent(0);
        assert_eq!(asks.len(), 1);
        let brings = w.alone(0, "key", Some(key));
        w.gets(&[brings]).unwrap();
        let mut shown = w.shown();
        shown.sort();
        assert_eq!(shown, ["key", "one"]);
        for n in 0..=super::SEEN as u64 {
            w.me.remember_hash(sha256(&n.to_be_bytes()));
            w.me.state.received.push_back(sha256(&(n + 10_000).to_be_bytes()));
            if w.me.state.received.len() > super::SEEN {
                w.me.state.received.pop_front();
            }
        }
        if restarts {
            w.restarts();
        }
        w.pass(20 * 24 * HOUR_MS);
        let late = w.answers(0, &asks);
        assert_eq!(late.len(), 1);
        w.gets(&late).unwrap();
        assert_eq!(w.shown(), Vec::<String>::new(), "carries {carries}, restarts {restarts}");
        // Another of the same sender is.
        let two = w.alone(0, "two", None);
        w.gets(&[two]).unwrap();
        assert_eq!(w.shown(), ["two"]);
    }
}

/// Every way one message can come, in every order, one of them read by an app of before or none: encrypted once, to this
/// device alone, and sent again. Whether it brings a key or not, it is shown once, and nothing waits on.
#[test]
fn however_a_message_comes_it_is_shown_once() {
    let orders = [[0, 1, 2], [0, 2, 1], [1, 0, 2], [1, 2, 0], [2, 0, 1], [2, 1, 0]];
    for carries in [false, true] {
        for order in orders {
            for before in [None, Some(0), Some(1), Some(2)] {
                let mut w = world(&[(7, 17)]);
                w.pass(1);
                let key = w.key(0);
                let mut message = w.text("one").encode().unwrap();
                if carries {
                    message = control::with_sender_key(&message, &key).unwrap();
                }
                w.keeps(0, message.clone());
                let once = w.encrypted(0, &message);
                let once = w.sealed(0, &once, w.now());
                let ways = [once, w.over_session(0, &message), w.over_session(0, &message)];
                let mut shown = 0;
                let mut kept_back = None;
                for (n, way) in order.into_iter().enumerate() {
                    match before == Some(n) {
                        // The hub keeps from it what it cannot read.
                        true if way == 0 => kept_back = Some(&ways[0]),
                        true => shown += w.read_by_a_build_of_before(&ways[way], &message),
                        false => w.gets(std::slice::from_ref(&ways[way])).unwrap(),
                    }
                    shown += w.shown().len();
                }
                w.gets(&kept_back.into_iter().cloned().collect::<Vec<_>>()).unwrap();
                for _ in 0..3 {
                    w.pass(24 * HOUR_MS);
                    w.gets(&[]).unwrap();
                    let again = w.asks(0);
                    w.gets(&again).unwrap();
                }
                shown += w.shown().len();
                let how = format!("with a key {carries}, order {order:?}, before {before:?}");
                assert_eq!((shown, w.me.state.waiting.len()), (1, 0), "{how}");
            }
        }
    }
}

/// One that waits here, its acknowledgement lost, is sent again and read by an app of before. Here once more the hub
/// hands it out again: it is the same, whatever the writer's key did meanwhile, and shown no second time.
#[test]
fn what_a_build_of_before_read_when_sent_again_is_not_shown_here_again() {
    for carries in [false, true] {
        for how in ["the same key", "a step on", "a new key", "its key comes"] {
            let mut w = world(&[(7, 17)]);
            w.pass(1);
            let start = w.key(0);
            let mut message = w.text("one").encode().unwrap();
            if carries {
                message = control::with_sender_key(&message, &start).unwrap();
            }
            w.keeps(0, message.clone());
            let once = w.encrypted(0, &message);
            let once = w.sealed(0, &once, w.now());
            w.gets(std::slice::from_ref(&once)).unwrap();
            // Put back on a build of before, which drops `waiting` and sends the unmarked ask it found.
            w.me.state.waiting.clear();
            w.pass(60_000);
            let again = w.asks(0);
            assert_eq!(again.len(), 1);
            assert_eq!(w.read_by_a_build_of_before(&again[0], &message), 1);
            match how {
                "a step on" => drop(w.encrypted(0, b"another")),
                "a new key" => w.them[0].state.own_chains.clear(),
                _ => {}
            }
            w.gets(std::slice::from_ref(&once)).unwrap();
            if how == "its key comes" {
                let next = w.alone(0, "next", Some(start));
                w.gets(&[next]).unwrap();
            }
            for _ in 0..2 {
                w.pass(24 * HOUR_MS);
                w.gets(&[]).unwrap();
                let again = w.asks(0);
                w.gets(&again).unwrap();
            }
            let shown = w.shown().iter().filter(|text| *text == "one").count();
            assert_eq!((shown, w.me.state.waiting.len()), (0, 0), "with a key {carries}, {how}");
        }
    }
}

/// With no sender key at all and nobody writing for days, what waits is read by what is sent again alone.
#[test]
fn what_waits_needs_no_key_to_be_read() {
    let mut w = world(&[(7, 17)]);
    (0..3).for_each(|n| w.waits(0, &n.to_string()));
    w.pass(3 * 24 * HOUR_MS);
    w.gets(&[]).unwrap();
    let again = w.asks(0);
    w.gets(&again).unwrap();
    assert_eq!((w.shown().len(), w.me.state.waiting.len()), (3, 0));
    let chain = signal::chain_name(&group_id(), w.them[0].user_id(), &w.them[0].state.device_key);
    assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap(), None);
}

/// A writer's clock was a year ahead once: its keys after that are no older ones for it, also when all come together.
#[test]
fn a_clock_ahead_does_not_make_later_keys_old() {
    for together in [false, true] {
        let mut w = world(&[(7, 17)]);
        let key = w.key(0);
        let ahead = Message { sent_at_ms: w.now() + 365 * 24 * HOUR_MS, ..w.text("ahead") };
        let ahead = w.over_session(0, &control::with_sender_key(&ahead.encode().unwrap(), &key).unwrap());
        let mut items = vec![api::InboxItem { id: 100, received_ms: w.now(), envelope: ahead.into() }];
        let mut reads = Vec::new();
        for n in 101..107 {
            w.them[0].state.own_chains.clear();
            let key = w.key(0);
            let next = w.alone(0, &n.to_string(), Some(key));
            items.push(api::InboxItem { id: n, received_ms: w.now(), envelope: next.into() });
            reads.push(w.once(0, &format!("with {n}")));
        }
        w.pass(HOUR_MS);
        for items in items.chunks(if together { items.len() } else { 1 }) {
            let inbox = api::Inbox { prekeys_left: 100, items: items.to_vec() };
            let answer = Response { status: status::OK, body: encode(&inbox) };
            w.me.inbox(answer, 1, false).unwrap();
        }
        assert_eq!(w.shown().len(), 7);
        // As many as are kept, the newest of them.
        w.gets(&reads[1..]).unwrap();
        assert_eq!(w.shown(), ["with 102", "with 103", "with 104", "with 105", "with 106"], "together: {together}");
    }
}

/// Messages sent again bring the keys of their time: the newest opens what comes, and nothing read comes back.
#[test]
fn a_key_of_a_message_sent_again_replaces_none() {
    let mut w = world(&[(7, 17)]);
    let mut old = Vec::new();
    for n in 0..8 {
        w.pass(1);
        let key = w.key(0);
        let message = control::with_sender_key(&w.text(&format!("old {n}")).encode().unwrap(), &key).unwrap();
        old.push(w.over_session(0, &message));
        w.them[0].state.own_chains.clear();
    }
    let key = w.key(0);
    let start = control::with_sender_key(&w.text("start").encode().unwrap(), &key).unwrap();
    let first = w.over_session(0, &start);
    let read = [w.once(0, "a"), w.once(0, "b")];
    w.gets(&[first]).unwrap();
    w.gets(&read).unwrap();
    assert_eq!(w.shown(), ["start", "a", "b"]);
    w.gets(&old).unwrap();
    assert_eq!(w.shown().len(), 8);
    // The first of this chain, once more: its key is of a place before.
    let again = w.over_session(0, &start);
    w.gets(&[again]).unwrap();
    w.me.state.seen.clear();
    let next = w.once(0, "c");
    w.gets(&[read[0].clone(), next]).unwrap();
    assert_eq!(w.shown(), ["c"], "read at once");
    assert_eq!(w.me.state.waiting.len(), 0, "what was read opens no second time, nor waits again");
}

/// A writer's clock is set back by weeks, and all places for its keys are taken: each new one is read at once all the
/// same, also once a message brings it again.
#[test]
fn a_new_key_of_a_clock_set_back_is_read_at_once() {
    let mut w = world(&[(7, 17)]);
    for n in 0..5 {
        w.them[0].state.own_chains.clear();
        let key = w.key(0);
        let next = w.alone(0, &format!("before {n}"), Some(key));
        w.gets(&[next]).unwrap();
    }
    assert_eq!(w.shown().len(), 5);
    for change in 0..2 {
        w.them[0].state.own_chains.clear();
        let key = w.key(0);
        for n in 0..3 {
            w.pass(1);
            let back = w.now() - 21 * 24 * HOUR_MS;
            let message = |w: &World, text: &str| Message { sent_at_ms: back, ..w.text(text) }.encode().unwrap();
            let alone = control::with_sender_key(&message(&w, "alone"), &key).unwrap();
            let alone = w.over_session(0, &alone);
            let once = message(&w, "once");
            let once = w.encrypted(0, &once);
            let once = w.sealed(0, &once, back);
            w.gets(&[alone, once]).unwrap();
            assert_eq!(w.shown(), ["alone", "once"], "change {change}, {n}");
        }
    }
    w.pass(HOUR_MS);
    w.gets(&[]).unwrap();
    assert!(w.me.state.waiting.is_empty() && w.asks(0).is_empty());
}

/// Several messages sent again in a row, each with a key of its time: the four newest held are read on.
#[test]
fn keys_of_messages_sent_again_leave_the_newest_four() {
    let mut w = world(&[(7, 17)]);
    let (mut brings, mut reads) = (Vec::new(), Vec::new());
    for n in 0..9 {
        w.them[0].state.own_chains.clear();
        let key = w.key(0);
        brings.push(w.alone(0, "brings", Some(key)));
        reads.push(w.once(0, &n.to_string()));
    }
    w.gets(&brings[4..]).unwrap();
    w.gets(&brings[..4]).unwrap();
    assert_eq!(w.shown().len(), 9);
    w.gets(&reads[4..]).unwrap();
    assert_eq!(w.shown(), ["5", "6", "7", "8"]);
    assert_eq!(w.me.state.waiting.len(), 1, "the fifth is asked for");
}

/// One that floods a group with what nobody can open, from several devices, neither holds up the inbox nor costs an
/// honest one a message: all of its chain wait beside that and are read once the key comes.
#[test]
fn a_flood_costs_nobody_else_a_message() {
    let mut w = world(&[(7, 17), (8, 18), (8, 19), (9, 20)]);
    let key = w.key(0);
    let mut honest: Vec<Vec<u8>> = (0..signal::CHAIN_LENGTH).map(|n| w.once(0, &n.to_string())).collect();
    let live = w.key(3);
    let live = w.alone(3, "key", Some(live));
    w.gets(&[live]).unwrap();
    w.shown();
    for round in 0..10 {
        let mut answer = honest.split_off(honest.len() - 10);
        for n in 0..100 {
            let bad = w.once(1 + n % 2, "x");
            answer.push(bad);
        }
        let other = w.once(3, "goes on");
        answer.push(other);
        w.gets(&answer).unwrap();
        assert_eq!(w.shown(), ["goes on"], "round {round}");
    }
    let of = |w: &World, number| w.me.state.waiting.iter().filter(|x| x.number == number).count();
    assert_eq!([17, 18, 19].map(|number| of(&w, number)), [100; 3]);
    assert_eq!(w.me.dropped(), 800);
    w.restarts();
    let behind = w.alone(0, "key", Some(key));
    w.gets(&[behind]).unwrap();
    let mut shown = w.shown();
    shown.sort();
    let mut all: Vec<String> = (0..signal::CHAIN_LENGTH).map(|n| n.to_string()).chain(["key".to_owned()]).collect();
    all.sort();
    assert_eq!(shown, all);
    assert_eq!(of(&w, 17), 0);
}

fn about(n: u32, user: u8, number: u8, size: u32) -> Waiting {
    Waiting {
        hash: sha256(&n.to_be_bytes()),
        user: [user; 16],
        number,
        device: [number; 32],
        group: [n as u8 % 3; 32],
        sent_at: n.into(),
        key_commit: [0; 32],
        size,
        received_ms: START,
        since: START,
        was_member: 1,
        was_device: 1,
        read_on: 0,
        asked: 0,
    }
}

/// Past all there is room for, the device with the most gives up its newest: never one with few.
#[test]
fn no_room_costs_who_has_the_most() {
    let identity = signal::identity_of(&phone(7, 17).my_account_key()).unwrap();
    for (size, most) in [(200u32, 1024usize), (40_000, (4 << 20) / 40_000)] {
        let mut c = phone(1, 1);
        c.atomic(|c| {
            for n in 0..3 {
                c.let_wait(kept_once::Once {
                    about: about(n, 7, 17, size),
                    identity,
                    message: vec![1; size as usize],
                })?;
            }
            for n in 3..1500 {
                let (user, number) = (20 + (n % 6) as u8, 1 + (n % 5) as u8);
                let message = vec![2; size as usize];
                c.let_wait(kept_once::Once { about: about(n, user, number, size), identity, message })?;
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(c.state.waiting.len(), most, "{size}");
        assert_eq!(c.state.waiting.iter().filter(|w| w.user == [7; 16]).count(), 3, "{size}");
        assert_eq!(c.dropped(), 1500 - most as u64);
        let kept = c.records.export().unwrap().keys().filter(|k| k.starts_with("w/")).count();
        assert_eq!(kept, most);
    }
}

/// A device is asked ten times an hour, the rest as the hours pass; what comes again waits no more, and what never does
/// goes with the day the hub would have dropped it.
#[test]
fn a_device_is_asked_a_few_times_an_hour() {
    let mut w = world(&[(7, 17)]);
    let mut envelopes = Vec::new();
    for n in 0..25 {
        envelopes.push(w.once(0, &n.to_string()));
        let message = w.text(&n.to_string()).encode().unwrap();
        w.keeps(0, message);
    }
    w.gets(&envelopes).unwrap();
    w.gets(&[]).unwrap();
    let mut shown = 0;
    for asked in [10, 10, 5, 0] {
        let again = w.asks(0);
        assert_eq!(again.len(), asked);
        w.gets(&again).unwrap();
        shown += w.shown().len();
        assert_eq!(w.me.state.waiting.len(), 25 - shown);
        assert_eq!(w.asks(0).len(), 0, "within the hour");
        w.pass(HOUR_MS);
        w.gets(&[]).unwrap();
    }
    assert_eq!(shown, 25);
    let late = w.once(0, "late");
    w.gets(&[late]).unwrap();
    w.pass(30 * 24 * HOUR_MS - 1);
    w.gets(&[]).unwrap();
    assert_eq!((w.me.state.waiting.len(), w.me.dropped()), (1, 0));
    w.pass(1);
    w.gets(&[]).unwrap();
    assert_eq!((w.me.state.waiting.len(), w.me.dropped()), (0, 1));
}

/// The inbox is busy for a while: what is parked, what waits for its key and the ask that is due wait with it, and all go
/// on with the first answer.
#[test]
fn a_busy_inbox_costs_nothing_that_waits() {
    let mut w = world(&[(7, 17), (8, 18)]);
    w.waits(0, "one");
    w.pass(60_000);
    w.gets(&[]).unwrap();
    assert_eq!(w.asks(0).len(), 1, "its answer is lost");
    w.pass(24 * HOUR_MS);
    let parked = w.alone(1, "parked", None);
    let parked = w.me.open(&parked, w.now()).unwrap();
    w.me.park(parked, w.now());
    for _ in 0..3 {
        let busy = Response { status: status::RATE_LIMITED, body: Vec::new() };
        assert_eq!(w.me.inbox(busy, 1, false).unwrap_err(), Error::InboxBusy);
        assert_eq!(w.asks(0).len(), 0);
        assert_eq!((w.me.state.waiting.len(), w.me.state.deferred.len()), (1, 1));
        w.pass(1000);
    }
    w.gets(&[]).unwrap();
    assert_eq!((w.shown(), w.me.state.deferred.len()), (vec!["parked".to_owned()], 0));
    let again = w.asks(0);
    assert_eq!(again.len(), 1, "the day is over");
    w.gets(&again).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (vec!["one".to_owned()], 0));
}

/// Two messages fetched at the same moment, their writer in the group: today's form shows at once, the one encrypted
/// once waits for its key. The world, the writer, and the message on its way that brings the key.
fn one_shown_one_waits() -> (World, String, Vec<u8>) {
    let mut w = world(&[(7, 17), (8, 18)]);
    let user = w.them[0].user_id().to_owned();
    let key = w.key(0);
    let brings = w.alone(0, "brings the key", Some(key));
    w.waits(0, "waits");
    let today = w.alone(0, "today's form", None);
    w.gets(&[today]).unwrap();
    assert_eq!(w.shown(), ["today's form"]);
    (w, user, brings)
}

/// The writer is out of the group, as a fetched group without them is taken in.
fn writer_out(w: &mut World, user: &str) {
    w.me.members_out(&group_id(), &[user.to_owned()], false);
    w.me.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != user);
}

/// The reader is out of it, as `out_of` leaves it.
fn reader_out(w: &mut World) {
    let members = w.me.state.groups[&group_id()].members.clone();
    w.me.members_out(&group_id(), &members, true);
    let group = w.me.state.groups.get_mut(&group_id()).unwrap();
    (group.left, group.accepted) = (true, false);
}

#[test]
fn waits_and_nobody_is_out() {
    let (mut w, _, brings) = one_shown_one_waits();
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), ["brings the key", "waits"]);
}

/// Fetched before the writer left: its key arriving later opens what waited, is forgotten again at once, and what came
/// after the removal stays unseen.
#[test]
fn waits_and_the_key_comes_after_the_writer_is_out() {
    let (mut w, user, brings) = one_shown_one_waits();
    writer_out(&mut w, &user);
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), ["waits"]);
    let chain = signal::chain_name(&group_id(), &user, &w.them[0].state.device_key);
    assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap(), None, "forgotten once opened");
    let later = w.once(0, "later");
    w.gets(&[later]).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (Vec::<String>::new(), 0));
}

/// Asked for before the writer left, the message itself arriving after is shown once, in the place of what waited and
/// of nothing else: of another time, of another member who is out, or a second one of its time, it is not taken.
#[test]
fn waits_and_it_comes_again_after_the_writer_is_out() {
    let (mut w, user, _) = one_shown_one_waits();
    w.pass(60_000);
    w.gets(&[]).unwrap();
    let again = w.asks(0);
    assert_eq!(again.len(), 1);
    writer_out(&mut w, &user);
    w.gets(&again).unwrap();
    assert_eq!(w.shown(), ["waits"]);
    let sent_at = w.now();
    let says = |w: &mut World, who: usize, at: u64, text: &str| {
        let message = Message { sent_at_ms: at, ..w.text(text) }.encode().unwrap();
        w.over_session(who, &message)
    };
    for _ in 0..3 {
        w.gets(&again).unwrap();
        w.pass(24 * HOUR_MS);
    }
    assert_eq!((w.shown(), w.asks(0).len()), (Vec::<String>::new(), 0));
    let later = says(&mut w, 0, sent_at + 1, "later");
    w.gets(&[later]).unwrap();
    assert_eq!(w.shown(), Vec::<String>::new(), "nothing waits any more");

    let (mut w, user, _) = one_shown_one_waits();
    let waits_at = w.me.state.waiting[0].sent_at;
    let other = w.them[1].user_id().to_owned();
    writer_out(&mut w, &user);
    writer_out(&mut w, &other);
    let wrong = [says(&mut w, 0, waits_at + 1, "another time"), says(&mut w, 1, waits_at, "another member")];
    w.gets(&wrong).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (Vec::<String>::new(), 1));
    let right = says(&mut w, 0, waits_at, "waits");
    let second = says(&mut w, 0, waits_at, "a second one");
    w.gets(&[right, second]).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (vec!["waits".to_owned()], 0));
    // Nobody out of the group is owed an answer.
    assert!(w.me.receipts_owed(&user).is_empty());
    // Blocked meanwhile: nothing.
    let (mut w, user, _) = one_shown_one_waits();
    let waits_at = w.me.state.waiting[0].sent_at;
    writer_out(&mut w, &user);
    w.me.state.contacts.get_mut(&user).unwrap().blocked = true;
    let blocked = says(&mut w, 0, waits_at, "waits");
    w.gets(&[blocked]).unwrap();
    assert_eq!(w.shown(), Vec::<String>::new());
    // The reader is out: nothing of the group is shown any more, in whatever form it comes.
    let (mut w, _, _) = one_shown_one_waits();
    let waits_at = w.me.state.waiting[0].sent_at;
    reader_out(&mut w);
    let out = says(&mut w, 0, waits_at, "waits");
    w.gets(&[out]).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len()), (Vec::<String>::new(), 0));
}

/// Out of the group, only the very device whose message waits here may answer for it, only with that one's time, once:
/// not the writer's other device, not another who is out, not who is still in it (theirs is a Yo of their own), and
/// nothing beside it that is new.
#[test]
fn only_the_device_that_wrote_what_waits_answers_for_it_from_outside() {
    let mut w = world(&[(7, 17), (7, 19), (8, 18), (9, 20), (10, 17)]);
    w.waits(0, "waits");
    let waits_at = w.me.state.waiting[0].sent_at;
    for who in [0, 2, 4] {
        let user = w.them[who].user_id().to_owned();
        writer_out(&mut w, &user);
    }
    let says = |w: &mut World, who: usize, at: u64, text: &str| {
        let message = Message { sent_at_ms: at, ..w.text(text) }.encode().unwrap();
        let sent = w.over_session(who, &message);
        w.gets(&[sent]).unwrap();
        w.shown()
    };
    let none = Vec::<String>::new();
    for (what, who, at) in [
        ("their other device", 1, waits_at),
        ("another who is out", 2, waits_at),
        ("another who is out and says it is the writer's device", 4, waits_at),
        ("a time before", 0, waits_at - 1),
        ("a time after", 0, waits_at + 1),
    ] {
        assert_eq!((says(&mut w, who, at, what), w.me.state.waiting.len()), (none.clone(), 1), "{what}");
    }
    assert_eq!(says(&mut w, 3, waits_at, "a member's own"), ["a member's own"]);
    assert_eq!(w.me.state.waiting.len(), 1, "a member's own is not the writer's");
    assert_eq!((says(&mut w, 0, waits_at, "waits"), w.me.state.waiting.len()), (vec!["waits".to_owned()], 0));
    for (what, at) in [("again, other words", waits_at), ("something new", waits_at + 2)] {
        assert_eq!((says(&mut w, 0, at, what), w.me.state.waiting.len()), (none.clone(), 0), "{what}");
    }
}

/// The writer is already out when asked: answered with the message all the same, sealed, and the key it may carry is
/// forgotten again.
#[test]
fn waits_and_the_writer_is_out_when_asked() {
    let (mut w, _, _) = one_shown_one_waits();
    w.pass(60_000);
    w.gets(&[]).unwrap();
    let asks = w.asks_sent(0);
    assert_eq!(asks.len(), 1);
    w.them[0].state.groups.get_mut(&group_id()).unwrap().left = true;
    let again = w.answers(0, &asks);
    assert_eq!(again.len(), 1);
    w.gets(&again).unwrap();
    assert_eq!(w.shown(), ["waits"]);
    let chain = signal::chain_name(&group_id(), w.them[0].user_id(), &w.them[0].state.device_key);
    assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap(), None);
}

/// Fetched while the writer's device was listed: its key opens what waited and is forgotten once the device is no
/// longer listed.
#[test]
fn waits_and_the_writers_device_is_removed() {
    let (mut w, user, brings) = one_shown_one_waits();
    let device = w.them[0].state.device_key;
    w.me.forget_chains(&user, &device);
    w.gets(&[brings]).unwrap();
    assert!(w.shown().contains(&"waits".to_owned()));
}

/// When the writer's account key is replaced, sessions and waiting messages of the old identity go.
#[test]
fn waits_and_the_writers_account_key_is_replaced() {
    let (mut w, user, brings) = one_shown_one_waits();
    let new = phone(9, 19);
    w.me.take_devices(&user, new.my_account_key(), &[rostered(&new)], None).unwrap();
    assert!(w.me.state.waiting.is_empty());
    assert_eq!(w.gets(&[brings]).unwrap_err(), Error::Network("offline".into()));
    assert_eq!(w.shown(), Vec::<String>::new());
}

/// Once the reader itself is out of the group, what waited for it goes with the group's held messages.
#[test]
fn waits_and_the_reader_is_out() {
    let (mut w, _, brings) = one_shown_one_waits();
    reader_out(&mut w);
    assert!(w.me.state.waiting.is_empty());
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), Vec::<String>::new());
}

/// Once the group is gone, nothing waiting for it is shown.
#[test]
fn waits_and_the_group_is_gone() {
    let (mut w, _, brings) = one_shown_one_waits();
    reader_out(&mut w);
    w.me.state.groups.remove(&group_id());
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), Vec::<String>::new());
}

/// The writer leaves and comes back: both what waited from before and what comes now are shown.
#[test]
fn waits_and_the_writer_is_out_and_back() {
    let (mut w, user, brings) = one_shown_one_waits();
    writer_out(&mut w, &user);
    w.me.state.groups.get_mut(&group_id()).unwrap().members.push(user);
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), ["brings the key", "waits"]);
}

/// Blocked while waiting: unseen, after an unblock too.
#[test]
fn waits_and_the_writer_is_blocked() {
    let (mut w, user, brings) = one_shown_one_waits();
    w.me.state.contacts.get_mut(&user).unwrap().blocked = true;
    w.gets(&[brings]).unwrap();
    w.me.state.contacts.get_mut(&user).unwrap().blocked = false;
    w.gets(&[]).unwrap();
    assert_eq!(w.shown(), Vec::<String>::new());
}

/// `key_commit` is written for 1.1, which refuses a message without it, and read by nobody here: as in Signal, the
/// chain's signature says whose a message is.
#[test]
fn a_key_commitment_is_no_matter_here() {
    let mut w = world(&[(7, 17)]);
    let key = w.key(0);
    w.pass(1);
    let (plain, at) = (w.text("one").encode().unwrap(), w.now());
    let step = w.encrypted(0, &plain);
    let other = w.sealed_as(0, &step, at, |p| p.key_commit[0] ^= 1);
    let first = w.alone(0, "key", Some(key));
    w.gets(&[first, other]).unwrap();
    assert_eq!((w.shown(), w.me.dropped()), (vec!["key".to_owned(), "one".to_owned()], 0));
}

/// An envelope already read on a held chain is neither shown again nor asked for even after `seen` and `received` have
/// rolled past `SEEN`.
#[test]
fn a_replay_past_the_seen_cache_is_neither_shown_nor_asked_for() {
    let mut w = world(&[(7, 17)]);
    let key = w.key(0);
    let first = w.alone(0, "first", Some(key));
    let one = w.once(0, "one");
    w.keeps(0, w.text("one").encode().unwrap());
    w.gets(&[first, one.clone()]).unwrap();
    assert_eq!(w.shown(), ["first", "one"]);
    for n in 0..=super::SEEN {
        w.me.state.seen.push_back(sha256(&(n as u64).to_be_bytes()));
        if w.me.state.seen.len() > super::SEEN {
            w.me.state.seen.pop_front();
        }
        w.me.state.received.push_back(sha256(&((n + 10_000) as u64).to_be_bytes()));
        if w.me.state.received.len() > super::SEEN {
            w.me.state.received.pop_front();
        }
    }
    w.gets(&[one]).unwrap();
    w.pass(60_000);
    w.gets(&[]).unwrap();
    assert_eq!((w.shown(), w.me.state.waiting.len(), w.asks(0).len()), (Vec::<String>::new(), 0, 0));
}

/// While a newer revision is pending (`named > revision`), a non-member's message waits unconfirmed and goes as soon as
/// the fetched group leaves them out.
#[test]
fn a_non_member_while_a_revision_is_pending_is_dropped_on_fetch() {
    let mut w = world(&[(7, 17), (8, 18)]);
    let outsider = w.them[0].user_id().to_owned();
    let group = w.me.state.groups.get_mut(&group_id()).unwrap();
    group.members.retain(|m| m != &outsider);
    group.named = 2;
    w.waits(0, "outsider");
    assert_eq!(w.me.state.waiting.len(), 1);
    assert_eq!(w.me.state.waiting[0].was_member, 0);
    let members = w.me.state.groups[&group_id()].members.clone();
    w.me.note_waiting_members(&group_id(), &members, true);
    assert!(w.me.state.waiting.is_empty());
}

/// Group-key asks, and a `TYPE_MESSAGE_KEY` reply 1.1 left in the outbox, never fall back to unsealed delivery, and a
/// queued group message dropped when its member leaves before dispatch cleans `sent_devices`.
#[test]
fn repairs_never_go_unsealed_and_unsent_group_messages_leave_no_trail() {
    let mut w = world(&[(7, 17)]);
    let (my_id, user) = (w.me.user_id().to_owned(), w.them[0].user_id().to_owned());
    // Stranger (not accepted, no profile key, no group endorsement): repair items drop rather than going unsealed.
    w.me.state.contacts.get_mut(&user).unwrap().accepted = false;
    w.waits(0, "one");
    w.pass(60_000);
    w.me.answer_due().unwrap();
    let d = w.me.deliveries().unwrap();
    assert!(d.items.is_empty(), "ask never goes unsealed");

    w.them[0].state.contacts.get_mut(&my_id).unwrap().accepted = false;
    let frame = control::Frame::new(2, control::TYPE_MESSAGE_KEY, vec![1; 72]).encode();
    w.them[0].enqueue_with_urgency(
        &my_id,
        encode(&oyip::seal::envelope::Plain { to: None, content: frame.into() }),
        true,
    );
    let d = w.them[0].deliveries().unwrap();
    assert!(d.items.is_empty(), "message key never goes unsealed");
    // Nor the message itself, once one of both left.
    let plain = w.text("one").encode().unwrap();
    let them = &mut w.them[0];
    them.state.groups.get_mut(&group_id()).unwrap().left = true;
    let plain = encode(&oyip::seal::envelope::Plain { to: None, content: plain.into() });
    them.enqueue_with_urgency(&my_id, plain, true);
    them.state.outbox.back_mut().unwrap().resent = true;
    let d = them.deliveries().unwrap();
    assert!(d.items.is_empty(), "nor a message sent again");

    // Queued encrypted once, then member removed before dispatch: trail entries for that send are cleared.
    let mut w = world(&[(7, 17)]);
    let (me, device) = (w.me.user_id().to_owned(), w.me.state.device_key);
    let them = &mut w.them[0];
    them.set_group_send(true).unwrap();
    them.least_at_once = 1;
    them.state.contacts.get_mut(&me).unwrap().reads = vec![state::Reads { device, epoch: Some([7; 8]), at: 1 }];
    them.own_chain(&group_id()).unwrap();
    them.state.chains_given.entry(group_id()).or_default().0.insert(device, [7; 8]);
    them.queue(std::slice::from_ref(&me), Some(tag(1)), Demo::Text("unsent".into())).unwrap();
    assert_eq!(them.state.contacts[&me].sent_devices.len(), 1);
    them.state.groups.get_mut(&group_id()).unwrap().members.retain(|m| m != &me);
    let _ = them.deliveries().unwrap();
    assert!(them.state.contacts[&me].sent.is_empty());
    assert!(them.state.contacts[&me].sent_devices.is_empty());
}

/// A message encrypted once that arrives before its group is known here waits until the group and its key come, and is
/// shown once when the group is taken in.
#[test]
fn a_message_before_the_group_is_known_waits_for_it() {
    let mut w = world(&[(7, 17)]);
    let fetched = w.me.state.groups.remove(&group_id()).unwrap();
    let key = w.key(0);
    let invite = {
        w.pass(1);
        let content = Demo::Control(oyip::seal::control::Control::Group(tag(1)));
        let plain = Message { sent_at_ms: w.now(), group: None, content }.encode().unwrap();
        w.over_session(0, &plain)
    };
    let first = w.alone(0, "first", Some(key));
    let second = w.once(0, "second");
    let third = w.once(0, "third");

    w.gets(std::slice::from_ref(&second)).unwrap();
    assert!(!w.me.state.groups.contains_key(&group_id()));
    assert_eq!((w.shown(), w.me.state.waiting.len()), (Vec::<String>::new(), 1));

    w.gets(&[invite, first]).unwrap();
    assert_eq!(w.me.state.groups[&group_id()].revision, 0);
    assert_eq!(w.me.state.waiting.len(), 0);
    w.gets(std::slice::from_ref(&third)).unwrap();
    assert_eq!(w.me.state.group_held.len(), 3);

    w.me.state.groups.insert(group_id(), fetched.clone());
    w.me.release_held(&group_id());
    w.gets(&[second, third]).unwrap();
    assert_eq!(w.shown(), ["first", "second", "third"]);

    // Also when it comes again for an ask before the group itself is fetched.
    let mut w = world(&[(7, 17)]);
    let fetched = w.me.state.groups.remove(&group_id()).unwrap();
    let early = w.once(0, "early");
    w.keeps(0, w.text("early").encode().unwrap());
    w.gets(std::slice::from_ref(&early)).unwrap();
    assert!(!w.me.state.groups.contains_key(&group_id()));
    assert_eq!(w.me.state.waiting.len(), 1);
    w.pass(60_000);
    w.gets(&[]).unwrap();
    let answer = w.asks(0);
    assert_eq!(answer.len(), 1);
    w.gets(&answer).unwrap();
    assert_eq!((w.me.state.waiting.len(), w.me.state.group_held.len()), (0, 1));
    w.me.state.groups.insert(group_id(), fetched);
    w.me.release_held(&group_id());
    w.gets(std::slice::from_ref(&early)).unwrap();
    assert_eq!(w.shown(), ["early"]);
}

/// Removing a device clears any wake-up for its ask limit and lets expired `asked_again` entries go on the next pass.
#[test]
fn a_removed_device_does_not_keep_the_ask_timer_waking() {
    let mut w = world(&[(7, 17), (7, 18)]);
    let mut batch = Vec::new();
    for i in 0..=kept_once::ASKS_AN_HOUR {
        batch.push(w.once(1, &format!("m{i}")));
    }
    w.gets(&batch).unwrap();
    w.gets(&[]).unwrap();
    assert_eq!(w.me.state.asked_again.len(), 1);
    assert_eq!(w.me.waiting_due(), Some(HOUR_MS));

    let (user, account, stays) = (w.them[0].user_id().to_owned(), w.them[0].my_account_key(), rostered(&w.them[0]));
    w.me.told_removed(&user, &[api::RemovedDevice { key: w.them[1].state.device_key, at_ms: w.now() + 10_000 }]);
    w.me.take_devices(&user, account, &[stays], None).unwrap();
    assert_eq!(w.me.waiting_due(), None);

    w.pass(HOUR_MS);
    assert_eq!(w.me.waiting_due(), None);
    w.gets(&[]).unwrap();
    assert!(w.me.state.asked_again.is_empty());
}

/// Invented unknown groups from one device (even a stranger's, never a blocked account's) bypass `PER_CHAIN` but hit
/// `MOST` and evict only that device's own entries, leaving another contact's waiting message intact.
#[test]
fn invented_groups_from_one_device_cost_nobody_else_a_waiting_message() {
    let mut w = world(&[(7, 17)]);
    let key = w.key(0);
    let honest = w.once(0, "honest");
    w.gets(std::slice::from_ref(&honest)).unwrap();
    assert_eq!(w.me.state.waiting.len(), 1);

    let my_id = w.me.user_id().to_owned();
    let make_for_group = |sender: &Client, me: &Client, group: [u8; 32], n: u64| -> Vec<u8> {
        let mut msg = [0u8; 32];
        msg[..8].copy_from_slice(&n.to_be_bytes());
        let payload = GroupPayload {
            version: GROUP_PAYLOAD,
            device_key: sender.state.device_key,
            sent_at: START + n,
            key_commit: [1; 32],
            message: msg.to_vec().into(),
        };
        let to = sender.address(&my_id, 1).unwrap();
        let session = signal::now(sender.records.sessions.load_session(&to)).unwrap().unwrap();
        let identity = signal::identity_of(&me.my_account_key()).unwrap();
        let own = identity::account_pair(&sender.state.account_secret).unwrap();
        let sent = sealed::seal_once(&certificate(sender), &own, &group, &[(to, identity, session)], &encode(&payload))
            .unwrap();
        let parsed = SealedSenderV2SentMessage::parse(&sent).unwrap();
        let one = parsed.recipients.values().next().unwrap();
        let received = parsed.received_message_parts_for_recipient(one).as_ref().concat();
        received
    };

    // A blocked account cannot place even one invented group into `waiting`.
    let mut blocked = phone(98, 28);
    blocked.take_devices(&my_id, w.me.my_account_key(), &[rostered(&w.me)], None).unwrap();
    let b_bundle = bundle(&mut w.me);
    blocked.take_bundles(&my_id, w.me.my_account_key(), &[b_bundle]).unwrap();
    w.me.take_devices(blocked.user_id(), blocked.my_account_key(), &[rostered(&blocked)], None).unwrap();
    w.me.state.contacts.get_mut(blocked.user_id()).unwrap().blocked = true;
    let from_blocked = make_for_group(&blocked, &w.me, [0xfe; 32], 1);
    w.gets(&[from_blocked]).unwrap();
    assert_eq!(w.me.state.waiting.len(), 1);

    // A stranger (not in `contacts`) fills past `MOST` (1,024) with distinct invented groups: only the stranger's own
    // newest entries are evicted, and the contact's waiting message opens once its key arrives.
    let mut stranger = phone(99, 29);
    stranger.take_devices(&my_id, w.me.my_account_key(), &[rostered(&w.me)], None).unwrap();
    let s_bundle = bundle(&mut w.me);
    stranger.take_bundles(&my_id, w.me.my_account_key(), &[s_bundle]).unwrap();
    assert!(!w.me.state.contacts.contains_key(stranger.user_id()));

    let mut flood = Vec::with_capacity(1050);
    for n in 1..=1050u64 {
        let mut g = [0xaa; 32];
        g[..8].copy_from_slice(&n.to_be_bytes());
        flood.push(make_for_group(&stranger, &w.me, g, n));
    }
    for page in flood.chunks(50) {
        w.gets(page).unwrap();
    }
    assert_eq!(w.me.state.waiting.len(), 1024);
    assert_eq!(w.me.dropped(), 27);
    assert!(!w.me.state.contacts.contains_key(stranger.user_id()));

    let brings = w.alone(0, "key", Some(key));
    w.gets(&[brings]).unwrap();
    assert_eq!(w.shown(), ["key", "honest"]);
    assert_eq!(w.me.state.waiting.len(), 1023);
}
