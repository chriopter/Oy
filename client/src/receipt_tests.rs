//! Receipts (spec 3.2, `receipts.rs`) between real sessions, without a network.
use super::device_tests::{bundle, for_device, phone, plaintext, receive, rostered, Client};
use super::*;
use crate::demo::Demo;
use crate::receipts::Receipts;
use oyip::seal::control::{self, Epoch, GroupTag};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

const HOUR: u64 = HOUR_MS;
const DAY: u64 = 24 * HOUR;
const GROUP: [u8; 32] = [9; 32];

type Time = Arc<AtomicU64>;

fn rare(after: u64) -> Receipts {
    Receipts::Rare { after: Duration::from_millis(after) }
}

fn clocked(mut c: Client, clock: &Time) -> Client {
    let clock = clock.clone();
    c.clock = Arc::new(move || clock.load(Ordering::SeqCst));
    c
}

/// One phone that writes, and one with two devices that reads, in a group, friends too; groups answered after a day.
struct Chat {
    writer: Client,
    readers: [Client; 2],
    clock: Time,
    said: u64,
    /// What the writer's messages to the group say it reads (none: a build of before).
    epoch: Option<Epoch>,
}

fn chat(people: Receipts, groups: Receipts) -> Chat {
    let clock: Time = Arc::new(AtomicU64::new(1_800_000_000_000));
    let mut writer = clocked(phone(7, 17), &clock);
    let mut readers = [clocked(phone(1, 1), &clock), clocked(phone(1, 2), &clock)];
    let (me, them) = (readers[0].user_id().to_owned(), writer.user_id().to_owned());
    let (key, their_key) = (readers[0].my_account_key(), writer.my_account_key());
    let roster = [rostered(&readers[0]), rostered(&readers[1])];
    writer.take_devices(&me, key, &roster, None).unwrap();
    let bundles = readers.iter_mut().map(bundle).collect::<Vec<_>>();
    writer.take_bundles(&me, key, &bundles).unwrap();
    let group = state::Group {
        key: oyip::b64(&GROUP),
        revision: 1,
        name: "G".into(),
        members: vec![me.clone(), them.clone()],
        accepted: true,
        ..Default::default()
    };
    writer.state.groups.insert(groups::group_id_of(&GROUP), group.clone());
    writer.state.contacts.get_mut(&me).unwrap().accepted = true;
    for r in &mut readers {
        r.take_devices(&them, their_key, &[rostered(&writer)], None).unwrap();
        r.state.groups.insert(groups::group_id_of(&GROUP), group.clone());
        r.state.contacts.get_mut(&them).unwrap().accepted = true;
        r.set_receipts(people, groups).unwrap();
    }
    Chat { writer, readers, clock, said: 0, epoch: None }
}

impl Chat {
    fn pass(&self, ms: u64) {
        self.clock.fetch_add(ms, Ordering::SeqCst);
    }

    /// The writer says something, both devices take it in. Whether it was a prekey message.
    fn say(&mut self, in_group: bool) -> bool {
        self.say_to(in_group, &[0, 1])
    }

    fn say_to(&mut self, in_group: bool, to: &[usize]) -> bool {
        self.send(in_group, to, true)
    }

    /// As `say_to`; `shown`: whether the app is told of it.
    fn send(&mut self, in_group: bool, to: &[usize], is_shown: bool) -> bool {
        self.send_at(in_group.then_some(1), to, is_shown)
    }

    /// To the group at `revision` (the readers have 1), or to the readers alone.
    fn send_at(&mut self, revision: Option<u32>, to: &[usize], is_shown: bool) -> bool {
        self.said += 1;
        let group = revision.map(|revision| GroupTag { key: GROUP, revision });
        let message = Message { sent_at_ms: 100 + self.said, group, content: Demo::Ping };
        let content = message.encode().unwrap();
        let content = self.epoch.and_then(|epoch| control::with_reads(&content, &epoch)).unwrap_or(content);
        let plain = encode(&Plain { to: None, content: content.into() });
        let me = self.readers[0].user_id().to_owned();
        let (copies, _) = self.writer.encrypt_for(&me, &plain, false, &[]).unwrap();
        for i in to {
            let r = &mut self.readers[*i];
            let shown = |r: &Client| {
                let is = |e: &&Event<Demo>| matches!(e, Event::Message { .. } | Event::GroupMessage { .. });
                r.state.events.iter().filter(is).count()
            };
            let before = shown(r);
            receive(r, for_device(&copies, r.state.device_number)).unwrap();
            assert_eq!(shown(r), before + usize::from(is_shown));
        }
        self.readers[to[0]].new_session
    }

    /// Both readers have fetched the group, as `change` makes it, after a restart. How many of its Yos show now.
    fn fetched(&mut self, change: impl Fn(&mut state::Group)) -> [usize; 2] {
        let id = groups::group_id_of(&GROUP);
        self.readers.each_mut().map(|r| {
            let saved = serde_json::to_vec(&r.state).unwrap();
            r.state = serde_json::from_slice(&saved).unwrap();
            r.state.contacts = r.state.contacts.clone();
            let before = r.state.events.len();
            let group = r.state.groups.get_mut(&id).unwrap();
            group.revision = 2;
            change(group);
            r.release_held(&id);
            assert!(r.state.group_held.is_empty());
            r.state.events.len() - before
        })
    }

    /// Reader `i`'s work after a sync: how many receipts it made, all taken in by the writer.
    fn answer(&mut self, i: usize) -> usize {
        let writer = self.writer.user_id().to_owned();
        let r = &mut self.readers[i];
        r.answer_due().unwrap();
        let items: Vec<_> = std::mem::take(&mut r.state.outbox).into_iter().collect();
        assert!(items.iter().all(|item| item.user == writer));
        for item in &items {
            let (copies, _) = r.encrypt_for(&writer, &item.plain, false, &item.audience).unwrap();
            let shown = self.writer.state.events.len();
            receive(&mut self.writer, for_device(&copies, 17)).unwrap();
            assert_eq!(self.writer.state.events.len(), shown, "a receipt shows nothing");
        }
        items.len()
    }

    /// The same after the time receipts are spread over.
    fn answers(&mut self) -> [usize; 2] {
        self.pass(10 * 60 * 1000);
        [self.answer(0), self.answer(1)]
    }
}

/// The library's own choice is a receipt for each message brought, at once, as ever (what `Every` promises an app that
/// shows "delivered"), and nothing new is kept for it.
#[test]
fn every_message_gets_a_receipt_unless_the_app_chose() {
    let mut c = chat(Receipts::default(), Receipts::default());
    for in_group in [true, false, true, true] {
        c.say(in_group);
        assert_eq!([c.answer(0), c.answer(1)], [1, 1]);
        assert_eq!([c.answer(0), c.answer(1)], [0, 0]);
    }
    let writer = c.writer.user_id().to_owned();
    assert!(c.readers[0].state.contacts[&writer].turns.is_empty());
}

/// Groups rare: the new session is answered by each device, then nothing for the rest of the wait, then once more. The
/// writer's session is out of its prekey messages after the first.
#[test]
fn a_group_is_answered_on_a_new_session_and_once_in_a_while() {
    let mut c = chat(Receipts::Every, rare(DAY));
    assert!(c.say(true), "a prekey message");
    assert_eq!(c.answers(), [1, 1], "a new session");
    let mut receipts = 0;
    for hour in 0..15 {
        assert!(!c.say(true), "acknowledged");
        assert_eq!(c.answers(), [0, 0], "hour {hour}");
        c.pass(HOUR - 10 * 60 * 1000);
    }
    // 20 a day for 10 days more.
    for _ in 0..200 {
        c.say(true);
        receipts += c.answers()[0];
        c.pass(72 * 60 * 1000 - 10 * 60 * 1000);
    }
    assert!((10..=15).contains(&receipts), "{receipts} in ten days");
    // Between two people each is still answered, at once.
    c.say(false);
    assert_eq!([c.answer(0), c.answer(1)], [1, 1]);
}

/// Per session, not per person: the first device answering (or writing) says nothing for the second one's session.
#[test]
fn each_device_answers_for_its_own_session() {
    let mut c = chat(Receipts::Every, rare(DAY));
    c.say_to(true, &[0]);
    c.pass(HOUR);
    assert_eq!(c.answer(0), 1);
    // The second device was off until now: its first message is a prekey message still.
    assert!(c.say_to(true, &[1]));
    c.pass(HOUR);
    assert_eq!([c.answer(0), c.answer(1)], [0, 1]);
    assert!(!c.say(true));
    assert_eq!(c.answers(), [0, 0]);
}

/// A session the writer started again is answered though one was answered a moment ago.
#[test]
fn a_session_started_again_is_answered() {
    let mut c = chat(Receipts::Every, rare(7 * DAY));
    c.say(true);
    assert_eq!(c.answers(), [1, 1]);
    c.say(true);
    assert_eq!(c.answers(), [0, 0]);
    let me = c.readers[0].user_id().to_owned();
    let key = c.readers[0].my_account_key();
    let address = c.writer.address(&me, 1).unwrap();
    c.writer.records.delete_session(&address);
    let fresh = bundle(&mut c.readers[0]);
    c.writer.take_bundles(&me, key, &[fresh]).unwrap();
    assert!(c.say(true), "a new session with the first device");
    assert_eq!(c.answers(), [1, 0], "and only it answers");
}

/// What is sent anyway is the answer: no receipt beside it, and none for the wait after.
#[test]
fn a_message_of_ones_own_takes_the_receipts_place() {
    let mut c = chat(Receipts::Every, rare(DAY));
    c.say(true);
    let writer = c.writer.user_id().to_owned();
    // Waiting in the outbox, not encrypted yet: the receipt is held for it.
    let r = &mut c.readers[0];
    r.enqueue_with_urgency(&writer, plaintext(None, Demo::Ping), false);
    c.clock.fetch_add(HOUR, Ordering::SeqCst);
    r.answer_due().unwrap();
    assert_eq!(r.state.outbox.len(), 1, "only the message");
    let item = r.state.outbox.pop_front().unwrap();
    assert_eq!(r.state.contacts[&writer].owed().count(), 1, "still owed, should the message not go");
    r.encrypt_for(&writer, &item.plain, false, &item.audience).unwrap();
    assert_eq!(r.state.contacts[&writer].owed().count(), 0);
    c.pass(HOUR);
    assert_eq!([c.answer(0), c.answer(1)], [0, 1]);
}

/// Owed over a restart: a process that ends before the receipt's time loses nothing.
#[test]
fn a_receipt_owed_outlives_the_process() {
    let mut c = chat(Receipts::Every, rare(DAY));
    c.say(true);
    for r in &mut c.readers {
        let saved = serde_json::to_vec(&r.state).unwrap();
        r.state = serde_json::from_slice(&saved).unwrap();
        // The index is made from what was read.
        r.state.contacts = r.state.contacts.clone();
    }
    assert_eq!(c.answers(), [1, 1]);
    // A contact saved before there were turns reads as one without.
    let old: Contact = serde_json::from_value({
        let mut v = serde_json::to_value(Contact::default()).unwrap();
        v.as_object_mut().unwrap().remove("turns");
        v
    })
    .unwrap();
    assert!(old.turns.is_empty());
}

/// The devices of a group do not answer one message in the same moment, nor all of them the same one of a busy day.
#[test]
fn a_groups_receipts_are_spread() {
    // New sessions (a new group): each device draws its own time within ten minutes.
    let mut due = Vec::new();
    for _ in 0..12 {
        let mut c = chat(Receipts::Every, rare(DAY));
        c.say(true);
        let writer = c.writer.user_id().to_owned();
        let now = c.clock.load(Ordering::SeqCst);
        for r in &c.readers {
            let turn = r.state.contacts[&writer].turns[0];
            assert!((now..=now + 600_000).contains(&turn.due));
            due.push(turn.due - now);
        }
    }
    due.sort_unstable();
    due.dedup();
    assert!(due.len() > 20 && due[due.len() - 1] - due[0] > 200_000, "{due:?}");

    // Sessions in use, a message an hour: not one of them brings all the receipts.
    let mut at = BTreeMap::new();
    for _ in 0..12 {
        let mut c = chat(Receipts::Every, rare(DAY));
        c.say(true);
        c.answers();
        for hour in 0..26 {
            c.pass(HOUR);
            c.say(true);
            for n in c.answers() {
                *at.entry(hour).or_insert(0) += n;
            }
        }
    }
    assert!(at.values().all(|n| *n < 16), "{at:?}");
    assert!(at.values().sum::<usize>() >= 24, "each once at least: {at:?}");
}

/// After an update every session is one without a turn: not all devices answer the first message.
#[test]
fn an_update_is_no_burst_of_receipts() {
    // Each session's wait is drawn: once would pass by chance.
    for _ in 0..40 {
        let mut c = chat(Receipts::Every, Receipts::Every);
        c.say(true);
        c.answers();
        for r in &mut c.readers {
            r.set_receipts(Receipts::Every, rare(DAY)).unwrap();
        }
        c.say(true);
        assert_eq!(c.answers(), [0, 0], "the first message after it");
    }
    let mut c = chat(Receipts::Every, Receipts::Every);
    c.say(true);
    assert_eq!([c.answer(0), c.answer(1)], [1, 1]);
    for r in &mut c.readers {
        r.set_receipts(Receipts::Every, rare(DAY)).unwrap();
    }
    c.say(true);
    assert_eq!(c.answers(), [0, 0]);
    let mut n = [0, 0];
    for _ in 0..24 {
        c.pass(HOUR);
        c.say(true);
        let more = c.answers();
        n = [n[0] + more[0], n[1] + more[1]];
    }
    assert!(n.iter().all(|n| (1..=2).contains(n)), "within the day: {n:?}");
}

/// A request gets nothing back, whatever the setting; a blocked one's receipts are dropped (spec 3.3).
#[test]
fn a_request_is_owed_nothing() {
    for people in [Receipts::Every, rare(DAY)] {
        let mut c = chat(people, rare(DAY));
        let writer = c.writer.user_id().to_owned();
        for r in &mut c.readers {
            r.state.contacts.get_mut(&writer).unwrap().accepted = false;
        }
        c.say(false);
        assert_eq!(c.answers(), [0, 0], "{people:?}");
    }
}

/// A stranger's group message in a group joined is answered, also when a request of theirs comes before the receipt went.
#[test]
fn a_request_takes_nothing_from_a_joined_group() {
    for groups in [Receipts::Every, rare(DAY)] {
        let mut c = chat(Receipts::Every, groups);
        let writer = c.writer.user_id().to_owned();
        for r in &mut c.readers {
            r.state.contacts.get_mut(&writer).unwrap().accepted = false;
        }
        c.say(true);
        c.say(false);
        assert_eq!(c.answers(), [1, 1], "{groups:?}");
    }
}

/// A group message dropped (the group left, or its sender no member) is owed nothing, a friend's neither.
#[test]
fn a_group_message_dropped_is_owed_nothing() {
    for groups in [Receipts::Every, rare(DAY)] {
        for left in [true, false] {
            let mut c = chat(Receipts::Every, groups);
            let writer = c.writer.user_id().to_owned();
            for r in &mut c.readers {
                let group = r.state.groups.get_mut(&groups::group_id_of(&GROUP)).unwrap();
                group.left = left;
                group.members.retain(|m| left || *m != writer);
            }
            c.send(true, &[0, 1], false);
            assert_eq!(c.answers(), [0, 0], "{groups:?}, left {left}");
        }
    }
}

/// A Yo held until its group is fetched is owed nothing while it is held, nor when it is not shown then: its sender
/// was removed, or the group left, or a request with requests off.
#[test]
fn a_held_group_message_not_shown_is_owed_nothing() {
    for groups in [Receipts::Every, rare(DAY)] {
        for case in ["removed", "a friend removed", "left", "requests off", "blocked"] {
            let mut c = chat(Receipts::Every, groups);
            let writer = c.writer.user_id().to_owned();
            for r in &mut c.readers {
                r.state.contacts.get_mut(&writer).unwrap().accepted = case == "a friend removed";
            }
            c.send_at(Some(2), &[0, 1], false);
            assert_eq!(c.answers(), [0, 0], "{groups:?}, {case}: held");
            for r in &mut c.readers {
                r.state.requests_open = case != "requests off";
                r.state.contacts.get_mut(&writer).unwrap().blocked = case == "blocked";
            }
            let shown = c.fetched(|group| match case {
                "left" => group.left = true,
                "requests off" => group.accepted = false,
                "blocked" => {}
                _ => group.members.retain(|m| *m != writer),
            });
            assert_eq!((shown, c.answers()), ([0, 0], [0, 0]), "{groups:?}, {case}");
        }
    }
}

/// A held Yo is owed its receipt when it shows, also where the group was no joined one before, and over a restart: a
/// new session's too.
#[test]
fn a_held_group_message_is_owed_a_receipt_once_shown() {
    for groups in [Receipts::Every, rare(DAY)] {
        for joined in [true, false] {
            let mut c = chat(Receipts::Every, groups);
            let writer = c.writer.user_id().to_owned();
            for r in &mut c.readers {
                r.state.contacts.get_mut(&writer).unwrap().accepted = false;
                let group = r.state.groups.get_mut(&groups::group_id_of(&GROUP)).unwrap();
                (group.revision, group.accepted) = (0, false);
            }
            assert!(c.send_at(Some(2), &[0, 1], false), "a new session");
            assert_eq!(c.answers(), [0, 0], "{groups:?}: held");
            assert_eq!(c.fetched(|group| group.accepted = joined), [1, 1]);
            // A group request shows and gets nothing back.
            assert_eq!(c.answers(), [usize::from(joined); 2], "{groups:?}, joined {joined}");
            assert_eq!(c.answers(), [0, 0], "{groups:?}: once");
        }
    }
}

/// A receipt is not answered by a receipt: two phones that only read do not keep each other busy.
#[test]
fn receipts_end() {
    let mut c = chat(rare(DAY), rare(DAY));
    let me = c.readers[0].user_id().to_owned();
    c.writer.set_receipts(rare(DAY), rare(DAY)).unwrap();
    c.say(true);
    assert_eq!(c.answers(), [1, 1]);
    c.pass(30 * DAY);
    c.writer.answer_due().unwrap();
    assert!(c.writer.state.outbox.is_empty());
    assert_eq!(c.writer.state.contacts[&me].owed().count(), 0);
}

/// Out of range is refused, what was set before stays; the ends are in range; there is no "never".
#[test]
fn a_wait_out_of_range_is_refused() {
    let mut c = phone(1, 1);
    c.set_receipts(Receipts::Every, rare(DAY)).unwrap();
    let (min, max) = (Receipts::AFTER_MIN, Receipts::AFTER_MAX);
    let step = Duration::from_millis(1);
    for after in [Duration::ZERO, min - step, max + step, Duration::MAX] {
        let wrong = Receipts::Rare { after };
        assert!(c.set_receipts(Receipts::Every, wrong).is_err(), "{after:?}");
        assert!(c.set_receipts(wrong, Receipts::Every).is_err(), "{after:?}");
        assert_eq!(c.receipts, (Receipts::Every, rare(DAY)));
    }
    for after in [min, max] {
        c.set_receipts(Receipts::Rare { after }, Receipts::Rare { after }).unwrap();
    }
}

/// A clock set back holds no receipt and silences no session.
#[test]
fn a_clock_set_back_stops_nothing() {
    let mut c = chat(Receipts::Every, rare(DAY));
    c.say(true);
    c.clock.fetch_sub(300 * DAY, Ordering::SeqCst);
    assert_eq!(c.answers(), [1, 1], "owed before");
    c.clock.fetch_sub(300 * DAY, Ordering::SeqCst);
    c.say(true);
    assert_eq!(c.answers(), [1, 1], "sent `after` it");
}

/// The epochs `of` told `to`, by its devices' numbers.
fn told(to: &Client, of: &Client) -> Vec<(u8, Epoch)> {
    let contact = to.state.contacts.get(of.user_id()).unwrap();
    let number = |key| contact.devices.iter().find(|d| d.key == key).unwrap().slot;
    let mut told: Vec<_> = contact.reads.iter().filter_map(|r| Some((number(r.device), r.epoch?))).collect();
    told.sort();
    told
}

/// Who only reads a group says that it reads messages encrypted once with the receipt it sends anyway, each device for
/// itself, and only to a device that said the same: one of before refuses a receipt that is not empty.
#[test]
fn a_receipt_says_who_reads_only_to_whom_said_the_same() {
    let mut c = chat(Receipts::Every, rare(DAY));
    c.say(true);
    assert_eq!(c.answers(), [1, 1]);
    assert_eq!((told(&c.writer, &c.readers[0]), told(&c.readers[0], &c.writer)), (vec![], vec![]), "a build of before");
    c.epoch = Some([5; 8]);
    c.say(true);
    assert_eq!(c.answers(), [0, 0], "no receipt for it alone");
    assert_eq!(told(&c.readers[1], &c.writer), [(17, [5; 8])]);
    c.pass(DAY);
    c.say(true);
    assert_eq!(c.answers(), [1, 1], "the one of every day");
    let own = c.readers.each_ref().map(|r| r.state.epoch.unwrap());
    assert_ne!(own[0], own[1]);
    assert_eq!(told(&c.writer, &c.readers[0]), [(1, own[0]), (2, own[1])]);
}

/// One delivery to an account of which one device said it: that one is told, the other gets the empty receipt.
#[test]
fn a_receipt_to_two_devices_tells_the_one_that_reads() {
    let mut c = chat(Receipts::Every, Receipts::Every);
    c.say(true);
    let (me, reader) = (c.readers[0].user_id().to_owned(), c.readers[0].state.device_key);
    let message = Message { sent_at_ms: 7, group: Some(GroupTag { key: GROUP, revision: 1 }), content: Demo::Ping };
    let said = control::with_reads(&message.encode().unwrap(), &[3; 8]).unwrap();
    c.writer.note_reads(&me, &reader, &said, &message).unwrap();
    let receipt = Message { sent_at_ms: 900, group: None, content: Demo::Control(Control::Receipt) }.encode().unwrap();
    let receipt = encode(&Plain { to: None, content: receipt.into() });
    let (copies, _) = c.writer.encrypt_for(&me, &receipt, false, &[]).unwrap();
    for r in &mut c.readers {
        receive(r, for_device(&copies, r.state.device_number)).unwrap();
    }
    let own = c.writer.state.epoch.unwrap();
    assert_eq!((told(&c.readers[0], &c.writer), told(&c.readers[1], &c.writer)), (vec![(17, own)], vec![]));
}

/// The latest word of a device counts: another epoch, or a message to a group that says nothing (its app went back).
/// Never one made before it, one between two people, or one of a device that is not listed; gone, it is forgotten.
#[test]
fn what_a_device_reads_is_what_it_said_last() {
    let mut c = chat(Receipts::Every, Receipts::Every);
    let user = c.readers[0].user_id().to_owned();
    let key = c.readers[0].state.device_key;
    let now = (c.writer.clock)();
    let mut hears = |device: &Key, at: u64, in_group: bool, epoch: Option<Epoch>| {
        let group = in_group.then_some(GroupTag { key: GROUP, revision: 1 });
        let message = Message { sent_at_ms: at, group, content: Demo::Ping };
        let bytes = message.encode().unwrap();
        let bytes = epoch.and_then(|epoch| control::with_reads(&bytes, &epoch)).unwrap_or(bytes);
        c.writer.note_reads(&user, device, &bytes, &message).unwrap();
        c.writer.reads(&user, &key)
    };
    assert_eq!(hears(&key, 10, true, None), None);
    assert_eq!(hears(&key, 20, true, Some([1; 8])), Some([1; 8]));
    assert_eq!(hears(&key, 15, true, None), Some([1; 8]), "made before it");
    assert_eq!(hears(&key, 15, true, Some([2; 8])), Some([1; 8]), "made before it");
    assert_eq!(hears(&key, 30, false, None), Some([1; 8]), "between two people it says nothing");
    assert_eq!(hears(&key, 30, true, Some([2; 8])), Some([2; 8]));
    assert_eq!(hears(&key, 50, true, None), None, "a build of before");
    assert_eq!(hears(&key, 40, true, Some([2; 8])), None, "made before it, come late");
    assert_eq!(hears(&key, 55, true, None), None);
    assert_eq!(hears(&key, 52, true, Some([2; 8])), None, "the last without it counts");
    assert_eq!(hears(&[77; 32], 50, true, Some([4; 8])), None);
    assert_eq!(hears(&key, 60, true, Some([3; 8])), Some([3; 8]));
    // One whose clock was ahead: what it says once that is set right still counts.
    assert_eq!(hears(&key, u64::MAX, true, Some([4; 8])), Some([4; 8]));
    assert_eq!(hears(&key, now + 1, true, None), None);
    assert_eq!(c.writer.state.contacts[&user].reads.len(), 1, "no device that is not listed");
    let (account, other) = (c.readers[0].my_account_key(), rostered(&c.readers[1]));
    c.writer.take_devices(&user, account, &[other], None).unwrap();
    assert!(c.writer.state.contacts[&user].reads.is_empty());
}

/// Every message to a group says it, one between two people stays as it was to the byte.
#[test]
fn a_groups_message_says_who_reads_and_a_direct_one_nothing() {
    let mut c = chat(Receipts::Every, Receipts::Every);
    let to = [c.readers[0].user_id().to_owned()];
    let tag = GroupTag { key: GROUP, revision: 1 };
    c.writer.state.contacts.get_mut(&to[0]).unwrap().accepted = true;
    for (group, content) in
        [(Some(tag), Demo::Text("a".into())), (None, Demo::Text("b".into())), (Some(tag), Demo::Ping)]
    {
        c.writer.queue(&to, group, content.clone()).unwrap();
        let item = c.writer.state.outbox.back().unwrap();
        let bytes = decode::<Plain>(&item.plain).unwrap().content.as_slice().to_vec();
        let sent_at_ms = c.writer.state.last_sent_ms;
        let key = c.writer.state.profile_key.map(|key| (key, c.writer.state.profile_key_gen.max(1)));
        let as_ever = Message { sent_at_ms, group, content }.encode_with_key(key).unwrap();
        match group {
            Some(_) => assert_eq!(Some(bytes), control::with_reads(&as_ever, &c.writer.state.epoch.unwrap())),
            None => assert_eq!(bytes, as_ever),
        }
    }
}
