//! Which key a group's message goes with, and to whom it goes once (spec 3.4), without a network.
use super::device_tests::{phone, rostered, Client};
use super::group_keys::MAY_HAVE;
use super::kept_once_tests::{group_id, tag, world, World};
use super::state::Reads;
use super::*;
use crate::demo::Demo;
use oyip::seal::control;

const EPOCH: [u8; 8] = [7; 8];

/// One who writes to a group and one who reads it, and has the writer's key.
fn writes() -> World {
    let mut w = world(&[(7, 17)]);
    let (me, device) = (w.me.user_id().to_owned(), w.me.state.device_key);
    let them = &mut w.them[0];
    them.state.group_send = true;
    them.least_at_once = 1;
    them.state.contacts.get_mut(&me).unwrap().reads = vec![Reads { device, epoch: Some(EPOCH), at: 1 }];
    them.own_chain(&group_id()).unwrap();
    them.state.chains_given.entry(group_id()).or_default().0.insert(device, EPOCH);
    w
}

fn chain(c: &mut Client) -> u32 {
    let name = signal::distribution(&group_id(), &c.state.device_key);
    signal::chain_id(&signal::chain_key(&c.own_chain(&group_id()).unwrap().record, name).unwrap()).unwrap()
}

/// Queues a text for `to`; whether it brings a key, and whether it goes once.
fn says(c: &mut Client, to: &str) -> (bool, bool) {
    c.queue(&[to.to_owned()], Some(tag(1)), Demo::Text("one".into())).unwrap();
    let item = c.state.outbox.back().unwrap();
    let plain = decode::<oyip::seal::envelope::Plain>(&item.plain).unwrap();
    (control::sender_key_in(plain.content.as_slice()).is_some(), c.goes_once(item.seq))
}

/// A key ends after 100 messages, after 7 days, and once a device that has it, or may, is none of the group's any more.
#[test]
fn a_key_ends_in_time_and_with_who_has_it() {
    type Change = fn(&mut Client, &str, &Key);
    fn chain_of(c: &mut Client) -> &mut state::OwnChain {
        c.state.own_chains.get_mut(&group_id()).unwrap()
    }
    fn given(c: &mut Client) -> &mut std::collections::BTreeMap<Key, [u8; 8]> {
        &mut c.state.chains_given.get_mut(&group_id()).unwrap().0
    }
    // What changed; whether the key is a new one; whether the message brings a key; whether it goes once.
    let cases: [(&str, Change, [bool; 3]); 13] = [
        ("nothing", |_, _, _| {}, [false, false, true]),
        ("99 used", |c, _, _| chain_of(c).used = 99, [false, false, true]),
        ("100 used", |c, _, _| chain_of(c).used = 100, [true, true, false]),
        ("not 7 days", |c, _, _| chain_of(c).since -= signal::CHAIN_MS - 60_000, [false, false, true]),
        ("7 days", |c, _, _| chain_of(c).since -= signal::CHAIN_MS + 60_000, [true, true, false]),
        ("one gone that had it", |c, _, _| given(c).extend([([5; 32], EPOCH)]), [true, true, false]),
        ("one gone that may", |c, _, _| given(c).extend([([5; 32], MAY_HAVE)]), [true, true, false]),
        (
            "one gone that lost it",
            |c, _, _| {
                given(c).extend([([5; 32], EPOCH)]);
                c.lost_chains(&[5; 32]);
            },
            [true, true, false],
        ),
        (
            "one gone that came on the way",
            |c, me, _| {
                let (first, next) = (rostered(&phone(1, 1)), rostered(&phone(1, 2)));
                let account = phone(1, 1).my_account_key();
                c.take_devices(me, account, &[first, next], None).unwrap();
                c.take_devices(me, account, &[first], None).unwrap();
            },
            [true, true, false],
        ),
        ("lost, and still there", |c, _, device| c.lost_chains(device), [false, true, false]),
        (
            "begun anew",
            |c, me, _| {
                c.state.contacts.get_mut(me).unwrap().reads[0].epoch = Some([8; 8]);
            },
            [false, true, false],
        ),
        (
            "a build that does not read them",
            |c, me, _| {
                c.state.contacts.get_mut(me).unwrap().reads[0].epoch = None;
            },
            [false, false, false],
        ),
        ("switched off", |c, _, _| c.set_group_send(false).unwrap(), [false, false, false]),
    ];
    for (what, change, [anew, key, once]) in cases {
        let mut w = writes();
        let (me, device) = (w.me.user_id().to_owned(), w.me.state.device_key);
        let them = &mut w.them[0];
        let before = chain(them);
        change(them, &me, &device);
        assert_eq!(says(them, &me), (key, once), "{what}");
        assert_eq!(chain(them) != before, anew, "{what}");
    }
}

/// With nothing said for a test: 19 other accounts that read it are enough, 18 are not, also where a twentieth is in
/// the group with a build that does not read it. Below the line no key goes either.
#[test]
fn nineteen_others_are_enough() {
    for (others, of_before, once) in [(19, 0, true), (18, 0, false), (18, 1, false), (19, 1, true)] {
        let mut c = phone(7, 17);
        assert_eq!(c.least_at_once, 19);
        c.state.group_send = true;
        c.own_chain(&group_id()).unwrap();
        let mut users = Vec::new();
        for n in 0..others + of_before {
            let other = phone(20 + n, 60 + n);
            let (user, device) = (other.user_id().to_owned(), other.state.device_key);
            c.take_devices(&user, other.my_account_key(), &[rostered(&other)], None).unwrap();
            let contact = c.state.contacts.get_mut(&user).unwrap();
            contact.accepted = true;
            let epoch = (n < others).then_some(EPOCH);
            contact.reads = vec![Reads { device, epoch, at: 1 }];
            if epoch.is_some() {
                c.state.chains_given.entry(group_id()).or_default().0.insert(device, EPOCH);
            }
            users.push(user);
        }
        let members = users.iter().cloned().chain([c.user_id().to_owned()]).collect();
        let group = state::Group { revision: 1, named: 1, members, accepted: true, ..Default::default() };
        c.state.groups.insert(group_id(), group);
        c.queue(&users, Some(tag(1)), Demo::Text("one".into())).unwrap();
        let went = c.state.outbox.iter().filter(|item| c.goes_once(item.seq)).count();
        assert_eq!(went, if once { usize::from(others) } else { 0 }, "{others} and {of_before}");
        // A newcomer's device lacks the key: it goes only where it is of use.
        let first = users[0].clone();
        c.state.chains_given.get_mut(&group_id()).unwrap().0.remove(&[60; 32]);
        assert_eq!(says(&mut c, &first).0, once, "{others} and {of_before}: a key");
    }
}

/// Who is blocked, or whose new key is not confirmed, gets neither a key nor anything encrypted once.
#[test]
fn who_is_held_back_is_no_part_of_it() {
    let changes: [fn(&mut state::Contact); 3] = [|c| c.blocked = true, |c| c.unconfirmed = true, |c| c.gone = true];
    for change in changes {
        let mut w = writes();
        let me = w.me.user_id().to_owned();
        let them = &mut w.them[0];
        // One on its way when it happens gets a delivery of its own, which today's rules hold.
        assert_eq!(says(them, &me), (false, true));
        change(them.state.contacts.get_mut(&me).unwrap());
        them.settle_once().unwrap();
        assert!(them.state.sent_once.is_empty());
        assert_eq!(says(them, &me), (false, false));
    }
}

/// A key counts as given once the hub took the message that brought it, to the devices that message was made for: never
/// from the message alone, nor for a key that ended meanwhile.
#[test]
fn a_key_counts_once_the_hub_has_it() {
    for ended in [false, true] {
        let mut w = writes();
        let (me, device) = (w.me.user_id().to_owned(), w.me.state.device_key);
        let them = &mut w.them[0];
        them.state.chains_given.clear();
        assert_eq!(says(them, &me), (true, false));
        assert_eq!(them.state.chains_given[&group_id()].0[&device], MAY_HAVE);
        assert_eq!(says(them, &me), (true, false), "nothing taken yet");
        let mut item = them.state.outbox[0].clone();
        item.made_for = vec![device];
        if ended {
            them.state.own_chains.clear();
            them.own_chain(&group_id()).unwrap();
        }
        them.chain_given(&item);
        them.beside.envelopes_unsaved.set(false);
        assert_eq!(says(them, &me), (ended, !ended));
        assert_eq!(them.beside.envelopes_unsaved.get(), !ended, "saved before it goes, whoever queued it");
    }
}

/// A key reads what is encrypted from then on, nothing of before.
#[test]
fn who_comes_later_reads_nothing_of_before() {
    let mut w = world(&[(7, 17)]);
    let before = w.once(0, "before");
    let key = w.key(0);
    let brings = w.alone(0, "brings the key", Some(key));
    let after = w.once(0, "after");
    w.gets(&[brings, before, after]).unwrap();
    assert_eq!(w.shown(), ["brings the key", "after"]);
}

/// Who asked for a message lacks this device's key: what is sent again brings none, the next to the group does, once it
/// is for enough who read them, and that is known of who asked.
#[test]
fn who_asked_gets_the_key_with_the_next() {
    for what in ["at once", "once they are enough", "once it is known to read them"] {
        let mut w = writes();
        let (me, device) = (w.me.user_id().to_owned(), w.me.state.device_key);
        w.waits(0, "one");
        w.pass(60_000);
        let known = w.them[0].state.contacts[&me].reads.clone();
        match what {
            "once they are enough" => w.them[0].least_at_once = 2,
            "once it is known to read them" => {
                w.them[0].state.contacts.get_mut(&me).unwrap().reads.clear();
                w.them[0].state.chains_given.clear();
            }
            _ => {}
        }
        let again = w.asks(0);
        w.gets(&again).unwrap();
        assert_eq!(w.shown(), ["one"], "{what}");
        let chain = signal::chain_name(&group_id(), w.them[0].user_id(), &w.them[0].state.device_key);
        assert_eq!(w.me.records.sender_keys.stand(&chain).unwrap(), None, "{what}: as it first went");
        if what != "at once" {
            assert_eq!(says(&mut w.them[0], &me), (false, false), "{what}: not yet");
            w.them[0].least_at_once = 1;
            w.them[0].state.contacts.get_mut(&me).unwrap().reads = known;
        }
        assert_eq!(says(&mut w.them[0], &me), (true, false), "{what}");
        let item = w.them[0].state.outbox.back().unwrap().clone();
        let plain = decode::<oyip::seal::envelope::Plain>(&item.plain).unwrap();
        let next = w.over_session(0, plain.content.as_slice());
        w.gets(&[next]).unwrap();
        let once = w.once(0, "read at once");
        w.gets(&[once]).unwrap();
        assert!(w.shown().contains(&"read at once".to_owned()), "{what}");
        assert!(w.me.state.waiting.is_empty());
        // Taken by the hub, it counts: the next goes to all at once.
        w.them[0].state.outbox.iter_mut().for_each(|o| o.made_for = vec![device]);
        w.them[0].chain_given(&state::Outgoing { made_for: vec![device], ..item });
        assert_eq!(says(&mut w.them[0], &me), (false, true), "{what}");
    }
}

/// `set_group_send` writes once when the choice changes, stays across a reopen and a reload, and writes nothing when
/// called with the value already held.
#[test]
fn group_send_is_saved_when_it_changes_and_only_then() {
    let dir = std::env::temp_dir().join(format!("oy-group-send-{}", crate::hex(&crate::identity::random::<8>())));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("state.sqlite");
    let key = [4; 32];
    let db = Arc::new(crate::statedb::StateDb::open_fresh(&path, key, Arc::new(|_| {})).unwrap());
    let store = Arc::new(crate::statedb::DbStore::new(db.clone(), None, None));
    let mut c = phone(1, 1);
    c.persist_to(store.clone(), key).unwrap();
    assert!(!c.group_send());
    let (saves, word) = (c.saves, db.word().unwrap());
    c.set_group_send(false).unwrap();
    assert_eq!((c.saves, db.word().unwrap()), (saves, word), "unchanged: no write");
    c.set_group_send(true).unwrap();
    assert!(c.group_send());
    let word = db.word().unwrap();
    assert_eq!(c.saves, saves + 1);
    c.set_group_send(true).unwrap();
    assert_eq!((c.saves, db.word().unwrap()), (saves + 1, word.clone()), "true again: no write");
    // Reopened by another process, and after that process saves over it (`catch_up`).
    let db2 = Arc::new(crate::statedb::StateDb::open_fresh(&path, key, Arc::new(|_| {})).unwrap());
    let crate::statedb::Loaded::Newer { word: w2, state, records } = db2.load::<Demo>(None, &key).unwrap() else {
        panic!("a state")
    };
    let records = crate::signal::Records::from_entries(records, &state.account_secret, 100).unwrap();
    let mut other = Client::with(Arc::new(crate::device_tests::NoNetwork), records, *state);
    other.keep_in(Arc::new(crate::statedb::DbStore::new(db2, Some(w2), None)), key);
    assert!(other.group_send());
    other.persist().unwrap();
    c.catch_up(&store).unwrap();
    assert!(c.group_send());
    let _ = std::fs::remove_dir_all(&dir);
}
