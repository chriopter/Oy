//! The state as rows of one table: its JSON split so that a write touches only what changed (a contact, an outbox
//! item, a session), every value sealed under the state key.
use crate::AppContent;
use crate::{error::Error, signal::Entries, state::State};
use rusqlite::{params, Connection};
use serde_json::{Map, Value};
use std::collections::{BTreeMap, BTreeSet};

type Object = Map<String, Value>;
/// (kind, owner, entry) → the row's plain value.
pub(super) type Rows = BTreeMap<(String, String, String), Vec<u8>>;

#[derive(Clone, Copy)]
enum Shape {
    /// One row per item, keyed by position.
    List,
    /// One row per entry, keyed by its key; its own parts split under it (owner: the key).
    Map(&'static [Part]),
    /// One row; its own parts split beside it.
    One(&'static [Part]),
    /// The whole list in one row, under its own kind (`<field>.all`): a list that drops its first item as it takes
    /// one moved every per-position row, each save. A build that knows only those rows reads it as empty, which for
    /// the guards against copies that use it is harmless.
    Whole,
}
use Shape::*;

type Part = (&'static str, Shape);

/// How the state splits. What no part names stays in the root row.
const STATE: &[Part] = &[
    ("outbox", List),
    ("events", List),
    ("handed", List),
    ("group_held", List),
    ("seen", Whole),
    ("received", Whole),
    ("deferred", List),
    ("roster_asked", Map(&[])),
    ("unread_at", Map(&[])),
    ("contacts", Map(&[("handles", List), ("sent", List), ("decryption_errors", List)])),
    ("hub_groups", Map(&[("members", List), ("endorsements", Map(&[]))])),
    ("storage", One(&[("friends", Map(&[])), ("g", Map(&[])), ("k", Map(&[]))])),
    ("prekeys", One(&[("retired", List)])),
];

const ROOT: &str = "state";
/// libsignal's records, one row each; the Kyber replay list in 37-byte entries, as it only grows.
const SIGNAL: &str = "signal";
const REPLAYS: &str = "signal.seen";
const REPLAY_LEN: usize = 37;

fn ordinal(index: usize) -> String {
    format!("{index:020}")
}

fn json(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).expect("JSON value encodes")
}

fn parse<T: serde::de::DeserializeOwned>(bytes: &[u8]) -> crate::Result<T> {
    serde_json::from_slice(bytes).map_err(|_| Error::State)
}

fn path(kind: &str, field: &str) -> String {
    if kind.is_empty() {
        field.to_owned()
    } else {
        format!("{kind}.{field}")
    }
}

fn put(rows: &mut Rows, kind: &str, owner: &str, entry: &str, value: Vec<u8>) {
    rows.insert((kind.into(), owner.into(), entry.into()), value);
}

fn whole(kind: &str) -> String {
    format!("{kind}.all")
}

fn split(rows: &mut Rows, kind: &str, owner: &str, fields: &mut Object, parts: &[Part]) {
    for &(field, shape) in parts {
        let kind = path(kind, field);
        match (fields.remove(field), shape) {
            (None, _) => {}
            (Some(value @ Value::Array(_)), Whole) => put(rows, &whole(&kind), owner, "", json(&value)),
            (Some(Value::Array(items)), List) => {
                for (index, item) in items.iter().enumerate() {
                    put(rows, &kind, owner, &ordinal(index), json(item));
                }
            }
            (Some(Value::Object(entries)), Map(children)) => {
                for (key, mut value) in entries {
                    if let (Value::Object(fields), false) = (&mut value, children.is_empty()) {
                        split(rows, &kind, &key, fields, children);
                    }
                    put(rows, &kind, owner, &key, json(&value));
                }
            }
            (Some(Value::Object(mut inner)), One(children)) => {
                split(rows, &kind, owner, &mut inner, children);
                put(rows, &kind, owner, "", json(&Value::Object(inner)));
            }
            _ => unreachable!("state field matches its row layout"),
        }
    }
}

fn signal_rows(rows: &mut Rows, records: &Entries) {
    for (key, value) in records {
        if key == "seen" {
            for (index, replay) in value.chunks(REPLAY_LEN).enumerate() {
                put(rows, REPLAYS, "", &ordinal(index), replay.to_vec());
            }
        } else {
            put(rows, SIGNAL, "", key, value.clone());
        }
    }
}

/// All rows of the state and libsignal's, as a save of everything writes them: what `write` must leave (tests).
#[cfg(test)]
fn encode<C: AppContent>(state: &State<C>, records: &Entries) -> Rows {
    let mut rows = encode_state(state);
    signal_rows(&mut rows, records);
    rows
}

/// The state's rows, without libsignal's.
fn encode_state<C: AppContent>(state: &State<C>) -> Rows {
    let mut rows = Rows::new();
    let Value::Object(mut root) = serde_json::to_value(state).expect("state encodes") else {
        unreachable!("the state serializes as an object")
    };
    split(&mut rows, "", "", &mut root, STATE);
    put(&mut rows, ROOT, "", "", json(&Value::Object(root)));
    rows
}

/// Whether two values are the same bytes, compared eight at a time. `==` on byte slices calls the C library's
/// `memcmp`, which musl (the static builds the bots run) does a byte at a time, and a save compares megabytes of
/// unchanged records: a fifth of a bot's processor went there.
fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let ((words_a, rest_a), (words_b, rest_b)) = (a.as_chunks::<8>(), b.as_chunks::<8>());
    let differ = words_a
        .iter()
        .zip(words_b)
        .fold(0, |differ, (x, y)| differ | (u64::from_ne_bytes(*x) ^ u64::from_ne_bytes(*y)));
    differ == 0 && rest_a.iter().zip(rest_b).all(|(x, y)| x == y)
}

/// libsignal's records against their rows, side by side (both in key order): the rows of records gone, and the
/// records new or changed as rows. Unchanged ones, nearly all, are neither copied nor kept twice.
fn signal_changes(rows: &Rows, records: &Entries) -> (Vec<Key>, Vec<(Key, Vec<u8>)>) {
    let first = (SIGNAL.to_owned(), String::new(), String::new());
    let mut held =
        rows.range(first..).take_while(|((kind, owner, _), _)| kind == SIGNAL && owner.is_empty()).peekable();
    let mut now = records.iter().filter(|(name, _)| *name != "seen").peekable();
    let (mut gone, mut changed) = (Vec::new(), Vec::new());
    let row = |name: &str| (SIGNAL.to_owned(), String::new(), name.to_owned());
    loop {
        match (held.peek(), now.peek()) {
            (None, None) => break,
            (Some(((_, _, was), _)), Some((is, _))) if was == *is => {
                let ((_, value_was), (name, value)) = (held.next().expect("peeked"), now.next().expect("peeked"));
                if !same(value_was, value) {
                    changed.push((row(name), value.clone()));
                }
            }
            (Some(((_, _, was), _)), Some((is, _))) if was.as_str() > is.as_str() => {
                let (name, value) = now.next().expect("peeked");
                changed.push((row(name), value.clone()));
            }
            (None, Some(_)) => {
                let (name, value) = now.next().expect("peeked");
                changed.push((row(name), value.clone()));
            }
            _ => gone.push(held.next().expect("peeked").0.clone()),
        }
    }
    (gone, changed)
}

/// The rows of `kind` under `owner`, in key order.
fn under<'a>(rows: &'a Rows, kind: &str, owner: &str) -> impl Iterator<Item = (&'a str, &'a [u8])> {
    let (kind, owner) = (kind.to_owned(), owner.to_owned());
    rows.range((kind.clone(), owner.clone(), String::new())..)
        .take_while(move |((k, o, _), _)| *k == kind && *o == owner)
        .map(|((_, _, entry), value)| (entry.as_str(), value.as_slice()))
}

fn join(rows: &Rows, kind: &str, owner: &str, fields: &mut Object, parts: &[Part]) -> crate::Result<()> {
    for &(field, shape) in parts {
        let kind = path(kind, field);
        let value = match shape {
            // Written by a build of before: one row per item.
            Whole if under(rows, &whole(&kind), owner).next().is_none() => {
                Value::Array(under(rows, &kind, owner).map(|(_, v)| parse(v)).collect::<crate::Result<_>>()?)
            }
            Whole => parse(under(rows, &whole(&kind), owner).next().map(|(_, v)| v).ok_or(Error::State)?)?,
            List => Value::Array(under(rows, &kind, owner).map(|(_, v)| parse(v)).collect::<crate::Result<_>>()?),
            Map(children) => {
                let mut entries = Object::new();
                for (key, value) in under(rows, &kind, owner) {
                    let mut value: Value = parse(value)?;
                    if let (Value::Object(fields), false) = (&mut value, children.is_empty()) {
                        join(rows, &kind, key, fields, children)?;
                    }
                    entries.insert(key.to_owned(), value);
                }
                Value::Object(entries)
            }
            One(children) => {
                let (_, value) = under(rows, &kind, owner).next().ok_or(Error::State)?;
                let mut inner: Object = parse(value)?;
                join(rows, &kind, owner, &mut inner, children)?;
                Value::Object(inner)
            }
        };
        fields.insert(field.into(), value);
    }
    Ok(())
}

fn aad<'a>(kind: &'a str, owner: &'a str, entry: &'a str) -> [&'a str; 4] {
    [kind, owner, entry, "row"]
}

fn sql(error: rusqlite::Error) -> Error {
    super::cipher::sqlite_error(error)
}

/// Every row opened.
fn load(db: &Connection, key: &[u8; 32]) -> crate::Result<Rows> {
    #[cfg(test)]
    LOADS.with(|loads| loads.set(loads.get() + 1));
    let mut stmt = db.prepare_cached("SELECT kind, owner, entry, value FROM rows").map_err(sql)?;
    let mut found = stmt.query([]).map_err(sql)?;
    let mut rows = Rows::new();
    while let Some(row) = found.next().map_err(sql)? {
        let (kind, owner, entry): (String, String, String) =
            (row.get(0).map_err(sql)?, row.get(1).map_err(sql)?, row.get(2).map_err(sql)?);
        let sealed: Vec<u8> = row.get(3).map_err(sql)?;
        let value = super::cipher::unseal(key, aad(&kind, &owner, &entry), &sealed)?;
        rows.insert((kind, owner, entry), value);
    }
    Ok(rows)
}

// How often this thread read every row (tests).
#[cfg(test)]
thread_local! {
    pub(super) static LOADS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The contacts as last written, beside the rows they were written as: a contact equal to its copy here has the rows
/// it had, so a save neither encodes nor compares them. Most of a bot's state is its thousands of contacts, of which a
/// message changes one or two: a save of everything each time took a bot ~0.3 s of the processor. (The copies share
/// the sent plaintexts with the state; like the state itself they are not wiped, the rows are.)
pub(super) type Written = BTreeMap<String, crate::state::Contact>;

type Key = (String, String, String);

const CONTACTS: &str = "contacts";
/// A contact's own parts, split as `STATE` splits them.
const CONTACT_PARTS: &[Part] = &[("handles", List), ("sent", List), ("decryption_errors", List)];

/// Whose a contact's row is: its entry in `contacts`, its owner in `contacts.*`; None for any other row.
fn contact_of(key: &Key) -> Option<&str> {
    match key.0.strip_prefix(CONTACTS) {
        Some("") => Some(&key.2),
        Some(rest) if rest.starts_with('.') => Some(&key.1),
        _ => None,
    }
}

/// A contact's rows, exactly as `encode` splits them out of the whole state.
fn contact_rows(rows: &mut Rows, user: &str, contact: &crate::state::Contact) {
    let Value::Object(mut fields) = serde_json::to_value(contact).expect("a contact encodes") else {
        unreachable!("a contact serializes as an object")
    };
    split(rows, CONTACTS, user, &mut fields, CONTACT_PARTS);
    put(rows, CONTACTS, "", user, json(&Value::Object(fields)));
}

/// Puts rows into the database and into the rows held as written, only those that changed.
struct Writer<'a> {
    key: &'a [u8; 32],
    remove: rusqlite::CachedStatement<'a>,
    upsert: rusqlite::CachedStatement<'a>,
}

impl Writer<'_> {
    fn remove(&mut self, rows: &mut Rows, row: &Key) -> crate::Result<()> {
        self.remove.execute(params![row.0, row.1, row.2]).map_err(sql)?;
        if let Some(mut value) = rows.remove(row) {
            zeroize::Zeroize::zeroize(&mut value);
        }
        Ok(())
    }

    fn put(&mut self, rows: &mut Rows, row: Key, mut value: Vec<u8>) -> crate::Result<()> {
        match rows.get_mut(&row) {
            Some(was) if same(was, &value) => zeroize::Zeroize::zeroize(&mut value),
            was => {
                let sealed = super::cipher::seal(self.key, aad(&row.0, &row.1, &row.2), &value)?;
                self.upsert.execute(params![row.0, row.1, row.2, sealed]).map_err(sql)?;
                match was {
                    Some(was) => zeroize::Zeroize::zeroize(&mut std::mem::replace(was, value)),
                    None => drop(rows.insert(row, value)),
                }
            }
        }
        Ok(())
    }

    /// `fresh` in place of the rows `old` (the keys of those it replaces).
    fn replace(&mut self, rows: &mut Rows, fresh: Rows, old: Vec<Key>) -> crate::Result<()> {
        for row in old.iter().filter(|row| !fresh.contains_key(*row)) {
            self.remove(rows, row)?;
        }
        for (row, value) in fresh {
            self.put(rows, row, value)?;
        }
        Ok(())
    }
}

/// The keys of the rows that are neither a contact's nor a libsignal record's: the key ranges around them (every kind
/// that starts with `contacts` sorts before `contactt`; `signal` itself is the records', `signal.seen` is not).
fn rest_keys(rows: &Rows) -> impl Iterator<Item = &Key> {
    let at = |kind: &str| (kind.to_owned(), String::new(), String::new());
    let (contacts, after_contacts) = (at(CONTACTS), at("contactt"));
    let (signal, after_signal) = (at(SIGNAL), at(&format!("{SIGNAL}\0")));
    rows.range(..contacts)
        .chain(rows.range(after_contacts..signal))
        .chain(rows.range(after_signal..))
        .map(|(row, _)| row)
}

/// The kinds of contacts' own parts the rows have (`contacts.handles` …, also of a build before or after this one).
fn contact_kinds(rows: &Rows) -> Vec<String> {
    let mut kinds = Vec::new();
    let mut from = format!("{CONTACTS}.");
    while let Some(((kind, _, _), _)) = rows.range((from.clone(), String::new(), String::new())..).next() {
        if !kind.starts_with(&format!("{CONTACTS}.")) {
            break;
        }
        kinds.push(kind.clone());
        from = format!("{kind}\u{10FFFF}");
    }
    kinds
}

/// The keys of a contact's rows.
fn contact_keys(rows: &Rows, kinds: &[String], user: &str) -> Vec<Key> {
    let own = (CONTACTS.to_owned(), String::new(), user.to_owned());
    let mut keys: Vec<Key> = rows.get_key_value(&own).map(|(row, _)| row.clone()).into_iter().collect();
    for kind in kinds {
        keys.extend(under(rows, kind, user).map(|(entry, _)| (kind.clone(), user.to_owned(), entry.to_owned())));
    }
    keys
}

/// Writes the rows that changed; `rows` and `written` are then the rows as written and the contacts they were written
/// from. Given as the database has them (`known`: the snapshot last read or written), neither is read back nor encoded
/// again; else they are read first. In place, so that a write that fails leaves them to the snapshot that wipes them.
pub(super) fn write<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
    state: &State<C>,
    records: &Entries,
    (rows, written): (&mut Rows, &mut Written),
    known: bool,
) -> crate::Result<()> {
    if !known {
        rows.values_mut().for_each(zeroize::Zeroize::zeroize);
        *rows = load(db, key)?;
        written.clear();
    }
    let mut writer = Writer {
        key,
        remove: db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?,
        upsert: db
            .prepare_cached("INSERT OR REPLACE INTO rows (kind, owner, entry, value) VALUES (?1, ?2, ?3, ?4)")
            .map_err(sql)?,
    };
    // libsignal's records, those that changed.
    let (gone, changed) = signal_changes(rows, records);
    for row in &gone {
        writer.remove(rows, row)?;
    }
    for (row, value) in changed {
        writer.put(rows, row, value)?;
    }
    // Everything else but the contacts, encoded whole (the Kyber replays with it).
    let mut rest = crate::state::without_contacts(|| encode_state(state));
    let replays = records.iter().filter(|(name, _)| *name == "seen");
    signal_rows(&mut rest, &replays.map(|(name, value)| (name.clone(), value.clone())).collect());
    let old = rest_keys(rows).filter(|row| !rest.contains_key(*row)).cloned().collect();
    writer.replace(rows, rest, old)?;
    // The contacts gone, and their rows.
    let kinds = contact_kinds(rows);
    let mut gone: BTreeSet<String> =
        written.keys().filter(|user| !state.contacts.contains_key(*user)).cloned().collect();
    let first = (CONTACTS.to_owned(), String::new(), String::new());
    for row in rows.range(first..).map(|(row, _)| row).take_while(|row| row.0.starts_with(CONTACTS)) {
        if let Some(user) = contact_of(row).filter(|user| !state.contacts.contains_key(*user)) {
            gone.insert(user.to_owned());
        }
    }
    for user in gone {
        written.remove(&user);
        let old = contact_keys(rows, &kinds, &user);
        writer.replace(rows, Rows::new(), old)?;
    }
    // Those that changed since they were written.
    for (user, contact) in &state.contacts {
        if written.get(user) == Some(contact) {
            continue;
        }
        let mut fresh = Rows::new();
        contact_rows(&mut fresh, user, contact);
        let old = contact_keys(rows, &kinds, user);
        writer.replace(rows, fresh, old)?;
        written.insert(user.clone(), contact.clone());
    }
    Ok(())
}

/// The state and libsignal's records, with the rows they came from.
pub(super) fn read<C: AppContent>(db: &Connection, key: &[u8; 32]) -> crate::Result<(State<C>, Entries, Rows)> {
    let rows = load(db, key)?;
    let (_, root) = under(&rows, ROOT, "").next().ok_or(Error::State)?;
    let mut root: Object = parse(root)?;
    join(&rows, "", "", &mut root, STATE)?;
    let state = serde_json::from_value(Value::Object(root)).map_err(|_| Error::State)?;
    let mut records: Entries = under(&rows, SIGNAL, "").map(|(k, v)| (k.to_owned(), v.to_vec())).collect();
    records.insert("seen".into(), under(&rows, REPLAYS, "").flat_map(|(_, v)| v.iter().copied()).collect());
    Ok((state, records, rows))
}

pub(super) fn clear(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch("DELETE FROM rows")
}

#[cfg(test)]
mod tests {
    use super::*;
    type C = crate::demo::Demo;
    #[allow(dead_code)]
    type Client<X = C> = crate::Client<X>;
    #[allow(dead_code)]
    type State<X = C> = crate::state::State<X>;
    #[allow(dead_code)]
    type Event<X = C> = crate::Event<X>;
    #[allow(dead_code)]
    type Message<X = C> = crate::Message<X>;
    #[allow(unused_imports)]
    use crate::demo::Demo;
    use crate::state::{Contact, Outgoing, Slot, Unread};
    #[allow(unused_imports)]
    use oyip::seal::control::Control;
    use serde_json::json;

    #[test]
    fn reads_single_device_rows_with_their_sessions_and_queued_ciphertext() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        let user = crate::state::hex(&[2; 16]);
        let slot = Slot { key: [3; 32], slot: 7 };
        let mut state = State::<C>::default();
        state
            .contacts
            .insert(user.clone(), Contact { devices: vec![slot], chat: true, accepted: true, ..Default::default() });
        let queued = Outgoing {
            user: user.clone(),
            seq: 9,
            plain: vec![1, 2],
            payloads: vec![crate::state::DevicePayload { device: 1, payload: vec![3, 4] }],
            made_for: vec![slot.key],
            ..Default::default()
        };
        state.outbox.push_back(queued.clone());
        let records = Entries::from([("session".into(), vec![8]), ("seen".into(), Vec::new())]);
        let key = [0; 32];
        let mut rows = encode(&state, &records);
        for ((kind, owner, entry), value) in &mut rows {
            let mut fields: Value = serde_json::from_slice(value).unwrap_or(Value::Null);
            match kind.as_str() {
                "state" => {
                    for name in ["siblings", "own_roster_at", "sibling_sent_at", "seen_through"] {
                        fields.as_object_mut().unwrap().remove(name);
                    }
                }
                "contacts" => {
                    fields.as_object_mut().unwrap().remove("devices");
                    fields["device"] = json!(slot);
                }
                "outbox" => fields["made_for"] = json!(slot.key),
                _ => {}
            }
            if matches!(kind.as_str(), "state" | "outbox" | "contacts") {
                *value = json(&fields);
            }
            let sealed = super::super::cipher::seal(&key, aad(kind, owner, entry), value).unwrap();
            db.execute("INSERT INTO rows VALUES (?1, ?2, ?3, ?4)", params![kind, owner, entry, sealed]).unwrap();
        }
        let (loaded, sessions, _) = read::<C>(&db, &key).unwrap();
        assert_eq!(loaded.contacts[&user], state.contacts[&user]);
        assert_eq!(loaded.outbox[0], queued);
        assert_eq!(sessions, records);
        assert!(loaded.siblings.is_empty());
    }

    const KEY: [u8; 32] = [9; 32];

    fn db() -> Connection {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(include_str!("schema.sql")).unwrap();
        db
    }

    fn full() -> State {
        let mut state = State::<C>::default();
        state.seen = (0..crate::SEEN as u32).map(|i| crate::sha256(&i.to_be_bytes())).collect();
        state.received = state.seen.iter().rev().copied().collect();
        state
    }

    /// A full guard list takes one hash and drops its first: one row changes, not one per position.
    #[test]
    fn a_full_guard_list_saves_as_one_row() {
        let mut state = full();
        let before = encode(&state, &Entries::new());
        state.seen.pop_front();
        state.seen.push_back(crate::sha256(b"new"));
        let after = encode(&state, &Entries::new());
        let changed: Vec<_> = after.iter().filter(|(row, value)| before.get(*row) != Some(*value)).collect();
        assert_eq!(changed.len(), 1);
        assert_eq!(changed[0].0 .0, "seen.all");
        assert!(after.keys().all(|(kind, _, _)| kind != "seen" && kind != "received"));
    }

    /// A bot's state: `contacts` people who each got a few answers, a session each, and full guard lists.
    pub(crate) fn bot(contacts: usize) -> (State, Entries) {
        let mut state = full();
        let mut records = Entries::new();
        for i in 0..contacts {
            let user = crate::state::hex(&(i as u128).to_be_bytes());
            let key = crate::sha256(user.as_bytes());
            let contact = Contact {
                account_key: key,
                handles: vec![format!("person{i:06}")],
                devices: vec![Slot { key, slot: 1 }],
                chat: true,
                accepted: true,
                profile_key: Some(key),
                sent: (0..8u8).map(|n| vec![n; 150]).collect(),
                ..Default::default()
            };
            state.contacts.insert(user.clone(), contact);
            records.insert(format!("s/{user}.1"), vec![(i % 251) as u8; 2200]);
            if i % 2 == 0 {
                records.insert(format!("i/{user}"), vec![1; 33]);
            }
        }
        records.insert("seen".into(), Vec::new());
        (state, records)
    }

    /// The rows in the database, opened.
    fn stored(db: &Connection) -> Rows {
        load(db, &KEY).unwrap()
    }

    /// A small deterministic random sequence (xorshift).
    struct Dice(u64);
    impl Dice {
        fn roll(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    #[test]
    fn same_is_byte_equality() {
        let a: Vec<u8> = (0..100u8).collect();
        for len in [0, 1, 7, 8, 9, 64, 100] {
            assert!(same(&a[..len], &a[..len]));
            assert!(!same(&a[..len], &a[..len.saturating_sub(1)]) || len == 0);
            for at in 0..len {
                let mut b = a[..len].to_vec();
                b[at] ^= 1;
                assert!(!same(&a[..len], &b), "{len} {at}");
            }
        }
    }

    #[test]
    fn the_rest_is_every_row_but_contacts_and_records() {
        let (state, records) = bot(3);
        let rows = encode(&state, &records);
        let rest: Vec<&Key> = rest_keys(&rows).collect();
        let expected: Vec<&Key> =
            rows.keys().filter(|row| !(row.0 == SIGNAL && row.1.is_empty()) && contact_of(row).is_none()).collect();
        assert_eq!(rest, expected);
        assert!(rest.iter().any(|row| row.0 == ROOT) && rest.iter().any(|row| row.0 == "seen.all"));
    }

    /// Whatever changes between saves, a save that writes only the contacts that changed leaves the rows a save of
    /// everything leaves: in the database and in the rows it holds as written. Also after a read (nothing known
    /// written) and with rows of contacts gone meanwhile.
    #[test]
    fn a_save_of_what_changed_writes_what_a_save_of_everything_writes() {
        let db = db();
        let (mut state, mut records) = bot(40);
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), false).unwrap();
        let mut dice = Dice(0x9E37_79B9_7F4A_7C15);
        for round in 0..400u32 {
            let users: Vec<String> = state.contacts.keys().cloned().collect();
            let user = users[dice.roll(users.len())].clone();
            let contact = state.contacts.get_mut(&user).unwrap();
            match dice.roll(12) {
                0 => contact.sent.push_back(round.to_be_bytes().to_vec()),
                1 => drop(contact.sent.pop_front()),
                2 => contact.handles.push(format!("h{round}")),
                3 => contact.handles.clear(),
                4 => contact.chat = !contact.chat,
                5 => contact.name = Some(format!("n{round}")),
                6 => {
                    contact.decryption_errors.push(crate::state::DecryptionError { device: [3; 32], content: vec![4] })
                }
                7 => contact.decryption_errors.clear(),
                8 => drop(state.contacts.remove(&user)),
                9 => {
                    let new = crate::state::hex(&(1_000_000 + round as u128).to_be_bytes());
                    state.contacts.insert(new, Contact { handles: vec![format!("new{round}")], ..Default::default() });
                }
                10 => drop(records.insert(format!("s/{user}.1"), round.to_be_bytes().to_vec())),
                _ => {
                    records.remove(&format!("s/{user}.1"));
                    state.name = Some(format!("root{round}"));
                }
            }
            // Now and then the rows held are not the database's (a read, another process): read back, as after a read.
            let known = dice.roll(10) != 0;
            if !known {
                held.1.clear();
            }
            write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), known).unwrap();
            let everything = encode(&state, &records);
            assert_eq!(held.0, everything, "round {round}: rows held");
            assert_eq!(stored(&db), everything, "round {round}: rows stored");
        }
        let (read_back, read_records, _) = read::<C>(&db, &KEY).unwrap();
        assert_eq!(read_back.contacts, state.contacts);
        assert_eq!(read_records, records);
    }

    /// A save after one contact changed writes that contact's rows, and none of the others'.
    #[test]
    fn a_save_writes_the_rows_of_the_contact_that_changed_only() {
        let db = db();
        let (mut state, records) = bot(200);
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), false).unwrap();
        let user = state.contacts.keys().nth(17).unwrap().clone();
        state.contacts.get_mut(&user).unwrap().sent.push_back(vec![7; 150]);
        let before = db.total_changes();
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), true).unwrap();
        // The contact's new `sent` row.
        assert_eq!(db.total_changes() - before, 1);
        assert_eq!(stored(&db), encode(&state, &records));
    }

    /// `unread_at` splits into one row per thread: it round-trips through the rows, changing one thread writes only
    /// that thread's row, and removing a thread deletes its row.
    #[test]
    fn unread_at_saves_as_one_row_per_thread() {
        let db = db();
        let mut state = State::<C>::default();
        let records = Entries::new();
        let t1 = crate::state::hex(&[1; 16]);
        let t2 = crate::state::hex(&[2; 16]);
        state.unread_at.insert(t1.clone(), Unread { older: 3, at: vec![100, 200] });
        state.unread_at.insert(t2.clone(), Unread { older: 0, at: vec![150] });

        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), false).unwrap();
        let stored_rows = stored(&db);
        assert_eq!(stored_rows, encode(&state, &records));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t1.clone())));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t2.clone())));
        let root: Object = parse(&stored_rows[&(ROOT.to_owned(), String::new(), String::new())]).unwrap();
        assert!(!root.contains_key("unread_at"));

        let (loaded, _, _) = read::<C>(&db, &KEY).unwrap();
        assert_eq!(loaded.unread_at, state.unread_at);

        // Changing one thread writes only that thread's row.
        state.unread_at.get_mut(&t1).unwrap().at.push(300);
        let before = db.total_changes();
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), true).unwrap();
        assert_eq!(db.total_changes() - before, 1);
        assert_eq!(stored(&db), encode(&state, &records));
        let (loaded, _, _) = read::<C>(&db, &KEY).unwrap();
        assert_eq!(loaded.unread_at, state.unread_at);

        // Removing a thread deletes only its row.
        state.unread_at.remove(&t1);
        let before = db.total_changes();
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), true).unwrap();
        assert_eq!(db.total_changes() - before, 1);
        let stored_rows = stored(&db);
        assert_eq!(stored_rows, encode(&state, &records));
        assert!(!stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t1)));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t2)));
        let (loaded, _, _) = read::<C>(&db, &KEY).unwrap();
        assert_eq!(loaded.unread_at, state.unread_at);
    }

    /// `cargo test -p oy-client --release --lib saves_of_a_bot -- --ignored --nocapture`: what one save costs a bot
    /// with YoGPT's numbers (1 800 contacts, 3 800 sessions), one contact and its session changed each time.
    #[test]
    #[ignore = "a measurement: run it in release"]
    fn saves_of_a_bot() {
        let db = db();
        let (mut state, mut records) = bot(1800);
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &records, (&mut held.0, &mut held.1), false).unwrap();
        let users: Vec<String> = state.contacts.keys().cloned().collect();
        let rounds = 20;
        let start = std::time::Instant::now();
        for round in 0..rounds {
            let user = &users[round * 7 % users.len()];
            state.contacts.get_mut(user).unwrap().sent.push_back(vec![round as u8; 150]);
            records.insert(format!("s/{user}.1"), vec![round as u8; 2200]);
            let exported = records.clone(); // `Records::export` copies every entry
            write(&db, &KEY, &state, &exported, (&mut held.0, &mut held.1), true).unwrap();
        }
        let each = start.elapsed() / rounds as u32;
        println!("one save of a bot (1 800 contacts, {} rows): {each:?}", held.0.len());
    }

    /// A state written by a build of before (a row per hash) reads the same, and its next save leaves one row each.
    #[test]
    fn guard_lists_of_before_read_and_move_to_one_row() {
        let db = db();
        let state = full();
        let mut rows = encode(&state, &Entries::new());
        for (field, list) in [("seen", &state.seen), ("received", &state.received)] {
            rows.remove(&(whole(field), String::new(), String::new()));
            for (index, hash) in list.iter().enumerate() {
                put(&mut rows, field, "", &ordinal(index), json(&Value::String(oyip::b64(hash))));
            }
        }
        for ((kind, owner, entry), value) in &rows {
            let sealed = super::super::cipher::seal(&KEY, aad(kind, owner, entry), value).unwrap();
            db.execute(
                "INSERT INTO rows (kind, owner, entry, value) VALUES (?1, ?2, ?3, ?4)",
                params![kind, owner, entry, sealed],
            )
            .unwrap();
        }
        let (read_back, _, baseline) = read::<C>(&db, &KEY).unwrap();
        assert_eq!((&read_back.seen, &read_back.received), (&state.seen, &state.received));
        write(&db, &KEY, &read_back, &Entries::new(), (&mut baseline.clone(), &mut Written::new()), true).unwrap();
        let count = |kind: &str| -> i64 {
            db.query_row("SELECT count(*) FROM rows WHERE kind = ?1", [kind], |row| row.get(0)).unwrap()
        };
        assert_eq!((count("seen"), count("received"), count("seen.all"), count("received.all")), (0, 0, 1, 1));
        let (again, _, _) = read::<C>(&db, &KEY).unwrap();
        assert_eq!((&again.seen, &again.received), (&state.seen, &state.received));
    }
}
