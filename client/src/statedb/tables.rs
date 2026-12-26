//! The state as rows of one table: its JSON split so that a write touches only what changed (a contact, an outbox
//! item, a session), every value sealed under the state key.
use crate::AppContent;
use crate::{error::Error, signal::Entries, state::State};
use rusqlite::{params, Connection};
use serde_json::{value::RawValue, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use zeroize::Zeroize;

type Object = Map<String, Value>;
/// (kind, owner, entry) → the row's plain value; as held between steps (`statedb::Snapshot`), its SHA-256 only
/// (`digest`): the client holds the state and the records itself, and a large account's are not to be held twice.
pub(super) type Rows = BTreeMap<(String, String, String), Vec<u8>>;

/// libsignal's records for a write: as entries (`Store::save_state`, every one compared), or as the client holds them
/// (`Store::save_records`, only those changed since its last save, when the rows held are the database's).
pub(super) enum Signal<'a> {
    Entries(&'a Entries),
    Held(&'a crate::signal::Records),
}

/// What the rows held between steps keep of a value.
fn digest(value: &[u8]) -> Vec<u8> {
    oyip::sha256(value).to_vec()
}

/// The rows as held between steps: each its digest (libsignal's records are, from `load`).
fn held(mut rows: Rows) -> Rows {
    for ((kind, owner, _), value) in rows.iter_mut() {
        if !(kind == SIGNAL && owner.is_empty()) {
            let held = digest(value);
            value.zeroize();
            *value = held;
        }
    }
    rows
}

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
    ("waiting", Whole),
    ("sent_once", Whole),
    ("roster_asked", Map(&[])),
    ("own_chains", Map(&[])),
    ("chains_given", Map(&[])),
    ("commands", Map(&[])),
    ("unread_at", Map(&[])),
    ("contacts", Map(&[("handles", List), ("sent", List), ("decryption_errors", List)])),
    ("hub_groups", Map(&[("members", List), ("endorsements", Map(&[]))])),
    ("storage", One(&[("friends", Map(&[])), ("g", Map(&[])), ("k", Map(&[]))])),
    ("prekeys", One(&[("retired", List)])),
];

/// The lists of events, and the kinds of event every build reads (Oy 0.4.0 on). One it does not know makes a build
/// refuse the whole state, so any other kind is saved beside them (`<field>.later`, at its place in the list), in rows
/// an older build passes over as it reads. Its first save deletes them, as any row it does not know: that event is then
/// gone for good, also for this build. So no such event may be all that tells of something that must not be lost.
const EVENTS: [&str; 2] = ["events", "handed"];
const EVENTS_OF_BEFORE: [&str; 8] =
    ["NewChat", "Message", "Profile", "IdentityChanged", "GroupMessage", "GroupChanged", "DeviceAdded", "Sent"];

fn later(field: &str) -> String {
    format!("{field}.later")
}

/// Whether this item of the list `field` is an event an older build may not know.
fn is_later(field: &str, item: &Value) -> bool {
    let kind = item.as_object().and_then(|event| event.keys().next());
    EVENTS.contains(&field) && kind.is_some_and(|kind| !EVENTS_OF_BEFORE.contains(&kind.as_str()))
}

const ROOT: &str = "state";
/// What is parked (`State::deferred`).
const DEFERRED: &str = "deferred";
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

/// `value` as JSON text, wiped when dropped, and so is each buffer it outgrew.
fn wiped_json(value: &impl serde::Serialize) -> zeroize::Zeroizing<Vec<u8>> {
    struct Grows(zeroize::Zeroizing<Vec<u8>>);
    impl std::io::Write for Grows {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            if self.0.len() + bytes.len() > self.0.capacity() {
                let room = (self.0.len() + bytes.len()).max(2 * self.0.capacity());
                let mut larger = zeroize::Zeroizing::new(Vec::with_capacity(room));
                larger.extend_from_slice(&self.0);
                self.0 = larger;
            }
            self.0.extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut text = Grows(zeroize::Zeroizing::new(Vec::with_capacity(64 << 10)));
    serde_json::to_writer(&mut text, value).expect("JSON value encodes");
    text.0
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

/// The rows of libsignal's records as the rows held have them (their digests), and the Kyber replays (tests).
#[cfg(test)]
fn signal_rows(rows: &mut Rows, records: &Entries) {
    for (key, value) in records {
        if key == "seen" {
            replay_rows(rows, value);
        } else {
            put(rows, SIGNAL, "", key, digest(value));
        }
    }
}

fn replay_rows(rows: &mut Rows, replays: &[u8]) {
    for (index, replay) in replays.chunks(REPLAY_LEN).enumerate() {
        put(rows, REPLAYS, "", &ordinal(index), replay.to_vec());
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
    // Its lists one item at a time, never all of them as JSON values at once (`read_into`).
    let text = wiped_json(state);
    let fields: BTreeMap<String, &RawValue> = serde_json::from_slice(&text).expect("the state is an object");
    let mut root = Object::new();
    for (name, field) in fields {
        match STATE.iter().any(|(part, shape)| *part == name && matches!(shape, List)) {
            true => {
                let items: Vec<&RawValue> = serde_json::from_str(field.get()).expect("a list");
                for (index, item) in items.into_iter().enumerate() {
                    // Bytes, up to a megabyte of them with each save: their text is the row as it is, never taken apart.
                    if name == DEFERRED {
                        put(&mut rows, DEFERRED, "", &ordinal(index), item.get().as_bytes().to_vec());
                        continue;
                    }
                    let item: Value = serde_json::from_str(item.get()).expect("an item");
                    let kind = if is_later(&name, &item) { later(&name) } else { name.clone() };
                    put(&mut rows, &kind, "", &ordinal(index), json(&item));
                }
            }
            false => drop(root.insert(name, serde_json::from_str(field.get()).expect("a field"))),
        }
    }
    drop(text);
    // The storage's lists, held apart in memory (`State::lists`), in its rows as before (a state written whole).
    if !crate::state::storage_lists_apart() {
        if let Some(Value::Object(storage)) = root.get_mut("storage") {
            let (friends, keys) = state.lists.maps();
            for (name, entries) in [("friends", serde_json::to_value(friends)), ("k", serde_json::to_value(keys))] {
                let Value::Object(entries) = entries.expect("lists encode") else { continue };
                if entries.is_empty() {
                    continue;
                }
                let into = storage.entry(name).or_insert_with(|| Value::Object(Default::default()));
                if let Value::Object(into) = into {
                    into.extend(entries);
                }
            }
        }
    }
    split(&mut rows, "", "", &mut root, STATE);
    put(&mut rows, ROOT, "", "", json(&Value::Object(root)));
    rows
}

fn signal_row(name: &str) -> Key {
    (SIGNAL.to_owned(), String::new(), name.to_owned())
}

/// The names of the records the rows hold.
fn signal_names(rows: &Rows) -> Vec<String> {
    under(rows, SIGNAL, "").map(|(name, _)| name.to_owned()).collect()
}

/// Whether a record is one read on demand (`signal::Records::backed`): sessions, identities, others' sender keys and what waits
/// for one.
pub(super) fn lazy_name(name: &str) -> bool {
    ["s/", "i/", "g/", "w/"].iter().any(|prefix| name.starts_with(prefix))
}

/// libsignal's records written where they differ from the rows: every one (`all`), or only those named changed.
/// `db`: the database written; where the records read on demand are, only what changed is written (the database
/// has the rest), and the rows held keep nothing of them.
fn write_signal(writer: &mut Writer<'_>, rows: &mut Rows, records: &Signal, all: bool, db: usize) -> crate::Result<()> {
    if let Signal::Held(held) = records {
        if held.backing() == Some(db) {
            // Never read from the database here (its connection is this write's): what is held of each.
            let names = held.changed(Some(db)).ok_or(Error::Internal("changed records"))?;
            for name in names {
                match held.pending(&name) {
                    // Put back by a rollback: as the database has it.
                    None => {}
                    Some(Some(value)) if lazy_name(&name) => writer.put_lazy(&name, value)?,
                    Some(Some(value)) => writer.put_record(rows, &name, value)?,
                    Some(None) => writer.remove(rows, &signal_row(&name))?,
                }
            }
            if all {
                for (name, value) in held.each_held() {
                    writer.put_record(rows, &name, value)?;
                }
            }
            return Ok(());
        }
    }
    let changed = match records {
        Signal::Held(held) if !all => held.changed(None),
        _ => None,
    };
    match (records, changed) {
        (Signal::Held(held), Some(names)) => {
            for name in names {
                match held.get(&name)? {
                    Some(value) => writer.put_record(rows, &name, &value)?,
                    None => writer.remove(rows, &signal_row(&name))?,
                }
            }
        }
        (Signal::Held(held), None) => {
            let each = held.each()?;
            let now: BTreeSet<&str> = each.iter().map(|(name, _)| name.as_str()).collect();
            for name in signal_names(rows).into_iter().filter(|name| !now.contains(name.as_str())) {
                writer.remove(rows, &signal_row(&name))?;
            }
            for (name, value) in &each {
                writer.put_record(rows, name, value)?;
            }
        }
        (Signal::Entries(entries), _) => {
            for name in signal_names(rows).into_iter().filter(|name| !entries.contains_key(name)) {
                writer.remove(rows, &signal_row(&name))?;
            }
            for (name, value) in entries.iter().filter(|(name, _)| *name != "seen") {
                writer.put_record(rows, name, value)?;
            }
        }
    }
    Ok(())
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

/// Every row opened, libsignal's records as their digests; the records themselves into `records` (else let go).
/// `lazy`: the records read on demand (`lazy_name`) are neither read nor held.
fn load(db: &Connection, key: &[u8; 32], mut records: Option<&mut Entries>, lazy: bool) -> crate::Result<Rows> {
    #[cfg(test)]
    LOADS.with(|loads| loads.set(loads.get() + 1));
    // `/` sorts just before `0`: `s/` ≤ entry < `s0` is every entry `s/…`.
    let query = match lazy {
        false => "SELECT kind, owner, entry, value FROM rows",
        true => {
            "SELECT kind, owner, entry, value FROM rows WHERE NOT (kind = 'signal' AND owner = '' AND \
             ((entry >= 's/' AND entry < 's0') OR (entry >= 'i/' AND entry < 'i0') OR \
             (entry >= 'g/' AND entry < 'g0') OR (entry >= 'w/' AND entry < 'w0')))"
        }
    };
    let mut stmt = db.prepare_cached(query).map_err(sql)?;
    let mut found = stmt.query([]).map_err(sql)?;
    let mut rows = Rows::new();
    while let Some(row) = found.next().map_err(sql)? {
        let (kind, owner, entry): (String, String, String) =
            (row.get(0).map_err(sql)?, row.get(1).map_err(sql)?, row.get(2).map_err(sql)?);
        let sealed: Vec<u8> = row.get(3).map_err(sql)?;
        let mut value = super::cipher::unseal(key, aad(&kind, &owner, &entry), &sealed)?;
        if kind == SIGNAL && owner.is_empty() {
            let held = digest(&value);
            match records.as_deref_mut() {
                Some(records) => drop(records.insert(entry.clone(), value)),
                None => value.zeroize(),
            }
            value = held;
        }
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
pub(super) type Written = BTreeMap<String, std::sync::Arc<crate::state::Contact>>;

type Key = (String, String, String);

const CONTACTS: &str = "contacts";
/// A contact's resend plaintexts (`Contact::sent`).
const SENT: &str = "contacts.sent";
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

    /// A row written as it is (`write_lazy`), its plain value wiped.
    fn put_lazy_row(&mut self, row: &Key, mut value: Vec<u8>) -> crate::Result<()> {
        let sealed = super::cipher::seal(self.key, aad(&row.0, &row.1, &row.2), &value);
        value.zeroize();
        self.upsert.execute(params![row.0, row.1, row.2, sealed?]).map_err(sql)?;
        Ok(())
    }

    /// A record read on demand, written as it is: the rows held keep nothing of it.
    fn put_lazy(&mut self, name: &str, value: &[u8]) -> crate::Result<()> {
        let row = signal_row(name);
        let sealed = super::cipher::seal(self.key, aad(&row.0, &row.1, &row.2), value)?;
        self.upsert.execute(params![row.0, row.1, row.2, sealed]).map_err(sql)?;
        Ok(())
    }

    /// A libsignal record, written if the rows have it otherwise; the rows hold its digest.
    fn put_record(&mut self, rows: &mut Rows, name: &str, value: &[u8]) -> crate::Result<()> {
        let row = signal_row(name);
        let held = digest(value);
        if rows.get(&row).is_some_and(|was| *was == held) {
            return Ok(());
        }
        let sealed = super::cipher::seal(self.key, aad(&row.0, &row.1, &row.2), value)?;
        self.upsert.execute(params![row.0, row.1, row.2, sealed]).map_err(sql)?;
        rows.insert(row, held);
        Ok(())
    }

    /// A row, written if the rows held have it otherwise; they hold its digest.
    fn put(&mut self, rows: &mut Rows, row: Key, mut value: Vec<u8>) -> crate::Result<()> {
        let held = digest(&value);
        let result = match rows.get(&row) {
            Some(was) if *was == held => Ok(()),
            _ => super::cipher::seal(self.key, aad(&row.0, &row.1, &row.2), &value).and_then(|sealed| {
                self.upsert.execute(params![row.0, row.1, row.2, sealed]).map_err(sql)?;
                rows.insert(row, held);
                Ok(())
            }),
        };
        value.zeroize();
        result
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
        // Kept as they are: the contacts' index (`write_index`), the storage's pages not opened yet and their index,
        // which a process reading on demand beside this one keeps (a state read whole has none of them).
        .filter(|row| ![IX, IX_USER, IX_BUILT.0, UNOPENED, PAGES, PAGES_BUILT.0].contains(&row.0.as_str()))
}

/// Whether a read on demand has to build an index first (`build_index`, `build_pages`): asked before, in a read, so
/// the build takes the write lock from the start (a read's lock is never turned into a write's beside a writer).
pub(super) fn needs_build(db: &Connection) -> crate::Result<bool> {
    let mut stmt =
        db.prepare_cached("SELECT 1 FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?;
    let pages = stmt.exists(params![PAGES_BUILT.0, PAGES_BUILT.1, PAGES_BUILT.2]).map_err(sql)?;
    Ok(!pages || !index_built(db)?)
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
    records: &Signal,
    (rows, written): (&mut Rows, &mut Written),
    known: bool,
    db_id: usize,
) -> crate::Result<()> {
    let lazy = matches!(records, Signal::Held(held) if held.backing() == Some(db_id));
    if !known {
        rows.values_mut().for_each(zeroize::Zeroize::zeroize);
        *rows = held(load(db, key, None, lazy)?);
        written.clear();
    }
    let mut writer = Writer {
        key,
        remove: db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?,
        upsert: db
            .prepare_cached("INSERT OR REPLACE INTO rows (kind, owner, entry, value) VALUES (?1, ?2, ?3, ?4)")
            .map_err(sql)?,
    };
    // libsignal's records, those that changed (all compared when the rows were read again).
    write_signal(&mut writer, rows, records, !known, db_id)?;
    // Everything else but the contacts, encoded whole (the Kyber replays with it).
    let mut rest = crate::state::without_contacts(|| encode_state(state));
    match records {
        Signal::Entries(entries) => replay_rows(&mut rest, entries.get("seen").map_or(&[], Vec::as_slice)),
        Signal::Held(held) => replay_rows(&mut rest, &held.replays()),
    }
    let old: Vec<Key> = rest_keys(rows).filter(|row| !rest.contains_key(*row)).cloned().collect();
    // Whether this save changes a friend or a profile key (one added, changed or gone): the pages' index then is
    // built again by the next read on demand (a state written whole does not keep it).
    let list = |kind: &str| kind == FRIENDS || kind == KEYS;
    let lists_changed = old.iter().any(|row| list(&row.0))
        || rest.iter().any(|(row, value)| list(&row.0) && rows.get(row).is_none_or(|was| *was != digest(value)));
    writer.replace(rows, rest, old)?;
    if lists_changed {
        writer.remove(rows, &(PAGES_BUILT.0.into(), PAGES_BUILT.1.into(), PAGES_BUILT.2.into()))?;
    }
    // The contacts gone, and their rows.
    let kinds = contact_kinds(rows);
    let mut gone: BTreeSet<String> =
        written.keys().filter(|user| !state.contacts.contains_key(user)).cloned().collect();
    let first = (CONTACTS.to_owned(), String::new(), String::new());
    for row in rows.range(first..).map(|(row, _)| row).take_while(|row| row.0.starts_with(CONTACTS)) {
        if let Some(user) = contact_of(row).filter(|user| !state.contacts.contains_key(user)) {
            gone.insert(user.to_owned());
        }
    }
    // The contacts' index kept for a process that reads them on demand (an extension beside the app), once built.
    let index = index_built(db)?;
    for user in gone {
        written.remove(&user);
        let old = contact_keys(rows, &kinds, &user);
        writer.replace(rows, Rows::new(), old)?;
        if index {
            write_index(db, key, &mut writer, &user, None)?;
        }
    }
    // Those that changed since they were written.
    for (user, contact) in &state.contacts {
        if written.get(user) == Some(contact) {
            continue;
        }
        if index {
            write_index(db, key, &mut writer, user, Some(contact))?;
        }
        let mut fresh = Rows::new();
        contact_rows(&mut fresh, user, contact);
        let old = contact_keys(rows, &kinds, user);
        writer.replace(rows, fresh, old)?;
        written.insert(user.clone(), contact.clone());
    }
    Ok(())
}

/// `write` for records and resend trails read on demand (`read_lazy`): nothing held between writes. libsignal's records
/// as noted changed; the contacts noted changed, each rewritten whole (its trail kept as the database has it while it
/// is out); everything else compared with the database's rows as it goes, one at a time. `kinds`: of the contacts'
/// own rows (`read_lazy`).
pub(super) fn write_lazy<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
    state: &State<C>,
    records: &crate::signal::Records,
    db_id: usize,
    kinds: &[String],
) -> crate::Result<()> {
    // A contact read failed meanwhile: one taken for new may stand where one is (`Contacts::unreadable`).
    if state.contacts.unreadable() {
        return Err(Error::Save("a contact could not be read".into()));
    }
    let mut writer = Writer {
        key,
        remove: db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?,
        upsert: db
            .prepare_cached("INSERT OR REPLACE INTO rows (kind, owner, entry, value) VALUES (?1, ?2, ?3, ?4)")
            .map_err(sql)?,
    };
    write_signal(&mut writer, &mut Rows::new(), &Signal::Held(records), false, db_id)?;
    // Everything else but the contacts (the Kyber replays with it), against the database's rows.
    let mut rest = Plain(crate::state::without_contacts_and_storage_lists(|| encode_state(state)));
    replay_rows(&mut rest.0, &records.replays());
    let mut gone = Vec::new();
    each_row(db, key, REST_LIGHT, [], |row, mut value| {
        match rest.0.get(&row) {
            Some(now) if *now == value => drop(rest.0.remove(&row).map(|mut v| v.zeroize())),
            Some(_) => {}
            None => gone.push(row),
        }
        value.zeroize();
        Ok(())
    })?;
    for row in &gone {
        writer.remove(&mut Rows::new(), row)?;
    }
    while let Some((row, value)) = rest.0.pop_first() {
        writer.put_lazy_row(&row, value)?;
    }
    write_storage_lists(db, key, &mut writer, state)?;
    // The contacts noted changed (all: every one in the database too, those gone with them).
    let users: Vec<String> = match state.contacts.changed() {
        Some(changed) => changed.iter().cloned().collect(),
        None => {
            let mut stmt =
                db.prepare_cached("SELECT entry FROM rows WHERE kind = 'contacts' AND owner = ''").map_err(sql)?;
            let found = stmt.query_map([], |row| row.get::<_, String>(0)).map_err(sql)?;
            let mut users: BTreeSet<String> = found.collect::<rusqlite::Result<_>>().map_err(sql)?;
            users.extend(state.contacts.keys().cloned());
            users.into_iter().collect()
        }
    };
    let index = index_built(db)?;
    let mut kinds: BTreeSet<&str> = kinds.iter().map(String::as_str).collect();
    kinds.extend(CONTACT_PARTS.iter().map(|(field, _)| match *field {
        "handles" => "contacts.handles",
        "sent" => SENT,
        _ => "contacts.decryption_errors",
    }));
    let mut drop_kind = db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND owner = ?2").map_err(sql)?;
    for user in &users {
        // As held: never read from the database here (its connection is this write's).
        let contact = state.contacts.held(user);
        if index {
            write_index(db, key, &mut writer, user, contact.map(|c| &**c))?;
        }
        let out = contact.is_some_and(|c| c.trail_out);
        // Its trail while out: the database's `sent_devices`, `sent_keys` (in its own row) and `sent` rows stay.
        let (devices, keys) = match out {
            true => match read_value::<Object>(db, key, &(CONTACTS.to_owned(), String::new(), user.clone()))? {
                Some(mut fields) => (fields.remove("sent_devices"), fields.remove("sent_keys")),
                None => (None, None),
            },
            false => (None, None),
        };
        for kind in kinds.iter().filter(|kind| !(out && **kind == SENT)) {
            drop_kind.execute(params![kind, user]).map_err(sql)?;
        }
        writer.remove(&mut Rows::new(), &(CONTACTS.to_owned(), String::new(), user.clone()))?;
        let Some(contact) = contact else { continue };
        let mut fresh = Plain(Rows::new());
        contact_rows(&mut fresh.0, user, contact);
        if devices.is_some() || keys.is_some() {
            let own = (CONTACTS.to_owned(), String::new(), user.clone());
            let mut fields: Object = parse(&fresh.0[&own])?;
            if let Some(devices) = devices {
                fields.insert("sent_devices".into(), devices);
            }
            if let Some(keys) = keys {
                fields.insert("sent_keys".into(), keys);
            }
            if let Some(mut old) = fresh.0.insert(own, json(&Value::Object(fields))) {
                old.zeroize();
            }
        }
        while let Some((row, value)) = fresh.0.pop_first() {
            writer.put_lazy_row(&row, value)?;
        }
    }
    Ok(())
}

/// The storage's lists: the groups against the database's rows (a few), the friends and profile keys of the users
/// noted changed only (`Lists::changed`; all held, and the rows of every user not held, when any may have), each
/// user's rows as `split` writes them and its row in the index of pages (`PAGES`).
fn write_storage_lists<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
    writer: &mut Writer<'_>,
    state: &State<C>,
) -> crate::Result<()> {
    let encode = |value: &dyn erased::Encode| json(&value.value());
    write_list(db, key, writer, GROUPS, state.storage.groups.iter().map(|(k, v)| (k, encode(v))))?;
    let lists = &state.lists;
    if lists.unreadable() {
        return Err(Error::Save("a storage entry could not be read".into()));
    }
    let users: Vec<String> = match lists.changed() {
        Some(changed) => changed.iter().cloned().collect(),
        None => {
            let mut stmt =
                db.prepare_cached("SELECT entry FROM rows WHERE kind IN (?1, ?2) AND owner = ''").map_err(sql)?;
            let found = stmt.query_map(params![FRIENDS, KEYS], |row| row.get::<_, String>(0)).map_err(sql)?;
            let mut users: BTreeSet<String> = found.collect::<rusqlite::Result<_>>().map_err(sql)?;
            users.extend(lists.held().map(|(user, _)| user.clone()));
            users.into_iter().collect()
        }
    };
    let page_key = oyip::seal::storage::page_key(&state.account_secret);
    let mut drop_page = db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND entry = ?2").map_err(sql)?;
    for user in &users {
        let entry = lists.held_entry(user);
        let friend = entry.and_then(|e| e.friend.as_ref());
        let field = entry.and_then(|e| e.key.as_ref());
        for (kind, value) in [(FRIENDS, friend.map(|f| encode(f))), (KEYS, field.map(|f| encode(f)))] {
            let row = (kind.to_owned(), String::new(), user.clone());
            match value {
                Some(value) => writer.put_lazy_row(&row, value)?,
                None => writer.remove(&mut Rows::new(), &row)?,
            }
        }
        drop_page.execute(params![PAGES, user]).map_err(sql)?;
        if friend.is_some() || field.is_some() {
            let page = oyip::seal::storage::page_of(&page_key, user);
            writer.put_lazy_row(&(PAGES.to_owned(), page_name(page), user.clone()), Vec::new())?;
        }
    }
    // The hub's pages kept as they came (not opened yet), or taken.
    for (page, data) in lists.unopened_changed() {
        let row = (UNOPENED.to_owned(), String::new(), page_name(page));
        match data {
            Some(data) => writer.put_lazy_row(&row, data.clone())?,
            None => writer.remove(&mut Rows::new(), &row)?,
        }
    }
    Ok(())
}

/// The hub's pages kept as they came for a state read on demand, opened when one of their users is used.
const UNOPENED: &str = "storage.sp";

/// A page of the hub's kept as it came.
pub(super) fn read_unopened(db: &Connection, key: &[u8; 32], page: u16) -> crate::Result<Option<Vec<u8>>> {
    let row = (UNOPENED.to_owned(), String::new(), page_name(page));
    let found = select(
        db,
        key,
        "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3",
        [row.0.as_str(), row.1.as_str(), row.2.as_str()],
    )?;
    let mut found = Plain(found);
    Ok(found.0.remove(&row))
}

/// The index of pages (spec 4.3) for a state read on demand: a row per user (owner: its page, `page_name`), and
/// `PAGES_BUILT` once made. A build that writes the state whole drops them (rows it does not know); the next read on
/// demand makes them again (`build_pages`).
const PAGES: &str = "storage.pi";
const PAGES_BUILT: (&str, &str, &str) = ("storage.pi.v", "", "1");

fn page_name(page: u16) -> String {
    format!("{page:03}")
}

/// The index of pages made, if the database has none: each user's rows' keys read (not opened), once.
pub(super) fn build_pages(db: &Connection, key: &[u8; 32], account_secret: &[u8; 32]) -> crate::Result<bool> {
    let mut stmt =
        db.prepare_cached("SELECT 1 FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?;
    if stmt.exists(params![PAGES_BUILT.0, PAGES_BUILT.1, PAGES_BUILT.2]).map_err(sql)? {
        return Ok(false);
    }
    db.execute("DELETE FROM rows WHERE kind = ?1", params![PAGES]).map_err(sql)?;
    let page_key = oyip::seal::storage::page_key(account_secret);
    let mut writer = writer(db, key)?;
    // A batch of users at a time (a user with both a friend entry and a key is put twice, the same row).
    for kind in [FRIENDS, KEYS] {
        let mut after = String::new();
        loop {
            let users: Vec<String> = {
                let mut stmt = db
                    .prepare_cached(
                        "SELECT entry FROM rows WHERE kind = ?1 AND owner = '' AND entry > ?2 ORDER BY entry LIMIT 512",
                    )
                    .map_err(sql)?;
                let found = stmt.query_map(params![kind, after], |row| row.get::<_, String>(0)).map_err(sql)?;
                found.collect::<rusqlite::Result<_>>().map_err(sql)?
            };
            let Some(last) = users.last().cloned() else { break };
            for user in users {
                let page = oyip::seal::storage::page_of(&page_key, &user);
                writer.put_lazy_row(&(PAGES.to_owned(), page_name(page), user), Vec::new())?;
            }
            after = last;
        }
    }
    writer.put_lazy_row(&(PAGES_BUILT.0.into(), PAGES_BUILT.1.into(), PAGES_BUILT.2.into()), Vec::new())?;
    Ok(true)
}

/// A user's friend entry and profile key as the database has them.
pub(super) fn read_list_entry(
    db: &Connection,
    key: &[u8; 32],
    user: &str,
) -> crate::Result<Option<crate::lists::Entry>> {
    let friend = read_value(db, key, &(FRIENDS.to_owned(), String::new(), user.to_owned()))?;
    let field = read_value(db, key, &(KEYS.to_owned(), String::new(), user.to_owned()))?;
    let entry = crate::lists::Entry { friend, key: field };
    Ok((!entry.is_empty()).then_some(entry))
}

/// The users the index of pages has on a page.
pub(super) fn page_users(db: &Connection, page: u16) -> crate::Result<Vec<String>> {
    let mut stmt = db.prepare_cached("SELECT entry FROM rows WHERE kind = ?1 AND owner = ?2").map_err(sql)?;
    let found = stmt.query_map(params![PAGES, page_name(page)], |row| row.get::<_, String>(0)).map_err(sql)?;
    found.collect::<rusqlite::Result<_>>().map_err(sql)
}

/// One list (`kind`, owner none) as `now` has it, in key order (SQLite's text order is the bytes', as `String`'s):
/// written where the database's row differs.
fn write_list<'a>(
    db: &Connection,
    key: &[u8; 32],
    writer: &mut Writer<'_>,
    kind: &str,
    now: impl Iterator<Item = (&'a String, Vec<u8>)>,
) -> crate::Result<()> {
    let mut now = now.map(|(entry, value)| (entry, zeroize::Zeroizing::new(value))).peekable();
    let (mut put, mut gone) = (Vec::<(String, zeroize::Zeroizing<Vec<u8>>)>::new(), Vec::new());
    let query = "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = '' ORDER BY entry";
    each_row(db, key, query, [kind], |row, mut was| {
        while now.peek().is_some_and(|(entry, _)| entry.as_str() < row.2.as_str()) {
            let (entry, value) = now.next().expect("peeked");
            put.push((entry.clone(), value));
        }
        match now.peek() {
            Some((entry, _)) if **entry == row.2 => {
                let (entry, value) = now.next().expect("peeked");
                if *value != was {
                    put.push((entry.clone(), value));
                }
            }
            _ => gone.push(row.2),
        }
        was.zeroize();
        Ok(())
    })?;
    put.extend(now.map(|(entry, value)| (entry.clone(), value)));
    for entry in gone {
        writer.remove(&mut Rows::new(), &(kind.to_owned(), String::new(), entry))?;
    }
    for (entry, value) in put {
        writer.put_lazy_row(&(kind.to_owned(), String::new(), entry), value.to_vec())?;
    }
    Ok(())
}

/// The storage's lists' kinds (`STATE`'s `storage` part).
const FRIENDS: &str = "storage.friends";
const KEYS: &str = "storage.k";
const GROUPS: &str = "storage.g";

mod erased {
    /// A value to encode as `split` does (its JSON value), whatever its type.
    pub(super) trait Encode {
        fn value(&self) -> serde_json::Value;
    }
    impl<T: serde::Serialize> Encode for T {
        fn value(&self) -> serde_json::Value {
            serde_json::to_value(self).expect("a storage entry encodes")
        }
    }
}

/// The storage's groups taken in one entry at a time (`read_into`).
fn read_storage_groups<C: AppContent>(db: &Connection, key: &[u8; 32], state: &mut State<C>) -> crate::Result<()> {
    let query = "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = ''";
    let storage = &mut *state.storage;
    each_row(db, key, query, [GROUPS], |row, value| {
        storage.groups.insert(row.2, parse(&zeroize::Zeroizing::new(value))?);
        Ok(())
    })
}

/// Everything but the contacts and libsignal's records.
const REST: &str = "SELECT kind, owner, entry, value FROM rows WHERE kind <> 'signal' AND kind <> 'contacts' \
                    AND NOT (kind >= 'contacts.' AND kind < 'contacts/') \
                    AND kind NOT IN ('ix', 'ix.u', 'ix.v', 'storage.pi', 'storage.pi.v', 'storage.sp')";

/// `REST` without the storage's lists (`read_storage_lists`).
const REST_LIGHT: &str = "SELECT kind, owner, entry, value FROM rows WHERE kind <> 'signal' AND kind <> 'contacts' \
                          AND NOT (kind >= 'contacts.' AND kind < 'contacts/') \
                          AND kind NOT IN ('storage.friends', 'storage.k', 'storage.g', 'storage.pi', 'storage.pi.v', 'storage.sp', \
                          'ix', 'ix.u', 'ix.v')";

/// A row opened and parsed, if there is one.
fn read_value<T: serde::de::DeserializeOwned>(db: &Connection, key: &[u8; 32], row: &Key) -> crate::Result<Option<T>> {
    let mut stmt =
        db.prepare_cached("SELECT value FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?;
    let mut found = stmt.query(params![row.0, row.1, row.2]).map_err(sql)?;
    let Some(found) = found.next().map_err(sql)? else { return Ok(None) };
    let sealed = found.get_ref(0).map_err(sql)?.as_blob().map_err(|_| Error::State)?;
    let mut value = super::cipher::unseal(key, aad(&row.0, &row.1, &row.2), sealed)?;
    let parsed = parse(&value);
    value.zeroize();
    parsed.map(Some)
}

/// A contact's resend trail as the database has it (`Contact::trail_out`); none without the contact.
pub(super) fn read_trail(db: &Connection, key: &[u8; 32], user: &str) -> crate::Result<Option<crate::state::Trail>> {
    let own = (CONTACTS.to_owned(), String::new(), user.to_owned());
    let Some(mut fields) = read_value::<Object>(db, key, &own)? else { return Ok(None) };
    let mut trail = Object::new();
    if let Some(devices) = fields.remove("sent_devices") {
        trail.insert("sent_devices".into(), devices);
    }
    if let Some(keys) = fields.remove("sent_keys") {
        trail.insert("sent_keys".into(), keys);
    }
    let query = "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = ?2";
    let sent = Plain(select(db, key, query, [SENT, user])?);
    join(&sent.0, CONTACTS, user, &mut trail, &[("sent", List)])?;
    drop(sent);
    serde_json::from_value(Value::Object(trail)).map(Some).map_err(|_| Error::State)
}

/// The state and libsignal's records, with the rows they came from (as held, `held`). Without the whole state in
/// memory twice: everything but the contacts and libsignal's records (small) is joined as before; each contact is read
/// with its own rows and taken in as it is, one at a time; the records go into their entries (those read on demand
/// stay in the database with `lazy`).
pub(super) fn read<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
    lazy: bool,
) -> crate::Result<(State<C>, Entries, Rows)> {
    let mut records = Entries::new();
    let result = read_into(db, key, lazy, &mut records);
    result.map(|(state, rows, _)| (state, records, rows))
}

/// `read` for records and resend trails read on demand: no rows held (each write compares with the database or writes
/// what is noted changed), the contacts' trails left in the database (`Contact::trail_out`). With the kinds of the
/// contacts' own rows in the database (also of another build's).
pub(super) fn read_lazy<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
) -> crate::Result<(State<C>, Entries, Vec<String>)> {
    let mut records = Entries::new();
    let result = read_into(db, key, true, &mut records);
    result.map(|(state, _, kinds)| (state, records, kinds))
}

fn read_into<C: AppContent>(
    db: &Connection,
    key: &[u8; 32],
    lazy: bool,
    records: &mut Entries,
) -> crate::Result<(State<C>, Rows, Vec<String>)> {
    let wipe = |records: &mut Entries| records.values_mut().for_each(Zeroize::zeroize);
    #[cfg(test)]
    LOADS.with(|loads| loads.set(loads.get() + 1));
    // Everything but the contacts and the records: the root and its small parts.
    let mut rest = Plain(select(db, key, if lazy { REST_LIGHT } else { REST }, [])?);
    let mut state: State<C> = (|| {
        let (_, root) = under(&rest.0, ROOT, "").next().ok_or(Error::State)?;
        let mut root: Object = parse(root)?;
        let lists = |part: &&Part| matches!(part.1, List);
        let others: Vec<Part> = STATE.iter().filter(|part| !lists(part)).copied().collect();
        join(&rest.0, "", "", &mut root, &others)?;
        // The lists from their rows' own text, never as JSON values: the events waiting for an app not opened in a
        // while are ten times their size as those, more than an extension has room for.
        let root = wiped_json(&Value::Object(root));
        let size: usize = rest.0.values().map(|value| value.len() + 1).sum();
        // Its room at once: a buffer that grew would leave what it held behind.
        let mut text = zeroize::Zeroizing::new(Vec::with_capacity(root.len() + size + 256));
        text.extend_from_slice(&root[..root.len() - 1]);
        for (field, _) in STATE.iter().filter(lists) {
            let first = text.len() == 1;
            text.extend_from_slice(if first { b"\"" } else { b",\"" });
            text.extend_from_slice(field.as_bytes());
            text.extend_from_slice(b"\":[");
            let mut items: Vec<(&str, &[u8])> = under(&rest.0, field, "").collect();
            if EVENTS.contains(field) {
                // Those saved beside them, back at their places; a kind of a build after this one is passed over.
                let known = |value: &[u8]| serde_json::from_slice::<crate::Event<C>>(value).is_ok();
                items.extend(under(&rest.0, &later(field), "").filter(|(_, value)| known(value)));
                items.sort_by_key(|(place, _)| *place);
            }
            for (n, (_, value)) in items.into_iter().enumerate() {
                if n > 0 {
                    text.push(b',');
                }
                text.extend_from_slice(value);
            }
            text.push(b']');
        }
        text.push(b'}');
        parse(&text)
    })()?;
    records.insert("seen".into(), under(&rest.0, REPLAYS, "").flat_map(|(_, v)| v.iter().copied()).collect());
    if lazy {
        // The groups; the friends and keys stay in the database, each read when used (`StateDb::load_backed`).
        read_storage_groups(db, key, &mut state)?;
    } else {
        // Read whole: every friend and key held, apart from the rest of the storage (`State::lists`).
        let storage = &mut *state.storage;
        let (friends, keys) = (std::mem::take(&mut storage.friends), std::mem::take(&mut storage.keys));
        state.lists.take_maps(friends, keys);
    }
    let mut held_rows = if lazy { Rows::new() } else { held(std::mem::take(&mut rest.0)) };
    drop(rest);
    // libsignal's records (those read on demand not).
    let query = match lazy {
        false => "SELECT kind, owner, entry, value FROM rows WHERE kind = 'signal' AND owner = ''",
        true => {
            "SELECT kind, owner, entry, value FROM rows WHERE kind = 'signal' AND owner = '' \
             AND NOT ((entry >= 's/' AND entry < 's0') OR (entry >= 'i/' AND entry < 'i0') OR \
             (entry >= 'g/' AND entry < 'g0') OR (entry >= 'w/' AND entry < 'w0'))"
        }
    };
    let found = each_row(db, key, query, [], |row, value| {
        if !lazy {
            held_rows.insert(row.clone(), digest(&value));
        }
        records.insert(row.2, value);
        Ok(())
    });
    found.inspect_err(|_| wipe(records))?;
    // The contacts, each with its own rows.
    let kinds: Vec<String> = {
        let mut stmt = db
            .prepare_cached("SELECT DISTINCT kind FROM rows WHERE kind >= 'contacts.' AND kind < 'contacts/'")
            .map_err(sql)?;
        let found = stmt.query_map([], |row| row.get(0)).map_err(sql)?;
        found.collect::<rusqlite::Result<_>>().map_err(sql)?
    };
    // Read on demand: no contact now (`Contacts::set_source`), each read when used.
    if lazy {
        state.contacts.saved();
        return Ok((state, held_rows, kinds));
    }
    let mut users = Vec::new();
    each_row(
        db,
        key,
        "SELECT kind, owner, entry, value FROM rows WHERE kind = 'contacts' AND owner = ''",
        [],
        |row, value| {
            let value = zeroize::Zeroizing::new(value);
            if !lazy {
                held_rows.insert(row.clone(), digest(&value));
            }
            let mut fields: Object = parse(&value)?;
            let user = row.2;
            let mut own = Plain(Rows::new());
            for kind in kinds.iter().filter(|kind| !(lazy && kind.as_str() == SENT)) {
                let query = "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = ?2";
                own.0.extend(select(db, key, query, [kind.as_str(), user.as_str()])?);
            }
            if lazy {
                fields.remove("sent_devices");
                fields.remove("sent_keys");
            }
            join(&own.0, CONTACTS, &user, &mut fields, CONTACT_PARTS)?;
            if !lazy {
                held_rows.extend(held(std::mem::take(&mut own.0)));
            }
            let mut contact: crate::state::Contact =
                serde_json::from_value(Value::Object(fields)).map_err(|_| Error::State)?;
            contact.trail_out = lazy;
            users.push((user, contact));
            Ok(())
        },
    )
    .inspect_err(|_| wipe(records))?;
    for (user, contact) in users {
        state.contacts.taken_in(user, contact);
    }
    state.contacts.saved();
    Ok((state, held_rows, kinds))
}

/// The index of the contacts (`state::Ix`), for a state read on demand: rows `ix` (owner: the entry's name hashed
/// with the state key, entry: the user), `ix.u` (each user's entries, to take them out again) and `ix.v` (built).
/// A build that writes the state whole (the apps') drops them with every row it does not know; the next read on
/// demand builds them again.
const IX: &str = "ix";
const IX_USER: &str = "ix.u";
/// Its version: an index of another (an entry kind added since) is built again.
const IX_BUILT: (&str, &str, &str) = ("ix.v", "", "3");

/// An index entry's name in the database: the hash of its label under the state key (a handle or a key is not
/// written down in the clear).
fn ix_owner(key: &[u8; 32], ix: &crate::state::Ix) -> String {
    let mut input = key.to_vec();
    input.extend_from_slice(b"oy contact index v1");
    input.extend_from_slice(ix.label().as_bytes());
    let hash = oyip::sha256(&input);
    input.zeroize();
    crate::state::hex(&hash[..16])
}

fn index_built(db: &Connection) -> crate::Result<bool> {
    let mut stmt =
        db.prepare_cached("SELECT 1 FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?;
    stmt.exists(params![IX_BUILT.0, IX_BUILT.1, IX_BUILT.2]).map_err(sql)
}

/// A contact's index entries as it is now (none: gone), in place of those it had.
fn write_index(
    db: &Connection,
    key: &[u8; 32],
    writer: &mut Writer<'_>,
    user: &str,
    contact: Option<&crate::state::Contact>,
) -> crate::Result<()> {
    let own = (IX_USER.to_owned(), String::new(), user.to_owned());
    let old: Vec<String> = read_value(db, key, &own)?.unwrap_or_default();
    let mut new: Vec<String> =
        contact.map(|c| crate::state::Ix::of(c).iter().map(|ix| ix_owner(key, ix)).collect()).unwrap_or_default();
    new.sort();
    new.dedup();
    if new == old {
        return Ok(());
    }
    for owner in old.iter().filter(|owner| !new.contains(owner)) {
        writer.remove(&mut Rows::new(), &(IX.to_owned(), owner.clone(), user.to_owned()))?;
    }
    for owner in new.iter().filter(|owner| !old.contains(owner)) {
        writer.put_lazy_row(&(IX.to_owned(), owner.clone(), user.to_owned()), Vec::new())?;
    }
    match new.is_empty() {
        true => writer.remove(&mut Rows::new(), &own),
        false => writer.put_lazy_row(&own, serde_json::to_vec(&new).expect("names encode")),
    }
}

fn writer<'a>(db: &'a Connection, key: &'a [u8; 32]) -> crate::Result<Writer<'a>> {
    Ok(Writer {
        key,
        remove: db.prepare_cached("DELETE FROM rows WHERE kind = ?1 AND owner = ?2 AND entry = ?3").map_err(sql)?,
        upsert: db
            .prepare_cached("INSERT OR REPLACE INTO rows (kind, owner, entry, value) VALUES (?1, ?2, ?3, ?4)")
            .map_err(sql)?,
    })
}

/// The contacts' index built, if a database has none yet (written by a build before it, or by one that writes the
/// state whole): every contact read once, one at a time. Whether it was built now.
pub(super) fn build_index(db: &Connection, key: &[u8; 32]) -> crate::Result<bool> {
    if index_built(db)? {
        return Ok(false);
    }
    // Also the mark of an index of another version.
    db.execute("DELETE FROM rows WHERE kind IN (?1, ?2, ?3)", params![IX, IX_USER, IX_BUILT.0]).map_err(sql)?;
    let mut writer = writer(db, key)?;
    // A page of users at a time, never all of them at once.
    let mut after: Option<String> = None;
    loop {
        let users = contact_users(db, after.as_deref(), 512)?;
        let Some(last) = users.last().cloned() else { break };
        for user in &users {
            let contact = read_contact(db, key, user)?;
            write_index(db, key, &mut writer, user, contact.as_ref())?;
        }
        after = Some(last);
    }
    writer.put_lazy_row(&(IX_BUILT.0.into(), IX_BUILT.1.into(), IX_BUILT.2.into()), Vec::new())?;
    Ok(true)
}

/// A contact as the database has it, its resend trail left there (`Contact::trail_out`).
pub(super) fn read_contact(
    db: &Connection,
    key: &[u8; 32],
    user: &str,
) -> crate::Result<Option<crate::state::Contact>> {
    let own = (CONTACTS.to_owned(), String::new(), user.to_owned());
    let Some(mut fields) = read_value::<Object>(db, key, &own)? else { return Ok(None) };
    fields.remove("sent_devices");
    fields.remove("sent_keys");
    let query = "SELECT kind, owner, entry, value FROM rows WHERE kind = ?1 AND owner = ?2";
    let mut parts = Plain(Rows::new());
    for kind in ["contacts.handles", "contacts.decryption_errors"] {
        parts.0.extend(select(db, key, query, [kind, user])?);
    }
    // Its trail (`sent`) as none: left in the database.
    join(&parts.0, CONTACTS, user, &mut fields, CONTACT_PARTS)?;
    drop(parts);
    let mut contact: crate::state::Contact = serde_json::from_value(Value::Object(fields)).map_err(|_| Error::State)?;
    contact.trail_out = true;
    Ok(Some(contact))
}

/// The contacts after `after` (by user), at most `limit`, in order.
pub(super) fn read_contacts(
    db: &Connection,
    key: &[u8; 32],
    after: Option<&str>,
    limit: usize,
) -> crate::Result<Vec<(String, crate::state::Contact)>> {
    let users = contact_users(db, after, limit)?;
    let mut out = Vec::with_capacity(users.len());
    for user in users {
        if let Some(contact) = read_contact(db, key, &user)? {
            out.push((user, contact));
        }
    }
    Ok(out)
}

/// The users of the contacts after `after`, at most `limit`, in order (none opened).
pub(super) fn contact_users(db: &Connection, after: Option<&str>, limit: usize) -> crate::Result<Vec<String>> {
    let mut stmt = db
        .prepare_cached(
            "SELECT entry FROM rows WHERE kind = 'contacts' AND owner = '' AND entry > ?1 ORDER BY entry LIMIT ?2",
        )
        .map_err(sql)?;
    let found = stmt.query_map(params![after.unwrap_or(""), limit as i64], |row| row.get::<_, String>(0));
    let users: Vec<String> = found.map_err(sql)?.collect::<rusqlite::Result<_>>().map_err(sql)?;
    Ok(users)
}

pub(super) fn count_contacts(db: &Connection) -> crate::Result<usize> {
    let mut stmt =
        db.prepare_cached("SELECT COUNT(*) FROM rows WHERE kind = 'contacts' AND owner = ''").map_err(sql)?;
    stmt.query_row([], |row| row.get::<_, i64>(0)).map(|n| n as usize).map_err(sql)
}

/// The users an index entry names.
pub(super) fn indexed(db: &Connection, key: &[u8; 32], ix: &crate::state::Ix) -> crate::Result<Vec<String>> {
    let mut stmt =
        db.prepare_cached("SELECT entry FROM rows WHERE kind = ?1 AND owner = ?2 ORDER BY entry").map_err(sql)?;
    let found = stmt.query_map(params![IX, ix_owner(key, ix)], |row| row.get::<_, String>(0)).map_err(sql)?;
    found.collect::<rusqlite::Result<_>>().map_err(sql)
}
/// Rows opened, wiped when dropped (also on an error's way out).
struct Plain(Rows);

impl Drop for Plain {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

/// The rows a query finds (kind, owner, entry, value), opened.
fn select<P: rusqlite::Params>(db: &Connection, key: &[u8; 32], query: &str, params: P) -> crate::Result<Rows> {
    let mut rows = Rows::new();
    each_row(db, key, query, params, |row, value| {
        rows.insert(row, value);
        Ok(())
    })
    .inspect_err(|_| rows.values_mut().for_each(Zeroize::zeroize))?;
    Ok(rows)
}

/// Each row a query finds (kind, owner, entry, value), opened, one at a time.
fn each_row<P: rusqlite::Params>(
    db: &Connection,
    key: &[u8; 32],
    query: &str,
    params: P,
    mut each: impl FnMut(Key, Vec<u8>) -> crate::Result<()>,
) -> crate::Result<()> {
    let mut stmt = db.prepare_cached(query).map_err(sql)?;
    let mut found = stmt.query(params).map_err(sql)?;
    while let Some(row) = found.next().map_err(sql)? {
        let (kind, owner, entry): (String, String, String) =
            (row.get(0).map_err(sql)?, row.get(1).map_err(sql)?, row.get(2).map_err(sql)?);
        let sealed = row.get_ref(3).map_err(sql)?.as_blob().map_err(|_| Error::State)?;
        let value = super::cipher::unseal(key, aad(&kind, &owner, &entry), sealed)?;
        each((kind, owner, entry), value)?;
    }
    Ok(())
}

/// One libsignal record (its name as in `Records::export`), opened.
pub(super) fn read_record(db: &Connection, key: &[u8; 32], name: &str) -> crate::Result<Option<Vec<u8>>> {
    let mut stmt =
        db.prepare_cached("SELECT value FROM rows WHERE kind = 'signal' AND owner = '' AND entry = ?1").map_err(sql)?;
    let mut found = stmt.query([name]).map_err(sql)?;
    let Some(row) = found.next().map_err(sql)? else { return Ok(None) };
    let sealed: Vec<u8> = row.get(0).map_err(sql)?;
    super::cipher::unseal(key, aad(SIGNAL, "", name), &sealed).map(Some)
}

/// Every libsignal record under `prefix/`, opened.
pub(super) fn read_records(db: &Connection, key: &[u8; 32], prefix: &str) -> crate::Result<Entries> {
    let (from, to) = (format!("{prefix}/"), format!("{prefix}0"));
    let mut stmt = db
        .prepare_cached(
            "SELECT entry, value FROM rows WHERE kind = 'signal' AND owner = '' AND entry >= ?1 AND entry < ?2",
        )
        .map_err(sql)?;
    let mut found = stmt.query([from, to]).map_err(sql)?;
    let mut out = Entries::new();
    let read = (|| {
        while let Some(row) = found.next().map_err(sql)? {
            let entry: String = row.get(0).map_err(sql)?;
            let sealed: Vec<u8> = row.get(1).map_err(sql)?;
            let value = super::cipher::unseal(key, aad(SIGNAL, "", &entry), &sealed)?;
            out.insert(entry, value);
        }
        Ok(())
    })();
    read.inspect_err(|_: &Error| out.values_mut().for_each(Zeroize::zeroize))?;
    Ok(out)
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
        // In the database the records themselves, not the digests the rows held keep.
        for (name, value) in records.iter().filter(|(name, _)| *name != "seen") {
            rows.insert(signal_row(name), value.clone());
        }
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
        let (loaded, sessions, _) = read::<C>(&db, &key, false).unwrap();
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

    /// Whatever kinds of event wait, an older build reads the state: those it may not know lie beside the others, and
    /// come back at their places. One of a build after this one costs only itself. (1.0.3 refused the whole account
    /// for an unread `AppChanged`.)
    #[test]
    fn an_event_an_older_build_does_not_know_never_costs_it_the_state() {
        let db = db();
        let changed = |key: &str| crate::Event::<C>::AppChanged { key: key.into(), user: "u".into() };
        let chat = |user: &str| crate::Event::<C>::NewChat { user: user.into() };
        let mut state = State::<C>::default();
        state.events = vec![changed("a"), chat("b"), changed("c"), chat("d")];
        state.handed = vec![chat("e"), changed("f")];
        let mut rows = Rows::new();
        let records = Entries::new();
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut rows, &mut Written::new()), false, 0).unwrap();
        let load = || select(&db, &KEY, "SELECT kind, owner, entry, value FROM rows", []).unwrap();
        let saved = load();
        for (field, n) in [("events", 2), ("handed", 1)] {
            let kinds: Vec<Value> = under(&saved, field, "").map(|(_, v)| parse(v).unwrap()).collect();
            assert_eq!(kinds.len(), n, "{field}");
            assert!(kinds.iter().all(|e| e.get("NewChat").is_some()), "{field}: {kinds:?}");
        }
        let (read_back, _, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!((&read_back.events, &read_back.handed), (&state.events, &state.handed));
        let mut beyond = Rows::new();
        put(&mut beyond, "events.later", "", &ordinal(9), br#"{"OfTomorrow":{"x":1}}"#.to_vec());
        for ((kind, owner, entry), value) in beyond {
            let sealed = super::super::cipher::seal(&KEY, aad(&kind, &owner, &entry), &value).unwrap();
            db.execute("INSERT INTO rows VALUES (?1, ?2, ?3, ?4)", params![kind, owner, entry, sealed]).unwrap();
        }
        assert_eq!(read::<C>(&db, &KEY, true).unwrap().0.events, state.events);
        // An older build that saves deletes the rows it does not know: those events are gone, all else is as it was.
        db.execute("DELETE FROM rows WHERE kind LIKE '%.later'", []).unwrap();
        let after = read::<C>(&db, &KEY, false).unwrap().0;
        assert_eq!((&after.events, &after.handed), (&vec![chat("b"), chat("d")], &vec![chat("e")]));
        // Read, none is left behind.
        state.events.clear();
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut rows, &mut Written::new()), false, 0).unwrap();
        assert_eq!(under(&load(), "events.later", "").count(), 0);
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
        load(db, &KEY, None, false).unwrap()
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
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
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
            write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), known, 0).unwrap();
            let everything = encode(&state, &records);
            assert_eq!(held.0, super::held(everything.clone()), "round {round}: rows held");
            assert_eq!(stored(&db), everything, "round {round}: rows stored");
        }
        let (read_back, read_records, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!(read_back.contacts, state.contacts);
        assert_eq!(read_records, records);
    }

    /// libsignal's records as the client holds them: a save that writes only those changed since the last one leaves
    /// the rows a save of every entry leaves, whatever changes (put, removed, put back by a rollback), after a read
    /// (the rows read back) and with every record compared again; the rows held keep no record's bytes.
    #[test]
    fn a_save_of_the_records_changed_writes_what_a_save_of_all_writes() {
        let db = db();
        let (state, entries) = bot(40);
        let names: Vec<String> = entries.keys().filter(|name| *name != "seen").cloned().collect();
        let mut records = crate::signal::Records::from_entries(entries, &[5; 32], 1).unwrap();
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &Signal::Held(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        records.saved();
        let mut dice = Dice(0x2545_F491_4F6C_DD1D);
        for round in 0..400u32 {
            let name = match dice.roll(4) {
                0 => format!("s/{:032x}.2", dice.roll(60)),
                1 => format!("g/{:064x}/u/d", dice.roll(9)),
                _ => names[dice.roll(names.len())].clone(),
            };
            match dice.roll(6) {
                0 => records.set(&name, None),
                1 => {
                    records.begin();
                    records.set(&name, Some(round.to_be_bytes().to_vec()));
                    records.rollback();
                }
                2 => records.all_changed(),
                _ => records.set(&name, Some(vec![round as u8; 1 + dice.roll(3000)])),
            }
            let known = dice.roll(10) != 0;
            if !known {
                held.1.clear();
            }
            write(&db, &KEY, &state, &Signal::Held(&records), (&mut held.0, &mut held.1), known, 0).unwrap();
            records.saved();
            let everything = encode(&state, &records.export().unwrap());
            assert_eq!(held.0, super::held(everything.clone()), "round {round}: rows held");
            assert_eq!(stored(&db), everything, "round {round}: rows stored");
            assert!(held.0.values().all(|value| value.len() == 32), "round {round}: digests only");
        }
        let (_, read_records, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!(read_records, records.export().unwrap());
    }

    /// A save of the state whole (an app's, beside a process that reads it on demand) leaves what only a read on
    /// demand keeps: the storage's pages not opened yet, and the contacts' index. The pages' index is built again by
    /// the next read on demand (its mark goes: friends may have changed).
    #[test]
    fn a_save_of_the_state_whole_keeps_what_a_read_on_demand_keeps() {
        let db = db();
        let (mut state, records) = bot(20);
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        // As a read on demand leaves it: the contacts' index, a page not opened yet, the pages' index.
        assert!(build_index(&db, &KEY).unwrap());
        {
            let mut writer = writer(&db, &KEY).unwrap();
            for row in [(UNOPENED, "", "007"), (PAGES, "007", "u1"), (PAGES_BUILT.0, "", "1")] {
                writer.put_lazy_row(&(row.0.into(), row.1.into(), row.2.into()), b"x".to_vec()).unwrap();
            }
        }
        // Another process reads the state whole (every row) and saves a contact's change.
        let (_, _, rows) = read::<C>(&db, &KEY, false).unwrap();
        let mut fresh = (rows, Written::new());
        let user = state.contacts.keys().next().unwrap().clone();
        state.contacts.get_mut(&user).unwrap().receipt_due = true;
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut fresh.0, &mut fresh.1), true, 0).unwrap();
        let kinds: Vec<String> = stored(&db).keys().map(|(kind, _, _)| kind.clone()).collect();
        for kind in [UNOPENED, PAGES, PAGES_BUILT.0, IX_BUILT.0] {
            assert!(kinds.iter().any(|k| k == kind), "{kind} kept");
        }
        // The contact's index entries as it is now (its receipt due).
        let answer = indexed(&db, &KEY, &crate::state::Ix::Answer).unwrap();
        assert_eq!(answer, std::slice::from_ref(&user), "the index follows the save whole");
        // A friend changed: the pages' index is to be built again (its mark goes), the rest stays.
        state.lists.friend_mut(&user, 7).name.set(Some("Pal".into()), 1);
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut fresh.0, &mut fresh.1), true, 0).unwrap();
        let kinds: Vec<String> = stored(&db).keys().map(|(kind, _, _)| kind.clone()).collect();
        assert!(!kinds.iter().any(|k| k == PAGES_BUILT.0), "the pages' index to build again");
        assert!(kinds.iter().any(|k| k == UNOPENED), "the unopened page stays");
    }
    /// An index a build before one of its entries made is built again: whom a key is still to be shown by is in it.
    #[test]
    fn an_index_of_before_is_built_again() {
        let db = db();
        let (mut state, records) = bot(1);
        let user = state.contacts.keys().next().unwrap().clone();
        state.contacts.get_mut(&user).unwrap().key_unheard = vec![[1; 32]];
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        writer(&db, &KEY).unwrap().put_lazy_row(&("ix.v".into(), "".into(), "2".into()), Vec::new()).unwrap();
        assert!(build_index(&db, &KEY).unwrap());
        assert_eq!(indexed(&db, &KEY, &crate::state::Ix::KeyUnheard).unwrap(), [user]);
    }

    /// A save after one contact changed writes that contact's rows, and none of the others'.
    #[test]
    fn a_save_writes_the_rows_of_the_contact_that_changed_only() {
        let db = db();
        let (mut state, records) = bot(200);
        let mut held = (Rows::new(), Written::new());
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        let user = state.contacts.keys().nth(17).unwrap().clone();
        state.contacts.get_mut(&user).unwrap().sent.push_back(vec![7; 150]);
        let before = db.total_changes();
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), true, 0).unwrap();
        // The contact's new `sent` row.
        assert_eq!(db.total_changes() - before, 1);
        assert_eq!(stored(&db), encode(&state, &records));
    }

    /// What is parked has the rows it had when each was taken apart and put together again; both times are printed.
    #[test]
    fn what_is_parked_is_saved_as_it_was() {
        let mut state = State::<C>::default();
        state.deferred = (0..crate::DEFERRED).map(|n| (0..2000).map(|i| (n * 31 + i * 7) as u8).collect()).collect();
        let started = std::time::Instant::now();
        let rows = encode_state(&state);
        let now = started.elapsed();
        let text = wiped_json(&state);
        let fields: std::collections::BTreeMap<String, &RawValue> = serde_json::from_slice(&text).unwrap();
        let started = std::time::Instant::now();
        let items: Vec<&RawValue> = serde_json::from_str(fields["deferred"].get()).unwrap();
        let apart: Vec<Vec<u8>> =
            items.iter().map(|item| json(&serde_json::from_str::<Value>(item.get()).unwrap())).collect();
        println!("the whole state now {now:?}, what is parked alone as before {:?}", started.elapsed());
        let saved: Vec<Vec<u8>> = under(&rows, "deferred", "").map(|(_, value)| value.to_vec()).collect();
        assert!(saved == apart, "the rows of before");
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
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        let stored_rows = stored(&db);
        assert_eq!(stored_rows, encode(&state, &records));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t1.clone())));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t2.clone())));
        let root: Object = parse(&stored_rows[&(ROOT.to_owned(), String::new(), String::new())]).unwrap();
        assert!(!root.contains_key("unread_at"));

        let (loaded, _, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!(loaded.unread_at, state.unread_at);

        // Changing one thread writes only that thread's row.
        state.unread_at.get_mut(&t1).unwrap().at.push(300);
        let before = db.total_changes();
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), true, 0).unwrap();
        assert_eq!(db.total_changes() - before, 1);
        assert_eq!(stored(&db), encode(&state, &records));
        let (loaded, _, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!(loaded.unread_at, state.unread_at);

        // Removing a thread deletes only its row.
        state.unread_at.remove(&t1);
        let before = db.total_changes();
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), true, 0).unwrap();
        assert_eq!(db.total_changes() - before, 1);
        let stored_rows = stored(&db);
        assert_eq!(stored_rows, encode(&state, &records));
        assert!(!stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t1)));
        assert!(stored_rows.contains_key(&("unread_at".to_owned(), String::new(), t2)));
        let (loaded, _, _) = read::<C>(&db, &KEY, false).unwrap();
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
        write(&db, &KEY, &state, &Signal::Entries(&records), (&mut held.0, &mut held.1), false, 0).unwrap();
        let users: Vec<String> = state.contacts.keys().cloned().collect();
        let rounds = 20;
        let start = std::time::Instant::now();
        for round in 0..rounds {
            let user = &users[round * 7 % users.len()];
            state.contacts.get_mut(user).unwrap().sent.push_back(vec![round as u8; 150]);
            records.insert(format!("s/{user}.1"), vec![round as u8; 2200]);
            let exported = records.clone(); // `Records::export` copies every entry
            write(&db, &KEY, &state, &Signal::Entries(&exported), (&mut held.0, &mut held.1), true, 0).unwrap();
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
        let (read_back, _, baseline) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!((&read_back.seen, &read_back.received), (&state.seen, &state.received));
        write(
            &db,
            &KEY,
            &read_back,
            &Signal::Entries(&Entries::new()),
            (&mut baseline.clone(), &mut Written::new()),
            true,
            0,
        )
        .unwrap();
        let count = |kind: &str| -> i64 {
            db.query_row("SELECT count(*) FROM rows WHERE kind = ?1", [kind], |row| row.get(0)).unwrap()
        };
        assert_eq!((count("seen"), count("received"), count("seen.all"), count("received.all")), (0, 0, 1, 1));
        let (again, _, _) = read::<C>(&db, &KEY, false).unwrap();
        assert_eq!((&again.seen, &again.received), (&state.seen, &state.received));
    }
}
