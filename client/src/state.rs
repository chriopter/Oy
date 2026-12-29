//! What a device keeps (spec 3): its keys, contacts, the outbox and the session store (written to `statedb`).

use crate::error::{Error, Result};
use crate::identity::Key;
use crate::AppContent;
use oyip::seal::control::Epoch;
use serde::{Deserialize, Serialize};

/// Bytes in the stored JSON as base64url text, not as an array of numbers (a third of the size).
mod compact {
    use serde::{de::Error as _, Deserialize, Deserializer, Serializer};
    use std::collections::VecDeque;

    fn bytes<'de, D: Deserializer<'de>>(text: String) -> Result<Vec<u8>, D::Error> {
        oyip::unb64(&text).map_err(|_| D::Error::custom("base64"))
    }

    pub mod bytes {
        use super::*;
        pub fn serialize<S: Serializer>(value: &[u8], s: S) -> Result<S::Ok, S::Error> {
            s.serialize_str(&oyip::b64(value))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
            super::bytes::<D>(String::deserialize(d)?)
        }
    }

    pub mod bytes_option {
        use super::*;
        pub fn serialize<S: Serializer>(value: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match value {
                Some(bytes) => s.serialize_some(&oyip::b64(bytes)),
                None => s.serialize_none(),
            }
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            Option::<String>::deserialize(d)?.map(super::bytes::<D>).transpose()
        }
    }

    pub mod list {
        use super::*;
        pub fn serialize<S: Serializer>(value: &VecDeque<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(value.iter().map(|v| oyip::b64(v)))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VecDeque<Vec<u8>>, D::Error> {
            Vec::<String>::deserialize(d)?.into_iter().map(super::bytes::<D>).collect()
        }
    }

    pub mod hashes {
        use super::*;
        pub fn serialize<S: Serializer>(value: &VecDeque<[u8; 32]>, s: S) -> Result<S::Ok, S::Error> {
            s.collect_seq(value.iter().map(|v| oyip::b64(v)))
        }
        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<VecDeque<[u8; 32]>, D::Error> {
            let hash = |text| super::bytes::<D>(text)?.try_into().map_err(|_| D::Error::custom("hash"));
            Vec::<String>::deserialize(d)?.into_iter().map(hash).collect()
        }
    }
}
use oyip::DeviceId;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use tls_codec::{TlsDeserializeBytes, TlsSerialize, TlsSize, VLBytes};
use zeroize::Zeroize;

/// The old blob's versions: 2 holds libsignal's keys, 1 Ed25519 ones.
const STATE_VERSION: u8 = 2;
const AAD: &[u8] = b"yo state v2";

/// Resend plaintexts, shared until changed: a transaction's rollback copy stays cheap.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct SentCache(std::sync::Arc<VecDeque<Vec<u8>>>);
impl Clone for SentCache {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}
impl std::ops::Deref for SentCache {
    type Target = VecDeque<Vec<u8>>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}
impl std::ops::DerefMut for SentCache {
    fn deref_mut(&mut self) -> &mut Self::Target {
        std::sync::Arc::make_mut(&mut self.0)
    }
}
impl FromIterator<Vec<u8>> for SentCache {
    fn from_iter<T: IntoIterator<Item = Vec<u8>>>(iter: T) -> Self {
        Self(std::sync::Arc::new(iter.into_iter().collect()))
    }
}
impl Serialize for SentCache {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        compact::list::serialize(self, s)
    }
}
impl<'de> Deserialize<'de> for SentCache {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        compact::list::deserialize(d).map(|v| Self(std::sync::Arc::new(v)))
    }
}

thread_local! {
    static CONTACTS_APART: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static STORAGE_LISTS_APART: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// A question about all contacts, answered from an index beside them (`Contacts::indexed`): a store that reads contacts
/// on demand (`ContactSource`) keeps one, so the answer reads only the contacts it names, never every one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum Ix {
    Blocked,
    /// Its device was named without prekeys (`outdated_at`).
    Outdated,
    /// This account's profile key is to go to them (`key_due`, neither blocked nor gone).
    KeyDue,
    /// It went to them, and a device of theirs was not heard of since (`Client::key_due_again`).
    KeyUnheard,
    /// A receipt or a decryption error is due to them (`answer_due`).
    Answer,
    /// Pinned to this account key (not gone).
    Key(Key),
    /// Has a handle of this skeleton (`same_name`).
    Name(String),
    /// A request: listed (`Client::contacts`) and not said yes to.
    Request,
}

impl Ix {
    /// Every index entry a contact has.
    pub fn of(contact: &Contact) -> Vec<Ix> {
        let mut ix = Vec::new();
        let (blocked, gone) = (contact.blocked, contact.gone);
        if blocked {
            ix.push(Ix::Blocked);
        }
        if contact.outdated_at > 0 {
            ix.push(Ix::Outdated);
        }
        if contact.key_due && !blocked && !gone {
            ix.push(Ix::KeyDue);
        }
        if !contact.key_unheard.is_empty() && !blocked && !gone {
            ix.push(Ix::KeyUnheard);
        }
        let receipt = contact.receipt_due && !contact.devices.is_empty() || contact.owed().next().is_some();
        if !blocked && !gone && !contact.unconfirmed && (receipt || !contact.decryption_errors.is_empty()) {
            ix.push(Ix::Answer);
        }
        if !gone {
            ix.push(Ix::Key(contact.account_key));
        }
        if !contact.accepted && (!contact.probe_service || contact.chat) {
            ix.push(Ix::Request);
        }
        let mut names: Vec<String> = contact.handles.iter().map(|h| oyip::net::handle::skeleton(h)).collect();
        names.sort();
        names.dedup();
        ix.extend(names.into_iter().map(Ix::Name));
        ix
    }

    /// Its name, as the store keys it (under a hash with the state key, `statedb`).
    pub fn label(&self) -> String {
        match self {
            Ix::Blocked => "b".into(),
            Ix::Outdated => "o".into(),
            Ix::KeyDue => "d".into(),
            Ix::KeyUnheard => "u".into(),
            Ix::Answer => "a".into(),
            Ix::Key(key) => format!("k{}", hex(key)),
            Ix::Name(name) => format!("n{name}"),
            Ix::Request => "r".into(),
        }
    }
}

/// Where the contacts not held in memory are, read one at a time when used (`statedb`, as libsignal's records): a
/// large account's contacts are most of its state, and none is read at the start.
pub trait ContactSource: Send + Sync {
    /// A contact as saved (its resend trail left there, `trail_out`).
    fn contact(&self, user: &str) -> std::result::Result<Option<Contact>, String>;
    /// The users an index names, as saved.
    fn indexed(&self, ix: &Ix) -> std::result::Result<Vec<String>, String>;
    /// How many contacts are saved.
    fn count(&self) -> std::result::Result<usize, String>;
    /// The saved users after `after`, at most `limit`, in order (none of them read).
    fn users(&self, after: Option<&str>, limit: usize) -> std::result::Result<Vec<String>, String>;
    /// The saved contacts after `after` (by user), at most `limit`, in order.
    fn page(&self, after: Option<&str>, limit: usize) -> std::result::Result<Vec<(String, Contact)>, String>;
}

/// How many contacts a walk over all of them reads at a time (`Contacts::each`).
const PAGE: usize = 256;

/// The contacts, and which changed since the last save took them (`saved`): changed only through the methods here,
/// each of which notes whom it may change. A save writes those alone (`statedb`). Each contact is shared until
/// changed: a transaction's copy before it (`Client::atomic`) costs a pointer per contact held.
///
/// Without a source all of them are held (a state read whole, or new). With one (`set_source`) only those used since
/// the last save are: the others are read when asked for, and questions about all of them go to its index
/// (`indexed`, `count`, `each`). Saved, they are let go.
#[derive(Default)]
pub struct Contacts {
    /// Held: with a source, `None` for one known not to be there (removed, or not saved).
    map: BTreeMap<String, Option<Arc<Contact>>>,
    /// Read through a shared reference from the source since the last save, not changed.
    read: std::sync::Mutex<BTreeMap<String, Option<Arc<Contact>>>>,
    changed: BTreeSet<String>,
    /// Any of them may have changed (`iter_mut`, `values_mut`): every one is written.
    all_changed: bool,
    /// Saves so far: a transaction rolled back over a save notes every one (`Client::atomic`).
    saves: u64,
    source: Option<Arc<dyn ContactSource>>,
    /// The source failed a read: what was taken for not there may be there, so no save may go (`unreadable`).
    failed: std::sync::atomic::AtomicBool,
}

use std::sync::Arc;

impl Clone for Contacts {
    fn clone(&self) -> Self {
        Contacts {
            map: self.map.clone(),
            read: std::sync::Mutex::new(self.read_cache().clone()),
            changed: self.changed.clone(),
            all_changed: self.all_changed,
            saves: self.saves,
            source: self.source.clone(),
            failed: std::sync::atomic::AtomicBool::new(self.unreadable()),
        }
    }
}

impl std::fmt::Debug for Contacts {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Contacts").field("held", &self.map).field("source", &self.source.is_some()).finish()
    }
}

/// The same contacts held, whatever is noted of them.
impl PartialEq for Contacts {
    fn eq(&self, other: &Self) -> bool {
        self.iter().eq(other.iter())
    }
}

impl Eq for Contacts {}

impl std::ops::Index<&String> for Contacts {
    type Output = Contact;
    /// A contact held (tests: without a source, every one).
    fn index(&self, user: &String) -> &Contact {
        self.map.get(user).and_then(Option::as_deref).expect("a contact held")
    }
}

impl<'a> IntoIterator for &'a Contacts {
    type Item = (&'a String, &'a Arc<Contact>);
    type IntoIter = Box<dyn Iterator<Item = (&'a String, &'a Arc<Contact>)> + 'a>;
    fn into_iter(self) -> Self::IntoIter {
        Box::new(self.iter())
    }
}

impl FromIterator<(String, Contact)> for Contacts {
    fn from_iter<T: IntoIterator<Item = (String, Contact)>>(iter: T) -> Self {
        let map = iter.into_iter().map(|(user, contact)| (user, Some(Arc::new(contact)))).collect();
        Contacts { map, all_changed: true, ..Default::default() }
    }
}

impl From<BTreeMap<String, Contact>> for Contacts {
    fn from(map: BTreeMap<String, Contact>) -> Self {
        map.into_iter().collect()
    }
}

/// A contact's place in `Contacts::entry`: what is there, or what is put there.
pub struct ContactEntry<'a>(&'a mut Option<Arc<Contact>>);

impl<'a> ContactEntry<'a> {
    pub fn or_insert_with(self, make: impl FnOnce() -> Contact) -> &'a mut Contact {
        Arc::make_mut(self.0.get_or_insert_with(|| Arc::new(make())))
    }

    pub fn or_insert(self, contact: Contact) -> &'a mut Contact {
        self.or_insert_with(|| contact)
    }

    pub fn or_default(self) -> &'a mut Contact {
        self.or_insert_with(Contact::default)
    }
}

impl Contacts {
    fn read_cache(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Option<Arc<Contact>>>> {
        self.read.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn note(&mut self, user: &str) {
        if !self.all_changed && !self.changed.contains(user) {
            self.changed.insert(user.to_owned());
        }
    }

    /// Reads from the source what is not held or read yet (none without one).
    fn fetch(&self, user: &str) -> Option<Arc<Contact>> {
        let source = self.source.as_ref()?;
        if let Some(read) = self.read_cache().get(user) {
            return read.clone();
        }
        // A database that cannot be read now: as if not there for this step, never cached, and no save goes after it
        // (`unreadable`): a contact taken for new must not be written over the one there.
        match source.contact(user) {
            Ok(found) => {
                let contact = found.map(Arc::new);
                self.read_cache().insert(user.to_owned(), contact.clone());
                contact
            }
            Err(_) => {
                self.failed.store(true, std::sync::atomic::Ordering::Relaxed);
                None
            }
        }
    }

    /// The contact's place in `map`, read from the source first if not held.
    fn slot(&mut self, user: &str) -> &mut Option<Arc<Contact>> {
        if !self.map.contains_key(user) {
            let read = self.read_cache().remove(user);
            let contact = match read {
                Some(read) => read,
                None => self.fetch(user),
            };
            self.read_cache().remove(user);
            self.map.insert(user.to_owned(), contact);
        }
        self.map.get_mut(user).expect("just held")
    }

    /// A source's answer, or none with the failure noted (`unreadable`).
    fn ok<T: Default>(&self, read: std::result::Result<T, String>) -> T {
        read.unwrap_or_else(|_| {
            self.failed.store(true, std::sync::atomic::Ordering::Relaxed);
            T::default()
        })
    }

    /// A read of the source failed since the last save: what this step did may rest on a contact taken for not there.
    pub fn unreadable(&self) -> bool {
        self.failed.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Reads the contacts not held from `source` from now on (`statedb::StateDb::load_backed`).
    pub fn set_source(&mut self, source: Arc<dyn ContactSource>) {
        self.source = Some(source);
    }

    /// Whether the contacts not held are read when used.
    pub fn sourced(&self) -> bool {
        self.source.is_some()
    }

    pub fn get(&self, user: &str) -> Option<Arc<Contact>> {
        match self.map.get(user) {
            Some(held) => held.clone(),
            None => self.fetch(user),
        }
    }

    pub fn contains_key(&self, user: &str) -> bool {
        self.get(user).is_some()
    }

    pub fn get_mut(&mut self, user: &str) -> Option<&mut Contact> {
        match self.slot(user).is_some() {
            true => self.note(user),
            // Not there: nothing held for it without a source (every one is held there).
            false if self.source.is_none() => drop(self.map.remove(user)),
            false => {}
        }
        self.map.get_mut(user).and_then(Option::as_mut).map(Arc::make_mut)
    }

    pub fn entry(&mut self, user: String) -> ContactEntry<'_> {
        self.note(&user);
        ContactEntry(self.slot(&user))
    }

    pub fn insert(&mut self, user: String, contact: Contact) -> Option<Contact> {
        self.note(&user);
        let was = self.slot(&user).replace(Arc::new(contact));
        was.map(Arc::unwrap_or_clone)
    }

    pub fn remove(&mut self, user: &str) -> Option<Contact> {
        self.note(user);
        let was = match self.source {
            Some(_) => self.slot(user).take(),
            None => self.map.remove(user).flatten(),
        };
        was.map(Arc::unwrap_or_clone)
    }

    pub fn extend(&mut self, contacts: impl IntoIterator<Item = (String, Contact)>) {
        for (user, contact) in contacts {
            self.insert(user, contact);
        }
    }

    /// The contacts held, in order: without a source every one (a state read whole, tests); with one only those used
    /// since the last save. A question about all of them asks `indexed`, `count` or `each`.
    pub fn iter(&self) -> impl Iterator<Item = (&String, &Arc<Contact>)> {
        self.map.iter().filter_map(|(user, contact)| Some((user, contact.as_ref()?)))
    }

    pub fn keys(&self) -> impl Iterator<Item = &String> {
        self.iter().map(|(user, _)| user)
    }

    pub fn values(&self) -> impl Iterator<Item = &Arc<Contact>> {
        self.iter().map(|(_, contact)| contact)
    }

    /// How many there are (with a source: as saved, and those changed since).
    pub fn len(&self) -> usize {
        let Some(source) = &self.source else { return self.iter().count() };
        let saved = self.ok(source.count());
        // Each changed one as it is now against whether the source has it.
        let mut n = saved as i64;
        for user in &self.changed {
            let now = self.map.get(user).is_some_and(Option::is_some);
            let before = self.ok(source.contact(user)).is_some();
            n += now as i64 - before as i64;
        }
        n.max(0) as usize
    }

    pub fn is_empty(&self) -> bool {
        match &self.source {
            None => self.iter().next().is_none(),
            Some(_) => self.len() == 0,
        }
    }

    /// The users an index names now (`Ix`), in order: from the source's index, the changed ones as they are now.
    pub fn indexed(&self, ix: &Ix) -> Vec<String> {
        let held = |user: &String, contact: &Contact| Ix::of(contact).contains(ix).then(|| user.clone());
        let Some(source) = &self.source else {
            return self.iter().filter_map(|(user, contact)| held(user, contact)).collect();
        };
        let mut users: BTreeSet<String> = self.ok(source.indexed(ix)).into_iter().collect();
        for user in &self.changed {
            users.remove(user);
        }
        for user in &self.changed {
            if let Some(Some(contact)) = self.map.get(user) {
                users.extend(held(user, contact));
            }
        }
        users.into_iter().collect()
    }

    /// The first user an index names, and their contact.
    pub fn find(&self, ix: &Ix) -> Option<(String, Arc<Contact>)> {
        self.indexed(ix).into_iter().find_map(|user| Some((user.clone(), self.get(&user)?)))
    }

    /// Every contact, one page at a time from the source (the app's list, a rotation's walk): what `each` returns
    /// false for ends it.
    pub fn each(&self, mut each: impl FnMut(&str, &Contact) -> bool) {
        let Some(source) = &self.source else {
            for (user, contact) in self.iter() {
                if !each(user, contact) {
                    return;
                }
            }
            return;
        };
        let mut after: Option<String> = None;
        let mut seen = BTreeSet::new();
        loop {
            let page = self.ok(source.page(after.as_deref(), PAGE));
            let Some((last, _)) = page.last() else { break };
            after = Some(last.clone());
            for (user, saved) in &page {
                let contact = match self.map.get(user) {
                    Some(held) if self.changed.contains(user) => held.clone(),
                    _ => Some(Arc::new(saved.clone())),
                };
                if self.changed.contains(user) {
                    seen.insert(user.clone());
                }
                if contact.is_some_and(|c| !each(user, &c)) {
                    return;
                }
            }
        }
        for user in self.changed.iter().filter(|user| !seen.contains(*user)) {
            if let Some(Some(contact)) = self.map.get(user) {
                if !each(user, contact) {
                    return;
                }
            }
        }
    }

    /// The users after `after`, at most `limit`, in order (a walk in steps: `Client::key_due_to_all`).
    pub fn users_after(&self, after: Option<&str>, limit: usize) -> Vec<String> {
        let mut users = Vec::new();
        let Some(source) = &self.source else {
            let from = after.map_or(std::ops::Bound::Unbounded, |a| std::ops::Bound::Excluded(a.to_owned()));
            let held = self.map.range::<String, _>((from, std::ops::Bound::Unbounded));
            return held.filter(|(_, c)| c.is_some()).map(|(u, _)| u.clone()).take(limit).collect();
        };
        // Pages of the source until `limit` are there now (one removed since is not) or it has no more.
        let (mut cursor, mut bound, mut exhausted) = (after.map(str::to_owned), None::<String>, false);
        while users.len() < limit && !exhausted {
            let Ok(saved) = source.users(cursor.as_deref(), limit) else {
                self.failed.store(true, std::sync::atomic::Ordering::Relaxed);
                break;
            };
            exhausted = saved.len() < limit;
            let Some(last) = saved.last() else { break };
            (cursor, bound) = (Some(last.clone()), Some(last.clone()));
            let here = |user: &String| match self.map.get(user) {
                Some(held) => held.is_some(),
                None => true,
            };
            users.extend(saved.into_iter().filter(here));
        }
        // Those made since, up to the last saved one read (or any, once the source has no more).
        for user in &self.changed {
            let after_ok = after.is_none_or(|a| user.as_str() > a);
            let before_end = exhausted || bound.as_ref().is_some_and(|bound| user <= bound);
            if after_ok && before_end && self.map.get(user).is_some_and(Option::is_some) && !users.contains(user) {
                users.push(user.clone());
            }
        }
        users.sort();
        users.truncate(limit);
        users
    }

    /// May change any held: every one held is noted.
    pub fn retain(&mut self, mut keep: impl FnMut(&String, &mut Contact) -> bool) {
        self.all_changed_held();
        for (user, contact) in self.map.iter_mut() {
            if contact.as_mut().is_some_and(|c| !keep(user, Arc::make_mut(c))) {
                *contact = None;
            }
        }
        if self.source.is_none() {
            self.map.retain(|_, contact| contact.is_some());
        }
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&String, &mut Contact)> {
        self.all_changed_held();
        self.map.iter_mut().filter_map(|(user, contact)| Some((user, Arc::make_mut(contact.as_mut()?))))
    }

    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut Contact> {
        self.iter_mut().map(|(_, contact)| contact)
    }

    /// Without a source every one is noted; with one, each held (the others are as the source has them).
    fn all_changed_held(&mut self) {
        match self.source {
            None => self.all_changed = true,
            Some(_) => {
                let held: Vec<String> = self.map.keys().cloned().collect();
                self.changed.extend(held);
            }
        }
    }

    /// Those changed since the last save (`None`: any may have).
    pub fn changed(&self) -> Option<&BTreeSet<String>> {
        (!self.all_changed).then_some(&self.changed)
    }

    /// A contact as held (a save's, which never reads the source: its connection is the save's own).
    pub fn held(&self, user: &str) -> Option<&Arc<Contact>> {
        self.map.get(user).and_then(Option::as_ref)
    }

    /// A store has them all as they are now: with a source, they are let go (read again when used).
    pub fn saved(&mut self) {
        self.changed.clear();
        self.all_changed = false;
        self.saves += 1;
        self.failed.store(false, std::sync::atomic::Ordering::Relaxed);
        if self.source.is_some() {
            self.map.clear();
            self.read_cache().clear();
        }
    }

    /// Rolled back to `before` (a copy taken before an operation): what the operation changed is noted still, as the
    /// contacts it changed are back as they were; every one if a save went between.
    pub(crate) fn rolled_back(&mut self, mut before: Contacts) -> Contacts {
        if before.saves != self.saves || self.all_changed {
            before.all_changed_held();
            if self.source.is_some() {
                before.changed.append(&mut self.changed);
            }
        } else {
            before.changed.append(&mut self.changed);
        }
        // Those the operation read or changed that `before` did not hold: as the source has them (not changed) or
        // gone (made by it).
        if before.source.is_some() {
            for user in &before.changed {
                if !before.map.contains_key(user) {
                    let saved = before.fetch(user);
                    before.read_cache().remove(user);
                    before.map.insert(user.clone(), saved);
                }
            }
        }
        before.saves = self.saves;
        before
    }

    /// The next save writes every one (a store it never saved to).
    pub fn all_changed(&mut self) {
        self.all_changed_held();
    }

    /// One without noting it (taken in from the store: unchanged).
    pub(crate) fn taken_in(&mut self, user: String, contact: Contact) {
        self.map.insert(user, Some(Arc::new(contact)));
    }

    /// A contact's own mutable access without noting a change (the resend trail taken in from the store, or let go
    /// once saved: its rows are as they were).
    pub(crate) fn unnoted(&mut self, user: &str) -> Option<&mut Contact> {
        if self.source.is_none() {
            return self.map.get_mut(user).and_then(Option::as_mut).map(Arc::make_mut);
        }
        self.slot(user).as_mut().map(Arc::make_mut)
    }
}

impl Serialize for Contacts {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        s.collect_map(self.iter().map(|(user, contact)| (user, &**contact)))
    }
}

impl<'de> Deserialize<'de> for Contacts {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        BTreeMap::<String, Contact>::deserialize(d).map(Contacts::from)
    }
}
/// A part of the state shared until changed: a transaction's copy before it (`Client::atomic`) costs a pointer.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Shared<T>(Arc<T>);

impl<T> Clone for Shared<T> {
    fn clone(&self) -> Self {
        Shared(self.0.clone())
    }
}

impl<T> std::ops::Deref for Shared<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.0
    }
}

impl<T: Clone> std::ops::DerefMut for Shared<T> {
    fn deref_mut(&mut self) -> &mut T {
        Arc::make_mut(&mut self.0)
    }
}

impl<T> From<T> for Shared<T> {
    fn from(value: T) -> Self {
        Shared(Arc::new(value))
    }
}

impl<T: Serialize> Serialize for Shared<T> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        self.0.serialize(s)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Shared<T> {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        T::deserialize(d).map(Shared::from)
    }
}

/// Whether the storage's lists are written apart now (`without_contacts_and_storage_lists`).
pub(crate) fn storage_lists_apart() -> bool {
    STORAGE_LISTS_APART.get()
}

/// The contacts, or none while `without_contacts` runs on this thread.
fn contacts_unless_apart<S: serde::Serializer>(contacts: &Contacts, s: S) -> std::result::Result<S::Ok, S::Error> {
    if CONTACTS_APART.get() {
        BTreeMap::<String, Contact>::new().serialize(s)
    } else {
        contacts.serialize(s)
    }
}

/// `encode` with the state's contacts serialized as none: the state's tables write them apart, only those that
/// changed (`statedb::tables`). Everything else serializes the contacts as always.
pub(crate) fn without_contacts<T>(encode: impl FnOnce() -> T) -> T {
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            CONTACTS_APART.set(self.0);
        }
    }
    let _back = Back(CONTACTS_APART.replace(true));
    encode()
}

/// `without_contacts`, and the storage's friends, profile keys and groups serialized as none too: the tables encode
/// them one entry at a time (`statedb::tables::write_lazy`), never the whole storage as one tree.
pub(crate) fn without_contacts_and_storage_lists<T>(encode: impl FnOnce() -> T) -> T {
    struct Back(bool);
    impl Drop for Back {
        fn drop(&mut self) {
            STORAGE_LISTS_APART.set(self.0);
        }
    }
    let _back = Back(STORAGE_LISTS_APART.replace(true));
    without_contacts(encode)
}

/// The storage, or while `without_contacts_and_storage_lists` runs on this thread the storage without its friends,
/// profile keys and groups (each field named: one added to the storage is a compile error here until it is decided).
fn storage_unless_apart<S: serde::Serializer>(
    storage: &Shared<crate::storage::Storage>,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    if !STORAGE_LISTS_APART.get() {
        return storage.serialize(s);
    }
    let crate::storage::Storage {
        version,
        friends: _,
        icon,
        left_handed,
        requests_open,
        profile_key,
        profile_key_gen,
        profile_key_delivered,
        keys: _,
        groups: _,
        extra,
    } = &**storage;
    let light = crate::storage::Storage {
        version: *version,
        icon: icon.clone(),
        left_handed: left_handed.clone(),
        requests_open: requests_open.clone(),
        profile_key: profile_key.clone(),
        profile_key_gen: profile_key_gen.clone(),
        profile_key_delivered: profile_key_delivered.clone(),
        extra: extra.clone(),
        ..Default::default()
    };
    light.serialize(s)
}

/// Read both the current list and the optional single value saved by earlier installs.
fn roster_list<'de, D, T>(d: D) -> std::result::Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Stored<T> {
        List(Vec<T>),
        Single(Option<T>),
    }
    Ok(match Stored::deserialize(d)? {
        Stored::List(list) => list,
        Stored::Single(one) => one.into_iter().collect(),
    })
}

/// A contact's device its account removed (`gone`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GoneDevice {
    pub user: String,
    pub device: Slot,
    /// When this device learned of it (its own clock, ms): kept for an hour from then, one not told to be removed for
    /// as long as it may be dormant.
    pub learned: u64,
    /// When the hub removed it (the hub's clock, ms); none: not told yet.
    pub removed: Option<u64>,
}

/// A user's device: its key and its number from the hub, the session's address (spec 3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Slot {
    pub key: Key,
    pub slot: u8,
}

impl Contact {
    /// Whether their account key is here. A contact made from the storage, or as a group's member, has none yet: it comes
    /// with the first lookup or message (`Client::pin`).
    pub fn has_key(&self) -> bool {
        self.account_key != [0; 32]
    }

    /// Verified with the person: only ever said of a key that is here (spec 2.3).
    pub fn is_verified(&self) -> bool {
        self.verified && self.has_key()
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    /// PING routing state; hidden only until explicitly added or written to.
    pub probe_service: bool,
    pub probe_reply_tag: [u8; 32],
    pub probe_pending: Option<[u8; 32]>,
    /// The account key pinned on first contact, or the one confirmed after a change; zero: not here yet (`has_key`).
    pub account_key: Key,
    pub name: Option<String>,
    pub verified: bool,
    /// The account key matches the contact's own code (spec 2.3); `verified` says more.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub code: bool,
    /// The key changed after the contact was verified: nothing is sent until the person confirms it (spec 2.3).
    pub unconfirmed: bool,
    pub blocked: bool,
    /// Usernames as their owner writes them, one per skeleton.
    pub handles: Vec<String>,
    /// The hub no longer knows the user; its handles are forgotten, so its old name finds the new owner.
    pub gone: bool,
    /// The user's device as the hub named it last (spec 3.2).
    #[serde(default, alias = "device", deserialize_with = "roster_list")]
    pub devices: Vec<Slot>,
    /// Something was sent to the user or came from them: a chat the app shows.
    pub chat: bool,
    /// Kept for older saves.
    pub profile_due: bool,
    /// The last plaintexts sent, resent when a `DecryptionErrorMessage` names their time (spec 3.2).
    pub sent: SentCache,
    /// Which devices the cached content was encrypted for, by its original timestamp.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sent_devices: BTreeMap<u64, Vec<Key>>,
    /// The step's key of each cached message encrypted once for a group (`sent_at`), erased with `sent`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sent_keys: BTreeMap<u64, SentKey>,
    /// Something came from the user since the last receipt (spec 3.2): one is due to all their devices.
    pub receipt_due: bool,
    /// Whose turn it is on the sessions with their devices (`Receipts::Rare`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub turns: Vec<Turn>,
    /// Which of their devices read a group's messages encrypted once for it (spec 3.2, Capability).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reads: Vec<Reads>,
    /// `DecryptionErrorMessage`s due to its device (spec 3.2).
    pub decryption_errors: Vec<DecryptionError>,
    /// When the hub last named its device without prekeys (ms; 0: not): an app too old for sessions (spec 3.1).
    pub outdated_at: u64,
    /// Accepted (spec 3.3): until then what comes from them is a request, with no receipt and no name back.
    pub accepted: bool,
    /// The person wrote to them, added them or said yes to them on this device: only then may this account's key go to
    /// them signed (spec 3.3).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub written_to: bool,
    /// Their profile key, whose access key deliveries to them show.
    pub profile_key: Option<[u8; 32]>,
    /// When the hub refused the key held of them, a friend (ms; 0: not): what goes to them waits for the new one, never
    /// signed instead (spec 3.3).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_refused_at: u64,
    /// When the person took them off the list and then added them again or wrote to them (ms; 0: not), until a key of
    /// theirs comes or one held is taken: without a key that works, what goes to them goes as to a new contact.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub added_again: u64,
    /// This account's profile key is still to go to them.
    pub key_due: bool,
    /// The current profile key was queued for them.
    pub key_given: bool,
    /// Its generation.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub key_given_gen: u32,
    /// When the key last went back for an identified message of theirs: once an hour at most (spec 3.3).
    pub key_resent_at: u64,
    /// The latest generation of their profile key seen: an older carried key is not taken.
    pub key_gen: u32,
    /// The generation of the key held (0: not told), and when the message that named it last was made.
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub key_held_gen: u32,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_at: u64,
    /// Other keys of theirs seen: left for a later one, or refused by the hub (`their_key`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys_aside: Vec<KeyAside>,
    /// Their devices this account's key went to and that did not show it since (`Client::key_due_again`), when it went
    /// last (by the hub's clock, and by this device's), and how often.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub key_unheard: Vec<Key>,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_sent_ms: u64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_sent_at: u64,
    #[serde(default, skip_serializing_if = "is_zero32")]
    pub key_tries: u32,
    /// When this account's key went to them with one of theirs of before, no new one of theirs here since
    /// (`Client::word_asked`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub words_unanswered: Vec<u64>,
    /// Its resend trail (`sent`, `sent_devices`) is in the store, not here (records read on demand, `statedb`):
    /// taken in when used (`Client::take_trail`), let go once saved.
    #[serde(skip)]
    pub trail_out: bool,
}

/// A key of a contact's beside the one held.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeyAside {
    pub key: [u8; 32],
    /// Its generation (0: not told), and when the message that named it last was made.
    pub generation: u32,
    pub at: u64,
    /// When the hub refused it, first and last (ms; 0: never).
    pub refused_at: u64,
    pub tried_at: u64,
}

/// Another mark than any before (`State::groups_forgotten`), never 0.
pub(crate) fn new_mark() -> u64 {
    u64::from_ne_bytes(crate::identity::random()).max(1)
}

fn is_zero32(n: &u32) -> bool {
    *n == 0
}

impl Contact {
    /// The sessions a receipt is owed on, with devices they still have.
    pub fn owed(&self) -> impl Iterator<Item = &Turn> {
        self.turns.iter().filter(|t| t.due > 0 && self.devices.iter().any(|d| d.key == t.device))
    }

    /// No receipt goes to them any more for what came until now.
    pub fn owe_nothing(&mut self) {
        self.receipt_due = false;
        self.turns.iter_mut().for_each(|t| t.due = 0);
    }
}

/// A session with a contact's device: what this one sent on it last, and whether it owes an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Turn {
    pub device: Key,
    /// When something was encrypted for it last (ms, this device's clock; to the hour).
    pub sent: u64,
    /// How much of the last third of the wait is left out (of 255), drawn anew with each `sent`.
    pub early: u8,
    /// From when on the answer owed may go (ms; 0: none is owed).
    pub due: u64,
}

/// Whether a device reads a group's messages encrypted once for it, as it said itself last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reads {
    pub device: Key,
    /// Another one than before: it lost the sender keys it held. None: its last message to a group named none.
    pub epoch: Option<Epoch>,
    /// When the message that said so was made (its clock, ms, never ahead of ours): one made before it says nothing any
    /// more, however late it comes.
    pub at: u64,
}

/// This device's sender key for a group (`signal::new_chain`). A place in it is used once: it is saved a place further
/// before the message leaves.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OwnChain {
    #[serde(with = "compact::bytes")]
    pub record: Vec<u8>,
    /// When it was made (ms, this device's clock), and how many messages it encrypted.
    pub since: u64,
    pub used: u32,
}

/// The devices that have a sender key of this device, each with the epoch it named: with another one it lost it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Given(pub BTreeMap<Key, Epoch>);

impl Serialize for Given {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let bytes: Vec<u8> = self.0.iter().flat_map(|(key, epoch)| key.iter().chain(epoch).copied()).collect();
        compact::bytes::serialize(&bytes, s)
    }
}

impl<'de> Deserialize<'de> for Given {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let bytes = compact::bytes::deserialize(d)?;
        let (each, rest) = bytes.as_chunks::<40>();
        if !rest.is_empty() {
            return Err(serde::de::Error::custom("devices"));
        }
        let split = |one: &[u8; 40]| (one[..32].try_into().expect("32"), one[32..].try_into().expect("8"));
        Ok(Given(each.iter().map(split).collect()))
    }
}

/// One of a group's messages encrypted once that does not open yet. In the store one text each: a full list is a
/// thousand of them, written with every save that changes it.
#[derive(Debug, Clone, PartialEq, Eq, TlsSerialize, TlsDeserializeBytes, TlsSize)]
pub struct Waiting {
    /// The hash of the `SenderKeyMessage`.
    pub hash: Key,
    pub user: oyip::UserId,
    /// Its device by the certificate, and the key it says it has.
    pub number: u8,
    pub device: Key,
    /// The group's id.
    pub group: [u8; 32],
    pub sent_at: u64,
    pub key_commit: Key,
    pub size: u32,
    /// When the hub took it, and when it was put here (this device's clock), ms.
    pub received_ms: u64,
    pub since: u64,
    /// Its sender was a member of the group here when it arrived (or when the group was fetched).
    pub was_member: u8,
    /// Its device was on the sender's list (or removed after `received_ms`) when it arrived.
    pub was_device: u8,
    /// The inbox was read once more since: its key did not come right behind it.
    pub read_on: u8,
    /// When its device was last asked to send it again (this device's clock, ms); 0: not yet.
    pub asked: u64,
}

impl Serialize for Waiting {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        compact::bytes::serialize(&oyip::encode(self), s)
    }
}

impl<'de> Deserialize<'de> for Waiting {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        oyip::decode(&compact::bytes::deserialize(d)?).map_err(|_| serde::de::Error::custom("what waits"))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct AskedAgain {
    pub device: Key,
    pub since: u64,
    pub times: u32,
}

/// One group message's step key and public signing key (spec 3.4), kept alongside `Contact::sent` and erased with it.
#[derive(Clone, PartialEq, Eq)]
pub struct SentKey {
    pub seed: [u8; 32],
    pub signing_key: [u8; 32],
}

impl std::fmt::Debug for SentKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SentKey").finish_non_exhaustive()
    }
}

impl Drop for SentKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl Serialize for SentKey {
    fn serialize<S: serde::Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        let mut bytes = [0u8; 64];
        bytes[..32].copy_from_slice(&self.seed);
        bytes[32..].copy_from_slice(&self.signing_key);
        let result = compact::bytes::serialize(&bytes, s);
        bytes.zeroize();
        result
    }
}

impl<'de> Deserialize<'de> for SentKey {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let mut bytes = compact::bytes::deserialize(d)?;
        let out = match bytes.len() {
            64 => Ok(SentKey {
                seed: bytes[..32].try_into().expect("32"),
                signing_key: bytes[32..].try_into().expect("32"),
            }),
            _ => Err(serde::de::Error::custom("a message's key")),
        };
        bytes.zeroize();
        out
    }
}

/// A group's message encrypted once (`signal::chain_encrypt`), as it goes until the hub took it for each account it is
/// for: again only as it is, so a place in the chain never carries two.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SendOnce {
    /// The group's id (hex).
    pub group: String,
    pub sent_at: u64,
    #[serde(default)]
    pub key_commit: Key,
    #[serde(with = "compact::bytes")]
    pub message: Vec<u8>,
    /// The outbox's entries (`Outgoing::seq`) it goes for. Without it, or with a build of before, each goes alone.
    pub entries: Vec<u64>,
}

/// A contact's resend trail as the store has it (`Store::trail`).
#[derive(Debug, Default, Deserialize)]
pub struct Trail {
    #[serde(default)]
    pub sent: SentCache,
    #[serde(default)]
    pub sent_devices: BTreeMap<u64, Vec<Key>>,
    #[serde(default)]
    pub sent_keys: BTreeMap<u64, SentKey>,
}

/// A `DecryptionErrorMessage` (as libsignal's `PlaintextContent`) due to a contact's device (spec 3.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecryptionError {
    pub device: Key,
    #[serde(with = "compact::bytes")]
    pub content: Vec<u8>,
}

/// This device's registration (spec 4.2), saved before it leaves so a crash can finish it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registering {
    #[serde(with = "compact::bytes")]
    pub request: Vec<u8>,
    /// Sent before: the hub may have taken it, so it is asked first.
    pub sent: bool,
    /// The unsigned challenge the registration's attestation is over, named in `Yo-Attest-Challenge` (spec 4.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attest_challenge: Option<String>,
    /// For an account with a vault (spec 2.6): the door or admit token that lets this device in, and its hub password
    /// (`Yo-Door` or `Yo-Admit`, `Yo-Password`). Gone with the registration.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vault_headers: Vec<(String, String)>,
}

/// A message for one user, waiting for the hub to take it (spec 3.2).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Outgoing {
    /// When queued (wall clock, ms).
    pub queued_at: u64,
    /// Its place in the order of everything this device sent.
    pub seq: u64,
    /// The user it goes to (hex).
    pub user: String,
    /// The session plaintext (`envelope::Plain`); for `device`, a `PlaintextContent` sent as it is.
    #[serde(with = "compact::bytes")]
    pub plain: Vec<u8>,
    /// Only for this device of the user, outside the session: a `DecryptionErrorMessage` (spec 3.2).
    pub device: Option<Key>,
    /// A decryption-error resend: catch up silently even when its content was visible.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub non_urgent: bool,
    /// Its encrypted payloads, one per device (spec 3.2, 4.1), and the devices they were made for: made again if
    /// those changed. A save from before keeps one payload for all (`payload`): not read, made again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub payloads: Vec<DevicePayload>,
    #[serde(default, deserialize_with = "roster_list")]
    pub made_for: Vec<Key>,
    /// Only these keys get a copy (targeted repair or a sibling delivery).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub audience: Vec<Key>,
    /// Refused (`403`) with the recipient's key: their new key may wait in the inbox, so it goes again after the
    /// next receive (spec 3.3).
    pub refused: bool,
    /// The person chose to send it as a request, which names this account to the hub (`Client::send_as_request`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub as_request: bool,
    /// The word of a group left, or of its user taken out: the group send token of before (spec 3.4), as the hub gives
    /// no other. (None: it goes with their key or not at all, `Client::is_parting`.)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parting: Option<String>,
    /// The hub refused it for the recipient's devices, which are others by now: before it goes again the hub is asked
    /// whether this device is still one of its account (`Client::ask_listed`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ask_listed: bool,
    /// It went and the hub did not take it, or did not say: once it does, the hub is asked whether this device is still
    /// one of its account (`Client::still_listed`), for its copy may have gone before.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub tried: bool,
    /// The hub was asked for it and only the friend's key was wanting: it looks as if taken from then on, as they may
    /// have blocked this account (`Client::waits_untold`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub untold: bool,
}

/// One device's payload of a message: its number and the payload (`envelope::Payload` with its one copy).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DevicePayload {
    pub device: u8,
    #[serde(with = "compact::bytes")]
    pub payload: Vec<u8>,
}

/// This device's prekeys (spec 3.1).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Prekeys {
    pub next_id: u32,
    pub signed_at: u64,
    /// One-time prekeys of the scarcer kind the hub still has.
    pub left: u32,
    /// An upload not yet answered, sent again as it is, and how many one-time prekeys of each kind it brings.
    pub upload: Option<(Vec<u8>, u32)>,
    /// Replaced signed (`sp`) and last resort (`kl`) prekeys with when: kept a month, while sessions started with
    /// them may still wait at the hub.
    pub retired: Vec<(String, u32, u64)>,
}

/// A group as fetched from the hub (spec 3.4), kept also once left.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Group {
    /// Its master key (hex).
    pub key: String,
    pub name: String,
    /// Member user ids (hex), sorted.
    pub members: Vec<String>,
    pub revision: u32,
    pub left: bool,
    /// Joined; until then a group a stranger added this account to is a request (spec 3.4).
    pub accepted: bool,
    /// This account's entry at the hub has its profile key (else it is only invited).
    pub keyed: bool,
    /// The newest revision a message named (spec 3.4): above `revision`, the group is fetched again.
    pub named: u32,
    /// Group send endorsements (spec 3.4): until when (s), and each member's.
    pub endorsed_until: u64,
    pub endorsements: BTreeMap<String, String>,
    /// Entries at the hub no member can open (hex of their bytes), to be removed (spec 3.4).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unreadable: Vec<String>,
    /// Known from the account's storage, not fetched here yet (`Client::want_group`): its members have the profile
    /// key from the device that joined it, when this one took its key from there too.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub restored: bool,
    /// Who has not been told yet of a change made here (`Client::tell`): saved with it, so an app that ends in between
    /// tells them the next time.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub untold: Vec<String>,
    /// Whether the hub is to be asked if this account is in it (`Client::recheck_groups`).
    #[serde(default, skip_serializing_if = "GroupCheck::is_none")]
    pub check: GroupCheck,
    /// A change asked of the hub whose answer is not here yet: saved before it is sent (`Client::change`). At revision
    /// 0 the group itself, being made with this name and these members (`Client::create_group`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<Asked>,
}

/// A change of a group the hub may have made though no answer said so. Any later answer about the group settles it: at
/// this revision or past it, whoever was or is in the group is told (`Group::untold`). Whether it was this very change
/// need not be known: who is told asks the hub. Times are this device's clock's (ms).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Asked {
    /// The revision it makes.
    pub revision: u32,
    /// What it does, to know the same wish again.
    pub what: String,
    pub at: u64,
    /// When the hub last had the group at a revision before it (0: not looked yet).
    pub looked_at: u64,
}

impl Asked {
    /// The hub is looked at again: at once, then a minute later, then after as long as it took so far, an hour at most.
    pub fn due(&self, now: u64) -> bool {
        let wait = self.looked_at.saturating_sub(self.at).clamp(60_000, 3_600_000);
        self.looked_at == 0 || crate::passed(now, self.looked_at, wait)
    }

    /// Not made within a day: it will not be.
    pub fn over(&self, now: u64) -> bool {
        crate::passed(now, self.at, 24 * 3_600_000)
    }
}

/// What is open between this device, the account's storage and the hub about a group (left, or not): the hub decides.
/// Saved, so a process that ends in between (a notification's, a worker's) leaves it to the next. Times are this
/// device's clock's (ms), 0 none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct GroupCheck {
    /// The hub is to be asked (`Client::recheck_groups`), or has not settled it yet.
    pub due: bool,
    /// When it was last asked for that: once a minute at most, whatever came of it.
    pub asked_at: u64,
    /// When this device learned of the leave the storage has (`Client::leave_stands`).
    pub left_at: u64,
    /// When the hub last refused the group (or its answer could not be read), and how long it is not asked after.
    pub refused_at: u64,
    pub pause: u64,
}

impl GroupCheck {
    fn is_none(&self) -> bool {
        *self == Self::default()
    }
}

/// When to attest the device next (spec 4.2).
#[derive(Clone, Default, Serialize, Deserialize)]
pub struct Attestation {
    pub attested: bool,
    /// This device registered with attestation in place (asked right away); a device from before has it false and
    /// is asked once by `migrations::attest_old_devices`.
    #[serde(default)]
    pub at_registration: bool,
    pub attempts: u32,
    pub next_try_ms: u64,
}

/// Counted unread Yos of one thread (`State::unread_at`): the newest kept times and how many older ones were
/// dropped past the per-thread bound.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Unread {
    /// Counted Yos older than every kept time (dropped past `UNREAD_KEPT`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub older: u32,
    /// Kept Yo times (sent at, ms).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub at: Vec<u64>,
}

/// A device held group Yos came from (`State::held_from`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeldFrom {
    pub group: String,
    pub user: String,
    pub device: Key,
    /// Whether it came on a session new or not answered yet.
    pub new_session: bool,
}

#[derive(Clone, Default, Serialize, Deserialize)]
pub struct State<C> {
    #[serde(default)]
    pub attestation: Attestation,
    pub user_id: String,
    pub username: Option<String>,
    pub account_secret: [u8; 32],
    pub auth_secret: [u8; 32],
    /// The hub's name for this device's inbox, never given to other users.
    pub device_id: DeviceId,
    /// What senders encrypt for and the certificate vouches for (spec 2).
    pub device_key: Key,
    /// Its number from the hub: its sessions' address.
    pub device_number: u8,
    #[serde(with = "compact::bytes")]
    pub certificate: Vec<u8>,
    pub registration_id: u32,
    pub name: Option<String>,
    /// Written apart from the rest by the state's tables, contact by contact (`statedb::tables`).
    #[serde(serialize_with = "contacts_unless_apart")]
    pub contacts: Contacts,
    /// This account's other devices, as the hub lists them (spec 3.2).
    #[serde(default)]
    pub siblings: Vec<Slot>,
    /// Own devices the roster dropped (removed or replaced), the newest 64: one the hub lists again gets nothing from
    /// here, its keys gone. (A save's `siblings_held`, devices linked later and held until they wrote, is let go.)
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siblings_retired: Vec<Key>,
    /// When the own roster was last asked for, and whether it ever was: the first answer is the account as it was
    /// when this device joined, its devices trusted.
    #[serde(default)]
    pub own_roster_at: u64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_roster_known: bool,
    /// The newest message received per direct or group thread (sent at, ms): what a read names (spec 3.2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub last_in: BTreeMap<String, u64>,
    /// Read through (sent at, ms) per thread, here or on a sibling.
    #[serde(default)]
    pub seen_through: BTreeMap<String, u64>,
    /// Threads a sibling showed, not yet handed to the app (`take_seen`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub seen_due: BTreeMap<String, u64>,
    /// Names own devices' transcripts gave contacts not known here yet (user, username; oldest first, at most 64):
    /// taken when the storage brings the contact (spec 3.2).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sibling_names: Vec<(String, String)>,
    pub outbox: VecDeque<Outgoing>,
    pub next_seq: u64,
    /// Uploads several chats share, and those closed as long as their blob may live (`shared_media`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub shared_media: Vec<crate::shared_media::SharedMedia>,
    /// Whether the hub knows such uploads, and when it said so (`Client::hub_shares`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_shares: Option<(u64, bool)>,
    /// Request 429 deadlines in Unix milliseconds, and whether the leading key was refused too.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub request_wait: BTreeMap<String, (u64, bool)>,
    /// Events not yet handed to the app: saved, so a crash after the hub's ack loses nothing.
    pub events: Vec<crate::Event<C>>,
    /// No `Event::NotSent` in here is of a wait for a friend's key, as builds of before kept them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub not_sent_ruled: bool,
    /// Handed out and not yet acknowledged: they come again after a crash.
    pub handed: Vec<crate::Event<C>>,
    /// Hashes of session messages processed, against redelivery.
    #[serde(with = "compact::hashes")]
    pub seen: VecDeque<[u8; 32]>,
    pub prekeys: Prekeys,
    /// The time of the last signed request: the next is later, whichever process signs it (spec 4.1).
    pub signed_until: u64,
    /// The account's storage (spec 4.3), merged with the hub's: everything but its friends and contacts' profile keys,
    /// which are in `lists` (in memory its two maps stay empty; the state's tables write them as before).
    #[serde(serialize_with = "storage_unless_apart")]
    pub storage: Shared<crate::storage::Storage>,
    /// The storage's friends and contacts' profile keys, user by user, read on demand where the contacts are
    /// (`lists::Lists`). The state's tables write them apart.
    #[serde(skip)]
    pub lists: crate::lists::Lists,
    pub storage_version: u64,
    pub storage_dirty: bool,
    /// When the hub last held all of it (wall clock, ms; 0: not yet).
    pub storage_saved_at: u64,
    /// Fetched once, before the first message is received.
    pub storage_fetched: bool,
    /// The storage key from a migrated Ed25519 seed (spec 4.3): opens the old storage until it is written anew.
    pub legacy_storage_key: Option<[u8; 32]>,
    /// As `storage_keys_before`, the one a build of before kept: read, not written any more.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_key_before: Option<[u8; 32]>,
    /// The storage keys of the vault keys this device held before the one of now, the latest last: each may still be what
    /// a page is sealed under. Gone once all of the storage is seen under the key of now (`storage_settled`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub storage_keys_before: Vec<[u8; 32]>,
    /// The hub's record did not open here: kept as it is at the hub, not written over (but see `heal_storage`).
    #[serde(default)]
    pub storage_locked: bool,
    /// Since when (wall clock, ms).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub storage_locked_at: u64,
    /// The pages that did not open here: the version, and since when (wall clock, ms). Each is not written over (but
    /// see `heal_storage`); the others are as ever.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub storage_unread: BTreeMap<u16, (u64, u64)>,
    /// Every page was read since the storage goes under a vault's key: one not under the key of now is due, or in
    /// `storage_unread`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub storage_scanned: bool,
    /// All of the storage was seen under the vault's key (here, or by the device that says so in the vault): from then
    /// on no page under the account key is taken (spec 2.6). `storage_vault_only` says it of the record alone.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub storage_moved: bool,
    /// The storage's pages (spec 4.3) as the hub has them: each one's version, by page.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub storage_pages: BTreeMap<u16, u64>,
    /// The account's change number of the last page read: the next read asks for the pages written after it.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub storage_change: u64,
    /// Pages to write: a user on them changed here, or they are to be sealed anew.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub storage_pages_due: BTreeSet<u16>,
    /// Users whose friend entry or profile key changed here since the record was last written: it takes them if it
    /// holds them, or has room.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub storage_touched: BTreeSet<String>,
    /// Pages of the hub's kept as they came, opened when one of their users is used (a state read on demand: none is
    /// opened at a link, `Lists::put_unopened`).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub storage_unopened: BTreeSet<u16>,
    /// Every user this device has went onto its page once: a state of before the pages has not (its friends past
    /// what the record held never reached the hub).
    #[serde(default)]
    pub storage_paged: bool,
    /// The contacts verified before the storage kept bindings (spec 2.3) went into it once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bindings_stored: bool,
    /// Messages are missing at this device, and the app is not told yet (`Client::take_missed`): saved before the hub
    /// is told to forget it, so neither a lost answer nor a restart loses it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub missed_due: bool,
    /// Lookups of unknown senders the hub refuses (`429`), none answered since: when the first and the last were, and in
    /// how many different minutes (`Client::sender_asked`). Saved: a `yo sync` or an extension is a new process each time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookups_refused: Option<(u64, u64, u32)>,
    /// Each message sent is strictly later than this.
    pub last_sent_ms: u64,
    /// Hashes of the last messages received (sender and plaintext): a copy sent again (3.2) is skipped.
    #[serde(with = "compact::hashes")]
    pub received: VecDeque<[u8; 32]>,
    /// This account's profile key (spec 3.3); none before the first sync.
    pub profile_key: Option<[u8; 32]>,
    /// The key's generation (1 the first), so a contact knows which of two is later (spec 3.3).
    pub profile_key_gen: u32,
    /// The key came from another device (the storage or the vault): the friends that device made have it, so a friend
    /// from the storage is owed nothing. A key made here (and every state before this field) owes them it.
    #[serde(default)]
    pub profile_key_taken: bool,
    pub requests_open: bool,
    /// The hub has the current access key check and `requests_open`.
    pub access_key_told: bool,
    /// When (the hub's clock; 0: not noted).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub access_key_told_ms: u64,
    /// The hub took this key with this `requests_open` then; whether another device told it of another before that is not
    /// read yet (`Client::told_last`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_key_unread: Option<([u8; 32], bool, u64)>,
    /// Keys of before that the hub was not told of, though someone may have been given them: told as such after the
    /// present one (`api::ACCESS_KEY_EARLIER`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_keys_untold: Vec<[u8; 32]>,
    /// A block must revoke the old access check before the outbox goes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub block_access_due: bool,
    /// The sender certificate and when it came by this clock (spec 4.1).
    pub sender_certificate: Option<(Vec<u8>, u64)>,
    /// The latest this clock showed: a clock set back fetches a new certificate instead of stretching the day.
    pub certificate_clock: u64,
    /// The registration until the hub answered it (the user id is empty until then).
    pub registering: Option<Registering>,
    #[serde(default, rename = "hub_groups")]
    pub groups: BTreeMap<String, Group>,
    /// A mark, a new one whenever a group is forgotten here that was never read, or a message names a change the group's
    /// own entry does not say: an answer about a group from before is none any more (`Client::about`). By chance and never
    /// the same again, not a count: a build of before drops it as it saves, and may have forgotten a group itself. Not
    /// there: no such answer holds until the next save makes one.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub groups_forgotten: u64,
    /// When a payload last made this device look a user up, and the day's recovery lookups (day, count): saved, so
    /// a restart or an extension does not reset the limits (spec 3.2).
    pub roster_asked: BTreeMap<String, u64>,
    pub recovery_lookups: (u64, u32),
    /// The commands of a caller that asks again when it got no answer, by their ids (`once`).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub commands: BTreeMap<String, crate::once::Done>,
    /// Group Yos waiting for their group to be fetched with their sender in it (at most `groups::MAX_HELD`).
    pub group_held: Vec<(String, crate::Event<C>)>,
    /// The devices those came from, for the receipts owed once they show. Beside them, as versions without it read
    /// `group_held` as it is; what one of those held has none here and is owed none (it noted its own).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub held_from: Vec<HeldFrom>,
    /// This device's epoch (`control::WITH_READS`), made when first told. A build that does not know it drops it with
    /// the sender keys, so the next one is another.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch: Option<Epoch>,
    /// The file this state lay in when `epoch` or a chain was made (`Store::file`): in another one it is a copy, whose
    /// chains the state it was copied from may have used further.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub chains_in: Option<String>,
    /// This device's sender keys, by group (its id), and beside each who has it: a message changes the first alone.
    #[serde(default, skip_serializing_if = "chainless")]
    pub own_chains: Shared<BTreeMap<String, OwnChain>>,
    #[serde(default, skip_serializing_if = "chainless")]
    pub chains_given: Shared<BTreeMap<String, Given>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sent_once: Vec<SendOnce>,
    /// The hub takes a message for several accounts at once, as last known (`Client::set_group_send`).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub group_send: bool,
    /// A group's messages encrypted once whose sender key is not here (yet), the oldest first (`kept_once`); each itself is
    /// beside the sessions (`signal::Waiting`).
    #[serde(default, skip_serializing_if = "nothing_waits")]
    pub waiting: Shared<Vec<Waiting>>,
    /// The devices asked lately to send something again that waits (or found no room): since when, and how often.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub asked_again: Vec<AskedAgain>,
    /// Payloads from an unknown device that could not be looked up now: received again later (at most `DEFERRED`).
    #[serde(with = "compact::list")]
    pub deferred: VecDeque<Vec<u8>>,
    /// When the hub took each of them, by its hash: beside them, as versions without it read `deferred` as it is.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deferred_at: Vec<(Key, u64)>,
    /// Contacts' devices removed lately, whose sessions still open what the hub took from them before (`gone`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gone_devices: Vec<GoneDevice>,
    /// Yos received (by the app or the notification service) since the app last showed them: the badge.
    #[serde(default)]
    pub unread: u32,
    /// The Yos "unread" counts, per thread (sent at, ms), so a read from a sibling takes its own off (spec 3.2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unread_at: BTreeMap<String, Unread>,
    /// Users (hex) that declare themselves bots, as the hub said when they were last looked up.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub bots: BTreeSet<String>,
    /// This account declared itself one.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub bot: bool,
    /// This device runs the account stateless (a service's, set once at its link or sign-in): it keeps nothing per
    /// person it talks to, no friend list among it (spec 4.3). Never turned off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stateless: bool,
    /// The storage's friends and keys are still to drop (`purge_stateless`), also from the hub's version taken in next.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub stateless_purge_due: bool,
    /// A walk over every contact giving them the profile key (a rotation, `Client::key_due_to_all`): the last user
    /// done ("" none yet), saved after each page, so a restart goes on where it was and no page holds them all.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_walk: Option<String>,
    /// The generation that walk gives (`Storage::profile_key_delivered` once done).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub key_walk_gen: u32,
    /// Whose blocks' times the storage has (`Friend::blocks`), to be forgotten in time.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocks_noted: BTreeSet<String>,
    /// `Contact::written_to` is noted, also for the contacts a build of before left (`Client::note_written_before`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub written_noted: bool,
    /// When the account's storage was last read (wall clock, ms): read again after `storage::REREAD_MS`, so a change
    /// whose hint never came (its device gone first) is taken in all the same.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub storage_read_at: u64,
    /// The account's vault as this device holds it (spec 2.6): its key, serial and the identity's seed. None: the
    /// account has none yet, or this device cannot open it (yet).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault: Option<crate::vault::Held>,
    /// This device's mailbox (ML-KEM-1024 seed, 64 bytes), made once: the vault key is sealed to it.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "compact::bytes_option")]
    pub mailbox_seed: Option<Vec<u8>>,
    /// The device's hub password (spec 2.6): it signs in with it inside OHTTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hub_password: Option<[u8; 32]>,
    /// The highest roster serial this device saw: an older one is the hub going back (spec 2.6).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub roster_serial: u64,
    /// The devices this account's signed roster lists (spec 2.6), each with its number, as last checked or written:
    /// once the vault is enforced, the only own devices this one encrypts to or takes from, and the numbers its device
    /// names and removals go by.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roster_devices: Vec<(Key, u8)>,
    /// The hash of the admit token this device registered with (linking, spec 2.6): its mailbox offer names it, so the
    /// device that let it in takes the offer as this one's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admit_hash: Option<[u8; 32]>,
    /// Registered through a door: this device still has to take its place in the vault (`vault_after_registration`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vault_join_due: bool,
    /// The id of the door it came in through: noted as used, a keychain door as this device's, with that write.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_join_door: Option<Vec<u8>>,
    /// Other accounts' identities as first seen (spec 2.6), by user id: the key, the highest roster serial seen and
    /// the devices it vouches for. A contact's devices outside it get nothing, and what they send is not taken.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identities: BTreeMap<String, crate::vault::IdentityPin>,
    /// The profile key changed here: the vault gets it with the next vault step (`vault_sync`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vault_profile_due: bool,
    /// The backup v3 record is still to go at the hub (after the migration, spec 2.6).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub backup_v3_due: bool,
    /// The vault migration this device began, saved before its first write (`migrate_to_vault`): taken up after an
    /// interrupted start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_migrating: Option<crate::migrations::backup_v3_to_vault::Migrating>,
    /// The secret of the keychain door this device made (the migration's, or `keychain_door`'s, from before its vault
    /// write on), until the app says it saved it (`keychain_door_saved`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_door_due: Option<[u8; 32]>,
    /// The hub has the old path off for this app (`vault_enforce`, from `vault_mode`): until then a dry run, where
    /// the account key and the backup of before stay the account's way back and nothing of them is deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vault_enforced: bool,
    /// The old path went off while this device held the vault, and it has not yet put into the roster the devices that
    /// came by it: it takes them once more as in the dry run (`Client::members`), then never again.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub vault_siblings_due: bool,
    /// The storage's record was under the vault's key with the old path off (read or written so): from then on no other
    /// key opens it (spec 2.6; one under the account key would be the hub's or a removed device's). It says nothing of
    /// the pages (`storage_moved`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub storage_vault_only: bool,
}

fn nothing_waits(waiting: &Shared<Vec<Waiting>>) -> bool {
    waiting.is_empty()
}

fn chainless<T>(chains: &Shared<BTreeMap<String, T>>) -> bool {
    chains.is_empty()
}

fn is_zero<T: PartialEq + Default>(n: &T) -> bool {
    *n == T::default()
}

impl<C: AppContent> State<C> {
    /// The page a user's friend entry and profile key are on (spec 4.3).
    pub fn page_of(&self, user: &str) -> u16 {
        oyip::seal::storage::page_of(&oyip::seal::storage::page_key(&self.account_secret), user)
    }

    /// Every friend, by user (read on demand: a page at a time).
    pub fn storage_friends(&self) -> BTreeMap<String, oyip::seal::storage::Friend> {
        let key = oyip::seal::storage::page_key(&self.account_secret);
        let mut friends = BTreeMap::new();
        self.lists.each(&|user| oyip::seal::storage::page_of(&key, user), |user, entry| {
            if let Some(friend) = &entry.friend {
                friends.insert(user.to_owned(), friend.clone());
            }
            true
        });
        friends
    }

    /// Every contact's profile key in the storage, by user.
    pub fn storage_keys(&self) -> BTreeMap<String, crate::lists::KeyField> {
        let key = oyip::seal::storage::page_key(&self.account_secret);
        let mut keys = BTreeMap::new();
        self.lists.each(&|user| oyip::seal::storage::page_of(&key, user), |user, entry| {
            if let Some(field) = &entry.key {
                keys.insert(user.to_owned(), field.clone());
            }
            true
        });
        keys
    }

    /// A friend entry put in as it is (tests, measurements).
    pub fn insert_friend_for_tests(&mut self, user: &str, friend: oyip::seal::storage::Friend) {
        let page = self.page_of(user);
        *self.lists.friend_mut(user, page) = friend;
    }

    /// A profile key put in as it is (tests, measurements).
    pub fn insert_key_for_tests(&mut self, user: &str, field: crate::lists::KeyField) {
        let page = self.page_of(user);
        *self.lists.key_mut(user, page) = field;
    }

    pub(super) fn discard_profiles(&mut self) -> bool {
        let before = self.outbox.len();
        self.outbox.retain(|item| {
            item.device.is_some()
                || !oyip::decode::<oyip::seal::envelope::Plain>(&item.plain)
                    .ok()
                    .and_then(|p| crate::Message::<C>::decode(p.content.as_slice()).ok())
                    .is_some_and(|m| matches!(m.content.control(), Some(oyip::seal::control::Control::Profile { .. })))
        });
        before != self.outbox.len()
    }
}

impl<C> Drop for State<C> {
    fn drop(&mut self) {
        self.account_secret.zeroize();
        self.auth_secret.zeroize();
        self.legacy_storage_key.zeroize();
        self.storage_key_before.zeroize();
        self.storage_keys_before.zeroize();
        self.mailbox_seed.zeroize();
        self.hub_password.zeroize();
        self.keychain_door_due.zeroize();
    }
}

#[derive(Debug, TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct Entry {
    key: VLBytes,
    value: VLBytes,
}

/// An old install's sealed state blob, read only for its account secret (`legacy_identity`).
#[derive(Debug, TlsSerialize, TlsDeserializeBytes, TlsSize)]
struct Plain {
    version: u8,
    state: VLBytes,
    records: Vec<Entry>,
}

fn open_plain(blob: &[u8], key: &[u8; 32]) -> Result<Plain> {
    let mut bytes = crate::aead::open(key, AAD, blob).ok_or(Error::State)?;
    let decoded: std::result::Result<Plain, _> = oyip::decode(&bytes);
    bytes.zeroize();
    decoded.map_err(|_| Error::State)
}

/// An old install's sealed state blob opened: its version, its JSON and libsignal's records (`legacy`).
pub(crate) fn open_legacy(blob: &[u8], key: &[u8; 32]) -> Result<(u8, serde_json::Value, crate::signal::Entries)> {
    let plain = open_plain(blob, key)?;
    if !matches!(plain.version, 1 | STATE_VERSION) {
        return Err(Error::State);
    }
    let json = zeroize::Zeroizing::new(Vec::from(plain.state));
    let value = serde_json::from_slice(&json).map_err(|_| Error::State)?;
    let records = (plain.records.into_iter())
        .map(|e| Ok((String::from_utf8(e.key.into()).map_err(|_| Error::State)?, e.value.into())))
        .collect::<Result<_>>()?;
    Ok((plain.version, value, records))
}

pub(crate) fn legacy_identity(blob: &[u8], key: &[u8; 32]) -> Result<crate::migrations::keychain_v1::Identity> {
    #[derive(Deserialize)]
    struct Secret {
        account_secret: [u8; 32],
        #[serde(default)]
        legacy_storage_key: Option<[u8; 32]>,
    }
    let (version, json, _) = open_legacy(blob, key)?;
    let secret = Secret::deserialize(&json).map_err(|_| Error::State)?;
    let ed25519 = version == 1;
    // A state of the seed: the storage is sealed under the seed's key; a converted one kept that key.
    let storage_key =
        if ed25519 { Some(crate::storage::key(&secret.account_secret)) } else { secret.legacy_storage_key };
    Ok(crate::migrations::keychain_v1::Identity { secret: secret.account_secret, ed25519, storage_key })
}

/// A state blob as the build before the database sealed it (`migrations::keychain_v1::read_state`).
#[cfg(any(test, feature = "test-support"))]
pub fn seal_legacy(json: &[u8], records: &crate::signal::Entries, key: &[u8; 32]) -> Vec<u8> {
    let records = records.iter().map(|(k, v)| Entry { key: k.as_bytes().into(), value: v.as_slice().into() });
    let plain = Plain { version: STATE_VERSION, state: json.into(), records: records.collect() };
    crate::aead::seal(key, AAD, &oyip::encode(&plain))
}

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    (0..text.len()).step_by(2).map(|i| text.get(i..i + 2).and_then(|h| u8::from_str_radix(h, 16).ok())).collect()
}

#[cfg(test)]
mod sourced {
    use super::*;

    /// Saved contacts `u00`..; `broken` fails every read.
    struct Saved(Vec<String>, bool);

    impl ContactSource for Saved {
        fn contact(&self, user: &str) -> std::result::Result<Option<Contact>, String> {
            if self.1 {
                return Err("unreadable".into());
            }
            Ok(self.0.iter().any(|u| u == user).then(Contact::default))
        }
        fn indexed(&self, _: &Ix) -> std::result::Result<Vec<String>, String> {
            Ok(Vec::new())
        }
        fn count(&self) -> std::result::Result<usize, String> {
            Ok(self.0.len())
        }
        fn users(&self, after: Option<&str>, limit: usize) -> std::result::Result<Vec<String>, String> {
            Ok(self.page(after, limit)?.into_iter().map(|(user, _)| user).collect())
        }
        fn page(&self, after: Option<&str>, limit: usize) -> std::result::Result<Vec<(String, Contact)>, String> {
            let after = after.unwrap_or("");
            Ok(self
                .0
                .iter()
                .filter(|u| u.as_str() > after)
                .take(limit)
                .map(|u| (u.clone(), Contact::default()))
                .collect())
        }
    }

    fn contacts(broken: bool) -> Contacts {
        let mut contacts = Contacts::default();
        contacts.set_source(Arc::new(Saved((0..10).map(|i| format!("u{i:02}")).collect(), broken)));
        contacts
    }

    /// A walk in steps passes every contact once: those removed since the save not, those made since too, however
    /// many of a page are gone.
    #[test]
    fn a_walk_in_steps_skips_the_removed_and_takes_the_new() {
        let mut contacts = contacts(false);
        for i in 0..5 {
            contacts.remove(&format!("u{i:02}"));
        }
        contacts.insert("u055".into(), Contact::default());
        contacts.insert("zz".into(), Contact::default());
        let (mut walked, mut after) = (Vec::new(), None::<String>);
        loop {
            let page = contacts.users_after(after.as_deref(), 3);
            let Some(last) = page.last().cloned() else { break };
            walked.extend(page);
            after = Some(last);
        }
        assert_eq!(walked, ["u05", "u055", "u06", "u07", "u08", "u09", "zz"]);
        assert_eq!(contacts.len(), 7);
    }

    /// A contact that could not be read is no contact taken for new: no save goes after it.
    #[test]
    fn a_failed_read_holds_every_save_back() {
        let contacts = contacts(true);
        assert!(contacts.get("u01").is_none());
        assert!(contacts.unreadable());
        let mut fine = super::sourced::contacts(false);
        assert!(fine.get("u01").is_some() && !fine.unreadable());
        fine.saved();
        assert!(!fine.unreadable());
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn resend_snapshot_is_independent_and_json_unchanged() {
        let mut cache: super::SentCache = [vec![1, 2, 3]].into_iter().collect();
        let snapshot = cache.clone();
        cache.push_back(vec![4]);
        assert_eq!(snapshot.len(), 1);
        assert_eq!(cache.len(), 2);
        assert_eq!(serde_json::to_string(&snapshot).unwrap(), "[\"AQID\"]");
        assert_eq!(serde_json::from_str::<super::SentCache>("[\"AQID\"]").unwrap(), snapshot);
    }
}
