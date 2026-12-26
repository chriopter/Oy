//! The sessions (spec 3): libsignal's PQXDH and Double Ratchet with SPQR, over a store sealed with the state. The
//! account key is the identity key, so a contact checks every session against the key it pinned. A peer device's
//! `ProtocolAddress` is the user id as an ACI and the device's number.

use crate::error::{Error, Result};
use crate::identity::Key;
use libsignal_protocol::{
    kem, Aci, DeviceId, Direction, GenericSignedPreKey as _, IdentityChange, IdentityKey, IdentityKeyPair,
    IdentityKeyStore, KeyPair, KyberPreKeyId, KyberPreKeyRecord, KyberPreKeyStore, PreKeyId, PreKeyRecord, PreKeyStore,
    ProtocolAddress, PublicKey, SenderKeyDistributionMessage, SenderKeyRecord, SenderKeyStore, SessionRecord,
    SessionStore, SignalProtocolError, SignedPreKeyId, SignedPreKeyRecord, SignedPreKeyStore, Timestamp,
};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::future::Future;
use std::pin::pin;
use std::task::{Context, Poll, Waker};
use uuid::Uuid;
use zeroize::Zeroize;

/// The Kyber prekeys' kind (libsignal's for PQXDH).
pub const KYBER: kem::KeyType = kem::KeyType::Kyber1024;
/// Base keys of last-resort Kyber prekey messages, remembered against replay while the prekey is kept (bounded).
const LAST_RESORT_SEEN: usize = 20_000;

pub type Entries = BTreeMap<String, Vec<u8>>;

/// Undo entries for the client's nested transactions (`Records::begin` … `rollback`): each key's value before its
/// first change, so a transaction costs what it touches.
#[derive(Default)]
pub struct Journaled {
    entries: Entries,
    undo: Vec<BTreeMap<String, Option<Vec<u8>>>>,
    /// The keys changed (or put back by a rollback) since the last save took them (`Records::saved`): a save writes
    /// those, not every record.
    changed: RefCell<BTreeSet<String>>,
}

impl std::ops::Deref for Journaled {
    type Target = Entries;
    fn deref(&self) -> &Entries {
        &self.entries
    }
}

impl From<Entries> for Journaled {
    fn from(entries: Entries) -> Self {
        Journaled { entries, undo: Vec::new(), changed: RefCell::default() }
    }
}

impl Journaled {
    fn changed(&mut self, key: &str) {
        let changed = self.changed.get_mut();
        if !changed.contains(key) {
            changed.insert(key.to_owned());
        }
    }

    fn note(&mut self, key: &str) {
        self.changed(key);
        if let Some(undo) = self.undo.last_mut() {
            if !undo.contains_key(key) {
                undo.insert(key.to_owned(), self.entries.get(key).cloned());
            }
        }
    }

    pub fn insert(&mut self, key: String, value: Vec<u8>) -> Option<Vec<u8>> {
        self.note(&key);
        self.entries.insert(key, value)
    }

    pub fn remove(&mut self, key: &str) -> Option<Vec<u8>> {
        self.note(key);
        self.entries.remove(key)
    }

    fn begin(&mut self) {
        self.undo.push(BTreeMap::new());
    }

    /// The operation stands: what it kept aside goes to the one around it (whose older value wins), or away.
    fn commit(&mut self) {
        let Some(undo) = self.undo.pop() else { return };
        for (key, old) in undo {
            match self.undo.last_mut() {
                Some(outer) if !outer.contains_key(&key) => {
                    outer.insert(key, old);
                }
                _ => old.into_iter().for_each(|mut old| old.zeroize()),
            }
        }
    }

    fn rollback(&mut self) {
        for (key, old) in self.undo.pop().unwrap_or_default() {
            self.changed(&key);
            let now = match old {
                Some(old) => self.entries.insert(key, old),
                None => self.entries.remove(&key),
            };
            if let Some(mut now) = now {
                now.zeroize();
            }
        }
    }
}

impl Drop for Journaled {
    fn drop(&mut self) {
        wipe(&mut self.entries);
        while !self.undo.is_empty() {
            self.commit();
        }
    }
}

/// Where the sessions and identities are when not held here: the database, read one row at a time (`statedb`). Another
/// process may write it meanwhile (an app beside its extensions): a row read later may be newer than the rest, and no
/// save goes over that process's state (each is checked against the state's word), so a conflict is a read again.
pub trait Backing: Send + Sync {
    /// The entry `name` (as in `export`, `s/…`), if there is one.
    fn read(&self, name: &str) -> Result<Option<Vec<u8>>>;
    /// Every entry under `prefix/` (names as in `export`).
    fn all(&self, prefix: &str) -> Result<Entries>;
    /// Which database (`statedb::StateDb`'s address): a save there writes only what changed.
    fn id(&self) -> usize;
}

/// A record's bytes, held here or read for this use (wiped when dropped).
pub enum Held<'a> {
    Here(&'a [u8]),
    Read(zeroize::Zeroizing<Vec<u8>>),
}

impl std::ops::Deref for Held<'_> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        match self {
            Held::Here(bytes) => bytes,
            Held::Read(bytes) => bytes,
        }
    }
}

/// A part read on demand: with a backing, `entries` holds only what was put since the last save (`gone`: removed);
/// everything else is the backing's. Without one, all of it is held, as `Journaled`.
#[derive(Default)]
pub struct Lazy {
    entries: Entries,
    gone: BTreeSet<String>,
    backing: Option<(std::sync::Arc<dyn Backing>, &'static str)>,
    undo: Vec<BTreeMap<String, Old>>,
    changed: BTreeSet<String>,
}

/// What an entry was before an operation changed it: a value (or none) held here, or the backing's (nothing held
/// here for it then: a rollback lets go of what the operation put, and the backing's is the entry again).
enum Old {
    Here(Option<Vec<u8>>),
    Backing,
}

impl Old {
    fn wipe(self) {
        if let Old::Here(Some(mut old)) = self {
            old.zeroize();
        }
    }
}

impl From<Entries> for Lazy {
    fn from(entries: Entries) -> Self {
        Lazy { entries, gone: BTreeSet::new(), backing: None, undo: Vec::new(), changed: BTreeSet::new() }
    }
}

impl Lazy {
    fn backed(backing: std::sync::Arc<dyn Backing>, prefix: &'static str) -> Self {
        Lazy {
            entries: Entries::new(),
            gone: BTreeSet::new(),
            backing: Some((backing, prefix)),
            undo: Vec::new(),
            changed: BTreeSet::new(),
        }
    }

    pub fn get(&self, key: &str) -> Result<Option<Held<'_>>> {
        if let Some(value) = self.entries.get(key) {
            return Ok(Some(Held::Here(value)));
        }
        match &self.backing {
            Some(_) if self.gone.contains(key) => Ok(None),
            Some((backing, prefix)) => {
                Ok(backing.read(&format!("{prefix}/{key}"))?.map(|v| Held::Read(zeroize::Zeroizing::new(v))))
            }
            None => Ok(None),
        }
    }

    fn note(&mut self, key: &str) {
        if !self.changed.contains(key) {
            self.changed.insert(key.to_owned());
        }
        if self.undo.last().is_some_and(|undo| !undo.contains_key(key)) {
            let old = match self.entries.get(key) {
                Some(value) => Old::Here(Some(value.clone())),
                None if self.backing.is_some() && !self.gone.contains(key) => Old::Backing,
                None => Old::Here(None),
            };
            self.undo.last_mut().expect("checked").insert(key.to_owned(), old);
        }
    }

    pub fn insert(&mut self, key: String, value: Vec<u8>) {
        self.note(&key);
        self.gone.remove(&key);
        if let Some(mut old) = self.entries.insert(key, value) {
            old.zeroize();
        }
    }

    pub fn remove(&mut self, key: &str) {
        self.note(key);
        if let Some(mut old) = self.entries.remove(key) {
            old.zeroize();
        }
        if self.backing.is_some() {
            self.gone.insert(key.to_owned());
        }
    }

    /// `prefix`: this part's (`PREFIXES`).
    fn remove_unless(&mut self, prefix: &str, stays: impl Fn(&str) -> bool) -> Result<()> {
        let from = prefix.len() + 1;
        let names: Vec<String> = self.each(prefix)?.into_iter().map(|(name, _)| name[from..].to_owned()).collect();
        names.iter().filter(|name| !stays(name)).for_each(|name| self.remove(name));
        Ok(())
    }

    fn put_back(&mut self, key: String, old: Old) {
        if !self.changed.contains(&key) {
            self.changed.insert(key.clone());
        }
        let now = match old {
            Old::Here(Some(old)) => {
                self.gone.remove(&key);
                self.entries.insert(key, old)
            }
            Old::Here(None) => {
                if self.backing.is_some() {
                    self.gone.insert(key.clone());
                }
                self.entries.remove(&key)
            }
            Old::Backing => {
                self.gone.remove(&key);
                self.entries.remove(&key)
            }
        };
        if let Some(mut now) = now {
            now.zeroize();
        }
    }

    fn begin(&mut self) {
        self.undo.push(BTreeMap::new());
    }

    fn commit(&mut self) {
        let Some(undo) = self.undo.pop() else { return };
        for (key, old) in undo {
            match self.undo.last_mut() {
                Some(outer) if !outer.contains_key(&key) => {
                    outer.insert(key, old);
                }
                _ => old.wipe(),
            }
        }
    }

    fn rollback(&mut self) {
        for (key, old) in self.undo.pop().unwrap_or_default() {
            self.put_back(key, old);
        }
    }

    /// Every entry, with its name under `prefix`: a backing's read whole (a save elsewhere, `export`).
    fn each(&self, prefix: &str) -> Result<Vec<(String, Held<'_>)>> {
        let mut out = Vec::new();
        if let Some((backing, _)) = &self.backing {
            for (name, value) in backing.all(prefix)? {
                let value = zeroize::Zeroizing::new(value);
                let key = name.strip_prefix(prefix).and_then(|k| k.strip_prefix('/')).unwrap_or(&name);
                if !self.entries.contains_key(key) && !self.gone.contains(key) {
                    out.push((name.clone(), Held::Read(value)));
                }
            }
        }
        out.extend(self.entries.iter().map(|(key, value)| (format!("{prefix}/{key}"), Held::Here(value.as_slice()))));
        Ok(out)
    }

    /// Before a save while operations are open: what they would put back as the backing's is read now, while the
    /// backing still has it (the save writes over it).
    fn pin_undo(&mut self) -> Result<()> {
        let Some((backing, prefix)) = &self.backing else { return Ok(()) };
        for frame in &mut self.undo {
            for (key, old) in frame.iter_mut() {
                if matches!(old, Old::Backing) {
                    *old = Old::Here(backing.read(&format!("{prefix}/{key}"))?);
                }
            }
        }
        Ok(())
    }

    /// Saved: a backed part lets go of what it held (the backing has it now).
    fn saved(&mut self) {
        self.changed.clear();
        if self.backing.is_some() {
            wipe(&mut self.entries);
            self.entries.clear();
            self.gone.clear();
        }
    }
}

impl Drop for Lazy {
    fn drop(&mut self) {
        wipe(&mut self.entries);
        while !self.undo.is_empty() {
            self.commit();
        }
    }
}

/// Runs one of libsignal's store operations: they are `async`, but the store is in memory and never waits.
pub fn now<F: Future>(future: F) -> F::Output {
    match pin!(future).as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(value) => value,
        Poll::Pending => unreachable!("an in-memory store never waits"),
    }
}

pub fn signal(error: SignalProtocolError) -> Error {
    unread(&error).unwrap_or_else(|| Error::Session(error.to_string()))
}

/// The database's "not now" behind libsignal's error (`store`): a record that could not be read says nothing about
/// the message, so it is never taken for one that does not open.
pub fn unread(error: &SignalProtocolError) -> Option<Error> {
    match error {
        SignalProtocolError::InvalidState(UNREAD, why) => Some(Error::Save(why.clone())),
        _ => None,
    }
}

/// The identity key of the account with this key: what its sessions must show.
pub fn identity_of(account_key: &Key) -> Result<IdentityKey> {
    let public = PublicKey::from_djb_public_key_bytes(account_key).map_err(|_| Error::Protocol("identity"))?;
    Ok(IdentityKey::new(public))
}

/// The address of a user's device here.
pub fn address(user: &[u8; 16], slot: u8) -> Result<ProtocolAddress> {
    let device = DeviceId::new(slot).map_err(|_| Error::Internal("device slot"))?;
    Ok(ProtocolAddress::new(Aci::from_uuid_bytes(*user).service_id_string(), device))
}

/// libsignal's store as entries the state seals (spec 3.1); the identity key pair is the account's, never stored.
/// One part per store trait, as libsignal borrows several at once.
pub struct Records {
    pub sessions: Sessions,
    pub identities: Identities,
    pub sender_keys: SenderKeys,
    pub waiting: Waiting,
    pub prekeys: OneTime,
    pub signed: Signed,
    pub kyber: Kyber,
    /// Every record may differ from what the store holds (made, taken in, or a store not saved to yet): the next save
    /// compares them all, not only those `changed`.
    all_changed: Cell<bool>,
}

pub struct Sessions(Lazy);
/// The sender keys of others' devices (`chain_name`). This device's own are the state's (`state::OwnChain`).
pub struct SenderKeys(Lazy);
/// A group's messages that wait for their sender key (`state::Waiting`), by their hash.
pub struct Waiting(Lazy);
pub struct OneTime(Journaled);

impl OneTime {
    /// One-time EC prekeys whose private keys this device holds.
    pub fn count(&self) -> usize {
        self.0.len()
    }
}
pub struct Signed(Journaled);

pub struct Identities {
    seen: Lazy,
    pair: IdentityKeyPair,
    registration_id: u32,
    /// The identity the next operation must see at an address (by name, the user): the pinned account key's.
    trusted: Option<(String, IdentityKey)>,
}

/// Base keys seen with each last resort: (its id, the key).
type Seen = VecDeque<(u32, Vec<u8>)>;

pub struct Kyber {
    /// One-time ones by `k/id`, last resorts by `kl/id`.
    keys: Journaled,
    /// Base keys seen with each last resort (its id, the key): a message made with one again is a replay.
    seen: Seen,
    /// `seen` as it was when each open operation began, kept at its first change in it (`Records::begin`).
    seen_before: Vec<Option<Seen>>,
}

impl Kyber {
    /// Keeps `seen` aside before its first change in an operation (`Records::begin`).
    fn keep_seen(&mut self) {
        if let Some(before @ None) = self.seen_before.last_mut() {
            *before = Some(self.seen.clone());
        }
    }

    /// One-time Kyber prekeys whose private keys this device holds.
    pub fn one_time(&self) -> usize {
        self.keys.keys().filter(|k| k.starts_with("k/")).count()
    }
}

fn session_key(address: &ProtocolAddress) -> String {
    format!("{}.{}", address.name(), u32::from(address.device_id()))
}

/// Where the session of a device that is gone is (`set_aside`).
fn aside_key(address: &ProtocolAddress, device: &[u8; 32]) -> String {
    format!("{}/{}", session_key(address), oyip::b64(device))
}

/// The parts of the entries, by the prefix of their names (`s/…`), in `Records::parts`' order.
const PREFIXES: [&str; 7] = ["s", "i", "g", "w", "p", "sp", "k"];
/// The Kyber replay list's entry.
const SEEN: &str = "seen";

fn wipe(entries: &mut Entries) {
    for value in entries.values_mut() {
        value.zeroize();
    }
}

impl Records {
    pub fn new(entries: &Entries, account_secret: &[u8; 32], registration_id: u32) -> Result<Self> {
        Self::from_entries(entries.clone(), account_secret, registration_id)
    }

    /// `new`, taking the entries over: a large state is not held twice while it opens.
    pub fn from_entries(mut entries: Entries, account_secret: &[u8; 32], registration_id: u32) -> Result<Self> {
        let pair = match crate::identity::account_pair(account_secret) {
            Ok(pair) => pair,
            Err(error) => {
                wipe(&mut entries);
                return Err(error);
            }
        };
        let seen = entries
            .remove(SEEN)
            .map(|mut seen| {
                let parsed = seen
                    .chunks(37)
                    .filter(|c| c.len() == 37)
                    .map(|c| (u32::from_be_bytes([c[0], c[1], c[2], c[3]]), c[4..].to_vec()))
                    .collect();
                seen.zeroize();
                parsed
            })
            .unwrap_or_default();
        let mut parts: [Entries; 7] = Default::default();
        for (name, mut value) in std::mem::take(&mut entries) {
            let part =
                name.split_once('/').and_then(|(prefix, key)| Some((PREFIXES.iter().position(|p| *p == prefix)?, key)));
            match part {
                Some((at, key)) => drop(parts[at].insert(key.to_owned(), value)),
                None => value.zeroize(),
            }
        }
        let [sessions, identities, sender_keys, waiting, prekeys, signed, kyber] = parts;
        Ok(Records {
            sessions: Sessions(sessions.into()),
            identities: Identities { seen: identities.into(), pair, registration_id, trusted: None },
            sender_keys: SenderKeys(sender_keys.into()),
            waiting: Waiting(waiting.into()),
            prekeys: OneTime(prekeys.into()),
            signed: Signed(signed.into()),
            kyber: Kyber { seen_before: Vec::new(), keys: kyber.into(), seen },
            all_changed: Cell::new(true),
        })
    }

    /// The records with the sessions, identities and sender keys read from `backing` on demand: `entries` has the rest
    /// (prekeys and the replay list), as `from_entries` takes them.
    pub fn backed(
        backing: std::sync::Arc<dyn Backing>,
        entries: Entries,
        account_secret: &[u8; 32],
        registration_id: u32,
    ) -> Result<Self> {
        let mut records = Self::from_entries(entries, account_secret, registration_id)?;
        debug_assert!(records.sessions.0.entries.is_empty() && records.identities.seen.entries.is_empty());
        records.sessions = Sessions(Lazy::backed(backing.clone(), "s"));
        records.identities.seen = Lazy::backed(backing.clone(), "i");
        records.sender_keys = SenderKeys(Lazy::backed(backing.clone(), "g"));
        records.waiting = Waiting(Lazy::backed(backing, "w"));
        Ok(records)
    }

    /// The database the sessions are read from, if they are (`backed`).
    pub fn backing(&self) -> Option<usize> {
        self.sessions.0.backing.as_ref().map(|(backing, _)| backing.id())
    }

    /// The eager parts with their prefixes (prekeys).
    fn eager(&self) -> [(&'static str, &Journaled); 3] {
        let [_, _, _, _, p, sp, k] = PREFIXES;
        [(p, &self.prekeys.0), (sp, &self.signed.0), (k, &self.kyber.keys)]
    }

    /// The parts read on demand (sessions, identities, sender keys, what waits for them).
    fn lazy(&self) -> [(&'static str, &Lazy); 4] {
        let [s, i, g, w, ..] = PREFIXES;
        [(s, &self.sessions.0), (i, &self.identities.seen), (g, &self.sender_keys.0), (w, &self.waiting.0)]
    }

    fn lazy_mut(&mut self) -> [&mut Lazy; 4] {
        [&mut self.sessions.0, &mut self.identities.seen, &mut self.sender_keys.0, &mut self.waiting.0]
    }

    /// The entries to seal.
    pub fn export(&self) -> Result<Entries> {
        let mut out: Entries = self.each()?.into_iter().map(|(name, value)| (name, value.to_vec())).collect();
        out.insert(SEEN.into(), self.replays());
        Ok(out)
    }

    /// Every entry but the replay list, by its name in `export`: those held here not copied; a backing's read whole.
    pub fn each(&self) -> Result<Vec<(String, Held<'_>)>> {
        let mut out = Vec::new();
        for (prefix, lazy) in self.lazy() {
            out.extend(lazy.each(prefix)?);
        }
        for (prefix, journal) in self.eager() {
            out.extend(
                journal.entries.iter().map(|(key, value)| (format!("{prefix}/{key}"), Held::Here(value.as_slice()))),
            );
        }
        Ok(out)
    }

    /// The entry named `name` in `export` (not the replay list).
    pub fn get(&self, name: &str) -> Result<Option<Held<'_>>> {
        let Some((prefix, key)) = name.split_once('/') else { return Ok(None) };
        if let Some((_, lazy)) = self.lazy().into_iter().find(|(p, _)| *p == prefix) {
            return lazy.get(key);
        }
        let Some((_, journal)) = self.eager().into_iter().find(|(p, _)| *p == prefix) else { return Ok(None) };
        Ok(journal.entries.get(key).map(|value| Held::Here(value.as_slice())))
    }

    /// The prekeys' entries (all held here), by their names in `export`.
    pub fn each_held(&self) -> impl Iterator<Item = (String, &[u8])> {
        self.eager().into_iter().flat_map(|(prefix, journal)| {
            journal.entries.iter().map(move |(key, value)| (format!("{prefix}/{key}"), value.as_slice()))
        })
    }

    /// What is held of the entry `name` without reading a backing: put (`Some(Some)`), removed (`Some(None)`), or as
    /// the backing has it (`None`).
    pub fn pending(&self, name: &str) -> Option<Option<&[u8]>> {
        let (prefix, key) = name.split_once('/')?;
        if let Some((_, lazy)) = self.lazy().into_iter().find(|(p, _)| *p == prefix) {
            if let Some(value) = lazy.entries.get(key) {
                return Some(Some(value));
            }
            return match lazy.backing.is_some() && !lazy.gone.contains(key) {
                true => None,
                false => Some(None),
            };
        }
        let (_, journal) = self.eager().into_iter().find(|(p, _)| *p == prefix)?;
        Some(journal.entries.get(key).map(Vec::as_slice))
    }

    /// The replay list's entry in `export`.
    pub fn replays(&self) -> Vec<u8> {
        let seen = self.kyber.seen.iter().flat_map(|(id, key)| id.to_be_bytes().into_iter().chain(key.iter().copied()));
        seen.collect()
    }

    /// The names (as in `export`) of the entries changed, added or removed since the last save (`saved`), the replay
    /// list aside; None: any may have, every one is compared. `backing`: the database saved to, where the records
    /// read on demand are (only what changed is written there, whatever else happened).
    pub fn changed(&self, backing: Option<usize>) -> Option<Vec<String>> {
        if self.all_changed.get() && (backing.is_none() || backing != self.backing()) {
            return None;
        }
        let mut names = Vec::new();
        for (prefix, lazy) in self.lazy() {
            names.extend(lazy.changed.iter().map(|key| format!("{prefix}/{key}")));
        }
        for (prefix, journal) in self.eager() {
            names.extend(journal.changed.borrow().iter().map(|key| format!("{prefix}/{key}")));
        }
        Some(names)
    }

    /// Before a save: an operation open over it can still be rolled back to what the database has now.
    pub fn before_save(&mut self) -> Result<()> {
        self.lazy_mut().into_iter().try_for_each(Lazy::pin_undo)
    }

    /// A store has them all as they are now: the next save writes what changes from here; the records read on demand
    /// are let go.
    pub fn saved(&mut self) {
        self.all_changed.set(false);
        for (_, journal) in self.eager() {
            journal.changed.borrow_mut().clear();
        }
        self.lazy_mut().into_iter().for_each(Lazy::saved);
    }

    /// The next save compares every entry (a store it never saved to).
    pub fn all_changed(&self) {
        self.all_changed.set(true);
    }

    /// An entry put or (`None`) removed by its name in `export`, as libsignal's stores do (tests).
    #[cfg(test)]
    pub(crate) fn set(&mut self, name: &str, value: Option<Vec<u8>>) {
        let (prefix, key) = name.split_once('/').expect("a part's entry");
        let lazy = match prefix {
            "s" => Some(&mut self.sessions.0),
            "i" => Some(&mut self.identities.seen),
            "g" => Some(&mut self.sender_keys.0),
            "w" => Some(&mut self.waiting.0),
            _ => None,
        };
        if let Some(lazy) = lazy {
            match value {
                Some(value) => lazy.insert(key.to_owned(), value),
                None => lazy.remove(key),
            }
            return;
        }
        let at = PREFIXES[4..].iter().position(|p| *p == prefix).expect("a known part");
        let journal = self.journals().into_iter().nth(at).expect("one per prefix");
        match value {
            Some(value) => drop(journal.insert(key.to_owned(), value)),
            None => drop(journal.remove(key)),
        }
    }

    /// Starts an operation `rollback` can undo (`commit` ends it; they nest).
    pub fn begin(&mut self) {
        for journaled in self.journals() {
            journaled.begin();
        }
        self.lazy_mut().into_iter().for_each(Lazy::begin);
        self.kyber.seen_before.push(None);
    }

    pub fn commit(&mut self) {
        for journaled in self.journals() {
            journaled.commit();
        }
        self.lazy_mut().into_iter().for_each(Lazy::commit);
        if let Some(before) = self.kyber.seen_before.pop() {
            // The one around it keeps its own older copy, if it made one.
            if let (Some(seen), Some(outer @ None)) = (before, self.kyber.seen_before.last_mut()) {
                *outer = Some(seen);
            }
        }
    }

    /// The records as when the operation began.
    pub fn rollback(&mut self) {
        for journaled in self.journals() {
            journaled.rollback();
        }
        self.lazy_mut().into_iter().for_each(Lazy::rollback);
        if let Some(Some(seen)) = self.kyber.seen_before.pop() {
            self.kyber.seen = seen;
        }
    }

    fn journals(&mut self) -> [&mut Journaled; 3] {
        [&mut self.prekeys.0, &mut self.signed.0, &mut self.kyber.keys]
    }

    /// Trusts `identity` at the addresses of `address`'s user for the next operation, and nothing else.
    pub fn trust(&mut self, address: &ProtocolAddress, identity: IdentityKey) {
        self.identities.trusted = Some((address.name().to_owned(), identity));
    }

    pub fn delete_session(&mut self, address: &ProtocolAddress) {
        self.sessions.0.remove(&session_key(address));
    }

    /// The session at `address` moved aside, under the key of the device that had it: nothing finds it but
    /// `decrypt_aside`, and the number is free for the next. Whether there was one.
    pub fn set_aside(&mut self, address: &ProtocolAddress, device: &[u8; 32]) -> Result<bool> {
        let held = self.sessions.0.get(&session_key(address))?.map(|session| session.to_vec());
        let any = held.is_some();
        if let Some(session) = held {
            self.sessions.0.insert(aside_key(address, device), session);
        }
        self.delete_session(address);
        Ok(any)
    }

    /// And back again: the device has its number still. A session made there meanwhile stays.
    pub fn bring_back(&mut self, address: &ProtocolAddress, device: &[u8; 32]) -> Result<()> {
        let there = self.sessions.0.get(&session_key(address))?.is_some();
        let held = self.sessions.0.get(&aside_key(address, device))?.map(|session| session.to_vec());
        if let (false, Some(session)) = (there, held) {
            self.sessions.0.insert(session_key(address), session);
        }
        self.delete_aside(address, device);
        Ok(())
    }

    pub fn delete_aside(&mut self, address: &ProtocolAddress, device: &[u8; 32]) {
        self.sessions.0.remove(&aside_key(address, device));
    }

    /// Opens a message in a session set aside. `None`: it does not open in it. Only with `first` one that begins a
    /// session: it uses this device's prekeys, and that session is set aside too. A session that could not be read now is
    /// an error.
    pub fn decrypt_aside(
        &mut self,
        address: &ProtocolAddress,
        device: &[u8; 32],
        identity: IdentityKey,
        local: &ProtocolAddress,
        message: &libsignal_protocol::CiphertextMessage,
        first: bool,
    ) -> Result<Option<Vec<u8>>> {
        let key = aside_key(address, device);
        let session = self.sessions.0.get(&key)?.and_then(|b| SessionRecord::deserialize(&b).ok());
        let mut sessions = libsignal_protocol::InMemSessionStore::new();
        match session {
            Some(session) => now(sessions.store_session(address, &session)).map_err(signal)?,
            // A device never listed here (`late`): its first message makes the first one.
            None if first => {}
            None => return Ok(None),
        }
        self.trust(address, identity);
        let opened = match first {
            true => now(libsignal_protocol::message_decrypt(
                message,
                address,
                local,
                &mut sessions,
                &mut self.identities,
                &mut self.prekeys,
                &self.signed,
                &mut self.kyber,
                &mut rand::rng(),
            )),
            false => now(libsignal_protocol::message_decrypt(
                message,
                address,
                local,
                &mut sessions,
                &mut self.identities,
                &mut libsignal_protocol::InMemPreKeyStore::new(),
                &libsignal_protocol::InMemSignedPreKeyStore::new(),
                &mut libsignal_protocol::InMemKyberPreKeyStore::new(),
                &mut rand::rng(),
            )),
        };
        if let Some(not_now) = opened.as_ref().err().and_then(unread) {
            return Err(not_now);
        }
        let Ok(opened) = opened else { return Ok(None) };
        if let Some(session) = now(sessions.load_session(address)).map_err(signal)? {
            self.sessions.0.insert(key, session.serialize().map_err(signal)?);
        }
        Ok(Some(opened))
    }

    /// Signal's answer to a `DecryptionErrorMessage` (spec 3.2): archives the session if it still sends with
    /// `ratchet_key`, so the next message starts a new one. Whether it did.
    /// A session that could not be read (the database) is an error: never taken as none.
    pub fn archive_if_current(&mut self, address: &ProtocolAddress, ratchet_key: &PublicKey) -> Result<bool> {
        let key = session_key(address);
        let held = self.sessions.0.get(&key)?;
        let Some(mut record) = held.and_then(|bytes| SessionRecord::deserialize(&bytes).ok()) else {
            return Ok(false);
        };
        if !record.current_ratchet_key_matches(ratchet_key).unwrap_or(false) || record.archive_current_state().is_err()
        {
            return Ok(false);
        }
        Ok(record.serialize().map(|bytes| self.sessions.0.insert(key, bytes)).is_ok())
    }

    /// Whether a message can go to `address` now: a session whose sending chain is good, made with PQXDH.
    pub fn usable(&self, address: &ProtocolAddress) -> bool {
        self.usable_checked(address).unwrap_or(false)
    }

    /// `usable`, a session that could not be read (the database) an error: before a new session would replace it.
    pub fn usable_checked(&self, address: &ProtocolAddress) -> Result<bool> {
        use libsignal_protocol::SessionUsabilityRequirements as Needs;
        let held = self.sessions.0.get(&session_key(address))?;
        Ok(held.and_then(|bytes| SessionRecord::deserialize(&bytes).ok()).is_some_and(|record| {
            record
                .has_usable_sender_chain(std::time::SystemTime::now(), Needs::NotStale | Needs::EstablishedWithPqxdh)
                .unwrap_or(false)
        }))
    }

    /// The ids of the signed (`sp`) or last resort Kyber (`kl`) prekeys, oldest first (ids only grow).
    pub fn ids(&self, kind: &str) -> Vec<u32> {
        let entries = if kind == "sp" { &self.signed.0 } else { &self.kyber.keys };
        let prefix = if kind == "sp" { String::new() } else { format!("{kind}/") };
        let mut ids: Vec<u32> = entries.keys().filter_map(|key| key.strip_prefix(&prefix)?.parse().ok()).collect();
        ids.sort_unstable();
        ids
    }

    /// Deletes a signed (`sp`) or last resort Kyber (`kl`) prekey.
    pub fn forget(&mut self, kind: &str, id: u32) {
        if kind == "sp" {
            self.signed.0.remove(&id.to_string());
        } else {
            self.kyber.keys.remove(&format!("{kind}/{id}"));
            self.kyber.keep_seen();
            self.kyber.seen.retain(|(of, _)| *of != id);
        }
    }

    /// Keeps the newest `most` one-time prekeys of each kind; the private keys of older ones go.
    pub fn keep_newest_one_time(&mut self, most: usize) {
        for (entries, prefix) in [(&mut self.prekeys.0, ""), (&mut self.kyber.keys, "k/")] {
            let mut ids: Vec<u32> = entries.keys().filter_map(|k| k.strip_prefix(prefix)?.parse().ok()).collect();
            ids.sort_unstable();
            for id in ids.iter().take(ids.len().saturating_sub(most)) {
                if let Some(mut gone) = entries.remove(&format!("{prefix}{id}")) {
                    gone.zeroize();
                }
            }
        }
    }

    /// A new one-time EC prekey, saved: its public part for the hub.
    pub fn new_prekey(&mut self, id: u32) -> Result<oyip::net::api::Prekey> {
        let pair = KeyPair::generate(&mut rand::rng());
        let record = PreKeyRecord::new(PreKeyId::from(id), &pair);
        self.prekeys.0.insert(id.to_string(), record.serialize().map_err(signal)?);
        Ok(oyip::net::api::Prekey { id, key: pair.public_key.serialize().to_vec().into() })
    }

    /// A new signed EC prekey, saved, signed by the identity key.
    pub fn new_signed(&mut self, id: u32, now_ms: u64) -> Result<oyip::net::api::SignedPrekey> {
        let pair = KeyPair::generate(&mut rand::rng());
        let public = pair.public_key.serialize();
        let signature = self
            .identities
            .pair
            .private_key()
            .calculate_signature(&public, &mut rand::rng())
            .map_err(|_| Error::Internal("signature"))?;
        let record =
            SignedPreKeyRecord::new(SignedPreKeyId::from(id), Timestamp::from_epoch_millis(now_ms), &pair, &signature);
        self.signed.0.insert(id.to_string(), record.serialize().map_err(signal)?);
        Ok(oyip::net::api::SignedPrekey { id, key: public.to_vec().into(), signature: signature.to_vec().into() })
    }

    /// A new Kyber prekey, saved, signed by the identity key: a one-time one or a last resort.
    pub fn new_kyber(&mut self, id: u32, last_resort: bool) -> Result<oyip::net::api::SignedPrekey> {
        let record = KyberPreKeyRecord::generate(KYBER, KyberPreKeyId::from(id), self.identities.pair.private_key())
            .map_err(signal)?;
        let public = record.public_key().map_err(signal)?.serialize();
        let signature = record.signature().map_err(signal)?;
        let prefix = if last_resort { "kl" } else { "k" };
        self.kyber.keys.insert(format!("{prefix}/{id}"), record.serialize().map_err(signal)?);
        Ok(oyip::net::api::SignedPrekey { id, key: public.to_vec().into(), signature: signature.into() })
    }
}

/// The most messages a device encrypts with one sender key (`group_keys`), and the longest one takes it (ms).
pub const CHAIN_LENGTH: u32 = 100;
pub const CHAIN_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// The furthest place in a chain that is read. Past `CHAIN_LENGTH`, so a build may make longer ones; bounded, as each
/// place left out is kept (libsignal alone would keep 2000 for whoever names a far one).
const CHAIN_READ: u32 = 1000;

/// The sender key of `device` of `user` in a group (its id, hex), in `SenderKeys`.
pub fn chain_name(group: &str, user: &str, device: &Key) -> String {
    format!("{group}/{user}/{}", oyip::b64(device))
}

/// The name libsignal gives the sender key of a device in a group: always the same, so the receiver keeps the last
/// few (five) of its keys under it and none else.
pub fn distribution(group: &str, device: &Key) -> Uuid {
    let hash = oyip::sha256(&[b"oy sender key v1".as_slice(), group.as_bytes(), device].concat());
    Uuid::from_bytes(hash[..16].try_into().expect("16 bytes"))
}

/// What a message encrypted with a sender key gave.
#[derive(Debug, PartialEq, Eq)]
pub enum Opened {
    Message(Vec<u8>),
    /// Decrypted before on this chain (at or past the place it was taken at).
    Duplicate,
    /// Its key is not here (yet), or the key held begins after this place.
    NoKey,
}

/// One sender key for one of libsignal's operations. The caller names whose it is, so the address says nothing.
struct OneChain(Option<SenderKeyRecord>);

impl OneChain {
    fn of(record: Option<&[u8]>) -> Result<Self> {
        record.map(SenderKeyRecord::deserialize).transpose().map(OneChain).map_err(signal)
    }

    fn bytes(self) -> Result<Vec<u8>> {
        self.0.ok_or(Error::Internal("a sender key"))?.serialize().map_err(signal)
    }

    /// Its distribution message as it stands, a new key made if there is none.
    fn key(&mut self, name: Uuid) -> Result<Vec<u8>> {
        let (address, rng) = (Self::address(), &mut rand::rng());
        let made = libsignal_protocol::create_sender_key_distribution_message(&address, name, self, rng);
        Ok(now(made).map_err(signal)?.serialized().to_vec())
    }

    fn address() -> ProtocolAddress {
        ProtocolAddress::new(String::new(), DeviceId::new(1).expect("a number"))
    }
}

#[async_trait::async_trait(?Send)]
impl SenderKeyStore for OneChain {
    async fn store_sender_key(&mut self, _: &ProtocolAddress, _: Uuid, record: &SenderKeyRecord) -> R<()> {
        self.0 = Some(record.clone());
        Ok(())
    }

    async fn load_sender_key(&mut self, _: &ProtocolAddress, _: Uuid) -> R<Option<SenderKeyRecord>> {
        Ok(self.0.clone())
    }
}

/// A sender key of this device: its record, and what others need to read what it encrypts from here on.
pub fn new_chain(name: Uuid) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut chain = OneChain(None);
    let key = chain.key(name)?;
    Ok((chain.bytes()?, key))
}

/// The key of a chain made before, from its present place on: what came before stays unreadable with it.
pub fn chain_key(record: &[u8], name: Uuid) -> Result<Vec<u8>> {
    OneChain::of(Some(record))?.key(name)
}

/// Which chain a sender key is of.
pub fn chain_id(key: &[u8]) -> Option<u32> {
    SenderKeyDistributionMessage::try_from(key).ok()?.chain_id().ok()
}

/// What one step of a sender key made: the encrypted message, the record one place further, and the step's own key.
pub struct ChainStep {
    pub message: Vec<u8>,
    pub record: Vec<u8>,
    pub seed: [u8; 32],
    pub signing_key: [u8; 32],
    pub key_commit: [u8; 32],
}

impl Drop for ChainStep {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

fn hmac_sha256(key: &[u8], input: &[u8]) -> [u8; 32] {
    let mut mac = signal_crypto::CryptographicMac::new("HmacSha256", key).expect("HmacSha256");
    mac.update(input);
    let mut out = mac.finalize();
    let array: [u8; 32] = out.as_slice().try_into().expect("32 bytes");
    out.zeroize();
    array
}

/// Encrypts with this device's chain: the message, the record one place further (saved before it leaves), and this
/// step's message-key seed, signing key and commitment.
pub fn chain_encrypt(record: &[u8], name: Uuid, plain: &[u8]) -> Result<ChainStep> {
    let mut chain = OneChain::of(Some(record))?;
    let current = chain.key(name)?;
    let skdm = SenderKeyDistributionMessage::try_from(current.as_slice()).map_err(signal)?;
    let chain_seed = skdm.chain_key().map_err(signal)?;
    let seed = hmac_sha256(chain_seed, &[0x01]);
    let signing_key: [u8; 32] = skdm
        .signing_key()
        .map_err(signal)?
        .public_key_bytes()
        .try_into()
        .map_err(|_| Error::Internal("a sender key"))?;
    let key_commit = oyip::seal::control::key_commit(&seed, &signing_key);
    let (address, rng) = (OneChain::address(), &mut rand::rng());
    let made = libsignal_protocol::group_encrypt(&mut chain, &address, name, plain, rng);
    let message = now(made).map_err(signal)?.serialized().to_vec();
    Ok(ChainStep { message, record: chain.bytes()?, seed, signing_key, key_commit })
}

/// Opens one message encrypted with a sender key by that step's seed and signing key alone (spec 3.4): neither earlier
/// nor later steps can be derived from it.
pub fn open_single(
    message: &[u8],
    name: Uuid,
    seed: &[u8; 32],
    signing_key: &[u8; 32],
    key_commit: &[u8; 32],
) -> Result<Vec<u8>> {
    if oyip::seal::control::key_commit(seed, signing_key) != *key_commit {
        return Err(Error::Protocol("a sender key's commitment"));
    }
    let parsed = libsignal_protocol::SenderKeyMessage::try_from(message).map_err(signal)?;
    if parsed.distribution_id() != name || parsed.iteration() >= CHAIN_READ {
        return Err(Error::Protocol("a sender key's message"));
    }
    let public = PublicKey::from_djb_public_key_bytes(signing_key).map_err(|_| Error::Protocol("a signing key"))?;
    if !parsed.verify_signature(&public).map_err(signal)? {
        return Err(Error::Protocol("a sender key's signature"));
    }
    let mut derived = zeroize::Zeroizing::new([0u8; 48]);
    hkdf::Hkdf::<sha2::Sha256>::new(None, seed)
        .expand(b"WhisperGroup", &mut *derived)
        .map_err(|_| Error::Internal("hkdf"))?;
    signal_crypto::aes_256_cbc_decrypt(parsed.ciphertext(), &derived[16..48], &derived[0..16])
        .map_err(|_| Error::Protocol("a sender key's ciphertext"))
}

/// How many chains of a device libsignal keeps for a name: the newest first, the last goes for a new one.
const CHAINS: usize = 5;
const STARTS_MARKER: u8 = 0xff;
type ChainStart = (u32, [u8; 32], u32);

/// The chains in a `SenderKeyRecord`, each with its tag and length (protobuf, `repeated sender_key_states = 1`).
fn chains_in(record: &[u8]) -> Vec<&[u8]> {
    let (mut chains, mut left) = (Vec::new(), record);
    while left.first() == Some(&0x0a) {
        let (mut length, mut at) = (0usize, 1);
        while let Some(byte) = left.get(at).filter(|_| at < 6) {
            length |= usize::from(byte & 0x7f) << (7 * (at - 1));
            at += 1;
            if byte & 0x80 == 0 {
                break;
            }
        }
        let Some((chain, rest)) = left.split_at_checked(at + length) else { break };
        chains.push(chain);
        left = rest;
    }
    chains
}

struct ParsedChain {
    chain_id: u32,
    chain_iter: u32,
    chain_seed: [u8; 32],
    signing_key: [u8; 32],
    message_keys: Vec<(u32, [u8; 32])>,
}

fn read_varint(buf: &mut &[u8]) -> Option<u64> {
    let (mut val, mut shift) = (0u64, 0);
    loop {
        let (&byte, rest) = buf.split_first()?;
        *buf = rest;
        val |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(val);
        }
        shift += 7;
        if shift >= 64 {
            return None;
        }
    }
}

fn read_bytes<'a>(buf: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len = usize::try_from(read_varint(buf)?).ok()?;
    let (head, rest) = buf.split_at_checked(len)?;
    *buf = rest;
    Some(head)
}

fn skip_field(wire: u64, buf: &mut &[u8]) -> Option<()> {
    match wire {
        0 => drop(read_varint(buf)?),
        1 => *buf = buf.split_at_checked(8)?.1,
        2 => drop(read_bytes(buf)?),
        5 => *buf = buf.split_at_checked(4)?.1,
        _ => return None,
    }
    Some(())
}

fn parse_iter_seed(mut buf: &[u8]) -> Option<(u32, [u8; 32])> {
    let (mut iter, mut seed) = (0u32, None);
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => iter = u32::try_from(read_varint(&mut buf)?).ok()?,
            (2, 2) => seed = Some(read_bytes(&mut buf)?.try_into().ok()?),
            (_, wire) => skip_field(wire, &mut buf)?,
        }
    }
    Some((iter, seed?))
}

fn parse_signing_public(mut buf: &[u8]) -> Option<[u8; 32]> {
    let mut public = None;
    while !buf.is_empty() {
        let tag = read_varint(&mut buf)?;
        match (tag >> 3, tag & 7) {
            (1, 2) => {
                let key = PublicKey::deserialize(read_bytes(&mut buf)?).ok()?;
                public = Some(key.public_key_bytes().try_into().ok()?);
            }
            (_, wire) => skip_field(wire, &mut buf)?,
        }
    }
    public
}

fn parse_chain_state(mut entry: &[u8]) -> Option<ParsedChain> {
    if read_varint(&mut entry)? != 0x0a {
        return None;
    }
    let mut body = read_bytes(&mut entry)?;
    let (mut chain_id, mut chain_key, mut signing_key, mut message_keys) = (0u32, None, None, Vec::new());
    while !body.is_empty() {
        let tag = read_varint(&mut body)?;
        match (tag >> 3, tag & 7) {
            (1, 0) => chain_id = u32::try_from(read_varint(&mut body)?).ok()?,
            (2, 2) => chain_key = Some(parse_iter_seed(read_bytes(&mut body)?)?),
            (3, 2) => signing_key = Some(parse_signing_public(read_bytes(&mut body)?)?),
            (4, 2) => message_keys.push(parse_iter_seed(read_bytes(&mut body)?)?),
            (_, wire) => skip_field(wire, &mut body)?,
        }
    }
    let (chain_iter, chain_seed) = chain_key?;
    Some(ParsedChain { chain_id, chain_iter, chain_seed, signing_key: signing_key?, message_keys })
}

impl ParsedChain {
    fn seed_at(&self, iteration: u32) -> Option<[u8; 32]> {
        if iteration >= self.chain_iter {
            let mut ck = self.chain_seed;
            for _ in self.chain_iter..iteration {
                ck = hmac_sha256(&ck, &[0x02]);
            }
            let seed = hmac_sha256(&ck, &[0x01]);
            ck.zeroize();
            return Some(seed);
        }
        self.message_keys.iter().find(|(it, _)| *it == iteration).map(|(_, seed)| *seed)
    }
}

/// What is kept of a device's sender keys: when the message with the newest was sent (ms), where each chain began, and
/// libsignal's record.
fn kept_keys(kept: &[u8]) -> Result<(u64, Vec<ChainStart>, &[u8])> {
    let (at, rest) = kept.split_first_chunk().ok_or(Error::Internal("a sender key"))?;
    let at = u64::from_be_bytes(*at);
    let Some(after_marker) = rest.strip_prefix(&[STARTS_MARKER]) else {
        return Ok((at, Vec::new(), rest));
    };
    let (&count, mut rest) = after_marker.split_first().ok_or(Error::Internal("a sender key"))?;
    let mut starts = Vec::with_capacity(usize::from(count));
    for _ in 0..count {
        let (entry, left) = rest.split_first_chunk::<40>().ok_or(Error::Internal("a sender key"))?;
        let cid = u32::from_be_bytes(entry[0..4].try_into().expect("4"));
        let pk: [u8; 32] = entry[4..36].try_into().expect("32");
        let iter = u32::from_be_bytes(entry[36..40].try_into().expect("4"));
        starts.push((cid, pk, iter));
        rest = left;
    }
    Ok((at, starts, rest))
}

impl SenderKeys {
    /// Another device's sender key taken in, beside those it gave before; `at`: when the message with it was sent. One
    /// known already changes nothing: its chain never goes back. One older than the newest, as a message sent again
    /// brings, goes behind the others; with all places full it takes the last, which goes next anyway: it may be the one
    /// in use, of a clock set back.
    pub fn take(&mut self, chain: &str, name: Uuid, key: &[u8], at: u64) -> Result<()> {
        let key = SenderKeyDistributionMessage::try_from(key).map_err(signal)?;
        let (cid, iter) = (key.chain_id().map_err(signal)?, key.iteration().map_err(signal)?);
        if key.distribution_id().map_err(signal)? != name || iter >= CHAIN_READ {
            return Err(Error::Protocol("a sender key"));
        }
        let pk: [u8; 32] = key
            .signing_key()
            .map_err(signal)?
            .public_key_bytes()
            .try_into()
            .map_err(|_| Error::Protocol("a sender key"))?;
        let held = self.0.get(chain)?.map(|kept| kept.to_vec());
        let parsed_held = held.as_deref().map(kept_keys).transpose()?;
        let newest = parsed_held.as_ref().map(|(at, ..)| *at);
        let mut starts = parsed_held.as_ref().map(|(_, s, _)| s.clone()).unwrap_or_default();
        let record = parsed_held.map(|(.., r)| r);
        if !starts.iter().any(|(c, p, _)| *c == cid && *p == pk) {
            starts.retain(|(c, ..)| *c != cid);
            starts.push((cid, pk, iter));
        }
        let mut one = OneChain::of(record)?;
        let address = OneChain::address();
        now(libsignal_protocol::process_sender_key_distribution_message(&address, &key, &mut one)).map_err(signal)?;
        let taken = one.bytes()?;
        if let Some((newest, record)) = newest.zip(record).filter(|(newest, _)| at < *newest) {
            let (mut chains, first) = (chains_in(record), chains_in(&taken).first().map_or(&[][..], |first| first));
            if chains.contains(&first) {
                return Ok(());
            }
            chains.truncate(CHAINS - 1);
            chains.push(first);
            return self.put(chain, held.as_deref(), newest, &starts, &chains.concat());
        }
        self.put(chain, held.as_deref(), at, &starts, &taken)
    }

    fn put(&mut self, chain: &str, held: Option<&[u8]>, at: u64, starts: &[ChainStart], record: &[u8]) -> Result<()> {
        let live: Vec<(u32, [u8; 32])> =
            chains_in(record).into_iter().filter_map(parse_chain_state).map(|c| (c.chain_id, c.signing_key)).collect();
        let starts: Vec<ChainStart> =
            starts.iter().copied().filter(|(c, p, _)| live.contains(&(*c, *p))).take(CHAINS).collect();
        let mut kept = Vec::with_capacity(10 + 40 * starts.len() + record.len());
        kept.extend_from_slice(&at.to_be_bytes());
        kept.push(STARTS_MARKER);
        kept.push(starts.len() as u8);
        for (cid, pk, iter) in &starts {
            kept.extend_from_slice(&cid.to_be_bytes());
            kept.extend_from_slice(pk);
            kept.extend_from_slice(&iter.to_be_bytes());
        }
        kept.extend_from_slice(record);
        if held != Some(&kept[..]) {
            self.0.insert(chain.to_owned(), kept);
        }
        Ok(())
    }

    /// Opens a message with the key another device gave, checking `key_commit`.
    pub fn open(&mut self, chain: &str, name: Uuid, message: &[u8], key_commit: &[u8; 32]) -> Result<Opened> {
        let parsed = libsignal_protocol::SenderKeyMessage::try_from(message).map_err(signal)?;
        if parsed.distribution_id() != name || parsed.iteration() >= CHAIN_READ {
            return Err(Error::Protocol("a sender key's message"));
        }
        let Some(kept) = self.0.get(chain)?.map(|kept| kept.to_vec()) else { return Ok(Opened::NoKey) };
        let (at, starts, record) = kept_keys(&kept)?;
        let state =
            chains_in(record).into_iter().filter_map(parse_chain_state).find(|c| c.chain_id == parsed.chain_id());
        let step_key = state.as_ref().and_then(|s| Some((s.seed_at(parsed.iteration())?, s.signing_key)));
        let mut one = OneChain::of(Some(record))?;
        match now(libsignal_protocol::group_decrypt(message, &mut one, &OneChain::address())) {
            Ok(plain) => {
                let Some((mut seed, signing_key)) = step_key else {
                    return Err(Error::Internal("a sender key's state"));
                };
                let matches = oyip::seal::control::key_commit(&seed, &signing_key) == *key_commit;
                seed.zeroize();
                if !matches {
                    return Err(Error::Protocol("a sender key's commitment"));
                }
                self.put(chain, None, at, &starts, &one.bytes()?)?;
                Ok(Opened::Message(plain))
            }
            Err(SignalProtocolError::DuplicatedMessage(_, iter)) => {
                let read_before = state.is_some_and(|s| {
                    starts
                        .iter()
                        .find(|(c, p, _)| *c == s.chain_id && *p == s.signing_key)
                        .is_some_and(|(_, _, start)| iter >= *start)
                });
                Ok(if read_before { Opened::Duplicate } else { Opened::NoKey })
            }
            Err(SignalProtocolError::NoSenderKeyState { .. }) => Ok(Opened::NoKey),
            Err(error) => Err(signal(error)),
        }
    }

    pub fn forget(&mut self, chain: &str) {
        self.0.remove(chain);
    }

    /// Only those `which` names stay.
    pub fn keep(&mut self, which: impl Fn(&str) -> bool) -> Result<()> {
        self.0.remove_unless("g", which)
    }

    /// The keys under this name as they stand, to know whether they changed; none: none is kept.
    pub fn stand(&self, chain: &str) -> Result<Option<Key>> {
        let Some(kept) = self.0.get(chain)? else { return Ok(None) };
        let (.., record) = kept_keys(&kept)?;
        Ok(Some(oyip::sha256(record)))
    }
}

impl Waiting {
    pub fn put(&mut self, hash: &Key, message: Vec<u8>) {
        self.0.insert(oyip::b64(hash), message);
    }

    pub fn get(&self, hash: &Key) -> Result<Option<Vec<u8>>> {
        Ok(self.0.get(&oyip::b64(hash))?.map(|message| message.to_vec()))
    }

    pub fn forget(&mut self, hash: &Key) {
        self.0.remove(&oyip::b64(hash));
    }

    pub fn forget_all(&mut self) -> Result<()> {
        self.0.remove_unless("w", |_| false)
    }
}

type R<T> = std::result::Result<T, SignalProtocolError>;

/// A record that could not be read or kept (the database): the operation fails and is rolled back.
fn store(error: Error) -> SignalProtocolError {
    match error {
        Error::Save(why) => SignalProtocolError::InvalidState(UNREAD, why),
        error => SignalProtocolError::InvalidState("store", error.to_string()),
    }
}

const UNREAD: &str = "unread";

#[async_trait::async_trait(?Send)]
impl IdentityKeyStore for Identities {
    async fn get_identity_key_pair(&self) -> R<IdentityKeyPair> {
        Ok(self.pair)
    }

    async fn get_local_registration_id(&self) -> R<u32> {
        Ok(self.registration_id)
    }

    async fn save_identity(&mut self, address: &ProtocolAddress, identity: &IdentityKey) -> R<IdentityChange> {
        let bytes = identity.serialize().to_vec();
        let changed = self.seen.get(address.name()).map_err(store)?.is_some_and(|known| *known != *bytes);
        self.seen.insert(address.name().to_owned(), bytes);
        Ok(IdentityChange::from_changed(changed))
    }

    /// Only the identity of the account key pinned for the user (spec 3.1): the client says which before each use.
    async fn is_trusted_identity(&self, address: &ProtocolAddress, identity: &IdentityKey, _: Direction) -> R<bool> {
        Ok(self.trusted.as_ref().is_some_and(|(name, trusted)| name == address.name() && trusted == identity))
    }

    async fn get_identity(&self, address: &ProtocolAddress) -> R<Option<IdentityKey>> {
        self.seen.get(address.name()).map_err(store)?.map(|bytes| IdentityKey::decode(&bytes)).transpose()
    }
}

#[async_trait::async_trait(?Send)]
impl SessionStore for Sessions {
    async fn load_session(&self, address: &ProtocolAddress) -> R<Option<SessionRecord>> {
        self.0.get(&session_key(address)).map_err(store)?.map(|bytes| SessionRecord::deserialize(&bytes)).transpose()
    }

    async fn store_session(&mut self, address: &ProtocolAddress, record: &SessionRecord) -> R<()> {
        self.0.insert(session_key(address), record.serialize()?);
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl PreKeyStore for OneTime {
    async fn get_pre_key(&self, id: PreKeyId) -> R<PreKeyRecord> {
        let bytes = self.0.get(&u32::from(id).to_string()).ok_or(SignalProtocolError::InvalidPreKeyId)?;
        PreKeyRecord::deserialize(bytes)
    }

    async fn save_pre_key(&mut self, id: PreKeyId, record: &PreKeyRecord) -> R<()> {
        self.0.insert(u32::from(id).to_string(), record.serialize()?);
        Ok(())
    }

    async fn remove_pre_key(&mut self, id: PreKeyId) -> R<()> {
        if let Some(mut gone) = self.0.remove(&u32::from(id).to_string()) {
            gone.zeroize();
        }
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl SignedPreKeyStore for Signed {
    async fn get_signed_pre_key(&self, id: SignedPreKeyId) -> R<SignedPreKeyRecord> {
        let bytes = self.0.get(&u32::from(id).to_string()).ok_or(SignalProtocolError::InvalidSignedPreKeyId)?;
        SignedPreKeyRecord::deserialize(bytes)
    }

    async fn save_signed_pre_key(&mut self, id: SignedPreKeyId, record: &SignedPreKeyRecord) -> R<()> {
        self.0.insert(u32::from(id).to_string(), record.serialize()?);
        Ok(())
    }
}

#[async_trait::async_trait(?Send)]
impl KyberPreKeyStore for Kyber {
    async fn get_kyber_pre_key(&self, id: KyberPreKeyId) -> R<KyberPreKeyRecord> {
        let id = u32::from(id);
        let bytes = self
            .keys
            .get(&format!("k/{id}"))
            .or_else(|| self.keys.get(&format!("kl/{id}")))
            .ok_or(SignalProtocolError::InvalidKyberPreKeyId)?;
        KyberPreKeyRecord::deserialize(bytes)
    }

    async fn save_kyber_pre_key(&mut self, id: KyberPreKeyId, record: &KyberPreKeyRecord) -> R<()> {
        self.keys.insert(format!("k/{}", u32::from(id)), record.serialize()?);
        Ok(())
    }

    /// A one-time Kyber prekey goes once used; a last resort stays, and its base key seen twice is a replay.
    async fn mark_kyber_pre_key_used(&mut self, id: KyberPreKeyId, _: SignedPreKeyId, base_key: &PublicKey) -> R<()> {
        if let Some(mut gone) = self.keys.remove(&format!("k/{}", u32::from(id))) {
            gone.zeroize();
            return Ok(());
        }
        let seen = (u32::from(id), base_key.serialize().to_vec());
        if self.seen.contains(&seen) {
            return Err(SignalProtocolError::InvalidMessage(
                libsignal_protocol::CiphertextMessageType::PreKey,
                "a last resort prekey message again".into(),
            ));
        }
        self.keep_seen();
        self.seen.push_back(seen);
        // A marker goes with its prekey; past the bound the oldest go first.
        let keys = &self.keys;
        self.seen.retain(|(id, _)| keys.contains_key(&format!("kl/{id}")));
        while self.seen.len() > LAST_RESORT_SEEN {
            self.seen.pop_front();
        }
        Ok(())
    }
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
    #[allow(unused_imports)]
    use oyip::seal::control::Control;

    #[test]
    fn a_last_resort_replay_is_refused_while_its_prekey_is_kept_and_its_markers_go_with_it() {
        let mut kyber = Kyber { keys: Entries::new().into(), seen: VecDeque::new(), seen_before: Vec::new() };
        kyber.keys.insert("kl/1".into(), vec![1]);
        kyber.keys.insert("kl/2".into(), vec![2]);
        let base = KeyPair::generate(&mut rand::rng()).public_key;
        let (one, two) = (KyberPreKeyId::from(1), KyberPreKeyId::from(2));
        let signed = SignedPreKeyId::from(1);
        now(kyber.mark_kyber_pre_key_used(one, signed, &base)).unwrap();
        assert!(now(kyber.mark_kyber_pre_key_used(one, signed, &base)).is_err(), "the same base key again");
        kyber.keys.remove("kl/1");
        now(kyber.mark_kyber_pre_key_used(two, signed, &base)).unwrap();
        assert!(kyber.seen.iter().all(|(id, _)| *id == 2), "the gone prekey's markers went");
    }

    /// Taken over or copied, the records are the same; what changed after a save is named, also what a rollback put
    /// back, and nothing once saved.
    #[test]
    fn records_name_what_changed_since_their_last_save() {
        let entries = Entries::from([
            ("s/a.1".into(), vec![1]),
            ("sp/1".into(), vec![2]),
            ("k/kl/1".into(), vec![3]),
            ("i/a".into(), vec![4]),
            ("seen".into(), vec![9; 37]),
            ("unknown".into(), vec![5]),
        ]);
        let copied = Records::new(&entries, &[7; 32], 1).unwrap();
        let mut records = Records::from_entries(entries.clone(), &[7; 32], 1).unwrap();
        let mut expected = entries.clone();
        expected.remove("unknown");
        assert_eq!((copied.export().unwrap(), records.export().unwrap()), (expected.clone(), expected));
        assert_eq!(records.get("k/kl/1").unwrap().map(|v| v.to_vec()), Some(vec![3]));
        assert_eq!(records.get("s/a.2").unwrap().map(|v| v.to_vec()), None);
        assert_eq!(records.changed(None), None, "taken in: all compared");
        records.saved();
        assert_eq!(records.changed(None), Some(vec![]));
        records.set("s/b.1", Some(vec![6]));
        records.set("sp/1", None);
        records.begin();
        records.set("i/a", Some(vec![8]));
        records.rollback();
        let mut changed = records.changed(None).unwrap();
        changed.sort();
        assert_eq!(changed, ["i/a", "s/b.1", "sp/1"]);
        assert_eq!(records.get("i/a").unwrap().map(|v| v.to_vec()), Some(vec![4]), "put back");
        records.saved();
        assert_eq!(records.changed(None), Some(vec![]));
        records.all_changed();
        assert_eq!(records.changed(None), None);
    }

    /// A sender key opens what was encrypted from it on, in any order and once; one given again never sets it back; and
    /// under another name, or too far ahead, nothing is taken.
    #[test]
    fn a_sender_key_reads_what_came_after_it_once() {
        let name = distribution("aa", &[1; 32]);
        assert_ne!(name, distribution("aa", &[2; 32]));
        assert_ne!(name, distribution("ab", &[1; 32]));
        let mut records = Records::new(&Entries::new(), &[7; 32], 1).unwrap();
        let keys = &mut records.sender_keys;
        let chain = chain_name("aa", "u", &[1; 32]);
        let (record, first) = new_chain(name).unwrap();
        let before = chain_encrypt(&record, name, b"before").unwrap();
        assert_eq!(keys.open(&chain, name, &before.message, &before.key_commit).unwrap(), Opened::NoKey);
        let later = chain_key(&before.record, name).unwrap();
        keys.take(&chain, name, &later, 1).unwrap();
        assert_eq!(
            keys.open(&chain, name, &before.message, &before.key_commit).unwrap(),
            Opened::NoKey,
            "nothing before the key"
        );
        // Its own step's key opens that one alone, and refuses another commitment.
        assert_eq!(
            open_single(&before.message, name, &before.seed, &before.signing_key, &before.key_commit).unwrap(),
            b"before"
        );
        assert!(open_single(&before.message, name, &before.seed, &before.signing_key, &[9; 32]).is_err());
        let one = chain_encrypt(&before.record, name, b"one").unwrap();
        assert!(open_single(&one.message, name, &before.seed, &before.signing_key, &one.key_commit).is_err());
        let two = chain_encrypt(&one.record, name, b"two").unwrap();
        assert!(keys.open(&chain, name, &two.message, &[9; 32]).is_err(), "wrong commitment leaves the step");
        assert_eq!(keys.open(&chain, name, &two.message, &two.key_commit).unwrap(), Opened::Message(b"two".to_vec()));
        for again in [&later, &first] {
            keys.take(&chain, name, again, 1).unwrap();
            assert_eq!(
                keys.open(&chain, name, &two.message, &two.key_commit).unwrap(),
                Opened::Duplicate,
                "read once, known as read"
            );
        }
        assert_eq!(keys.open(&chain, name, &one.message, &one.key_commit).unwrap(), Opened::Message(b"one".to_vec()));
        assert_eq!(keys.open(&chain, name, &one.message, &one.key_commit).unwrap(), Opened::Duplicate);
        // Another chain beside it; five are kept.
        let mut newer = Vec::new();
        for n in 0..5 {
            let (record, key) = new_chain(name).unwrap();
            keys.take(&chain, name, &key, 2 + u64::from(n)).unwrap();
            newer.push(chain_encrypt(&record, name, &[n]).unwrap());
        }
        let three = chain_encrypt(&two.record, name, b"three").unwrap();
        assert_eq!(
            keys.open(&chain, name, &three.message, &three.key_commit).unwrap(),
            Opened::NoKey,
            "the sixth last"
        );
        for (n, step) in (0..).zip(&newer) {
            assert_eq!(keys.open(&chain, name, &step.message, &step.key_commit).unwrap(), Opened::Message(vec![n]));
        }
        // Another device's name, and a place no build reaches.
        let other = distribution("aa", &[2; 32]);
        assert!(keys.take(&chain, other, &later, 7).is_err());
        assert!(keys.open(&chain, other, &one.message, &one.key_commit).is_err());
        let (mut record, key) = new_chain(name).unwrap();
        keys.take(&chain, name, &key, 7).unwrap();
        for _ in 0..CHAIN_READ {
            record = chain_encrypt(&record, name, b"x").unwrap().record.clone();
        }
        let far = chain_encrypt(&record, name, b"far").unwrap();
        assert!(keys.open(&chain, name, &far.message, &far.key_commit).is_err());
        assert!(keys.take(&chain, name, &chain_key(&record, name).unwrap(), 8).is_err());
        // A message changed on its way.
        let mut bad = newer[4].message.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(keys.open(&chain, name, &bad, &newer[4].key_commit).is_err());
    }

    /// A key older than the newest goes behind the others, with no room in the last place, and one known stays where it
    /// is: the four before are read on.
    #[test]
    fn an_older_sender_key_takes_the_last_place_alone() {
        let name = distribution("aa", &[1; 32]);
        let mut records = Records::new(&Entries::new(), &[7; 32], 1).unwrap();
        let keys = &mut records.sender_keys;
        let made: Vec<(Vec<u8>, Vec<u8>)> = (0..9).map(|_| new_chain(name).unwrap()).collect();
        let reads = |keys: &mut SenderKeys, n: usize| {
            let step = chain_encrypt(&made[n].0, name, b"x").unwrap();
            // Without using it up.
            let mut once =
                SenderKeys(Entries::from([("c".to_owned(), keys.0.get("c").unwrap().unwrap().to_vec())]).into());
            once.open("c", name, &step.message, &step.key_commit).unwrap() != Opened::NoKey
        };
        let held = |keys: &mut SenderKeys| (0..9).filter(|n| reads(keys, *n)).collect::<Vec<_>>();
        for (n, holds) in [
            (6, vec![6]),
            (7, vec![6, 7]),
            // Older ones, as messages sent again bring them: three find room.
            (0, vec![0, 6, 7]),
            (6, vec![0, 6, 7]),
            (1, vec![0, 1, 6, 7]),
            (2, vec![0, 1, 2, 6, 7]),
            // No room: one known costs no place, others take the last.
            (6, vec![0, 1, 2, 6, 7]),
            (3, vec![0, 1, 3, 6, 7]),
            (4, vec![0, 1, 4, 6, 7]),
            // A newer one: the last goes.
            (8, vec![0, 1, 6, 7, 8]),
        ] {
            keys.take("c", name, &made[n].1, n as u64).unwrap();
            assert_eq!(held(keys), holds, "after {n}");
        }
    }

    #[test]
    fn an_operation_undoes_what_it_changed_also_nested() {
        let mut j = Journaled::from(Entries::from([("a".into(), vec![1]), ("b".into(), vec![2])]));
        j.begin();
        j.insert("a".into(), vec![10]);
        j.begin();
        j.remove("b");
        j.insert("c".into(), vec![3]);
        j.rollback(); // the inner one: b back, c gone, a as the outer one left it
        assert_eq!(*j, Entries::from([("a".into(), vec![10]), ("b".into(), vec![2])]));
        j.begin();
        j.insert("a".into(), vec![11]);
        j.remove("b");
        j.commit(); // into the outer one, whose older values win
        j.rollback();
        assert_eq!(*j, Entries::from([("a".into(), vec![1]), ("b".into(), vec![2])]));
        j.begin();
        j.insert("d".into(), vec![4]);
        j.commit();
        assert_eq!(j.get("d"), Some(&vec![4]));
        assert!(j.undo.is_empty());
    }

    #[test]
    fn the_identity_key_is_the_account_key() {
        let secret = crate::identity::new_account_secret();
        let account_key = crate::identity::account_key(&crate::identity::account_pair(&secret).unwrap());
        assert_eq!(*crate::identity::account_pair(&secret).unwrap().identity_key(), identity_of(&account_key).unwrap());
        let other = crate::identity::new_account_secret();
        assert_ne!(*crate::identity::account_pair(&other).unwrap().identity_key(), identity_of(&account_key).unwrap());
    }
}
