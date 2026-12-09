//! The storage's friends and contacts' profile keys as this device keeps them (spec 4.3), user by user. Without a
//! source every one is held (a state read whole: the apps'). With one (a state read on demand: the CLI's, the bots')
//! none is read at the start: a user's entry is read when used, a page's users come from the database's index of
//! pages, and what was read or changed is let go after the save. A save writes only the users noted changed.

use oyip::seal::storage::{Field, Friend};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// A contact's profile key as the storage keeps it (none once forgotten).
pub type KeyField = Field<Option<String>>;

/// One user's part of the storage: the friend entry and the profile key, either may be missing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub friend: Option<Friend>,
    pub key: Option<KeyField>,
}

impl Entry {
    pub fn is_empty(&self) -> bool {
        self.friend.is_none() && self.key.is_none()
    }
}

/// Where the entries not held are (`statedb`): read one user, or a page's users, at a time.
pub trait ListSource: Send + Sync {
    /// A user's entry as saved.
    fn entry(&self, user: &str) -> Result<Option<Entry>, String>;
    /// The users saved on a page.
    fn page_users(&self, page: u16) -> Result<Vec<String>, String>;
    /// A page of the hub's kept as it came (sealed, not opened yet: `Lists::put_unopened`).
    fn unopened(&self, page: u16) -> Result<Option<Vec<u8>>, String>;
}

/// A user's page (`oyip::seal::storage::page_of` under the account's page key).
pub type PageOf<'a> = &'a dyn Fn(&str) -> u16;

#[derive(Default)]
pub struct Lists {
    /// Held: with a source, `None` for one known not to be there.
    held: BTreeMap<String, Option<Arc<Entry>>>,
    /// Read through a shared reference since the last save, not changed.
    read: Mutex<BTreeMap<String, Option<Arc<Entry>>>>,
    /// Without a source: the users on each page, made when first asked (`page_users`).
    index: Mutex<Option<BTreeMap<u16, BTreeSet<String>>>>,
    changed: BTreeSet<String>,
    /// Any held one may have changed: every one is written.
    all_changed: bool,
    /// Saves so far (a rollback over a save notes every one held).
    saves: u64,
    source: Option<Arc<dyn ListSource>>,
    /// A read of the source failed: what was taken for not there may be there, so no save may go.
    failed: AtomicBool,
    /// Pages of the hub's as they came, not opened yet, put or taken since the last save (none: taken).
    unopened: BTreeMap<u16, Option<Arc<Vec<u8>>>>,
}

impl Clone for Lists {
    fn clone(&self) -> Self {
        Lists {
            held: self.held.clone(),
            read: Mutex::new(self.read_cache().clone()),
            index: Mutex::new(self.index().clone()),
            changed: self.changed.clone(),
            all_changed: self.all_changed,
            saves: self.saves,
            source: self.source.clone(),
            failed: AtomicBool::new(self.unreadable()),
            unopened: self.unopened.clone(),
        }
    }
}

impl std::fmt::Debug for Lists {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lists").field("held", &self.held.len()).field("source", &self.source.is_some()).finish()
    }
}

impl Lists {
    fn read_cache(&self) -> MutexGuard<'_, BTreeMap<String, Option<Arc<Entry>>>> {
        self.read.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn index(&self) -> MutexGuard<'_, Option<BTreeMap<u16, BTreeSet<String>>>> {
        self.index.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn note(&mut self, user: &str) {
        if !self.all_changed && !self.changed.contains(user) {
            self.changed.insert(user.to_owned());
        }
    }

    fn fetch(&self, user: &str) -> Option<Arc<Entry>> {
        let source = self.source.as_ref()?;
        if let Some(read) = self.read_cache().get(user) {
            return read.clone();
        }
        match source.entry(user) {
            Ok(found) => {
                let entry = found.filter(|e| !e.is_empty()).map(Arc::new);
                self.read_cache().insert(user.to_owned(), entry.clone());
                entry
            }
            Err(_) => {
                self.failed.store(true, Ordering::Relaxed);
                None
            }
        }
    }

    fn slot(&mut self, user: &str) -> &mut Option<Arc<Entry>> {
        if !self.held.contains_key(user) {
            let read = self.read_cache().remove(user);
            let entry = match read {
                Some(read) => read,
                None => self.fetch(user),
            };
            self.read_cache().remove(user);
            self.held.insert(user.to_owned(), entry);
        }
        self.held.get_mut(user).expect("just held")
    }

    /// Reads the entries not held from `source` from now on.
    pub fn set_source(&mut self, source: Arc<dyn ListSource>) {
        self.source = Some(source);
        *self.index() = None;
    }

    pub fn sourced(&self) -> bool {
        self.source.is_some()
    }

    /// A read of the source failed since the last save.
    pub fn unreadable(&self) -> bool {
        self.failed.load(Ordering::Relaxed)
    }

    /// A user's entry as it is now, read from the source without keeping it (a walk over all of them).
    fn peek(&self, user: &str) -> Option<Arc<Entry>> {
        let entry = match (self.held.get(user), self.read_cache().get(user)) {
            (Some(held), _) => held.clone(),
            (None, Some(read)) => read.clone(),
            (None, None) => match self.source.as_ref()?.entry(user) {
                Ok(found) => found.map(Arc::new),
                Err(_) => {
                    self.failed.store(true, Ordering::Relaxed);
                    None
                }
            },
        };
        entry.filter(|e| !e.is_empty())
    }

    /// A user's entry (none if it has neither part).
    pub fn get(&self, user: &str) -> Option<Arc<Entry>> {
        let entry = match self.held.get(user) {
            Some(held) => held.clone(),
            None => self.fetch(user),
        };
        entry.filter(|e| !e.is_empty())
    }

    pub fn friend(&self, user: &str) -> Option<Friend> {
        self.get(user).and_then(|e| e.friend.clone())
    }

    pub fn key(&self, user: &str) -> Option<KeyField> {
        self.get(user).and_then(|e| e.key.clone())
    }

    pub fn has_friend(&self, user: &str) -> bool {
        self.get(user).is_some_and(|e| e.friend.is_some())
    }

    /// A user's entry to change, made if not there; `page` is the user's.
    pub fn entry(&mut self, user: &str, page: u16) -> &mut Entry {
        self.note(user);
        if let Some(index) = self.index().as_mut() {
            index.entry(page).or_default().insert(user.to_owned());
        }
        Arc::make_mut(self.slot(user).get_or_insert_with(Default::default))
    }

    /// A user's friend entry to change, made if not there.
    pub fn friend_mut(&mut self, user: &str, page: u16) -> &mut Friend {
        self.entry(user, page).friend.get_or_insert_with(Default::default)
    }

    /// A user's profile key to change, made if not there.
    pub fn key_mut(&mut self, user: &str, page: u16) -> &mut KeyField {
        self.entry(user, page).key.get_or_insert_with(Default::default)
    }

    /// A user's existing friend entry to change.
    pub fn existing_friend_mut(&mut self, user: &str) -> Option<&mut Friend> {
        self.slot(user).as_ref()?.friend.as_ref()?;
        self.note(user);
        self.held.get_mut(user)?.as_mut().map(Arc::make_mut)?.friend.as_mut()
    }

    /// A user's entry as it is to be, `None` or empty for gone.
    pub fn set(&mut self, user: &str, page: u16, entry: Option<Entry>) {
        if let Some(entry) = entry.filter(|e| !e.is_empty()) {
            *self.entry(user, page) = entry;
            return;
        }
        self.note(user);
        match self.source {
            Some(_) => *self.slot(user) = None,
            None => drop(self.held.remove(user)),
        }
    }

    /// A page of the hub's kept as it came, to open when one of its users is used (with a source only; none: taken).
    pub fn put_unopened(&mut self, page: u16, encoded: Option<Vec<u8>>) {
        self.unopened.insert(page, encoded.map(Arc::new));
    }

    /// A page kept as it came, if it is there.
    pub fn unopened(&self, page: u16) -> Option<Arc<Vec<u8>>> {
        if let Some(held) = self.unopened.get(&page) {
            return held.clone();
        }
        let source = self.source.as_ref()?;
        match source.unopened(page) {
            Ok(found) => found.map(Arc::new),
            Err(_) => {
                self.failed.store(true, Ordering::Relaxed);
                None
            }
        }
    }

    /// The pages kept as they came, or taken, since the last save (a save's).
    pub fn unopened_changed(&self) -> impl Iterator<Item = (u16, Option<&Vec<u8>>)> {
        self.unopened.iter().map(|(page, data)| (*page, data.as_deref()))
    }

    /// The users on a page now, in order.
    pub fn page_users(&self, page: u16, page_of: PageOf<'_>) -> Vec<String> {
        let Some(source) = &self.source else {
            let mut index = self.index();
            let index = index.get_or_insert_with(|| {
                let mut index: BTreeMap<u16, BTreeSet<String>> = BTreeMap::new();
                for user in self.held.keys() {
                    index.entry(page_of(user)).or_default().insert(user.clone());
                }
                index
            });
            let users = index.get(&page).into_iter().flatten();
            return users.filter(|user| self.held.get(*user).is_some_and(Option::is_some)).cloned().collect();
        };
        let mut users: BTreeSet<String> = match source.page_users(page) {
            Ok(users) => users.into_iter().collect(),
            Err(_) => {
                self.failed.store(true, Ordering::Relaxed);
                BTreeSet::new()
            }
        };
        for user in &self.changed {
            users.remove(user);
            if self.held.get(user).is_some_and(|e| e.as_ref().is_some_and(|e| !e.is_empty())) && page_of(user) == page {
                users.insert(user.clone());
            }
        }
        users.into_iter().collect()
    }

    /// Every user's entry, a page at a time (`STORAGE_PAGES` of them) with a source: what `each` returns false for
    /// ends it.
    pub fn each(&self, page_of: PageOf<'_>, mut each: impl FnMut(&str, &Entry) -> bool) {
        if self.source.is_none() {
            for (user, entry) in &self.held {
                if entry.as_ref().is_some_and(|e| !each(user, e)) {
                    return;
                }
            }
            return;
        }
        // Read as they are, none kept: a walk holds a page's at a time.
        for page in 0..oyip::net::limits::STORAGE_PAGES {
            for user in self.page_users(page, page_of) {
                if self.peek(&user).is_some_and(|e| !each(&user, &e)) {
                    return;
                }
            }
        }
    }

    /// Every user, in no particular order: with a source, from its index of pages (none read).
    pub fn users(&self, page_of: PageOf<'_>) -> Vec<String> {
        if self.source.is_none() {
            return self.held().map(|(user, _)| user.clone()).collect();
        }
        (0..oyip::net::limits::STORAGE_PAGES).flat_map(|page| self.page_users(page, page_of)).collect()
    }

    /// A user's entry without keeping it read (`each_entry` of the storage).
    pub fn peek_entry(&self, user: &str) -> Option<Arc<Entry>> {
        self.peek(user)
    }

    /// The entries held (without a source: every one), in order.
    pub fn held(&self) -> impl Iterator<Item = (&String, &Arc<Entry>)> {
        self.held.iter().filter_map(|(user, entry)| Some((user, entry.as_ref()?)))
    }

    /// The entry held for a user (a save's, which never reads the source).
    pub fn held_entry(&self, user: &str) -> Option<&Arc<Entry>> {
        self.held.get(user).and_then(Option::as_ref)
    }

    /// Those changed since the last save (`None`: any held may have).
    pub fn changed(&self) -> Option<&BTreeSet<String>> {
        (!self.all_changed).then_some(&self.changed)
    }

    /// The next save writes every one held.
    pub fn all_changed(&mut self) {
        match self.source {
            None => self.all_changed = true,
            Some(_) => {
                let held: Vec<String> = self.held.keys().cloned().collect();
                self.changed.extend(held);
            }
        }
    }

    /// A store has them all as they are now: with a source, they are let go.
    pub fn saved(&mut self) {
        self.unopened.clear();
        self.changed.clear();
        self.all_changed = false;
        self.saves += 1;
        self.failed.store(false, Ordering::Relaxed);
        if self.source.is_some() {
            self.held.clear();
            self.read_cache().clear();
        }
    }

    /// Rolled back to `before` (a copy taken before an operation): what the operation changed is noted still; every
    /// one held if a save went between.
    pub(crate) fn rolled_back(&mut self, mut before: Lists) -> Lists {
        if before.saves != self.saves || self.all_changed {
            before.all_changed();
            if self.source.is_some() {
                before.changed.append(&mut self.changed);
            }
        } else {
            before.changed.append(&mut self.changed);
        }
        if before.source.is_some() {
            let users: Vec<String> = before.changed.iter().filter(|u| !before.held.contains_key(*u)).cloned().collect();
            for user in users {
                let saved = before.fetch(&user);
                before.read_cache().remove(&user);
                before.held.insert(user, saved);
            }
        }
        *before.index() = None;
        before.saves = self.saves;
        before
    }

    /// One taken in from the store, unchanged.
    pub(crate) fn taken_in(&mut self, user: String, entry: Entry) {
        if !entry.is_empty() {
            self.held.insert(user, Some(Arc::new(entry)));
        }
        *self.index() = None;
    }

    /// The friends and keys of a storage read whole (or of before the lists), taken in unchanged.
    pub(crate) fn take_maps(&mut self, friends: BTreeMap<String, Friend>, keys: BTreeMap<String, KeyField>) {
        let mut entries: BTreeMap<String, Entry> = BTreeMap::new();
        for (user, friend) in friends {
            entries.entry(user).or_default().friend = Some(friend);
        }
        for (user, key) in keys {
            entries.entry(user).or_default().key = Some(key);
        }
        for (user, entry) in entries {
            self.taken_in(user, entry);
        }
    }

    /// The friends and keys held, as the storage's maps (a state written whole).
    pub fn maps(&self) -> (BTreeMap<String, &Friend>, BTreeMap<String, &KeyField>) {
        let (mut friends, mut keys) = (BTreeMap::new(), BTreeMap::new());
        for (user, entry) in self.held() {
            if let Some(friend) = &entry.friend {
                friends.insert(user.clone(), friend);
            }
            if let Some(key) = &entry.key {
                keys.insert(user.clone(), key);
            }
        }
        (friends, keys)
    }
}

/// The same entries held, whatever is noted of them.
impl PartialEq for Lists {
    fn eq(&self, other: &Self) -> bool {
        self.held().eq(other.held())
    }
}

impl Eq for Lists {}

#[cfg(test)]
mod tests {
    use super::*;

    struct Saved(BTreeMap<String, (u16, Entry)>);
    impl ListSource for Saved {
        fn entry(&self, user: &str) -> Result<Option<Entry>, String> {
            Ok(self.0.get(user).map(|(_, e)| e.clone()))
        }
        fn page_users(&self, page: u16) -> Result<Vec<String>, String> {
            Ok(self.0.iter().filter(|(_, (p, _))| *p == page).map(|(u, _)| u.clone()).collect())
        }
        fn unopened(&self, _: u16) -> Result<Option<Vec<u8>>, String> {
            Ok(None)
        }
    }

    fn page_of(user: &str) -> u16 {
        u16::from(user.as_bytes()[1] - b'0')
    }

    fn friend(name: &str) -> Entry {
        Entry {
            friend: Some(Friend { name: Field { value: Some(name.into()), at: 1 }, ..Default::default() }),
            key: None,
        }
    }

    /// With a source nothing is held until used; a change is noted and shows in its page; a save lets go of all.
    #[test]
    fn entries_are_read_when_used_and_let_go_after_the_save() {
        let saved: BTreeMap<String, (u16, Entry)> =
            (0..6).map(|i| (format!("u{}", i % 3), (i % 3, friend(&format!("F{i}"))))).collect();
        let mut lists = Lists::default();
        lists.set_source(Arc::new(Saved(saved)));
        assert_eq!(lists.held().count(), 0);
        assert_eq!(lists.page_users(1, &page_of), ["u1"]);
        lists.friend_mut("u1", 1).name.value = Some("Changed".into());
        lists.set("u2", 2, None);
        lists.friend_mut("u7", 7);
        assert_eq!(lists.page_users(2, &page_of), Vec::<String>::new(), "removed");
        assert_eq!(lists.page_users(7, &page_of), ["u7"], "made");
        assert_eq!(lists.friend("u1").unwrap().name.value.as_deref(), Some("Changed"));
        assert_eq!(lists.changed().unwrap().len(), 3);
        assert_eq!(lists.users(&page_of).len(), 3, "u0, u1, u7");
        lists.saved();
        assert_eq!(lists.held().count(), 0);
        assert!(lists.changed().unwrap().is_empty());
    }
}
