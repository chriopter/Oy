//! The account's storage at the hub (spec 4.3): friends with their name and colour, blocks, the app's icon,
//! left-handed mode, profile keys and groups' master keys, sealed under a key from the account key so a restored phone
//! gets them back and the hub reads none of it.
//! Every field carries the time it was set; versions merge field by field, the later winning, friends as the union.
//! The hub takes a write only on top of its current version, so the loser fetches, merges and writes again.

use crate::error::{Error, Result};
use crate::AppContent;
use crate::Client;
use oyip::net::api::{self, status};
use oyip::seal::storage::{self, decode_key};
pub use oyip::seal::storage::{hkdf, key, open_padded, Binding, Field, Friend, GroupEntry, Storage, MAX_FRIEND_NAME};
use oyip::{decode, encode};
use std::collections::{BTreeMap, BTreeSet};

/// Pads `plain` like an envelope (spec 4.1) and seals it (nonce || ChaCha20-Poly1305 || tag) to a size class of
/// `SEALED_SIZES`: the storage and a backup's sealed part (spec 4.3, 2.4). `Protocol("too large")` past the largest.
pub fn seal_padded(key: &[u8; 32], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    storage::seal_padded(key, aad, plain, crate::identity::random).map_err(|_| Error::Protocol("too large"))
}

/// Seals the storage for a user (associated data: "yo storage v1" || user id), padded (`seal_padded`).
pub fn seal(account_secret: &[u8; 32], user_id: &[u8], storage: &Storage) -> Result<Vec<u8>> {
    storage::seal(account_secret, user_id, storage, crate::identity::random).map_err(|_| Error::Protocol("too large"))
}

pub fn open(account_secret: &[u8; 32], user_id: &[u8], sealed: &[u8]) -> Result<Storage> {
    storage::open(account_secret, user_id, sealed).map_err(|_| Error::Protocol("storage"))
}

/// Opens the storage sealed under `key` (`open` derives it from the account's secret).
pub fn open_under(key: &[u8; 32], user_id: &[u8], sealed: &[u8]) -> Result<Storage> {
    storage::open_under(key, user_id, sealed).map_err(|_| Error::Protocol("storage"))
}

/// A friend as the app shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FriendInfo {
    pub user: String,
    pub name: Option<String>,
    pub color: Option<u8>,
    pub blocked: bool,
}

/// How long the storage is taken as read: then read again, even with no hint from another device (`sync_storage`).
pub(crate) const REREAD_MS: u64 = 3_600_000;

/// How often a write that lost to another writer is merged and tried again.
const WRITE_TRIES: usize = 4;

/// Noted for the step (`Client::done_in_step`): the hub takes no pages now.
const NO_PAGES: &[u8] = b"no pages";

/// How long a page (or the record) that no key here opens is left to who may have its key, before a device that has
/// what was on it writes it anew (`heal_storage`).
const LOST_AFTER_MS: u64 = 60_000;

/// How often a device looks whether all of the storage is under the key of now, while it is not known to be.
const PROOF_MS: u64 = 10 * 60 * 1000;

/// How many storage keys of before are kept (`storage_keys_before`): each device in or out draws one.
pub(crate) const MAX_KEYS_BEFORE: usize = 16;

/// The record's JSON takes users it does not hold yet only up to this many bytes (spec 4.3): a device of before the
/// pages, which writes only the record (60 KiB at most), still has room for what it adds.
const RECORD_ROOM: usize = 48 * 1024;
/// One write of pages carries this many bytes of them at most (its request `MAX_BODY`, with room for the rest).
const PAGES_BODY: usize = oyip::net::limits::MAX_BODY - 4 * 1024;

/// What the storage keeps in memory beside the state, never saved: made again when needed (after a start, a state
/// read again).
#[derive(Clone, Default)]
pub(crate) struct Cache {
    /// The users whose friend entry, and whose profile key, the hub's record holds: as last read or written there.
    record: Option<(BTreeSet<String>, BTreeSet<String>)>,
    /// The hub takes no pages (one of before them, a rolling update): they wait.
    no_pages: bool,
    /// The vault was asked for once in this read, for a version that did not open (`open_storage`).
    vault_synced: bool,
    /// How often the key the storage goes under changed (`storage_rekeyed`): a read it changed in is not whole.
    epoch: u32,
    /// When this process last looked whether all of the storage is under the key of now.
    proof_at: Option<u64>,
    /// Pages in `storage_unread` this device may write anew now (`heal_storage`).
    heal: BTreeSet<u16>,
    /// What the hub's record holds (`record_digest`), as last read or written: the same again is not written. None:
    /// not known, or to be sealed anew.
    held: Option<Held>,
    /// Another device's record was read since this device last wrote one.
    theirs_since: bool,
    /// How often in a row this device wrote over another's record, and when last (`turn_wait`).
    turns: (u32, u64),
    /// The person let someone in here (an unblock, a yes to a person or a group, a group made, requests from strangers
    /// on) and the record does not say so yet: it waits for no turn. A device of before the pages reads the record alone, and drops
    /// their Yos unseen until then. After a restart no turn is waited for either.
    pub(crate) let_in: bool,
    /// The word to the other devices that waits here (`Outgoing::seq`): it did not leave since, so it is of all written
    /// until now (`storage_told`).
    pub(crate) told: Option<u64>,
}

/// What the hub's record says (`record_digest`) and the vault's storage key it is sealed under (none: the account's).
type Held = ([u8; 32], Option<[u8; 32]>);

/// What a record says, whatever version it goes up as.
fn record_digest(storage: &Storage) -> [u8; 32] {
    let content = Storage { version: 0, ..storage.clone() };
    oyip::sha256(&serde_json::to_vec(&content).expect("storage encodes"))
}

/// How long after a leave a node of the mesh may still have the account in the group: a fetch reads a copy at most 2 s
/// old, with room (`Client::leave_stands`).
const LEAVE_SETTLED_MS: u64 = 10_000;

/// Devices quiet for this long start over (`turn_wait`).
const TURNS_FORGOTTEN_MS: u64 = 10 * 60 * 1000;

/// How long a device that wrote over another's record `turns` times in a row waits before it does again: a few go at
/// once, then twice as long each time, at most five minutes. Devices that should ever disagree for good (a bug) then
/// cost the hub little.
fn turn_wait(turns: u32) -> u64 {
    match turns {
        0..=4 => 0,
        n => (1000 << (n - 5).min(9)).min(5 * 60 * 1000),
    }
}

/// Where a version of the friends and profile keys came from.
#[derive(Clone, Copy, PartialEq, Eq)]
enum From {
    Record,
    Page(u16),
}

/// The storage without its friends and profile keys (`Storage::merge` of it merges the rest).
fn without_lists(storage: &Storage) -> Storage {
    let Storage {
        version,
        friends: _,
        icon,
        left_handed,
        requests_open,
        profile_key,
        profile_key_gen,
        profile_key_delivered,
        keys: _,
        groups,
        extra,
    } = storage;
    Storage {
        version: *version,
        friends: BTreeMap::new(),
        icon: icon.clone(),
        left_handed: left_handed.clone(),
        requests_open: requests_open.clone(),
        profile_key: profile_key.clone(),
        profile_key_gen: profile_key_gen.clone(),
        profile_key_delivered: profile_key_delivered.clone(),
        keys: BTreeMap::new(),
        groups: groups.clone(),
        extra: extra.clone(),
    }
}

/// Whether two versions hold the same besides the friends, the profile keys and the version.
fn same_besides_lists(a: &Storage, b: &Storage) -> bool {
    let Storage {
        version: _,
        friends: _,
        icon,
        left_handed,
        requests_open,
        profile_key,
        profile_key_gen,
        profile_key_delivered,
        keys: _,
        groups,
        extra,
    } = a;
    *icon == b.icon
        && *left_handed == b.left_handed
        && *requests_open == b.requests_open
        && *profile_key == b.profile_key
        && *profile_key_gen == b.profile_key_gen
        && *profile_key_delivered == b.profile_key_delivered
        && *groups == b.groups
        && *extra == b.extra
}

/// A block's times are kept so long after it was taken back: a message can wait at its sender, then 14 days at the hub.
const BLOCKS_KEPT_MS: u64 = 30 * 24 * 3600 * 1000;
/// And so many of one friend.
const BLOCKS_KEPT: usize = 16;
/// Two phones' clocks may be so far off each other: written that shortly before the end of a block, it counts as after
/// (better one shown of then than one lost of now).
const CLOCKS_MS: u64 = 60_000;

impl<C: AppContent> Client<C> {
    fn user_id_bytes(&self) -> Vec<u8> {
        crate::state::unhex(&self.state.user_id).unwrap_or_default()
    }

    /// The page a user's friend entry and profile key are kept on (spec 4.3).
    fn page_of(&self, user: &str) -> u16 {
        storage::page_of(&storage::page_key(&self.state.account_secret), user)
    }

    /// A user's friend entry or profile key changed here: its page goes up with the next write, and the record too if
    /// it holds the user (or has room for it, `record_to_write`).
    pub(crate) fn storage_touch(&mut self, user: &str) {
        let page = self.page_of(user);
        self.state.storage_pages_due.insert(page);
        self.state.storage_touched.insert(user.to_owned());
    }

    /// The key the storage goes under is another from now on (the vault's, as the old path went off, or a new vault key),
    /// whichever way this device learned of it: all of it is read again. What is not under that key then goes up again:
    /// the pages it had seen under the one before, unless another device was first, or any it finds (`read_pages`).
    pub(crate) fn storage_rekeyed(&mut self) {
        self.storage_read_again();
        // The dry run: under the account key as before, whatever the vault's.
        if self.sealing_storage_key().is_none() {
            return;
        }
        self.state.storage_dirty = true;
        if self.state.storage_scanned && self.state.storage_unread.is_empty() {
            let pages: Vec<u16> = self.state.storage_pages.keys().copied().collect();
            self.state.storage_pages_due.extend(pages);
        } else {
            self.state.storage_scanned = false;
        }
    }

    /// The storage read again, with the keys this device has now, before anything is said of it.
    pub(crate) fn storage_read_again(&mut self) {
        self.state.storage_fetched = false;
        self.storage_cache.held = None;
        self.storage_cache.proof_at = None;
        self.storage_cache.epoch += 1;
        // A page that did not open may now: all of them are read again.
        if !self.state.storage_unread.is_empty() {
            self.state.storage_change = 0;
        }
    }

    /// The old path is off for this account: the one place that says so. For good (day X is one way). A device that
    /// held the vault until now takes in the siblings of the dry run once more (`State::vault_siblings_due`); one just
    /// coming in held none, also where that broke off and goes on after a start (`vault_join_due`).
    pub(crate) fn enforce_vault(&mut self) {
        if !self.state.vault_enforced {
            self.state.vault_enforced = true;
            self.state.vault_siblings_due = self.state.vault.is_some() && !self.coming_in && !self.state.vault_join_due;
            self.storage_rekeyed();
        }
    }

    /// A vault key this device held is replaced: what it sealed may be at the hub still.
    pub(crate) fn remember_storage_key(&mut self, key: [u8; 32]) {
        let keys = &mut self.state.storage_keys_before;
        keys.retain(|k| *k != key);
        keys.push(key);
        while keys.len() > MAX_KEYS_BEFORE {
            keys.remove(0);
        }
    }

    /// Whether the storage goes under a vault's key, and not all of it was seen there yet since that key is the one.
    fn storage_unproven(&self) -> bool {
        self.sealing_storage_key().is_some()
            && (!self.state.storage_moved
                || !self.state.storage_keys_before.is_empty()
                || self.state.storage_key_before.is_some()
                || self.state.legacy_storage_key.is_some())
    }

    /// All of the storage was read, all of it under the vault's key held here, and nothing waits to go up. That the vault
    /// says so (`storage_moved`) is not enough: a device that has read none of it yet knows nothing.
    pub(crate) fn storage_proven(&self) -> bool {
        let state = &self.state;
        self.sealing_storage_key().is_some()
            && !self.storage_unproven()
            && (state.storage_scanned && state.storage_fetched)
            && !self.storage_pending()
            && !state.storage_locked
            && state.storage_unread.is_empty()
    }

    /// All of the storage just read is under the key of now, the record too: no other opens any of it from now on, and
    /// those of before go. Said in the vault with the next `vault_sync`. Whether it is so since now.
    fn storage_settled(&mut self) -> bool {
        let sealing = self.sealing_storage_key();
        let state = &self.state;
        if !self.storage_unproven()
            || !(state.storage_scanned && state.storage_fetched && state.storage_unread.is_empty())
            || state.storage_locked
            || self.storage_pending()
            || self.storage_cache.held.is_none_or(|(_, under)| under != sealing)
        {
            return false;
        }
        self.forget_storage_keys();
        (self.state.storage_moved, self.state.storage_vault_only) = (true, true);
        true
    }

    fn forget_storage_keys(&mut self) {
        use zeroize::Zeroize;
        self.state.legacy_storage_key.zeroize();
        self.state.storage_key_before.zeroize();
        self.state.storage_keys_before.zeroize();
    }

    /// The pages due that may be written: one that does not open here only once `heal_storage` says so.
    fn pages_to_write(&self) -> Vec<u16> {
        let (unread, heal) = (&self.state.storage_unread, &self.storage_cache.heal);
        let due = self.state.storage_pages_due.iter().copied();
        due.filter(|page| !unread.contains_key(page) || heal.contains(page)).collect()
    }

    /// A page (or the record) no device can open any more (its key gone with a device, say): written anew by one that
    /// has what was on it, merged by the others with what they have of it (`page_behind`). Only when it is that: the
    /// vault read just now, its key the one held, and the page left alone for `LOST_AFTER_MS`; and only over the very
    /// version that did not open. A device with nothing of the page leaves it: never emptied.
    fn heal_storage(&mut self) -> Result<()> {
        self.storage_cache.heal.clear();
        let now = (self.clock)();
        let lost = |since: u64| since > 0 && crate::passed(now, since, LOST_AFTER_MS);
        let state = &self.state;
        let pages: BTreeSet<u16> = (state.storage_unread.iter())
            .filter(|(page, (_, since))| {
                // One kept as it came counts with what is on it, if it opens: nothing is known of it otherwise.
                let any = |kept: Storage| !(kept.friends.is_empty() && kept.keys.is_empty());
                let kept = || self.open_kept(**page).is_some_and(|(kept, _)| any(kept));
                lost(*since) && (!self.page_users(**page).is_empty() || kept())
            })
            .map(|(page, _)| *page)
            .collect();
        let record = state.storage_locked && state.storage_saved_at > 0 && lost(state.storage_locked_at);
        if state.vault.is_none() || (pages.is_empty() && !record) {
            return Ok(());
        }
        let epoch = self.storage_cache.epoch;
        match self.follow_vault(false) {
            Err(Error::Replaced) => return Err(Error::Replaced),
            Err(error) => {
                self.note(format!("vault: {error}"));
                return Ok(());
            }
            Ok(()) => {}
        }
        // Another vault key: read again under it first. A vault newer than the one held: this device is out of it.
        let current = self.state.vault.as_ref().is_some_and(|held| held.serial == self.state.roster_serial);
        if epoch != self.storage_cache.epoch || !current || self.state.vault_migrating.is_some() {
            return Ok(());
        }
        if record {
            self.note("storage: written anew".to_owned());
            (self.state.storage_locked, self.state.storage_locked_at) = (false, 0);
            self.state.storage_dirty = true;
            self.storage_cache.record = Some(Default::default());
            self.storage_cache.held = None;
        }
        if !pages.is_empty() {
            self.note(format!("storage: {} pages written anew", pages.len()));
        }
        self.state.storage_pages_due.extend(&pages);
        self.storage_cache.heal = pages;
        Ok(())
    }

    /// Whether anything of the storage waits to go up.
    pub(crate) fn storage_pending(&self) -> bool {
        self.state.storage_dirty || !self.state.storage_touched.is_empty() || !self.state.storage_pages_due.is_empty()
    }

    /// The users on a page as this device has them.
    fn page_users(&self, page: u16) -> Vec<String> {
        let key = storage::page_key(&self.state.account_secret);
        self.state.lists.page_users(page, &|user| storage::page_of(&key, user))
    }

    /// Every user with a friend entry or a profile key, a page at a time (read on demand: each read once).
    fn list_users(&self) -> Vec<String> {
        let key = storage::page_key(&self.state.account_secret);
        self.state.lists.users(&|user| storage::page_of(&key, user))
    }

    /// The friends and profile keys of a version from the hub (the record, or a page) merged into this device's, entry
    /// by entry: the users whose entry changed here go into `changed`. A page that lacks what this device has of its
    /// users goes up again, and so does a user's own page when another place brought something new of it; the answer
    /// is whether the record lacks something this device has of the users it holds.
    fn merge_lists(
        &mut self,
        friends: &BTreeMap<String, Friend>,
        keys: &BTreeMap<String, Field<Option<String>>>,
        from: From,
        changed: &mut BTreeSet<String>,
    ) -> bool {
        let page_key = storage::page_key(&self.state.account_secret);
        let mut record_behind = false;
        let mut due = Vec::new();
        let unopened = self.state.storage_unopened.clone();
        let mut note = |user: &str, moved: bool, behind: bool| {
            let page = storage::page_of(&page_key, user);
            match from {
                From::Record => {
                    record_behind |= behind;
                    // A page kept unopened gets what the record brought when it is opened and merged (`open_page`).
                    if moved && !unopened.contains(&page) {
                        due.push(page);
                    }
                }
                From::Page(at) if at == page => {
                    if behind {
                        due.push(page);
                    }
                }
                // Kept on another page than its own (sealed so by no device of this version): its own gets it.
                From::Page(_) => {
                    if moved {
                        due.push(page);
                    }
                }
            }
            if moved {
                changed.insert(user.to_owned());
            }
        };
        let lists = &mut self.state.lists;
        // An entry new here is a change, also an empty one (a friend added with no name and no colour). One that
        // brings nothing new is not changed here, so its page is not written again.
        for (user, theirs) in friends {
            let mine = lists.friend(user);
            let mut merged = mine.clone().unwrap_or_default();
            merged.merge(theirs);
            let moved = mine.as_ref() != Some(&merged);
            if moved {
                *lists.friend_mut(user, storage::page_of(&page_key, user)) = merged.clone();
            }
            note(user, moved, merged != *theirs);
        }
        for (user, theirs) in keys {
            let mine = lists.key(user);
            let mut merged = mine.clone().unwrap_or_default();
            merged.merge(theirs);
            let moved = mine.as_ref() != Some(&merged);
            if moved {
                *lists.key_mut(user, storage::page_of(&page_key, user)) = merged.clone();
            }
            note(user, moved, merged != *theirs);
        }
        self.state.storage_pages_due.extend(due);
        record_behind
    }

    /// The friends kept in the storage (not those taken off the list), by user id.
    /// Every user's entry as this device has it, a page at a time: a page kept unopened (`take_page`) is opened for
    /// the view only, merged with what this device has of its users (nothing changed, nothing saved).
    fn each_entry(&self, mut each: impl FnMut(&str, &crate::lists::Entry)) {
        let key = storage::page_key(&self.state.account_secret);
        let page_of = |user: &str| storage::page_of(&key, user);
        if self.state.storage_unopened.is_empty() {
            self.state.lists.each(&page_of, |user, entry| {
                each(user, entry);
                true
            });
            return;
        }
        for page in 0..oyip::net::limits::STORAGE_PAGES {
            let mut entries: BTreeMap<String, crate::lists::Entry> = BTreeMap::new();
            for user in self.state.lists.page_users(page, &page_of) {
                if let Some(entry) = self.state.lists.peek_entry(&user) {
                    entries.insert(user, (*entry).clone());
                }
            }
            if self.state.storage_unopened.contains(&page) {
                if let Some(theirs) = self.unopened_view(page) {
                    for (user, friend) in theirs.friends {
                        entries.entry(user).or_default().friend.get_or_insert_with(Default::default).merge(&friend);
                    }
                    for (user, field) in theirs.keys {
                        entries.entry(user).or_default().key.get_or_insert_with(Default::default).merge(&field);
                    }
                }
            }
            for (user, entry) in &entries {
                each(user, entry);
            }
        }
    }

    /// A page kept unopened, opened for a view: under the keys this device has now (no vault asked for).
    fn unopened_view(&self, page: u16) -> Option<Storage> {
        self.open_kept(page).map(|(theirs, _)| theirs)
    }

    /// A page kept unopened and the key it is under: any this device has, it was the account's as it came.
    fn open_kept(&self, page: u16) -> Option<(Storage, [u8; 32])> {
        let kept = self.state.lists.unopened(page)?;
        let stored: api::StoragePage = decode(&kept).ok()?;
        let user = self.user_id_bytes();
        let account = storage::key(&self.state.account_secret);
        let keys = [self.vault_storage_key(), Some(account), self.state.legacy_storage_key];
        let before = self.state.storage_key_before.iter().chain(&self.state.storage_keys_before);
        let (key, opened) = (keys.iter().flatten().chain(before))
            .find_map(|key| Some((*key, storage::open_page_under(key, &user, page, stored.data.as_slice()).ok()?)))?;
        (opened.version == stored.version).then_some((opened, key))
    }

    /// The friends kept in the storage (not those taken off the list), by user id. Read on demand, a page at a time:
    /// every friend read once.
    pub fn friends(&self) -> Vec<FriendInfo> {
        let mut friends = Vec::new();
        self.each_entry(|user, entry| {
            if let Some(f) = entry.friend.as_ref().filter(|f| !f.removed.value) {
                let (name, color, blocked) = (f.name.value.clone(), f.color.value, f.blocked.value);
                friends.push(FriendInfo { user: user.to_owned(), name, color, blocked });
            }
        });
        friends.sort_by(|a, b| a.user.cmp(&b.user));
        friends
    }

    /// A page of the friends (by user, after `after`), and where the next one starts (none: no more): the app's list
    /// asks page by page.
    pub fn friends_page(&self, after: Option<&str>, limit: usize) -> (Vec<FriendInfo>, Option<String>) {
        let limit = limit.max(1);
        // Every friend read once, a page of them kept at a time: the first `limit + 1` after `after`, in order.
        let mut kept: BTreeMap<String, FriendInfo> = BTreeMap::new();
        self.each_entry(|user, entry| {
            let Some(f) = entry.friend.as_ref().filter(|f| !f.removed.value) else { return };
            if after.is_some_and(|a| user <= a)
                || kept.len() > limit && kept.keys().next_back().is_some_and(|l| user > l.as_str())
            {
                return;
            }
            let (name, color, blocked) = (f.name.value.clone(), f.color.value, f.blocked.value);
            kept.insert(user.to_owned(), FriendInfo { user: user.to_owned(), name, color, blocked });
            if kept.len() > limit + 1 {
                kept.pop_last();
            }
        });
        let more = kept.len() > limit;
        let mut page: Vec<FriendInfo> = kept.into_values().take(limit).collect();
        page.truncate(limit);
        let next = more.then(|| page.last().map(|f| f.user.clone())).flatten();
        (page, next)
    }

    /// How many friends the account has (not removed), and how many of them are blocked, without listing them.
    pub fn friend_counts(&self) -> (usize, usize) {
        let (mut friends, mut blocked) = (0, 0);
        self.each_entry(|_, entry| {
            if let Some(f) = entry.friend.as_ref().filter(|f| !f.removed.value) {
                friends += 1;
                blocked += usize::from(f.blocked.value);
            }
        });
        (friends, blocked)
    }

    /// How many friends the account has (not removed), without listing them.
    pub fn friend_count(&self) -> usize {
        self.friend_counts().0
    }

    /// Adds a friend, or changes its name or colour; written to the hub with the next `sync` or `maintenance`.
    pub fn set_friend(&mut self, user: &str, name: Option<String>, color: Option<u8>) -> Result<()> {
        crate::user_bytes(user)?;
        if name.as_ref().is_some_and(|n| n.len() > MAX_FRIEND_NAME) {
            return Err(Error::Protocol("friend's name too long"));
        }
        self.open_page_of(user);
        self.promote_contact(user);
        let now = crate::wall_ms();
        // Added (again): a contact as a yes makes one (spec 3.3), told this account's key.
        let adding = self.state.lists.friend(user).is_none_or(|f| f.removed.value);
        self.added_again(user);
        if adding && user != self.state.user_id {
            let contact = self.said_yes(user);
            contact.chat = true;
            contact.key_due = !contact.blocked && !contact.gone;
        }
        let page = self.page_of(user);
        let new = !self.state.lists.has_friend(user);
        let friend = self.state.lists.friend_mut(user, page);
        let before = friend.clone();
        if friend.name.value != name {
            friend.name.set(name, now);
        }
        if friend.color.value != color {
            friend.color.set(color, now);
        }
        if friend.removed.value {
            friend.removed.set(false, now);
        }
        if new || *friend != before {
            self.storage_touch(user);
        }
        self.storage_cache.let_in |= adding;
        self.persist()
    }

    /// A contact said yes to (accepted, or written to) kept as a friend, so a restored phone has it as one and not as a
    /// request (spec 3.3, 4.3): the app's own name and colour stay as they are, a removal is taken back.
    pub(crate) fn keep_friend(&mut self, user: &str) {
        // Stateless: no friend list at all (a service answers whoever writes, spec 4.3).
        if user == self.state.user_id || self.probe_service(user) || self.state.stateless {
            return;
        }
        self.open_page_of(user);
        let page = self.page_of(user);
        if self.state.lists.friend(user).is_some_and(|f| !f.removed.value && !f.removed.unset()) {
            return;
        }
        self.added_again(user);
        let friend = self.state.lists.friend_mut(user, page);
        friend.removed.set(false, crate::wall_ms().max(friend.removed.at + 1));
        self.storage_touch(user);
        self.storage_cache.let_in = true;
    }

    /// The person takes back a removal: should no key of theirs work any more, what goes to them now goes as to a new
    /// contact, not waiting for one that may never come (spec 3.3).
    fn added_again(&mut self, user: &str) {
        let removed = self.state.lists.friend(user).is_some_and(|f| f.removed.value && !f.removed.unset());
        let now = (self.clock)().max(1);
        if let Some(contact) = self.state.contacts.get_mut(user).filter(|_| removed) {
            contact.added_again = now;
        }
    }

    /// Takes a friend off the list (a block stays as it is). No contact from then on, as after a no and as a phone
    /// restored from the storage has it (spec 3.3, 4.3): what comes from them later is a request again, and nothing
    /// (key, name, receipt) goes back until a yes, a Yo to them or adding them again.
    pub fn remove_friend(&mut self, user: &str) -> Result<()> {
        self.open_page_of(user);
        let now = crate::wall_ms();
        if let Some(contact) = self.state.contacts.get_mut(user) {
            (contact.accepted, contact.written_to) = (false, false);
            contact.chat = false;
            contact.key_due = false;
            contact.added_again = 0;
            contact.owe_nothing();
        }
        self.drop_waiting(user);
        if let Some(friend) = self.state.lists.existing_friend_mut(user) {
            friend.removed.set(true, now);
            self.storage_touch(user);
        }
        self.persist()
    }

    /// The app's icon as kept in the storage: none for the default.
    pub fn app_icon(&self) -> Option<String> {
        self.state.storage.icon.value.clone()
    }

    /// When the hub last held all of the storage (wall clock, ms); none while a change waits to go up.
    pub fn storage_saved_at(&self) -> Option<u64> {
        let held = !self.storage_pending() && !self.state.storage_locked;
        (self.state.storage_fetched && held && self.state.storage_saved_at > 0).then_some(self.state.storage_saved_at)
    }
    pub fn set_app_icon(&mut self, icon: Option<String>) -> Result<()> {
        if self.state.storage.icon.value != icon {
            self.state.storage.icon.set(icon, crate::wall_ms());
            return self.storage_changed();
        }
        Ok(())
    }

    /// Left-handed mode as kept in the storage: none until chosen.
    pub fn left_handed(&self) -> Option<bool> {
        self.state.storage.left_handed.value
    }

    pub fn set_left_handed(&mut self, left_handed: bool) -> Result<()> {
        if self.state.storage.left_handed.value != Some(left_handed) {
            self.state.storage.left_handed.set(Some(left_handed), crate::wall_ms());
            return self.storage_changed();
        }
        Ok(())
    }

    /// "Requests from Strangers", kept in the storage too (`set_requests_open`): one choice for the account.
    pub(crate) fn storage_requests_open(&mut self, open: bool) {
        if self.state.storage.requests_open.value != Some(open) {
            self.state.storage.requests_open.set(Some(open), crate::wall_ms());
            self.state.storage_dirty = true;
            self.storage_cache.let_in |= open;
        }
    }

    /// Whether `user` wrote it, at `sent_at` by their clock, while blocked, the block taken back since: it is dropped as
    /// it would have been then (spec 3.3). Only where the time is clearly in it.
    pub(crate) fn wrote_while_blocked(&mut self, user: &str, sent_at: u64) -> bool {
        if !self.state.blocks_noted.contains(user) || !self.open_page_of(user) {
            return false;
        }
        // One left open was taken back by a build of before: when, nobody noted. An end to come was noted by a wrong clock
        // (`forget_blocks` puts it right).
        let latest = self.wall().saturating_add(CLOCKS_MS);
        self.state.lists.friend(user).is_some_and(|friend| {
            let within = |from: u64, to: u64| sent_at >= from && sent_at.saturating_add(CLOCKS_MS) <= to;
            friend.blocks.value.iter().any(|(from, to)| *to <= latest && within(*from, *to))
        })
    }

    /// What waits to be handed out of what they wrote then.
    fn drop_events_while_blocked(&mut self, user: &str) {
        let at = |e: &crate::Event<C>| match e {
            crate::Event::Message { user: from, sent_at_ms, .. }
            | crate::Event::GroupMessage { user: from, sent_at_ms, .. }
                if from == user =>
            {
                Some(*sent_at_ms)
            }
            _ => None,
        };
        let times: BTreeSet<u64> = self.state.events.iter().chain(&self.state.handed).filter_map(at).collect();
        let out: BTreeSet<u64> = times.into_iter().filter(|at| self.wrote_while_blocked(user, *at)).collect();
        if !out.is_empty() {
            self.state.events.retain(|e| at(e).is_none_or(|at| !out.contains(&at)));
            self.state.handed.retain(|e| at(e).is_none_or(|at| !out.contains(&at)));
        }
    }

    /// The times of blocks nothing can come from any more are forgotten. An end to come, noted by a wrong clock, is now.
    pub(crate) fn forget_blocks(&mut self) {
        let (now, wall) = ((self.clock)(), self.wall());
        for user in self.state.blocks_noted.clone() {
            if !self.open_page_of(&user) {
                continue;
            }
            let Some(friend) = self.state.lists.friend(&user) else {
                self.state.blocks_noted.remove(&user);
                continue;
            };
            let (mut left, blocked) = (friend.blocks.value.clone(), friend.blocked.value);
            left.retain(|(_, to)| if *to == 0 { blocked } else { now < to.saturating_add(BLOCKS_KEPT_MS) });
            if left.is_empty() {
                self.state.blocks_noted.remove(&user);
            }
            for (_, to) in left.iter_mut().filter(|(_, to)| *to > wall.saturating_add(CLOCKS_MS)) {
                *to = wall;
            }
            if left != friend.blocks.value {
                let at = crate::wall_ms().max(friend.blocks.at + 1);
                if let Some(friend) = self.state.lists.existing_friend_mut(&user) {
                    friend.blocks.set(left, at);
                }
                self.storage_touch(&user);
            }
        }
    }

    /// A block or unblock, kept in the storage too (`set_blocked`).
    pub(crate) fn storage_block(&mut self, user: &str, blocked: bool) {
        self.open_page_of(user);
        // By this phone's clock and by what the hub told of it, which can be old: only what is in the block by both.
        let clocks = (self.wall(), self.device_wall());
        let (begins, ends) = (clocks.0.max(clocks.1), clocks.0.min(clocks.1));
        // Blocking someone never on the list (a stranger's request) keeps only the block: the entry is marked
        // removed, so no device takes them for a friend, now or after the unblock (spec 3.3, 4.3).
        // Stateless, everyone it answered is accepted and none on the list: each a stranger here, blocked or unblocked.
        let stranger = !self.state.lists.has_friend(user)
            && (self.state.stateless || blocked && self.state.contacts.get(user).is_none_or(|c| !c.accepted));
        let page = self.page_of(user);
        let friend = self.state.lists.friend_mut(user, page);
        let mut touched = false;
        if stranger && (self.state.stateless || friend.removed.unset()) {
            // The earliest there is: a yes of another device, which this one has not heard of, stays.
            friend.removed.set(true, if self.state.stateless { crate::wall_ms() } else { 1 });
            touched = true;
        }
        if friend.blocked.value != blocked || friend.blocked.at == 0 {
            let mut blocks = friend.blocks.value.clone();
            let before = friend.blocked.at;
            // One left open was taken back meanwhile by a build of before, which notes no times: forgotten.
            let open = blocks.iter().position(|(_, to)| *to == 0).map(|i| blocks.remove(i).0);
            if blocked {
                blocks.push((begins, 0));
            } else if let Some(from) = open.or((before > 0).then_some(before)) {
                blocks.push((from, ends));
            }
            let more = blocks.len().saturating_sub(BLOCKS_KEPT);
            blocks.drain(..more);
            if blocks != friend.blocks.value {
                friend.blocks.set(blocks, crate::wall_ms().max(friend.blocks.at + 1));
                self.state.blocks_noted.insert(user.to_owned());
            }
            friend.blocked.set(blocked, crate::wall_ms());
            touched = true;
        }
        if touched {
            self.storage_touch(user);
            self.storage_cache.let_in |= !blocked;
        }
    }

    /// How a contact's account key was checked here (spec 2.3), kept in the storage too: the key itself, so another
    /// device holds the hub to it. One never checked leaves nothing there.
    pub(crate) fn store_binding(&mut self, user: &str) {
        self.store_binding_at(user, crate::wall_ms());
    }

    fn store_binding_at(&mut self, user: &str, at: u64) {
        let Some(contact) = self.state.contacts.get(user) else { return };
        let (key, verified, code) = (contact.account_key, contact.verified, contact.code);
        if self.state.stateless || key == [0; 32] || !self.open_page_of(user) {
            return;
        }
        let how = match (verified, code) {
            (true, _) => storage::BOUND_PERSON,
            (false, true) => storage::BOUND_CODE,
            _ => storage::BOUND_NOT,
        };
        let binding = Some(Binding { how, key: oyip::b64(&key) });
        let held = self.state.lists.friend(user).unwrap_or_default().binding;
        if held.value == binding || held.unset() && how == storage::BOUND_NOT {
            return;
        }
        let stranger = !self.state.lists.has_friend(user);
        let page = self.page_of(user);
        let friend = self.state.lists.friend_mut(user, page);
        if stranger {
            // No friend: the entry is marked removed, the earliest there is, as a stranger's block (`storage_block`).
            friend.removed.set(true, 1);
        }
        friend.binding.set(binding, at.max(held.at + 1));
        self.storage_touch(user);
    }

    /// The account key checked for a user, as the storage has it, and how.
    fn binding_of(&self, user: &str) -> Option<([u8; 32], u8)> {
        let binding = self.state.lists.friend(user)?.binding.value.clone()?;
        Some((decode_key(&binding.key)?, binding.how))
    }

    /// A user pinned here for the first time: to the key checked on another device, so another one the hub names is
    /// a change (`pin`).
    pub(crate) fn first_binding(&mut self, user: &str) {
        self.open_page_of(user);
        let Some((key, how)) = self.binding_of(user) else { return };
        if self.state.stateless || how == storage::BOUND_NOT {
            return;
        }
        let contact = self.state.contacts.entry(user.to_owned()).or_default();
        contact.account_key = key;
        (contact.verified, contact.code) = (how == storage::BOUND_PERSON, how == storage::BOUND_CODE);
    }

    /// A binding another device stored, applied to the contact here. The same key: checked as it says there, and a
    /// hold on that very key is over, the person settled it there. Another key checked there than the one pinned
    /// here: the hub named two, so it is held here until confirmed.
    fn apply_binding(&mut self, user: &str) {
        let Some((key, how)) = self.binding_of(user) else { return };
        let Some(contact) = self.state.contacts.get(user) else { return };
        if self.state.stateless {
            return;
        }
        let (verified, code) = (how == storage::BOUND_PERSON, how == storage::BOUND_CODE);
        if contact.account_key == [0; 32] {
            self.first_binding(user);
        } else if contact.account_key == key {
            // Looked at first: one that stays as it is is not noted changed.
            if (contact.verified, contact.code, contact.unconfirmed) != (verified, code, false) {
                let Some(contact) = self.state.contacts.get_mut(user) else { return };
                (contact.verified, contact.code, contact.unconfirmed) = (verified, code, false);
            }
        } else if how != storage::BOUND_NOT && !contact.unconfirmed {
            let Some(contact) = self.state.contacts.get_mut(user) else { return };
            (contact.verified, contact.code, contact.unconfirmed) = (false, false, true);
            self.push_event(crate::Event::IdentityChanged { user: user.to_owned() });
        }
    }

    /// The contacts verified before the storage kept bindings go into it, once: as said at the earliest there is, for when
    /// it was is not known. What a device says since then stands, also where its page is read only later.
    fn store_bindings(&mut self) {
        if self.state.bindings_stored || self.state.storage_locked {
            return;
        }
        let mut verified = Vec::new();
        self.state.contacts.each(|user, contact| {
            if contact.verified {
                verified.push(user.to_owned());
            }
            true
        });
        for user in verified {
            self.open_page_of(&user);
            // One the storage has a say of is applied already (`apply_binding`).
            if self.binding_of(&user).is_none() {
                self.store_binding_at(&user, 1);
            }
        }
        self.state.bindings_stored = true;
    }

    /// The person made a group here or said yes to one, kept in the storage too.
    pub(crate) fn storage_joined(&mut self, id: &str) {
        // The person's word is later than a leave of another device, and waits for nothing: what waits is the hub's word
        // alone (`leave_stands`). Out of the group after all, the hub says so as the own key goes in (`key_groups`).
        let said = self.state.groups.get(id).is_some_and(|g| g.revision > 0 && g.accepted && !g.left);
        if let Some(entry) = self.state.storage.groups.get_mut(id).filter(|g| said && g.removed.value) {
            entry.removed.set(false, crate::wall_ms().max(entry.removed.at + 1));
            (self.state.storage_dirty, self.storage_cache.let_in) = (true, true);
            self.learned_leave(id, false);
        }
        self.storage_cache.let_in |= self.store_group(id, None);
    }

    /// The profile key into the storage, timed after the one there whatever the clock says, so a later key wins.
    pub(crate) fn store_own_key(&mut self) {
        // The vault keeps the profile key too (spec 2.6): written with the next vault step.
        self.state.vault_profile_due = self.state.vault.is_some();
        let value = self.state.profile_key.map(|key| oyip::b64(&key));
        let generation = self.state.profile_key_gen;
        let storage = &mut self.state.storage;
        if storage.profile_key.value != value
            || storage.profile_key.unset()
            || storage.profile_key_gen.value != generation
        {
            let at = crate::wall_ms().max(storage.profile_key.at + 1).max(storage.profile_key_gen.at + 1);
            storage.profile_key.set(value, at);
            storage.profile_key_gen.set(generation, at);
            self.state.storage_dirty = true;
        }
    }

    /// A stateless account's storage holds no friend and no contact's profile key (spec 4.3): at each `set_stateless`
    /// (a service's every start), those of before the flag, or brought back by a device of the account not stateless,
    /// go: from this device's storage now, and from the hub's version it takes in next (`stateless_purge_due`). A block
    /// or an unblock stays with its time, as a stranger's (removed, never a friend). Nothing to drop, nothing written.
    /// Not at every merge: a sibling not stateless would put them back each time, and each write here would answer it.
    pub(crate) fn purge_stateless(&mut self) {
        if !self.state.stateless {
            return;
        }
        self.open_all_pages();
        let now = crate::wall_ms();
        // Each user (read on demand: a page at a time): a block or unblock stays, removed; the rest goes. Each one
        // dropped or changed goes up without it (its page, the record).
        let mut changed: Vec<(String, Option<crate::lists::Entry>)> = Vec::new();
        let key = storage::page_key(&self.state.account_secret);
        self.state.lists.each(&|user| storage::page_of(&key, user), |user, entry| {
            let kept = entry.friend.clone().filter(|f| f.blocked.at > 0).map(|mut friend| {
                if !friend.removed.value {
                    friend.removed.set(true, now.max(friend.removed.at + 1));
                }
                crate::lists::Entry { friend: Some(friend), key: None }
            });
            if kept.as_ref() != Some(entry) {
                changed.push((user.to_owned(), kept));
            }
            true
        });
        if changed.iter().any(|(_, kept)| kept.is_none()) {
            self.state.storage_dirty = true;
        }
        for (user, kept) in changed {
            let page = self.page_of(&user);
            self.state.lists.set(&user, page, kept);
            self.storage_touch(&user);
        }
    }

    /// A contact's profile key as this device has it now (none: forgotten), into the storage.
    pub(crate) fn store_key(&mut self, user: &str, key: Option<[u8; 32]>) {
        // Stateless: the key stays with the contact here, none goes into the storage (one from before the flag may
        // still be forgotten there).
        if self.probe_service(user) || (self.state.stateless && key.is_some()) {
            return;
        }
        let value = key.map(|key| oyip::b64(&key));
        // A key as this device has it already (also from the record, its page unopened): nothing to open or write. A
        // forget always opens the page: a key there may be later than what this device has.
        if value.is_some() && self.state.lists.key(user).is_some_and(|field| field.value == value && !field.unset()) {
            return;
        }
        self.open_page_of(user);
        let field = self.state.lists.key(user).unwrap_or_default();
        if field.value != value || field.unset() {
            let at = crate::wall_ms().max(field.at + 1);
            let page = self.page_of(user);
            self.state.lists.key_mut(user, page).set(value, at);
            self.storage_touch(user);
        }
    }

    /// The hub's record merged with this device's, which goes by time; of two keys of this account the later generation
    /// is taken. One of the same or an earlier generation written there since this device's: two devices each made a key,
    /// or one put back that of before (from the vault), not knowing of the other's block. So neither will do: a new one,
    /// given out once the storage is read to its end, whoever is blocked there left out.
    fn record_met(&mut self, theirs: &Storage) {
        let mine = &self.state.storage;
        let later = theirs.profile_key.at >= mine.profile_key.at;
        let key = theirs.profile_key.value.as_deref().and_then(decode_key);
        let generation = theirs.profile_key_gen.value;
        self.state.storage.merge(theirs);
        if key.is_none() || self.state.profile_key.is_none() || key == self.state.profile_key {
            return;
        }
        // Two first keys, each made not knowing of the other's: no block is behind either. The one the contacts have
        // stays (the storage says which), else the storage's; who had the other gets it.
        let first = generation == 1 && self.state.profile_key_gen == 1 && !self.state.block_access_due;
        if first && self.state.contacts.indexed(&crate::state::Ix::Blocked).is_empty() {
            let mine = self.state.profile_key.map(|key| (1, storage::key_tag(&key)));
            if Some(&self.state.storage.profile_key_delivered.value) == mine.as_ref() {
                self.store_own_key();
                self.state.storage_dirty = true;
                self.key_told_anew();
                self.key_due_to_all();
            } else {
                self.state.storage.profile_key = theirs.profile_key.clone();
            }
        } else if generation > self.state.profile_key_gen {
            self.state.storage.profile_key = theirs.profile_key.clone();
            self.state.storage.profile_key_gen = theirs.profile_key_gen.clone();
        } else if generation == self.state.profile_key_gen || later {
            self.state.block_access_due = true;
            self.key_untold(key);
            self.rotate_profile_key();
            self.state.storage_fetched = false;
        }
    }

    /// Applies the profile keys the storage holds: this account's, and those of the contacts among `users` it has later
    /// ones of than this device (a new phone, or a sibling was told first).
    fn apply_keys(&mut self, users: &BTreeSet<String>) {
        let friends: Vec<String> = users
            .iter()
            .filter(|user| self.state.lists.friend(user).is_some_and(|f| !f.removed.value))
            .cloned()
            .collect();
        for user in friends {
            self.promote_contact(&user);
        }

        let own = self.state.storage.profile_key.value.as_deref().and_then(decode_key);
        match own {
            Some(key) if self.state.profile_key != Some(key) => {
                self.own_key_taken(key, self.state.storage.profile_key_gen.value);
            }
            Some(_) => {}
            None if self.state.profile_key.is_some() => self.store_own_key(),
            None => {}
        }
        let keys: Vec<(String, [u8; 32])> = users
            .iter()
            .filter_map(|user| {
                let field = self.state.lists.key(user)?;
                Some((user.clone(), field.value.as_deref().and_then(decode_key)?))
            })
            .collect();
        for (user, key) in keys {
            if user == self.state.user_id {
                continue;
            }
            // Stateless: a key in the storage (a sibling not stateless wrote it) makes no contact here.
            if self.state.stateless && !self.state.contacts.contains_key(&user) {
                continue;
            }
            // Looked at first: one that has the key is not noted changed.
            let news =
                |c: &crate::state::Contact| c.profile_key != Some(key) && !c.keys_aside.iter().any(|k| k.key == key);
            if self.state.contacts.get(&user).is_none_or(|c| news(&c))
                && self.state.contacts.entry(user.clone()).or_default().key_stored(key)
            {
                self.key_used(&user, key);
            }
        }
    }
    /// A fetched group into the storage: its key while in it, and when it left. A group never kept and left stays out
    /// (a stranger's made-up key never goes up).
    /// `asked`: when the hub was asked for what is stored now; none if it is not the hub's word. Whether it changed
    /// anything there.
    pub(crate) fn store_group(&mut self, id: &str, asked: Option<u64>) -> bool {
        let Some(group) = self.state.groups.get(id).filter(|g| g.revision > 0 && (g.accepted || g.left)) else {
            return false;
        };
        let Some(key) = crate::state::unhex(&group.key) else { return false };
        let (left, accepted) = (group.left, group.accepted);
        if !left && self.leave_stands(id, asked) {
            return false;
        }
        let storage = &mut self.state.storage;
        if left && storage.groups.get(id).is_none_or(|g| g.removed.value) {
            return false;
        }
        let entry = storage.groups.entry(id.to_owned()).or_default();
        let mut changed = false;
        if entry.key.is_empty() {
            entry.key = oyip::b64(&key);
            changed = true;
        }
        if entry.removed.value != left {
            entry.removed.set(left, crate::wall_ms().max(entry.removed.at + 1));
            changed = true;
            self.learned_leave(id, left);
        }
        let entry = self.state.storage.groups.entry(id.to_owned()).or_default();
        if !left && entry.accepted.value != accepted {
            entry.accepted.set(accepted, crate::wall_ms().max(entry.accepted.at + 1));
            changed = true;
        }
        self.state.storage_dirty |= changed;
        changed
    }

    /// The hub says this account is in the group no more: so in the storage too, if it is there.
    pub(crate) fn unstore_group(&mut self, id: &str) {
        if let Some(entry) = self.state.storage.groups.get_mut(id).filter(|g| !g.removed.value) {
            entry.removed.set(true, crate::wall_ms().max(entry.removed.at + 1));
            self.state.storage_dirty = true;
            self.learned_leave(id, true);
        }
    }

    /// Whether the leave the storage has of a group stays, against the hub's word that this account is in it: unless
    /// the hub was asked `LEAVE_SETTLED_MS` after this device learned of the leave, its word may be that of a node a
    /// moment behind, whichever device left and whatever it was asked for. Until then the group is due to be asked
    /// for again. By this device's clock alone; one set back, or a leave of before this was noted, starts the time.
    fn leave_stands(&mut self, id: &str, asked: Option<u64>) -> bool {
        if !self.state.storage.groups.get(id).is_some_and(|g| g.removed.value) {
            return false;
        }
        let now = (self.clock)();
        let Some(group) = self.state.groups.get_mut(id) else { return true };
        let check = &mut group.check;
        if check.left_at == 0 || check.left_at > now {
            check.left_at = now;
        }
        // Asked at a time still to come: the clock was set back since, and says nothing of what came first.
        if asked.is_some_and(|asked| asked <= now && asked >= check.left_at.saturating_add(LEAVE_SETTLED_MS)) {
            return false;
        }
        check.due = true;
        check.asked_at = asked.unwrap_or(check.asked_at).min(now);
        true
    }

    /// The storage has a leave of the group from now on (`left`), or none any more.
    fn learned_leave(&mut self, id: &str, left: bool) {
        let now = (self.clock)();
        if let Some(group) = self.state.groups.get_mut(id) {
            group.check.left_at = if left { now } else { 0 };
        }
    }

    /// The master key (hex) of a group the storage holds as joined (spec 4.3). Such a group is fetched when used
    /// (`want_group`, `group_named`), never all of them after a link.
    pub(crate) fn stored_group_key(&self, id: &str) -> Option<String> {
        let g = self.state.storage.groups.get(id).filter(|g| g.accepted.value && !g.removed.value)?;
        let key: oyip::seal::control::GroupKey = oyip::unb64(&g.key).ok()?.try_into().ok()?;
        // Its id is the key's: a damaged entry is passed over.
        (crate::groups::group_id_of(&key) == id).then(|| crate::state::hex(&key))
    }

    /// The groups the storage holds as joined that this device has not fetched (a new or restored device): each is
    /// fetched when a message names it, a Yo goes to it, or the app asks for it (`fetch_stored_group`).
    pub fn stored_groups(&self) -> Vec<String> {
        let fetched = |id: &String| self.state.groups.get(id).is_some_and(|g| g.revision > 0);
        let ids = self.state.storage.groups.keys().filter(|id| !fetched(id));
        ids.filter(|id| self.stored_group_key(id).is_some()).cloned().collect()
    }

    /// The groups another device says otherwise of than this one (`GroupCheck`), to be asked of the hub now
    /// (`recheck_groups`), so it decides, the same for every device. A leave just made on another device at once, else
    /// each at most once a minute, whatever comes of it and however short a process lives: noted before the hub is
    /// asked, and due until it answered. Not in the pause after a refusal (`refresh_groups`), an hour at most: a leave
    /// waits that long to be settled, and stands.
    pub(crate) fn groups_to_check(&mut self) -> Result<Vec<String>> {
        let now = (self.clock)();
        let mut ask = Vec::new();
        for (id, group) in self.state.groups.iter_mut().filter(|(_, g)| g.check.due) {
            let check = &mut group.check;
            if crate::passed(now, check.asked_at, 60_000) && crate::passed(now, check.refused_at, check.pause) {
                check.asked_at = now;
                ask.push(id.clone());
            }
        }
        if !ask.is_empty() {
            self.persist()?;
        }
        Ok(ask)
    }

    fn storage_changed(&mut self) -> Result<()> {
        self.state.storage_dirty = true;
        self.persist()
    }

    /// The storage applied to the contacts, all its users (tests).
    #[cfg(test)]
    fn apply_storage(&mut self) {
        let users = self.list_users().into_iter().collect();
        self.apply_storage_to(&users);
    }

    /// The storage applied to the contacts among `users` (those a version taken in changed): its blocks hold, and
    /// friends this device does not know (a restored phone) become accepted contacts, owed the profile key only if
    /// this device made its own (3.3); a known one keeps its own say. Nothing per user not among them.
    fn apply_storage_to(&mut self, users: &BTreeSet<String>) {
        let me = self.state.user_id.clone();
        // This device has no key yet and is about to take the storage's (`apply_keys` below): the friends have it. A
        // key it holds is the storage's too once it wrote it there (`store_own_key`), so equal says nothing of where
        // it came from: `profile_key_taken` does.
        let stored = self.state.storage.profile_key.value.as_deref().and_then(decode_key);
        let shared = stored.is_some() && self.state.profile_key.is_none();
        let owed = !(self.state.profile_key_taken || shared);
        // Each friend: its block, whether it is removed, and whether a device said yes to it (`keep_friend`).
        let friends: Vec<(String, Field<bool>, bool, bool)> = users
            .iter()
            .filter(|user| **user != me)
            .filter_map(|user| {
                let f = self.state.lists.friend(user)?;
                Some((user.clone(), f.blocked.clone(), f.removed.value, !f.removed.unset()))
            })
            .collect();
        // Blocked on another device, not known here when this account's key went to them from here: not that one any more.
        let (own, generation) = (self.state.profile_key, self.state.profile_key_gen);
        let mut out = false;
        for (user, blocked, removed, said_yes) in friends {
            if blocked.at > 0 {
                let has = |c: &crate::state::Contact| !c.blocked && c.key_given && c.key_given_gen == generation;
                out |= blocked.value && self.state.contacts.get(&user).is_some_and(|c| has(&c));
                self.apply_block(&user, blocked.value);
            }
            // Blocked and unblocked elsewhere while this device did not hear of it: nor is what came meanwhile shown.
            if self.state.lists.friend(&user).is_some_and(|f| !f.blocks.value.is_empty()) {
                self.state.blocks_noted.insert(user.clone());
                self.drop_events_while_blocked(&user);
            }
            // Taken off the list on another device: whoever is written to from here is on it (`keep_friend`).
            if removed && !self.state.stateless {
                self.drop_waiting(&user);
            }
            // Stateless: a friend another device keeps is no contact here (spec 4.3); its block above holds.
            if !removed && !blocked.value && !self.state.stateless {
                // A friend another device made has the account's profile key from that device, when this device took
                // its key from there too (`profile_key_taken`): nothing goes to it now. A key made here goes.
                // Looked at first: a contact that stays as it is is not noted changed (each noted is written again).
                let known = self.state.contacts.get(&user);
                if known.as_ref().is_some_and(|c| c.accepted || c.probe_service || !said_yes) {
                    self.named_from_sibling(&user);
                    continue;
                }
                let new = crate::state::Contact { accepted: true, key_due: owed, ..Default::default() };
                let contact = self.state.contacts.entry(user.clone()).or_insert(new);
                // Another device of the account said yes to one this device has as a request (its first message
                // came before the storage): a friend here too, as there (a service connected there, say). That
                // device sent the key; this one owes the receipt of what it showed.
                if said_yes && !contact.accepted && !contact.probe_service {
                    contact.accepted = true;
                    contact.key_due |= owed;
                    contact.receipt_due = contact.chat;
                }
                self.named_from_sibling(&user);
            }
        }
        for user in users.iter().filter(|user| **user != me) {
            self.apply_binding(user);
        }
        self.apply_keys(users);
        if out && self.state.profile_key == own {
            self.state.block_access_due = true;
            self.rotate_profile_key();
        }
        // "Requests from Strangers" as another device of this account set it: the hub is told again (3.3).
        if let Some(open) = self.state.storage.requests_open.value {
            if open != self.state.requests_open {
                self.state.requests_open = open;
                self.key_told_anew();
            }
        }
    }

    /// Opens a version of the storage (the record, or a page: `open` under a key) with the keys this device has, as
    /// spec 2.6 says which: the vault's (a sibling's newer one after `vault_sync`) and those of before it, else the
    /// account key's. Also whether it goes up again sealed under the current key.
    /// The account key's until the record (`storage_vault_only`) or every page (`storage_moved`) was seen under the
    /// vault's: then one under it is the hub's or a removed device's.
    fn open_storage(&mut self, record: bool, open: &dyn Fn(&[u8; 32]) -> Option<Storage>) -> Result<(Storage, bool)> {
        let by_vault = |c: &Self| {
            let now = c.vault_storage_key().and_then(|key| open(&key)).map(|theirs| (theirs, false));
            let before = || c.state.storage_key_before.iter().chain(&c.state.storage_keys_before).find_map(open);
            now.or_else(|| before().map(|theirs| (theirs, true)))
        };
        let mut opened = by_vault(self);
        // Once per read: a page each would ask the hub for the vault as often.
        if opened.is_none()
            && self.state.vault.is_some()
            && !std::mem::replace(&mut self.storage_cache.vault_synced, true)
        {
            self.vault_sync_quietly();
            opened = by_vault(self);
        }
        if let Some(opened) = opened {
            // Under a key of the vault: a device with the old path off wrote it (none does in the dry run), so it is
            // off here too, and this device never writes any of it under the account key again.
            self.enforce_vault();
            self.state.storage_vault_only |= record;
            return Ok(opened);
        }
        let moved = if record { self.state.storage_vault_only } else { self.state.storage_moved };
        if self.state.vault.is_some() && moved {
            return Err(Error::Protocol("storage not under the vault's key"));
        }
        if let Some(theirs) = open(&storage::key(&self.state.account_secret)) {
            return Ok((theirs, self.sealing_storage_key().is_some()));
        }
        // Sealed under the migrated Ed25519 seed's key: taken in, and written under the current one next time.
        let theirs = self.state.legacy_storage_key.as_ref().and_then(open).ok_or(Error::Protocol("storage"))?;
        Ok((theirs, true))
    }

    /// Takes in a version of the record from the hub: merged with this device's (applied by the caller).
    fn take_storage(&mut self, version: u64, sealed: &[u8], changed: &mut BTreeSet<String>) -> Result<()> {
        let user = self.user_id_bytes();
        let (theirs, again) = self.open_storage(true, &|key| open_under(key, &user, sealed).ok())?;
        if again {
            self.state.storage_dirty = true;
        }
        self.take_opened(version, theirs, changed)?;
        if again {
            self.storage_cache.held = None;
        }
        Ok(())
    }

    /// What a record just merged says of the groups this device has: one joined that it has as left, or the other way
    /// round, is asked of the hub, also where this device's own word is the later one and stays (it may be the one that
    /// is wrong). Never for a request (spec 3.4): the storage has none, only an older leave perhaps. One said yes to
    /// on another device is joined here too. `leaves`: the storage's before.
    fn take_groups(&mut self, theirs: &BTreeMap<String, GroupEntry>, leaves: &BTreeMap<String, u64>) {
        for (id, theirs) in theirs {
            let Some(entry) = self.state.storage.groups.get(id) else { continue };
            let newer_leave = entry.removed.value && leaves.get(id) != Some(&entry.removed.at);
            let joined = self.stored_group_key(id).is_some();
            let Some(group) = self.state.groups.get_mut(id).filter(|g| g.revision > 0) else { continue };
            group.check.due |= if group.left { !theirs.removed.value } else { group.accepted && theirs.removed.value };
            if joined && !group.left && !group.accepted {
                // Its entry at the hub has the key by now, or this device puts it in (`key_groups`).
                (group.accepted, group.check.due) = (true, true);
                self.push_event(crate::Event::GroupChanged { group: id.clone() });
            }
            if newer_leave {
                self.learned_leave(id, true);
                // News: asked of the hub at once, whatever it was asked for before. Only again is once a minute.
                if let Some(group) = self.state.groups.get_mut(id) {
                    group.check.asked_at = 0;
                }
            }
        }
    }

    /// `take_storage` once opened.
    fn take_opened(&mut self, version: u64, mut theirs: Storage, changed: &mut BTreeSet<String>) -> Result<()> {
        // Sealed with the version it was written as: an older blob under a newer number is a hub replaying it.
        if theirs.version != version {
            return Err(Error::Protocol("storage version"));
        }
        self.storage_cache.held = Some((record_digest(&theirs), self.sealing_storage_key()));
        let leaves: BTreeMap<String, u64> = (self.state.storage.groups.iter())
            .filter(|(_, g)| g.removed.value)
            .map(|(id, g)| (id.clone(), g.removed.at))
            .collect();
        let before = self.state.storage.extra.clone();
        // The lists entry by entry (only theirs are looked at), the rest as `Storage::merge` does.
        let (friends, keys) = (std::mem::take(&mut theirs.friends), std::mem::take(&mut theirs.keys));
        self.record_met(&theirs);
        self.take_groups(&theirs.groups, &leaves);
        if self.merge_lists(&friends, &keys, From::Record, changed) {
            self.state.storage_dirty = true;
        }
        self.storage_cache.record = Some((friends.into_keys().collect(), keys.into_keys().collect()));
        // The app's fields another device changed: for the app to read again, an object's by its changed keys.
        // What a field holds, without its time: a later time alone changes nothing the app shows.
        fn held(value: &serde_json::Value) -> &serde_json::Value {
            match value {
                serde_json::Value::Array(pair) if pair.len() == 2 && pair[1].is_u64() => &pair[0],
                other => other,
            }
        }
        let mut app_changed = Vec::new();
        for (key, value) in &self.state.storage.extra {
            let old = before.get(key);
            match (old, value) {
                // An object (by user, say): the keys whose value changed, also all of one there first now.
                (None | Some(serde_json::Value::Object(_)), serde_json::Value::Object(new)) => {
                    let old = old.and_then(serde_json::Value::as_object);
                    let differs = |k: &String, v| old.and_then(|o| o.get(k)).map(held) != Some(held(v));
                    app_changed
                        .extend(new.iter().filter(|(k, v)| differs(k, v)).map(|(k, _)| (key.clone(), k.clone())));
                }
                (Some(old), new) if held(old) == held(new) => {}
                _ => app_changed.push((key.clone(), String::new())),
            }
        }
        for (key, user) in app_changed {
            self.push_event(crate::Event::AppChanged { key, user });
        }
        // The hub's version is the one to write over, also an older one (its database restored from a backup).
        self.state.storage_version = version;
        // What this device had and the hub's did not (or had older) goes back up.
        if !same_besides_lists(&self.state.storage, &theirs) {
            self.state.storage_dirty = true;
        }
        Ok(())
    }

    /// The hub's record taken in. Replayed (an older one): written over. Not openable here (sealed under a key not
    /// carried over): left standing, never written over by this device.
    fn take_stored(&mut self, stored: api::Storage, changed: &mut BTreeSet<String>) {
        // None at the hub (version 0, no data: its database restored to before this account's first write): all of
        // this device's goes up, the pages too.
        if stored.version == 0 && stored.data.as_slice().is_empty() {
            self.state.storage_version = 0;
            self.state.storage_dirty = true;
            self.storage_cache.record = Some(Default::default());
            self.storage_cache.held = None;
            self.storage_touch_all();
            return;
        }
        // The version taken in already (an hourly read with nothing new): nothing to merge or apply. Not after a start:
        // the record's users are not known then (`storage_cache.record`), and `write_record` reads to learn them.
        if self.state.storage_fetched
            && !self.state.storage_locked
            && stored.version == self.state.storage_version
            && self.storage_cache.record.is_some()
        {
            return;
        }
        self.storage_cache.held = None;
        self.storage_cache.theirs_since |= stored.version != self.state.storage_version;
        match self.take_storage(stored.version, stored.data.as_slice(), changed) {
            // Read: a record this device could not open before (sealed under a vault key it holds now) no longer
            // holds its writes back.
            Ok(()) => (self.state.storage_locked, self.state.storage_locked_at) = (false, 0),
            Err(error) => {
                self.drop_one(format!("storage: {error}"));
                let same = self.state.storage_locked && self.state.storage_version == stored.version;
                self.state.storage_version = stored.version;
                match error {
                    Error::Protocol("storage version") => self.state.storage_dirty = true,
                    _ => {
                        self.state.storage_locked = true;
                        if !same || self.state.storage_locked_at == 0 {
                            self.state.storage_locked_at = (self.clock)();
                        }
                    }
                }
            }
        }
    }

    /// Every user this device has, onto its page and (if the record has room) into the record: once, after the hub
    /// lost the storage, or for a state of before the pages.
    fn storage_touch_all(&mut self) {
        self.open_all_pages();
        for user in self.list_users() {
            self.storage_touch(&user);
        }
    }

    /// The pages written since the last read, merged in. None at a hub of before the pages (a rolling update).
    fn read_pages(&mut self, changed: &mut BTreeSet<String>) -> Result<()> {
        // Under a vault's key now, and not every page looked at since: all of them, once.
        let sealing = self.sealing_storage_key().is_some();
        if sealing && !self.state.storage_scanned {
            self.state.storage_change = 0;
        }
        let (whole, epoch) = (sealing && self.state.storage_change == 0, self.storage_cache.epoch);
        loop {
            let response = self.signed("GET", &api::storage_pages_path(self.state.storage_change), &[])?;
            match response.status {
                status::OK => self.storage_cache.no_pages = false,
                // A hub of before the pages (a rolling update): the record alone, the pages wait.
                status::NOT_FOUND | 405 => {
                    self.storage_cache.no_pages = true;
                    self.done_in_step(NO_PAGES);
                    return Ok(());
                }
                status::GONE => return Err(Error::Replaced),
                _ => return Err(crate::refused(&response)),
            }
            // Its pages taken one at a time, never all of them decoded at once beside the answer.
            let (mut count, mut last) = (0, self.state.storage_change);
            let more = api::StoragePages::each(&response.body, |page| {
                count += 1;
                last = last.max(page.change);
                self.take_page(&page, changed);
            })
            .map_err(|_| Error::Protocol("storage pages"))?;
            drop(response);
            self.state.storage_change = last;
            // Read on demand: what this answer kept goes to the database now, not held until the last one; what it
            // changed applied first, so a restart after the save misses none of it (the cursor is past it then).
            if self.state.lists.sourced() {
                self.apply_storage_to(changed);
                changed.clear();
                self.persist()?;
            }
            if !more || count == 0 {
                // The key another one since the first of them: read again (`storage_rekeyed`).
                self.state.storage_scanned |= whole && epoch == self.storage_cache.epoch;
                return Ok(());
            }
        }
    }

    /// A page from the hub: its version noted (the next write replaces it), its users merged in. Replayed (an older
    /// one under a newer number) or not under the key of now: written anew. Not openable here: noted, and left as it is
    /// (`storage_unread`).
    fn take_page(&mut self, page: &api::StoragePage, changed: &mut BTreeSet<String>) {
        if page.page >= oyip::net::limits::STORAGE_PAGES {
            return;
        }
        if page.data.as_slice().is_empty() {
            // None at the hub: written with the next write as a first one.
            self.state.storage_pages.remove(&page.page);
            self.state.storage_unread.remove(&page.page);
            self.state.storage_pages_due.insert(page.page);
            return;
        }
        // Older than this device saw it (the hub's database restored): what it lacks goes up again.
        if self.state.storage_pages.get(&page.page).is_some_and(|known| *known > page.version) {
            self.state.storage_pages_due.insert(page.page);
        }
        self.state.storage_pages.insert(page.page, page.version);
        // Read on demand (the CLI's, the bots'): a page with none of its users here yet (a link) is kept as it came,
        // opened when one of them is used (`open_page`); a link opens none of them, unless the storage goes under a
        // vault's key: then each is looked at, for the key it is under.
        let sourced = self.state.lists.sourced();
        let kept = sourced && self.state.storage_unopened.contains(&page.page);
        let lazy = kept || (sourced && self.page_users(page.page).is_empty());
        // One kept before that opened with no key is looked at too: kept again, it would hold up what its users send
        // at every sync.
        let unread = self.state.storage_unread.get(&page.page).is_some_and(|(version, _)| *version == page.version);
        if lazy && !kept && !unread && self.sealing_storage_key().is_none() {
            self.keep_unopened(page);
            return;
        }
        let user = self.user_id_bytes();
        let sealed = page.data.as_slice();
        let opened = self.open_storage(false, &|key| storage::open_page_under(key, &user, page.page, sealed).ok());
        let (theirs, again) = match opened {
            Ok(opened) => opened,
            Err(error) => {
                self.page_unread(page.page, page.version, &error);
                return;
            }
        };
        if theirs.version != page.version {
            self.drop_one("storage page version".into());
            self.state.storage_unread.remove(&page.page);
            self.state.storage_pages_due.insert(page.page);
            return;
        }
        // One kept is replaced by one that has all of it (it may have been written anew by a device with less). One kept
        // that is not there any more, or not readable, is replaced by this one.
        if lazy && !again && self.open_kept(page.page).is_none_or(|(kept, _)| holds_all(&theirs, &kept)) {
            self.state.storage_pages_due.remove(&page.page);
            self.keep_unopened(page);
            return;
        }
        if kept {
            self.open_page(page.page);
        }
        self.merge_page(page.page, &theirs, again, changed);
    }

    /// A page kept as it came, to be opened when one of its users is used.
    fn keep_unopened(&mut self, page: &api::StoragePage) {
        self.state.storage_unread.remove(&page.page);
        self.state.lists.put_unopened(page.page, Some(encode(page)));
        self.state.storage_unopened.insert(page.page);
    }

    /// A page that does not open here, at this version: since now, or as noted before.
    fn page_unread(&mut self, page: u16, version: u64, error: &Error) {
        if self.state.storage_unread.get(&page).is_none_or(|(before, _)| *before != version) {
            self.drop_one(format!("storage page: {error}"));
            self.state.storage_unread.insert(page, (version, (self.clock)()));
        }
    }

    /// The hub's page of now, opened, merged in. It goes up again if it is under a key of before (`again`) or lacks
    /// something this device has of its users, also one it does not name at all (written anew by a device with less);
    /// else it needs no write, whatever was due (another device was first).
    fn merge_page(&mut self, page: u16, theirs: &Storage, again: bool, changed: &mut BTreeSet<String>) {
        self.state.storage_unread.remove(&page);
        self.merge_lists(&theirs.friends, &theirs.keys, From::Page(page), changed);
        if again || self.page_behind(page, theirs) {
            self.state.storage_pages_due.insert(page);
        } else {
            self.state.storage_pages_due.remove(&page);
        }
    }

    /// Whether this device, a version of the page merged in, has something of its users that version lacks.
    fn page_behind(&self, page: u16, theirs: &Storage) -> bool {
        self.page_users(page).iter().filter_map(|user| Some((user, self.state.lists.get(user)?))).any(|(user, mine)| {
            (mine.friend.is_some() && mine.friend.as_ref() != theirs.friends.get(user))
                || (mine.key.is_some() && mine.key.as_ref() != theirs.keys.get(user))
        })
    }

    /// A page kept as it came (`take_page`) opened now and merged in, what it changed applied: before one of its users
    /// is used or it is written. Whether it is open now: one that could not be (not there any more: a build that writes
    /// the state whole drops it; not readable; under a key not here) is read again, and not written over before.
    pub(crate) fn open_page(&mut self, page: u16) -> bool {
        if !self.state.storage_unopened.contains(&page) {
            return true;
        }
        let mut opened = self.open_kept(page);
        if opened.is_none() && self.state.vault.is_some() {
            self.vault_sync_quietly();
            opened = self.open_kept(page);
        }
        self.state.storage_unopened.remove(&page);
        self.state.lists.put_unopened(page, None);
        let version = self.state.storage_pages.get(&page).copied().unwrap_or(0);
        let Some((theirs, key)) = opened else {
            self.page_unread(page, version, &Error::Protocol("storage page kept"));
            self.state.storage_change = 0;
            self.state.storage_fetched = false;
            return false;
        };
        // Under a key of the vault's: as `open_storage` has it.
        let account = storage::key(&self.state.account_secret);
        if self.state.vault.is_some() && key != account && self.state.legacy_storage_key != Some(key) {
            self.enforce_vault();
        }
        let mut changed = BTreeSet::new();
        if theirs.version == version && !self.state.storage_unread.contains_key(&page) {
            let again = key != self.sealing_storage_key().unwrap_or(account);
            self.merge_page(page, &theirs, again, &mut changed);
        } else {
            // One of before what the hub has now: what it brings goes up with that.
            self.merge_lists(&theirs.friends, &theirs.keys, From::Page(page), &mut changed);
        }
        self.apply_storage_to(&changed);
        true
    }

    /// `open_page` for a user's page: whether it is open (false: what it holds of them is not known here now).
    pub(crate) fn open_page_of(&mut self, user: &str) -> bool {
        if self.state.storage_unopened.is_empty() {
            return true;
        }
        let page = self.page_of(user);
        self.open_page(page)
    }

    /// `open_page_of` where what the page holds must hold first (a message from them, a send to them): not open,
    /// "not now", so the step waits (a message parked) instead of going without their block.
    pub(crate) fn page_of_opened(&mut self, user: &str) -> Result<()> {
        match self.open_page_of(user) {
            true => Ok(()),
            false => Err(Error::Network("storage page not open yet".into())),
        }
    }

    /// Every page kept as it came opened (a stateless drop, the hub's storage lost), saved every few pages so that a
    /// state read on demand lets go of what it read.
    fn open_all_pages(&mut self) {
        let pages: Vec<u16> = self.state.storage_unopened.iter().copied().collect();
        for (n, page) in pages.into_iter().enumerate() {
            self.open_page(page);
            if n % 16 == 15 {
                let _ = self.persist();
            }
        }
    }

    /// The hub's record read and taken in.
    fn read_record(&mut self, changed: &mut BTreeSet<String>) -> Result<()> {
        let response = self.signed("GET", api::STORAGE, &[])?;
        self.beside.storage_read = false;
        match response.status {
            status::OK => {
                self.take_stored(decode(&response.body)?, changed);
                self.beside.storage_read = !self.state.storage_locked;
            }
            status::NOT_FOUND => {
                self.beside.storage_read = true;
                self.storage_cache.record = Some(Default::default());
                self.storage_cache.held = None;
            }
            status::GONE => return Err(Error::Replaced),
            _ => {
                let error = crate::refused(&response);
                if crate::retryable(&error) {
                    return Err(error);
                }
            }
        }
        Ok(())
    }

    /// What a version taken in brought, applied: a stateless account's lists dropped first if due (spec 4.3), then
    /// the users it changed applied to the contacts.
    fn storage_taken(&mut self, changed: &BTreeSet<String>) {
        if self.state.stateless_purge_due {
            self.purge_stateless();
            self.state.stateless_purge_due = false;
        }
        self.apply_storage_to(changed);
    }

    /// A first read or a sibling's StorageChanged hint: the pages written since the last read, then the record.
    /// The caller saves the merged state.
    pub(super) fn read_storage(&mut self) -> Result<()> {
        self.storage_cache.vault_synced = false;
        let epoch = self.storage_cache.epoch;
        let mut changed = BTreeSet::new();
        // The pages first: what the record brings that they lack (a device of before wrote it) is all that goes onto
        // them again.
        let pages = self.read_pages(&mut changed);
        let record = pages.and_then(|()| self.read_record(&mut changed));
        self.storage_taken(&changed);
        record?;
        // Blocks this device had and the storage has not go up with the first write.
        let blocked = self.state.contacts.indexed(&crate::state::Ix::Blocked);
        for user in blocked {
            // Its block in the storage here already (the record brought it): nothing to open.
            if self.state.lists.friend(&user).is_some_and(|f| f.blocked.at > 0) {
                continue;
            }
            self.open_page_of(&user);
            if self.state.lists.friend(&user).is_none_or(|f| f.blocked.at == 0) {
                self.storage_block(&user, true);
            }
        }
        self.store_bindings();
        // Under another key since it began: what came first was looked at with the one before.
        self.state.storage_fetched = epoch == self.storage_cache.epoch;
        self.state.storage_read_at = (self.clock)();
        self.storage_cache.proof_at = Some(self.state.storage_read_at);
        Ok(())
    }

    /// The account's other devices are told the storage changed: queued in the very save that has the write as done. Told
    /// after all of it, an app closed in between never said so, and they read it an hour later. Once for all writes until
    /// it leaves; one that left while more was written (without the lock) may have been read before that: another.
    fn storage_told(&mut self) -> Result<()> {
        let waits = self.storage_cache.told.is_some_and(|seq| self.state.outbox.iter().any(|item| item.seq == seq));
        if !waits && self.queue_sync(oyip::seal::control::SyncMessage::StorageChanged)? {
            self.storage_cache.told = self.state.outbox.back().map(|item| item.seq);
        }
        Ok(())
    }

    /// `read_storage`, again if the key the storage goes under changed in it, and saved.
    pub(crate) fn read_storage_whole(&mut self) -> Result<()> {
        for _ in 0..3 {
            self.read_storage()?;
            if self.state.storage_fetched {
                break;
            }
        }
        self.persist()
    }

    /// Brings the storage in line with the hub's: fetched once before anything is received, then written on change,
    /// the pages that changed first, then the record (spec 4.3).
    pub(crate) fn sync_storage(&mut self) -> Result<()> {
        self.storage_cache.vault_synced = false;
        // A hub without pages may have them now (a rolling update done): tried again with each sync.
        self.storage_cache.no_pages = self.did_in_step(NO_PAGES);
        let now = (self.clock)();
        let stale = crate::passed(now, self.state.storage_read_at, REREAD_MS);
        let unproven =
            self.storage_unproven() && self.storage_cache.proof_at.is_none_or(|at| crate::passed(now, at, PROOF_MS));
        let mut read = !self.state.storage_fetched || stale || unproven;
        if read {
            self.read_storage_whole()?;
        }
        // The groups this device knows and the storage has nothing of. One it has is left as it is: that this device
        // sees it otherwise may only be old here, and two devices that each set their own view at every sync never
        // stop. What the hub says of a group is stored as it says it (`take_answer`, `unstore_group`).
        let groups: Vec<String> =
            self.state.groups.keys().filter(|id| !self.state.storage.groups.contains_key(*id)).cloned().collect();
        for id in groups {
            self.store_group(&id, None);
        }
        self.heal_storage()?;
        if !self.state.storage_fetched {
            self.read_storage_whole()?;
            read = true;
        }
        // The record not open, or pages not and no vault here yet to open them with (the storage is under its key).
        let waiting =
            |c: &Self| c.state.storage_locked || (c.state.vault.is_none() && !c.state.storage_unread.is_empty());
        if waiting(self) {
            return Ok(());
        }
        // A state of before the pages: the pages there are read, then every user this device has goes onto its own
        // (friends past what the record held never reached the hub before).
        if !self.state.storage_paged {
            let mut changed = BTreeSet::new();
            self.read_pages(&mut changed)?;
            self.storage_taken(&changed);
            if waiting(self) {
                return Ok(());
            }
            self.storage_touch_all();
            self.state.storage_paged = true;
            self.persist()?;
        }
        // Whether this sync had anything to write (pages, the record): only then is the state saved again below. A
        // sync with nothing to write saves nothing, as before the pages (every sync of an app, a bot's every poll).
        let (mut wrote, mut tried, mut later) = (false, false, false);
        for round in 0..WRITE_TRIES + 2 {
            // The key another one meanwhile (a page or the record under it): all of it looked at again first.
            if !self.state.storage_fetched {
                self.read_storage_whole()?;
                read = true;
            }
            if waiting(self) {
                break;
            }
            // Pages a hub of before them does not take (a rolling update) wait for a later sync.
            let pages_left = |c: &Self| !c.storage_cache.no_pages && !c.pages_to_write().is_empty();
            if pages_left(self) {
                tried = true;
                // Changed again by others while this step asked on: each time anew it would not end while they do.
                if self.did_in_step(&self.pages_written()) && self.leaves_the_rest() {
                    later = true;
                    break;
                }
                if self.write_pages()? {
                    (wrote, read) = (true, false);
                }
                if !pages_left(self) {
                    self.done_in_step(&self.pages_written());
                }
                // The record last, so that who reads it finds the pages under its key: unless they do not go.
                if round + 1 < WRITE_TRIES && (pages_left(self) || !self.state.storage_fetched) {
                    continue;
                }
            }
            if self.state.storage_dirty || !self.state.storage_touched.is_empty() {
                tried = true;
                match self.write_record()? {
                    Record::Written => wrote = true,
                    Record::Unchanged | Record::Again => {}
                    Record::Later => {
                        later = true;
                        break;
                    }
                    Record::Locked => break,
                }
                continue;
            }
            if pages_left(self) {
                continue;
            }
            // Nothing left to write. Moved to another key, what another device wrote meanwhile is looked at too.
            if read || !wrote || !self.storage_unproven() {
                break;
            }
            let mut changed = BTreeSet::new();
            let looked = self.read_pages(&mut changed);
            self.storage_taken(&changed);
            if looked.is_err() {
                break;
            }
            read = true;
        }
        let settled = read && self.storage_settled();
        // Nothing (more) to write: the hub holds it all (a new account's empty storage too).
        let first = self.state.storage_saved_at == 0;
        if !self.storage_pending() && !self.state.storage_locked && (wrote || first) {
            self.state.storage_saved_at = crate::wall_ms();
        }
        if wrote || (tried && !later) || first || settled {
            self.persist()?;
        }
        Ok(())
    }

    /// Noted for the step (`Client::done_in_step`): every page that was due is written, under the key of now.
    fn pages_written(&self) -> Vec<u8> {
        [&b"pages written"[..], &self.sealing_storage_key().unwrap_or_default()].concat()
    }

    /// A page as it goes up: its users' friend entries and profile keys, under the key the storage is sealed under.
    fn seal_page(&mut self, page: u16) -> Result<api::StoragePage> {
        // Never written over unread: kept as it came, it is opened first; one that does not open is not written, nor
        // one whose users could not all be read.
        if !self.open_page(page) || self.state.storage_locked {
            return Err(Error::Protocol("storage page not open"));
        }
        let replaces = self.state.storage_pages.get(&page).copied().unwrap_or(0);
        let mut content = Storage { version: replaces + 1, ..Storage::default() };
        for user in self.page_users(page) {
            let Some(entry) = self.state.lists.get(&user) else { continue };
            if let Some(friend) = &entry.friend {
                content.friends.insert(user.clone(), friend.clone());
            }
            if let Some(key) = &entry.key {
                content.keys.insert(user, key.clone());
            }
        }
        if self.state.lists.unreadable() {
            return Err(Error::Protocol("storage page not read"));
        }
        // Over one that does not open here never nothing: whoever has what was on it writes it.
        if content.friends.is_empty() && content.keys.is_empty() && self.state.storage_unread.contains_key(&page) {
            self.storage_cache.heal.remove(&page);
            return Err(Error::Protocol("storage page not open"));
        }
        let key = self.sealing_storage_key().unwrap_or_else(|| storage::key(&self.state.account_secret));
        let data = storage::seal_page_under(&key, &self.user_id_bytes(), page, &content, crate::identity::random)
            .map_err(|_| Error::Protocol("storage page full"))?;
        Ok(api::StoragePage { page, version: replaces, change: 0, data: data.into() })
    }

    /// Writes the pages due, as many to a request as fit. Those another device wrote meanwhile are merged and stay
    /// due. Whether one went up.
    fn write_pages(&mut self) -> Result<bool> {
        let due = self.pages_to_write();
        let (mut batch, mut bytes, mut wrote) = (Vec::new(), 0, false);
        let mut changed = BTreeSet::new();
        for page in due {
            let sealed = match self.seal_page(page) {
                Ok(sealed) => sealed,
                Err(error) => {
                    self.note(format!("storage: {error}"));
                    continue;
                }
            };
            if !batch.is_empty() && bytes + sealed.data.as_slice().len() + 32 > PAGES_BODY {
                let going = self.put_pages(std::mem::take(&mut batch), &mut changed, &mut wrote);
                bytes = 0;
                if !going? {
                    break;
                }
            }
            bytes += sealed.data.as_slice().len() + 32;
            batch.push(sealed);
        }
        if !batch.is_empty() {
            self.put_pages(batch, &mut changed, &mut wrote)?;
        }
        if !changed.is_empty() {
            self.storage_taken(&changed);
        }
        Ok(wrote)
    }

    /// One write of pages. False: no more now (a hub of before the pages, or the account's pages full).
    fn put_pages(
        &mut self,
        batch: Vec<api::StoragePage>,
        changed: &mut BTreeSet<String>,
        wrote: &mut bool,
    ) -> Result<bool> {
        if self.storage_cache.no_pages {
            return Ok(false);
        }
        let sent: Vec<(u16, u64)> = batch.iter().map(|page| (page.page, page.version)).collect();
        let body = encode(&api::StoragePages { pages: batch, more: 0 });
        let response = self.signed("PUT", api::STORAGE_PAGES, &body)?;
        match response.status {
            status::OK => {}
            // A hub of before the pages (a rolling update): they wait.
            status::NOT_FOUND | 405 => {
                self.storage_cache.no_pages = true;
                self.done_in_step(NO_PAGES);
                return Ok(false);
            }
            // Full: some may be written (their next write is refused with them as they are, and merged).
            status::INSUFFICIENT_STORAGE => {
                self.drop_one("storage: pages full".into());
                self.storage_cache.no_pages = true;
                self.done_in_step(NO_PAGES);
                return Ok(false);
            }
            status::GONE => return Err(Error::Replaced),
            _ => return Err(crate::refused(&response)),
        }
        let refused: api::StoragePages = decode(&response.body)?;
        for (page, replaced) in sent {
            if !refused.pages.iter().any(|p| p.page == page) {
                self.state.storage_pages.insert(page, replaced + 1);
                self.state.storage_pages_due.remove(&page);
                self.state.storage_unread.remove(&page);
                self.storage_cache.heal.remove(&page);
                *wrote = true;
            }
        }
        if *wrote {
            self.storage_told()?;
        }
        // Those another device wrote first are named, not sent: read (as many to an answer as fit), merged, written
        // again with the next round.
        for page in &refused.pages {
            // The hub went back (its database restored): every page is read again.
            if page.version < self.state.storage_pages.get(&page.page).copied().unwrap_or(0) {
                self.state.storage_change = 0;
            }
            // None there any more: the next write is a first one.
            if page.version == 0 {
                self.state.storage_pages.remove(&page.page);
            }
        }
        let epoch = self.storage_cache.epoch;
        if refused.pages.iter().any(|page| page.version > 0) {
            // The next round of this step reads them before it writes (`sync_storage`).
            if self.line.is_some() {
                self.state.storage_read_at = 0;
            }
            self.read_pages(changed)?;
        }
        self.persist()?;
        // Sealed under the key of before: no more of them.
        Ok(epoch == self.storage_cache.epoch)
    }

    /// The record as it goes up (spec 4.3): every field but the friends and profile keys, those of the users the
    /// hub's record holds, and those of users changed here while it has room (`RECORD_ROOM`). A device of before the
    /// pages reads only the record: what it held stays in it. Also whether a user was added.
    fn record_to_write(&self) -> (Storage, bool) {
        let lists = &self.state.lists;
        let (friends_in, keys_in) = self.storage_cache.record.as_ref().expect("the record's users known");
        let mut next = without_lists(&self.state.storage);
        for user in friends_in {
            if let Some(friend) = lists.friend(user) {
                next.friends.insert(user.clone(), friend);
            }
        }
        for user in keys_in {
            if let Some(key) = lists.key(user) {
                next.keys.insert(user.clone(), key);
            }
        }
        let mut size = serde_json::to_vec(&next).map_or(usize::MAX, |json| json.len());
        let mut added = false;
        // Blocks first: a device of before the pages keeps them all (spec 4.3), so they hold there too.
        let blocked = |user: &&String| lists.friend(user).is_some_and(|f| f.blocked.value);
        let touched = &self.state.storage_touched;
        for user in touched.iter().filter(blocked).chain(touched.iter().filter(|u| !blocked(u))) {
            if let Some(friend) = lists.friend(user).filter(|_| !friends_in.contains(user)) {
                let more = user.len() + 8 + serde_json::to_vec(&friend).map_or(usize::MAX, |json| json.len());
                if size.saturating_add(more) <= RECORD_ROOM {
                    next.friends.insert(user.clone(), friend);
                    size += more;
                    added = true;
                }
            }
            if let Some(key) = lists.key(user).filter(|_| !keys_in.contains(user)) {
                let more = user.len() + 8 + serde_json::to_vec(&key).map_or(usize::MAX, |json| json.len());
                if size.saturating_add(more) <= RECORD_ROOM {
                    next.keys.insert(user.clone(), key);
                    size += more;
                    added = true;
                }
            }
        }
        (next, added)
    }

    /// Writes the record if something of it changed here.
    fn write_record(&mut self) -> Result<Record> {
        // After a start this device does not know which users the hub's record holds: read first.
        if self.storage_cache.record.is_none() {
            let mut changed = BTreeSet::new();
            self.read_record(&mut changed)?;
            self.storage_taken(&changed);
            if self.state.storage_locked {
                return Ok(Record::Locked);
            }
            // Not read (refused): the next sync again.
            if self.storage_cache.record.is_none() {
                return Ok(Record::Unchanged);
            }
        }
        if self.state.lists.unreadable() {
            return Err(Error::Protocol("storage entry not read"));
        }
        let (mut next, added) = self.record_to_write();
        let (friends_in, keys_in) = self.storage_cache.record.as_ref().expect("read above");
        let holds = self.state.storage_touched.iter().any(|user| friends_in.contains(user) || keys_in.contains(user));
        if !(self.state.storage_dirty || added || holds) {
            // Each user changed here is on its page, none of them in the record.
            self.state.storage_touched.clear();
            self.storage_cache.let_in = false;
            return Ok(Record::Unchanged);
        }
        next.groups.retain(|_, group| group.accepted.value || group.removed.value);
        next.version = self.state.storage_version + 1;
        // Before anything is shed or sealed. Never held back: a record to seal under a new key (`held` not known), or
        // one a block or someone let in waits for.
        let (turns, last) = self.storage_cache.turns;
        let sealing = self.sealing_storage_key();
        let resealed = self.storage_cache.held.is_none_or(|(_, under)| under != sealing);
        let free = resealed || self.state.block_access_due || self.storage_cache.let_in;
        if !free && self.storage_cache.theirs_since && !crate::passed((self.clock)(), last, turn_wait(turns)) {
            return Ok(Record::Later);
        }
        let data = self.record_sealed(&mut next)?;
        // Under another key than the hub's (the vault's from now on): written though it says the same.
        let digest = (record_digest(&next), self.sealing_storage_key());
        let now = (self.clock)();
        if self.storage_cache.held == Some(digest) {
            // The hub holds just this.
            self.state.storage_dirty = false;
            self.state.storage_touched.clear();
            self.state.stateless_purge_due = false;
            self.storage_cache.let_in = false;
            return Ok(Record::Unchanged);
        }
        let body = encode(&api::Storage { version: self.state.storage_version, data: data.into() });
        let response = self.signed("PUT", api::STORAGE, &body)?;
        match response.status {
            status::NO_CONTENT => {
                self.state.storage_version = next.version;
                self.state.storage.version = next.version;
                self.state.storage_dirty = false;
                self.state.storage_touched.clear();
                // The drop is on the hub now: a sibling's list taken in later stays (`purge_stateless`).
                self.state.stateless_purge_due = false;
                self.storage_cache.held = Some(digest);
                self.storage_cache.let_in = false;
                if std::mem::take(&mut self.storage_cache.theirs_since) {
                    let quiet = crate::passed(now, last, TURNS_FORGOTTEN_MS);
                    self.storage_cache.turns = (if quiet { 1 } else { turns + 1 }, now);
                }
                self.storage_cache.record = Some((next.friends.into_keys().collect(), next.keys.into_keys().collect()));
                match self.sealing_storage_key() {
                    // Written under the vault's key with the old path off: from now on only that key opens the record.
                    // The pages' keys of before stay until each page is seen under this one (`storage_settled`).
                    Some(_) => self.state.storage_vault_only = true,
                    // Under the account key: the ones of before open nothing more, once the pages are under it too.
                    None if self.state.storage_pages_due.is_empty() && self.state.storage_unread.is_empty() => {
                        self.forget_storage_keys();
                    }
                    None => {}
                }
                self.storage_told()?;
                self.persist()?;
                Ok(Record::Written)
            }
            // Another writer was first: its version, merged, goes up again.
            status::CONFLICT => {
                let mut changed = BTreeSet::new();
                // Not to be opened without asking for the vault: the next round of this step reads it before it writes.
                let read_at = self.state.storage_read_at;
                if self.line.is_some() {
                    self.state.storage_read_at = 0;
                }
                self.take_stored(decode(&response.body)?, &mut changed);
                self.state.storage_read_at = read_at;
                self.storage_taken(&changed);
                // Left unsaved when locked: never shown as held by the hub.
                self.state.storage_dirty = true;
                self.persist()?;
                Ok(if self.state.storage_locked { Record::Locked } else { Record::Again })
            }
            status::GONE => Err(Error::Replaced),
            _ => Err(crate::refused(&response)),
        }
    }

    /// The record sealed within the hub's limit (`within_limit`): what it sheds stays on the pages. Groups left that
    /// it sheds go here too.
    fn record_sealed(&mut self, next: &mut Storage) -> Result<Vec<u8>> {
        let (key, user) = (self.sealing_storage_key(), self.user_id_bytes());
        let secret = self.state.account_secret;
        let data = within_limit(next, |storage| match &key {
            Some(key) => storage::seal_under(key, &user, storage, crate::identity::random)
                .map_err(|_| Error::Protocol("too large")),
            None => seal(&secret, &user, storage),
        })?;
        self.state.storage.groups.clone_from(&next.groups);
        Ok(data)
    }
}

/// Whether `new` has all of what `old` has of friends and profile keys, or later.
fn holds_all(new: &Storage, old: &Storage) -> bool {
    let friend = |(user, old): (&String, &Friend)| {
        new.friends.get(user).is_some_and(|new| {
            let mut merged = new.clone();
            merged.merge(old);
            merged == *new
        })
    };
    let key = |(user, old): (&String, &Field<Option<String>>)| {
        new.keys.get(user).is_some_and(|new| {
            let mut merged = new.clone();
            merged.merge(old);
            merged == *new
        })
    };
    old.friends.iter().all(friend) && old.keys.iter().all(key)
}

/// What became of a write of the record.
enum Record {
    Written,
    /// Nothing of it changed here.
    Unchanged,
    /// Another writer was first: merged, to be written again.
    Again,
    /// Not now: this device and another keep writing over each other (`turn_wait`).
    Later,
    Locked,
}

/// `next` sealed by `seal` (an error: too large), with what may go dropped until it fits: the contacts' profile keys
/// first (oldest first; they come again), then groups left, then removed friends (longest gone first), then other
/// friends, the blocked last. What leaves the record stays on the pages (spec 4.3). Each step drops a quarter, so a
/// record far too large takes some dozen seals, not one per entry.
fn within_limit(next: &mut Storage, mut seal: impl FnMut(&Storage) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    fn drop_some<V>(map: &mut BTreeMap<String, V>, order: impl Fn(&V) -> Option<u64>) -> bool {
        let mut candidates: Vec<(u64, String)> =
            map.iter().filter_map(|(user, v)| Some((order(v)?, user.clone()))).collect();
        if candidates.is_empty() {
            return false;
        }
        candidates.sort_unstable();
        // A quarter at a time, the last few at once.
        let drop = if candidates.len() <= 16 { candidates.len() } else { candidates.len() / 4 };
        for (_, user) in candidates.into_iter().take(drop) {
            map.remove(&user);
        }
        true
    }
    loop {
        if let Ok(data) = seal(next) {
            return Ok(data);
        }
        if drop_some(&mut next.keys, |f| Some(f.at)) {
            continue;
        }
        let left = next.groups.iter().filter(|(_, g)| g.removed.value).min_by_key(|(_, g)| g.removed.at);
        if let Some(id) = left.map(|(id, _)| id.clone()) {
            next.groups.remove(&id);
            continue;
        }
        if drop_some(&mut next.friends, |f| (f.removed.value && !f.blocked.value).then_some(f.removed.at)) {
            continue;
        }
        if drop_some(&mut next.friends, |f| (!f.blocked.value).then_some(0)) {
            continue;
        }
        if drop_some(&mut next.friends, |_| Some(0)) {
            continue;
        }
        return Err(Error::Protocol("storage full"));
    }
}
impl<C: AppContent> Client<C> {
    /// `sync_storage` where it is a side matter: "not now" waits for the next call, a refusal is noted. A group the
    /// storage says otherwise of than this device is asked of the hub at once, and its answer goes up with it.
    pub(crate) fn sync_storage_quietly(&mut self) -> Result<()> {
        self.sync_storage_once()?;
        let dirty = self.state.storage_dirty;
        match self.recheck_groups() {
            Err(Error::Replaced) => return Err(Error::Replaced),
            Err(error) => self.note(format!("groups later: {error}")),
            Ok(()) => {}
        }
        match self.state.storage_dirty && !dirty {
            true => self.sync_storage_once(),
            false => Ok(()),
        }
    }

    fn sync_storage_once(&mut self) -> Result<()> {
        match self.sync_storage() {
            Err(Error::Replaced) => Err(Error::Replaced),
            Err(error) if crate::retryable(&error) => Ok(()),
            Err(error) => {
                self.drop_one(format!("storage: {error}"));
                Ok(())
            }
            Ok(()) => Ok(()),
        }
    }
}

#[cfg(test)]
mod turns {
    #[test]
    fn the_first_turns_go_at_once_the_wait_is_bounded() {
        assert_eq!((super::turn_wait(0), super::turn_wait(4), super::turn_wait(5)), (0, 0, 1000));
        assert_eq!((super::turn_wait(8), super::turn_wait(u32::MAX)), (8000, 300_000));
    }
}

#[cfg(test)]
mod owed {
    use super::*;
    use crate::demo::Demo;

    struct Offline;
    impl crate::Transport for Offline {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<crate::Response, String> {
            Err("offline".into())
        }
    }

    /// Two devices rotate at once, each to generation 2: the storage keeps B's key (set later) and A's "delivered"
    /// (written later, after A gave its own key to everyone). A delivered key that is not the kept one hides nothing:
    /// an hour on, a device holding the kept key delivers it (B may be gone). Bound to the generation alone, A's
    /// "delivered 2" stood for B's key too, and no device ever sent it.
    #[test]
    fn a_rotation_delivered_with_another_key_of_its_generation_is_taken_over() {
        use oyip::seal::storage::key_tag;
        let (a_key, b_key) = ([1u8; 32], [2u8; 32]);
        let side = |key: &[u8; 32], at: u64, delivered: (u32, String), delivered_at: u64| {
            let mut storage = Storage::default();
            storage.profile_key.set(Some(oyip::b64(key)), at);
            storage.profile_key_gen.set(2, at);
            storage.profile_key_delivered.set(delivered, delivered_at);
            storage
        };
        // A: its key at 100, delivered at 105. B: its key at 102, begun (1) at 102.
        let mut kept = side(&a_key, 100, (2, key_tag(&a_key)), 105);
        kept.merge(&side(&b_key, 102, (1, String::new()), 102));
        assert_eq!(kept.profile_key.value, Some(oyip::b64(&b_key)), "B's key is kept");
        assert_eq!(kept.profile_key_delivered.value, (2, key_tag(&a_key)), "A's delivered is kept");
        for (delivered, taken_over) in [(kept.profile_key_delivered.value.clone(), true), ((2, key_tag(&b_key)), false)]
        {
            let mut c = Client::<Demo>::registering(
                std::sync::Arc::new(Offline),
                "RACE",
                None,
                None,
                None,
                crate::Push::none(),
                None,
            )
            .unwrap();
            c.state.storage = kept.clone().into();
            c.state.storage.profile_key_delivered.value = delivered;
            (c.state.profile_key, c.state.profile_key_gen) = (Some(b_key), 2);
            c.set_clock(std::sync::Arc::new(|| 102 + 2 * 3600 * 1000));
            c.take_over_rotation();
            assert_eq!(c.state.key_walk.is_some(), taken_over, "delivered {:?}", c.state.storage.profile_key_delivered);
        }
    }

    /// What another device began: the account's only device finishes it at once. With one more there, or not knowing yet
    /// who is, after a while: the storage does not say who began it, and that one may be at it.
    #[test]
    fn what_another_device_began_waits_only_while_one_may_be_at_it() {
        for (known, others, late, due) in [
            (true, 0, false, true),
            (true, 1, false, false),
            (false, 0, false, false),
            (true, 1, true, true),
            (false, 0, true, true),
        ] {
            let line = std::sync::Arc::new(Offline);
            let mut c =
                Client::<Demo>::registering(line, "BEGUN", None, None, None, crate::Push::none(), None).unwrap();
            (c.state.profile_key, c.state.profile_key_gen, c.state.profile_key_taken) = (Some([2; 32]), 2, true);
            c.state.storage.profile_key.set(Some(oyip::b64(&[2u8; 32])), 100);
            c.state.storage.profile_key_gen.set(2, 100);
            c.state.storage.profile_key_delivered.set((1, String::new()), 100);
            c.state.own_roster_known = known;
            c.state.siblings = (0..others).map(|i| crate::state::Slot { key: [7 + i; 32], slot: 2 + i }).collect();
            let now = if late { 100 + 3600 * 1000 } else { 101 };
            c.set_clock(std::sync::Arc::new(move || now));
            c.take_over_rotation();
            assert_eq!(c.state.key_walk.is_some(), due, "known {known}, others {others}, late {late}");
        }
    }

    /// A device that does not know a friend yet (just linked, or the storage read before) blocks them: a stranger there,
    /// yet still the account's friend, and what waits for them on another device is not dropped.
    #[test]
    fn a_block_by_a_device_that_does_not_know_the_friend_leaves_them_one() {
        let own = |name: &str| {
            let line = std::sync::Arc::new(Offline);
            Client::<Demo>::registering(line, name, None, None, None, crate::Push::none(), None).unwrap()
        };
        let user = "a5".repeat(16);
        let (mut first, mut second) = (own("FIRST"), own("SECOND"));
        first.state.contacts.insert(user.clone(), crate::state::Contact { accepted: true, ..Default::default() });
        first.keep_friend(&user);
        for blocked in [true, false] {
            second.apply_block(&user, blocked);
            second.storage_block(&user, blocked);
        }
        let page = first.page_of(&user);
        let theirs = second.state.lists.friend(&user).unwrap().clone();
        assert!(theirs.removed.value, "to that device a stranger");
        first.state.lists.friend_mut(&user, page).merge(&theirs);
        assert!(!first.state.lists.friend(&user).unwrap().removed.value);
    }

    /// Another device's block of someone who has this device's key, given not knowing of it: a new one, whichever of the
    /// two is the later. Not where they had an earlier key, or the block came with a new one.
    #[test]
    fn a_block_from_the_storage_of_who_has_the_key_makes_a_new_one() {
        for (given, came_with, new) in [(3, None, true), (2, None, false), (3, Some(4), false)] {
            let line = std::sync::Arc::new(Offline);
            let mut c =
                Client::<Demo>::registering(line, "ALICE", None, None, None, crate::Push::none(), None).unwrap();
            (c.state.profile_key, c.state.profile_key_gen) = (Some([3; 32]), 3);
            c.store_own_key();
            let user = "a5".repeat(16);
            let contact = crate::state::Contact { accepted: true, ..Default::default() };
            c.state.contacts.insert(user.clone(), contact);
            {
                let contact = c.state.contacts.get_mut(&user).unwrap();
                (contact.key_given, contact.key_given_gen) = (true, given);
            }
            c.storage_block(&user, true);
            if let Some(generation) = came_with {
                let at = c.state.storage.profile_key.at + 1;
                c.state.storage.profile_key.set(Some(oyip::b64(&[4; 32])), at);
                c.state.storage.profile_key_gen.set(generation, at);
            }
            c.apply_storage();
            assert!(c.blocked(&user));
            let expected = if came_with.is_some() { [4; 32] } else { [3; 32] };
            assert_eq!(c.state.profile_key != Some(expected), new, "{given} {came_with:?}");
            assert_eq!(c.state.block_access_due, new, "the hub is told");
        }
    }

    /// A device just linked has the key of before a block from the vault, not up to date yet: the storage's newer one
    /// wins there. Where another device's key stands in the storage, made not knowing of this one's, a new one is made.
    #[test]
    fn a_key_of_before_a_block_never_comes_back_into_the_storage() {
        let own = |name: &str| {
            let line = std::sync::Arc::new(Offline);
            Client::<Demo>::registering(line, name, None, None, None, crate::Push::none(), None).unwrap()
        };
        let mut first = own("FIRST");
        (first.state.profile_key, first.state.profile_key_gen) = (Some([1; 32]), 1);
        first.rotate_profile_key();
        let new = first.state.profile_key;

        let mut linked = own("LINKED");
        let mut contents = oyip::seal::vault::Contents::default();
        (contents.profile_key, contents.profile_key_gen) = (Some([1; 32].to_vec()), 1);
        linked.state.storage_fetched = true;
        linked.take_vault_profile_key(&contents);
        assert_eq!(linked.state.profile_key, Some([1; 32]));
        assert!(!linked.state.storage_fetched, "whom it was made for is read first");
        linked.record_met(&first.state.storage);
        linked.apply_storage();
        assert_eq!(linked.state.profile_key, new, "the storage's, whenever each was written");

        // The hub's record as another device wrote it: with which key, of which generation, how long after this one's.
        for (key, generation, after, stays) in [
            ([1; 32], 1, -1000, true),  // the one before this device's: no other device's doing
            ([1; 32], 1, 1000, false),  // put back
            ([8; 32], 2, -1000, false), // made by another one at the same time
            ([8; 32], 2, 1000, false),
        ] {
            first.state.profile_key = new;
            first.state.profile_key_gen = 2;
            first.store_own_key();
            (first.state.block_access_due, first.state.storage_fetched) = (false, true);
            let mut theirs = first.state.storage.clone();
            let at = theirs.profile_key.at.saturating_add_signed(after);
            theirs.profile_key = Field { value: Some(oyip::b64(&key)), at };
            theirs.profile_key_gen = Field { value: generation, at };
            first.record_met(&theirs);
            first.apply_storage();
            let own = first.state.profile_key;
            assert_eq!(first.stored_own_key(), own);
            assert!(own != Some(key) && (own == new) == stays, "{generation} {after}");
            assert_eq!((first.state.block_access_due, first.state.storage_fetched), (!stays, stays));
        }
        // Another one's later key, by a clock behind this one's: taken.
        let mut theirs = first.state.storage.clone();
        let (at, generation) = (theirs.profile_key.at - 1000, first.state.profile_key_gen + 1);
        theirs.profile_key = Field { value: Some(oyip::b64(&[9; 32])), at };
        theirs.profile_key_gen = Field { value: generation, at };
        first.state.block_access_due = false;
        first.record_met(&theirs);
        first.apply_storage();
        assert_eq!((first.state.profile_key, first.state.profile_key_gen), (Some([9; 32]), generation));
    }

    /// Two devices each made the account's first key: the one the contacts were given stays on both, else the storage's,
    /// and who had the other gets it. With someone blocked here neither will do.
    #[test]
    fn of_two_first_keys_the_one_the_contacts_have_stays() {
        for (given, blocked, after) in
            [(true, false, 1000), (true, false, -1000), (false, false, -1000), (true, true, 1000)]
        {
            let line = std::sync::Arc::new(Offline);
            let mut c =
                Client::<Demo>::registering(line, "ALICE", None, None, None, crate::Push::none(), None).unwrap();
            (c.state.profile_key, c.state.profile_key_gen) = (Some([1; 32]), 1);
            c.store_own_key();
            (c.state.access_key_told, c.state.access_key_told_ms) = (true, 5);
            c.state.storage_dirty = false;
            if given {
                c.state.storage.profile_key_delivered.set((1, storage::key_tag(&[1; 32])), 7);
            }
            c.state.contacts.insert("a5".repeat(16), crate::state::Contact { blocked, ..Default::default() });
            let mut theirs = c.state.storage.clone();
            let at = theirs.profile_key.at.saturating_add_signed(after);
            theirs.profile_key = Field { value: Some(oyip::b64(&[8; 32])), at };
            c.record_met(&theirs);
            c.apply_storage();
            let own = c.state.profile_key.unwrap();
            assert_eq!(c.stored_own_key(), Some(own));
            assert!(c.state.key_walk.is_some() && !c.state.access_key_told, "given and told");
            match (blocked, given) {
                (true, _) => assert!(own != [1; 32] && own != [8; 32] && c.state.profile_key_gen == 2),
                (_, true) => assert!(own == [1; 32] && c.state.storage_dirty, "written there: {after}"),
                (_, false) => assert_eq!((own, c.state.profile_key_gen), ([8; 32], 1)),
            }
        }
    }

    /// A friend's key the hub refused is gone from the storage too: a phone set up since waits for the new one as this
    /// one does, it does not write to them signed. One whose key never came gets a request, as any first word.
    #[test]
    fn a_friends_refused_key_is_awaited_on_a_new_phone_too() {
        for (had_one, awaited) in [(true, true), (false, false)] {
            let mut c = Client::<Demo>::registering(
                std::sync::Arc::new(Offline),
                "AWAITED",
                None,
                None,
                None,
                crate::Push::none(),
                None,
            )
            .unwrap();
            let user = "ab".repeat(16);
            c.state.insert_friend_for_tests(&user, Friend::default());
            if had_one {
                c.store_key(&user, Some([3; 32]));
                c.store_key(&user, None);
            }
            c.apply_storage();
            assert_eq!(c.key_awaited(&user), awaited);
            c.take_key(&user, [4; 32], 0, 1);
            assert!(!c.key_awaited(&user));
        }
    }

    /// A friend from the storage is owed this account's profile key only when this device made its key itself (the
    /// storage could not be read yet, say): one taken from another device the friends have already.
    #[test]
    fn a_friend_from_the_storage_is_owed_the_key_only_when_made_here() {
        // (its own key, taken from elsewhere, the storage carrying it as written here) → owed
        for (own, taken, stored, owed) in [
            (Some([5; 32]), true, true, false),
            (Some([5; 32]), false, true, true), // made here, written into the storage by store_own_key
            (Some([5; 32]), false, false, true),
            (None, false, true, false), // none yet: about to take the storage's
        ] {
            let mut c = Client::<Demo>::registering(
                std::sync::Arc::new(Offline),
                "OWED",
                None,
                None,
                None,
                crate::Push::none(),
                None,
            )
            .unwrap();
            c.state.profile_key = own;
            c.state.profile_key_taken = taken;
            if stored {
                c.state.storage.profile_key.set(Some(oyip::b64(&[5; 32])), 1);
            }
            c.state.insert_friend_for_tests(&"ab".repeat(16), Friend::default());
            c.apply_storage();
            let due = c.state.contacts.get(&"ab".repeat(16)).is_some_and(|c| c.key_due);
            assert_eq!(due, owed, "own {own:?} taken {taken} stored {stored}");
        }
    }
}

/// A stateless device makes no contact of what a sibling not stateless keeps in the storage: its friends, their keys.
#[cfg(test)]
mod stateless {
    use super::*;
    use crate::demo::Demo;

    struct Offline;
    impl crate::Transport for Offline {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<crate::Response, String> {
            Err("offline".into())
        }
    }

    /// Someone taken off the list, here or by another device of the account: what still waits for them alone goes no
    /// more, nor its copy to the own devices. What goes to them as a group's member stays, and everyone else's.
    #[test]
    fn nothing_waits_for_someone_taken_off_the_list() {
        use crate::Message;
        use oyip::seal::control::{Control, GroupTag};
        use oyip::seal::envelope::Plain;
        let (gone, kept, me) = ("ab".repeat(16), "cd".repeat(16), "ef".repeat(16));
        for elsewhere in [false, true] {
            let mut c = Client::<Demo>::registering(
                std::sync::Arc::new(Offline),
                "LIST",
                None,
                None,
                None,
                crate::Push::none(),
                None,
            )
            .unwrap();
            c.state.user_id = me.clone();
            let plain = |to: Option<&str>, group: Option<GroupTag>, content: Demo| {
                let content = Message { sent_at_ms: 1, group, content }.encode().unwrap().into();
                oyip::encode(&Plain { to: to.map(|user| crate::user_bytes(user).unwrap()), content })
            };
            for user in [&gone, &kept] {
                c.state.insert_friend_for_tests(user, Friend::default());
                c.enqueue(user, plain(None, None, Demo::from_control(Control::ProfileKey([3; 32]))));
                c.enqueue(user, plain(None, None, Demo::Ping));
                c.enqueue(&me, plain(Some(user), None, Demo::Ping));
                c.enqueue(user, plain(None, Some(GroupTag { key: [4; 32], revision: 1 }), Demo::Ping));
            }
            if elsewhere {
                let page = c.page_of(&gone);
                c.state.lists.friend_mut(&gone, page).removed.set(true, crate::wall_ms());
                c.apply_storage();
            } else {
                c.remove_friend(&gone).unwrap();
            }
            let left: Vec<u64> = c.state.outbox.iter().map(|item| item.seq).collect();
            assert_eq!(left, [4, 5, 6, 7, 8], "elsewhere: {elsewhere}");
        }
    }

    #[test]
    fn a_stateless_device_makes_no_contact_of_the_storage() {
        for stateless in [true, false] {
            let mut c = Client::<Demo>::registering(
                std::sync::Arc::new(Offline),
                "BOT",
                None,
                None,
                None,
                crate::Push::none(),
                None,
            )
            .unwrap();
            c.state.stateless = stateless;
            let (friend, keyed) = ("ab".repeat(16), "cd".repeat(16));
            c.state.insert_friend_for_tests(&friend, Friend::default());
            c.state.insert_key_for_tests(&keyed, (Some(oyip::b64(&[7; 32])), 1).into());
            c.apply_storage();
            assert_eq!(c.state.contacts.contains_key(&friend), !stateless, "a friend, stateless {stateless}");
            assert_eq!(c.state.contacts.contains_key(&keyed), !stateless, "a key, stateless {stateless}");
        }
    }
}

/// The record carries every field that is no list, the rotation delivered (`pd`) among them: a device of before the
/// pages, and one after, reads it there (spec 4.3).
#[cfg(test)]
mod record {
    use super::*;
    use crate::demo::Demo;

    struct Offline;
    impl crate::Transport for Offline {
        fn request(
            &self,
            _: &str,
            _: &str,
            _: &[(String, String)],
            _: &[u8],
        ) -> std::result::Result<crate::Response, String> {
            Err("offline".into())
        }
    }

    #[test]
    fn the_record_carries_the_rotation_delivered() {
        let mut c = Client::<Demo>::registering(
            std::sync::Arc::new(Offline),
            "PD",
            None,
            None,
            None,
            crate::Push::none(),
            None,
        )
        .unwrap();
        c.state.storage.profile_key_delivered.set((3, "tag".into()), 7);
        c.state.insert_friend_for_tests(&"ab".repeat(16), Friend::default());
        c.storage_cache.record = Some(Default::default());
        c.state.storage_touched.insert("ab".repeat(16));
        let (record, added) = c.record_to_write();
        assert_eq!(record.profile_key_delivered.value, (3, "tag".into()));
        assert!(added && record.friends.contains_key(&"ab".repeat(16)), "a friend while there is room");
        let json = serde_json::to_value(&record).unwrap();
        assert_eq!(json["pd"], serde_json::json!([[3, "tag"], 7]), "as [[gen, tag], at]");
    }
}

#[cfg(test)]
mod limit {
    use super::*;

    /// "Too large" past `limit` bytes of JSON; counts the tries.
    fn sealer(limit: usize, tries: &std::cell::Cell<usize>) -> impl FnMut(&Storage) -> Result<Vec<u8>> + '_ {
        move |storage| {
            tries.set(tries.get() + 1);
            let json = serde_json::to_vec(storage).unwrap();
            if json.len() <= limit {
                Ok(json)
            } else {
                Err(Error::Protocol("too large"))
            }
        }
    }

    fn friends(storage: &mut Storage, from: usize, n: usize, removed: bool, blocked: bool) {
        for i in from..from + n {
            let friend = Friend {
                removed: Field { value: removed, at: i as u64 },
                blocked: Field { value: blocked, at: 1 },
                ..Friend::default()
            };
            storage.friends.insert(format!("{i:032x}"), friend);
        }
    }

    fn keys(storage: &mut Storage, n: usize) {
        for i in 0..n {
            storage.keys.insert(format!("k{i:031x}"), Field { value: Some("a".repeat(43)), at: i as u64 });
        }
    }

    /// A record far past what a seal holds (a device of before filled it, or names grew): it sheds what the pages hold
    /// anyway, the keys first and the blocked last, a quarter at a time, so it takes some dozen seals, not one per
    /// entry. Only what is no list at all can be too large.
    #[test]
    fn a_record_past_the_limit_sheds_to_the_pages_in_few_seals() {
        let mut storage = Storage::default();
        friends(&mut storage, 0, 1500, false, false);
        friends(&mut storage, 1500, 300, true, false);
        friends(&mut storage, 1800, 60, false, true);
        keys(&mut storage, 700);
        let tries = std::cell::Cell::new(0);
        within_limit(&mut storage, sealer(60 * 1024, &tries)).unwrap();
        assert!(tries.get() < 80, "{} seals", tries.get());
        assert!(storage.keys.is_empty(), "the keys went first");
        assert_eq!(storage.friends.values().filter(|f| f.blocked.value).count(), 60, "every block stays");
        assert!(storage.friends.values().all(|f| !f.removed.value || f.blocked.value), "then the removed");
        let mut huge = Storage::default();
        huge.extra.insert("app".into(), serde_json::json!("x".repeat(70 * 1024)));
        let full = within_limit(&mut huge, sealer(60 * 1024, &std::cell::Cell::new(0)));
        assert!(matches!(full, Err(Error::Protocol("storage full"))));
    }

    /// One that fits once some of what may go is gone: the oldest profile keys first, then removed friends, longest
    /// gone first; blocked and kept friends stay.
    #[test]
    fn a_storage_that_can_fit_drops_what_may_go_oldest_first() {
        let mut storage = Storage::default();
        friends(&mut storage, 0, 100, false, false);
        friends(&mut storage, 100, 50, true, false);
        friends(&mut storage, 150, 10, true, true);
        keys(&mut storage, 100);
        let all = serde_json::to_vec(&storage).unwrap().len();
        let tries = std::cell::Cell::new(0);
        let mut fitted = storage.clone();
        let sealed = within_limit(&mut fitted, sealer(all - 2000, &tries)).unwrap();
        assert!(sealed.len() <= all - 2000);
        assert!(fitted.keys.len() < storage.keys.len());
        // The keys that stayed are the newest.
        let oldest_kept = fitted.keys.values().map(|f| f.at).min().unwrap();
        assert!(storage.keys.values().filter(|f| f.at < oldest_kept).all(|f| !fitted.keys.values().any(|g| g == f)));
        let kept = |storage: &Storage, removed: bool, blocked: bool| {
            storage.friends.values().filter(|f| f.removed.value == removed && f.blocked.value == blocked).count()
        };
        assert_eq!((kept(&fitted, false, false), kept(&fitted, true, true)), (100, 10));
        // Fits as it is: one try.
        let tries = std::cell::Cell::new(0);
        within_limit(&mut storage.clone(), sealer(all, &tries)).unwrap();
        assert_eq!(tries.get(), 1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One word for all that is written until it leaves; what is written after that has another: who read the storage on
    /// the first may have been before it. One dropped from the outbox tells nobody.
    #[test]
    fn the_other_devices_are_told_of_what_was_written_after_the_word_left() {
        use crate::device_tests::{phone, rostered};
        let (mut a, b) = (phone(1, 1), phone(1, 2));
        let user = a.user_id().to_owned();
        let bundle = crate::device_tests::bundle(&mut phone(1, 2));
        a.take_devices(&user, a.my_account_key(), &[rostered(&a), rostered(&b)], None).unwrap();
        a.take_bundles(&user, a.my_account_key(), &[bundle]).unwrap();
        a.state.outbox.clear();
        for _ in 0..3 {
            a.storage_told().unwrap();
        }
        assert_eq!(a.state.outbox.len(), 1);
        let going = a.deliveries().unwrap();
        assert_eq!(going.items.len(), 1);
        a.storage_told().unwrap();
        assert_eq!(a.state.outbox.len(), 2, "written while the word was on its way");
        a.forget_deliveries(&going);
        a.storage_told().unwrap();
        assert_eq!(a.state.outbox.len(), 2);
        a.state.outbox.clear();
        a.storage_told().unwrap();
        assert_eq!(a.state.outbox.len(), 1);
    }

    /// What was verified before the storage kept it goes into it, but says nothing over what another device said since, also
    /// where that is read only later.
    #[test]
    fn what_was_verified_before_is_older_than_what_was_said_since() {
        let (mut c, user, key) = (crate::device_tests::phone(1, 1), crate::hex(&[2; 16]), [7; 32]);
        let contact = crate::Contact { accepted: true, verified: true, account_key: key, ..Default::default() };
        c.state.contacts.insert(user.clone(), contact);
        c.store_bindings();
        assert_eq!(c.binding_of(&user), Some((key, storage::BOUND_PERSON)), "it goes in");
        assert!(c.state.contacts.get(&user).unwrap().verified);
        let cleared = Binding { how: storage::BOUND_NOT, key: oyip::b64(&key) };
        let theirs = Friend { binding: Field { value: Some(cleared), at: 1_000 }, ..Default::default() };
        let page = c.page_of(&user);
        let mut changed = BTreeSet::new();
        c.merge_lists(&BTreeMap::from([(user.clone(), theirs)]), &BTreeMap::new(), From::Page(page), &mut changed);
        c.apply_storage_to(&changed);
        assert_eq!(c.binding_of(&user), Some((key, storage::BOUND_NOT)), "said later");
        assert!(!c.state.contacts.get(&user).unwrap().verified);
    }
}
