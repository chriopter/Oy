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
pub use oyip::seal::storage::{hkdf, key, open_padded, Field, Friend, GroupEntry, Storage, MAX_FRIEND_NAME};
use oyip::{decode, encode};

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

/// How often a write that lost to another writer is merged and tried again.
const WRITE_TRIES: usize = 4;

impl<C: AppContent> Client<C> {
    fn user_id_bytes(&self) -> Vec<u8> {
        crate::state::unhex(&self.state.user_id).unwrap_or_default()
    }

    /// The friends kept in the storage (not those taken off the list), by user id.
    pub fn friends(&self) -> Vec<FriendInfo> {
        self.state
            .storage
            .friends
            .iter()
            .filter(|(_, f)| !f.removed.value)
            .map(|(user, f)| FriendInfo {
                user: user.clone(),
                name: f.name.value.clone(),
                color: f.color.value,
                blocked: f.blocked.value,
            })
            .collect()
    }

    /// How many friends the account has (not removed), without listing them.
    pub fn friend_count(&self) -> usize {
        self.state.storage.friends.values().filter(|f| !f.removed.value).count()
    }

    /// Adds a friend, or changes its name or colour; written to the hub with the next `sync` or `maintenance`.
    pub fn set_friend(&mut self, user: &str, name: Option<String>, color: Option<u8>) -> Result<()> {
        crate::user_bytes(user)?;
        if name.as_ref().is_some_and(|n| n.len() > MAX_FRIEND_NAME) {
            return Err(Error::Protocol("friend's name too long"));
        }
        self.promote_contact(user);
        let now = crate::wall_ms();
        // Added (again): a contact as a yes makes one (spec 3.3), told this account's key.
        let adding = self.state.storage.friends.get(user).is_none_or(|f| f.removed.value);
        if let Some(contact) = self.state.contacts.get_mut(user).filter(|c| adding && !c.accepted && !c.probe_service) {
            contact.accepted = true;
            contact.chat = true;
            contact.key_due = !contact.blocked && !contact.gone;
        }
        let friend = self.state.storage.friends.entry(user.to_owned()).or_default();
        if friend.name.value != name {
            friend.name.set(name, now);
        }
        if friend.color.value != color {
            friend.color.set(color, now);
        }
        if friend.removed.value {
            friend.removed.set(false, now);
        }
        self.storage_changed()
    }

    /// A contact said yes to (accepted, or written to) kept as a friend, so a restored phone has it as one and not as a
    /// request (spec 3.3, 4.3): the app's own name and colour stay as they are, a removal is taken back.
    pub(crate) fn keep_friend(&mut self, user: &str) {
        // Stateless: no friend list at all (a service answers whoever writes, spec 4.3).
        if user == self.state.user_id || self.probe_service(user) || self.state.stateless {
            return;
        }
        let friend = self.state.storage.friends.entry(user.to_owned()).or_default();
        if friend.removed.value || friend.removed.unset() {
            friend.removed.set(false, crate::wall_ms().max(friend.removed.at + 1));
            self.state.storage_dirty = true;
        }
    }

    /// Takes a friend off the list (a block stays as it is). No contact from then on, as after a no and as a phone
    /// restored from the storage has it (spec 3.3, 4.3): what comes from them later is a request again, and nothing
    /// (key, name, receipt) goes back until a yes, a Yo to them or adding them again.
    pub fn remove_friend(&mut self, user: &str) -> Result<()> {
        let now = crate::wall_ms();
        if let Some(contact) = self.state.contacts.get_mut(user) {
            contact.accepted = false;
            contact.chat = false;
            contact.key_due = false;
            contact.receipt_due = false;
        }
        if let Some(friend) = self.state.storage.friends.get_mut(user) {
            friend.removed.set(true, now);
            self.state.storage_dirty = true;
        }
        self.persist()
    }

    /// The app's icon as kept in the storage: none for the default.
    pub fn app_icon(&self) -> Option<String> {
        self.state.storage.icon.value.clone()
    }

    /// When the hub last held all of the storage (wall clock, ms); none while a change waits to go up.
    pub fn storage_saved_at(&self) -> Option<u64> {
        let held = !self.state.storage_dirty && !self.state.storage_locked;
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
        }
    }

    /// A block or unblock, kept in the storage too (`set_blocked`).
    pub(crate) fn storage_block(&mut self, user: &str, blocked: bool) {
        // Blocking someone never on the list (a stranger's request) keeps only the block: the entry is marked
        // removed, so no device takes them for a friend, now or after the unblock (spec 3.3, 4.3).
        // Stateless, everyone it answered is accepted and none on the list: each a stranger here, blocked or unblocked.
        let stranger = !self.state.storage.friends.contains_key(user)
            && (self.state.stateless || blocked && self.state.contacts.get(user).is_none_or(|c| !c.accepted));
        let friend = self.state.storage.friends.entry(user.to_owned()).or_default();
        if stranger {
            friend.removed.set(true, crate::wall_ms());
            self.state.storage_dirty = true;
        }
        if friend.blocked.value != blocked || friend.blocked.at == 0 {
            friend.blocked.set(blocked, crate::wall_ms());
            self.state.storage_dirty = true;
        }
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
        let now = crate::wall_ms();
        let storage = &mut self.state.storage;
        let (friends, keys) = (storage.friends.len(), storage.keys.len());
        storage.friends.retain(|_, f| f.blocked.at > 0);
        let mut changed = storage.friends.len() != friends || keys > 0;
        for friend in storage.friends.values_mut().filter(|f| !f.removed.value) {
            friend.removed.set(true, now.max(friend.removed.at + 1));
            changed = true;
        }
        storage.keys.clear();
        if changed {
            self.state.storage_dirty = true;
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
        let field = self.state.storage.keys.entry(user.to_owned()).or_default();
        if field.value != value || field.unset() {
            let at = crate::wall_ms().max(field.at + 1);
            field.set(value, at);
            self.state.storage_dirty = true;
        }
    }

    /// A contact's key forgotten (refused by the hub): not taken back from the storage.
    pub(crate) fn forget_key_stored(&mut self, user: &str) {
        if self.state.storage.keys.get(user).is_some_and(|f| f.value.is_some()) {
            self.store_key(user, None);
        }
    }

    /// Applies the profile keys the storage holds: this account's and the contacts' not known here (a new phone).
    fn apply_keys(&mut self) {
        let friends: Vec<_> =
            self.state.storage.friends.iter().filter(|(_, f)| !f.removed.value).map(|(user, _)| user.clone()).collect();
        for user in friends {
            self.promote_contact(&user);
        }

        let own = self.state.storage.profile_key.value.as_deref().and_then(decode_key);
        match own {
            Some(key) if self.state.profile_key != Some(key) => {
                let new = self.state.profile_key.is_some();
                self.state.profile_key = Some(key);
                self.state.profile_key_gen = self.state.storage.profile_key_gen.value;
                self.state.profile_key_taken = true;
                // The hub's check is told again; it may be this key's already.
                self.state.access_key_told = false;
                // A key made elsewhere while this device had its own: every contact gets it; a new phone's first key
                // not.
                if self.state.block_access_due {
                    self.rotate_profile_key();
                } else if new {
                    self.key_due_to_all();
                }
            }
            Some(_) => {}
            None if self.state.profile_key.is_some() => self.store_own_key(),
            None => {}
        }
        let keys: Vec<(String, [u8; 32])> = self
            .state
            .storage
            .keys
            .iter()
            .filter_map(|(user, f)| Some((user.clone(), f.value.as_deref().and_then(decode_key)?)))
            .collect();
        for (user, key) in keys {
            if user == self.state.user_id {
                continue;
            }
            // Stateless: a key in the storage (a sibling not stateless wrote it) makes no contact here.
            if self.state.stateless && !self.state.contacts.contains_key(&user) {
                continue;
            }
            let contact = self.state.contacts.entry(user.clone()).or_default();
            if contact.profile_key.is_none() {
                self.adopt_key(&user, key);
            }
        }
    }

    /// A fetched group into the storage: its key while in it, and when it left. A group never kept and left stays out
    /// (a stranger's made-up key never goes up).
    pub(crate) fn store_group(&mut self, id: &str) {
        let Some(group) = self.state.groups.get(id).filter(|g| g.revision > 0 && (g.accepted || g.left)) else {
            return;
        };
        let Some(key) = crate::state::unhex(&group.key) else { return };
        let (left, accepted) = (group.left, group.accepted);
        let storage = &mut self.state.storage;
        if left && storage.groups.get(id).is_none_or(|g| g.removed.value) {
            return;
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
        }
        if !left && entry.accepted.value != accepted {
            entry.accepted.set(accepted, crate::wall_ms().max(entry.accepted.at + 1));
            changed = true;
        }
        if changed {
            self.state.storage_dirty = true;
        }
    }

    /// The hub says this account is in the group no more: so in the storage too, if it is there.
    pub(crate) fn unstore_group(&mut self, id: &str) {
        if let Some(entry) = self.state.storage.groups.get_mut(id).filter(|g| !g.removed.value) {
            entry.removed.set(true, crate::wall_ms().max(entry.removed.at + 1));
            self.state.storage_dirty = true;
        }
    }

    /// Groups the storage holds that this device does not know (a restored phone), fetched with `refresh_groups`.
    fn apply_groups(&mut self) {
        let entries: Vec<(String, String, bool)> = self
            .state
            .storage
            .groups
            .iter()
            .filter(|(id, g)| g.accepted.value && !g.removed.value && !self.state.groups.contains_key(*id))
            .filter_map(|(id, g)| {
                let key: oyip::seal::control::GroupKey = oyip::unb64(&g.key).ok()?.try_into().ok()?;
                // Its id is the key's: a damaged entry is passed over.
                (crate::groups::group_id_of(&key) == *id)
                    .then(|| (id.clone(), crate::state::hex(&key), g.accepted.value))
            })
            .collect();
        for (id, key, accepted) in entries {
            if self.state.groups.len() >= crate::groups::MAX_GROUPS {
                self.note("a group of the storage past the most kept".into());
                break;
            }
            self.state.groups.insert(id, crate::state::Group { key, accepted, ..Default::default() });
        }
    }

    fn storage_changed(&mut self) -> Result<()> {
        self.state.storage_dirty = true;
        self.persist()
    }

    /// The storage applied to the contacts: its blocks hold, and friends this device does not know (a restored
    /// phone) become accepted contacts, owed the profile key only if this device made its own (3.3); a known one keeps
    /// its own say.
    fn apply_storage(&mut self) {
        let me = self.state.user_id.clone();
        // This device has no key yet and is about to take the storage's (`apply_keys` below): the friends have it. A
        // key it holds is the storage's too once it wrote it there (`store_own_key`), so equal says nothing of where
        // it came from: `profile_key_taken` does.
        let stored = self.state.storage.profile_key.value.as_deref().and_then(decode_key);
        let shared = stored.is_some() && self.state.profile_key.is_none();
        let owed = !(self.state.profile_key_taken || shared);
        // Each friend: its block, whether it is removed, and whether a device said yes to it (`keep_friend`).
        let friends: Vec<(String, Field<bool>, bool, bool)> = self
            .state
            .storage
            .friends
            .iter()
            .filter(|(user, _)| **user != me)
            .map(|(user, f)| (user.clone(), f.blocked.clone(), f.removed.value, !f.removed.unset()))
            .collect();
        for (user, blocked, removed, said_yes) in friends {
            if blocked.at > 0 {
                self.apply_block(&user, blocked.value);
            }
            // Stateless: a friend another device keeps is no contact here (spec 4.3); its block above holds.
            if !removed && !blocked.value && !self.state.stateless {
                // A friend another device made has the account's profile key from that device, when this device took
                // its key from there too (`profile_key_taken`): nothing goes to it now. A key made here goes.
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
        self.apply_keys();
        self.apply_groups();
        // "Requests from Strangers" as another device of this account set it: the hub is told again (3.3).
        if let Some(open) = self.state.storage.requests_open.value {
            if open != self.state.requests_open {
                self.state.requests_open = open;
                self.state.access_key_told = false;
            }
        }
    }

    /// Takes in a version from the hub: merged with this device's, applied.
    fn take_storage(&mut self, version: u64, sealed: &[u8]) -> Result<()> {
        let user = self.user_id_bytes();
        // With a vault (spec 2.6) under its key; one a sibling sealed under a newer vault key opens once this device
        // has that key (`vault_sync`); one still under the account key is taken in and sealed anew.
        if let Some(key) = self.vault_storage_key() {
            let opened = open_under(&key, &user, sealed).or_else(|_| {
                self.vault_sync_quietly();
                let key = self.vault_storage_key().unwrap_or(key);
                open_under(&key, &user, sealed)
            });
            if let Ok(theirs) = opened {
                // Sealed under the vault's key: a device with the old path off wrote it (none does in the dry run),
                // so it is off here too, and this device never writes it under the account key again, nor takes
                // one in under it (`storage_vault_only`).
                if !self.state.vault_enforced {
                    self.state.vault_enforced = true;
                }
                self.state.storage_vault_only = true;
                return self.take_opened(version, theirs);
            }
            // Once the storage was under the vault's key with the old path off, no other key opens it (spec 2.6):
            // one under the account key now is the hub's or a removed device's. The vault's key of before (a vault
            // made again) still does, until written anew.
            if self.state.storage_vault_only {
                let before = self.state.storage_key_before.and_then(|key| open_under(&key, &user, sealed).ok());
                let theirs = before.ok_or(Error::Protocol("storage not under the vault's key"))?;
                self.state.storage_dirty = true;
                return self.take_opened(version, theirs);
            }
            // Under the account key (the dry run's, read once on day X): sealed anew under the vault's once this
            // device writes it so.
            if self.sealing_storage_key().is_some() {
                self.state.storage_dirty = true;
            }
        }
        let theirs = match open(&self.state.account_secret, &user, sealed) {
            Ok(theirs) => theirs,
            // Sealed under a key of before (the migrated Ed25519 seed's, the vault's before one made again): taken
            // in, and written under the current key next time.
            Err(error) => {
                let before = [self.state.legacy_storage_key, self.state.storage_key_before];
                let theirs =
                    before.iter().flatten().find_map(|key| open_under(key, &user, sealed).ok()).ok_or(error)?;
                self.state.storage_dirty = true;
                theirs
            }
        };
        self.take_opened(version, theirs)
    }

    /// `take_storage` once opened.
    fn take_opened(&mut self, version: u64, theirs: Storage) -> Result<()> {
        // Sealed with the version it was written as: an older blob under a newer number is a hub replaying it.
        if theirs.version != version {
            return Err(Error::Protocol("storage version"));
        }
        let before = self.state.storage.extra.clone();
        self.state.storage.merge(&theirs);
        if self.state.stateless_purge_due {
            self.purge_stateless();
            self.state.stateless_purge_due = false;
        }
        // The app's fields another device changed: for the app to read again, an object's by its changed keys.
        // What a field holds, without its time: a later time alone changes nothing the app shows.
        fn held(value: &serde_json::Value) -> &serde_json::Value {
            match value {
                serde_json::Value::Array(pair) if pair.len() == 2 && pair[1].is_u64() => &pair[0],
                other => other,
            }
        }
        let mut changed = Vec::new();
        for (key, value) in &self.state.storage.extra {
            let old = before.get(key);
            match (old, value) {
                // An object (by user, say): the keys whose value changed, also all of one there first now.
                (None | Some(serde_json::Value::Object(_)), serde_json::Value::Object(new)) => {
                    let old = old.and_then(serde_json::Value::as_object);
                    let differs = |k: &String, v| old.and_then(|o| o.get(k)).map(held) != Some(held(v));
                    changed.extend(new.iter().filter(|(k, v)| differs(k, v)).map(|(k, _)| (key.clone(), k.clone())));
                }
                (Some(old), new) if held(old) == held(new) => {}
                _ => changed.push((key.clone(), String::new())),
            }
        }
        for (key, user) in changed {
            self.push_event(crate::Event::AppChanged { key, user });
        }
        // The hub's version is the one to write over, also an older one (its database restored from a backup).
        self.state.storage_version = version;
        // What this device had and the hub's did not (or had older) goes back up.
        if *self.state.storage != (Storage { version: self.state.storage.version, ..theirs }) {
            self.state.storage_dirty = true;
        }
        self.apply_storage();
        Ok(())
    }

    /// The hub's storage taken in. Replayed (an older one): written over. Not openable here (sealed under a key not
    /// carried over): left standing, never written over by this device.
    fn take_stored(&mut self, stored: api::Storage) {
        // None at the hub (version 0, no data: its database restored to before this account's first write): all of
        // this device's goes up.
        if stored.version == 0 && stored.data.as_slice().is_empty() {
            self.state.storage_version = 0;
            self.state.storage_dirty = true;
            return;
        }
        match self.take_storage(stored.version, stored.data.as_slice()) {
            // Read: a storage this device could not open before (sealed under a vault key it holds now) no longer
            // holds its writes back.
            Ok(()) => self.state.storage_locked = false,
            Err(error) => {
                self.drop_one(format!("storage: {error}"));
                self.state.storage_version = stored.version;
                match error {
                    Error::Protocol("storage version") => self.state.storage_dirty = true,
                    _ => self.state.storage_locked = true,
                }
            }
        }
    }

    /// A first read or a sibling's StorageChanged hint. The caller saves the merged state.
    pub(super) fn read_storage(&mut self) -> Result<()> {
        let response = self.signed("GET", api::STORAGE, &[])?;
        self.storage_read = false;
        match response.status {
            status::OK => {
                self.take_stored(decode(&response.body)?);
                self.storage_read = !self.state.storage_locked;
            }
            status::NOT_FOUND => self.storage_read = true,
            status::GONE => return Err(Error::Replaced),
            other if crate::retryable(&Error::Refused(other)) => return Err(Error::Refused(other)),
            _ => {}
        }
        // Blocks this device had and the storage has not go up with the first write.
        let blocked: Vec<String> =
            self.state.contacts.iter().filter(|(_, c)| c.blocked).map(|(u, _)| u.clone()).collect();
        for user in blocked {
            if self.state.storage.friends.get(&user).is_none_or(|f| f.blocked.at == 0) {
                self.storage_block(&user, true);
            }
        }
        self.state.storage_fetched = true;
        Ok(())
    }

    /// Brings the storage in line with the hub's: fetched once before anything is received, then written on change.
    pub(crate) fn sync_storage(&mut self) -> Result<()> {
        if !self.state.storage_fetched {
            self.read_storage()?;
            self.persist()?;
        }
        // The groups this device knows, also those the storage does not have yet.
        let groups: Vec<String> = self.state.groups.keys().cloned().collect();
        for id in groups {
            self.store_group(&id);
        }
        if self.state.storage_locked {
            return Ok(());
        }
        for _ in 0..WRITE_TRIES {
            if !self.state.storage_dirty {
                // Nothing to write: the hub holds it all (a new account's empty storage too).
                if self.state.storage_saved_at == 0 {
                    self.state.storage_saved_at = crate::wall_ms();
                    self.persist()?;
                }
                return Ok(());
            }
            let mut next = self.state.storage.clone();
            next.groups.retain(|_, group| group.accepted.value || group.removed.value);
            next.version = self.state.storage_version + 1;
            let data = self.sealed_within_limit(&mut next)?;
            let body = encode(&api::Storage { version: self.state.storage_version, data: data.into() });
            let response = self.signed("PUT", api::STORAGE, &body)?;
            match response.status {
                status::NO_CONTENT => {
                    self.state.storage_version = next.version;
                    self.state.storage.version = next.version;
                    self.state.storage_dirty = false;
                    // The drop is on the hub now: a sibling's list taken in later stays (`purge_stateless`).
                    self.state.stateless_purge_due = false;
                    self.state.storage_saved_at = crate::wall_ms();
                    // Under this key now: the ones of before open nothing more.
                    self.state.legacy_storage_key = None;
                    self.state.storage_key_before = None;
                    // Written under the vault's key with the old path off: from now on only that key opens it.
                    if self.sealing_storage_key().is_some() {
                        self.state.storage_vault_only = true;
                    }
                    self.queue_sync(oyip::seal::control::SyncMessage::StorageChanged)?;
                    self.persist()?;
                }
                // Another writer was first: its version, merged, goes up again.
                status::CONFLICT => {
                    self.take_stored(decode(&response.body)?);
                    // Left unsaved when locked: never shown as held by the hub.
                    self.state.storage_dirty = true;
                    self.persist()?;
                    if self.state.storage_locked {
                        return Ok(());
                    }
                }
                status::GONE => return Err(Error::Replaced),
                other => return Err(Error::Refused(other)),
            }
        }
        Ok(())
    }

    /// The storage sealed within the hub's limit: the contacts' profile keys go first (oldest first; they come again),
    /// then groups left, then removed friends, longest gone first. Blocked entries are never dropped.
    fn sealed_within_limit(&mut self, next: &mut Storage) -> Result<Vec<u8>> {
        let (key, user) = (self.sealing_storage_key(), self.user_id_bytes());
        let secret = self.state.account_secret;
        let data = within_limit(next, |storage| match &key {
            Some(key) => storage::seal_under(key, &user, storage, crate::identity::random)
                .map_err(|_| Error::Protocol("too large")),
            None => seal(&secret, &user, storage),
        })?;
        self.state.storage.friends.clone_from(&next.friends);
        self.state.storage.keys.clone_from(&next.keys);
        self.state.storage.groups.clone_from(&next.groups);
        Ok(data)
    }
}

/// `next` sealed by `seal` (an error: too large), with what may go dropped until it fits (`sealed_within_limit`).
/// When even the storage without all of that would not fit (a bot's thousands of friends), "storage full" at once:
/// every sync of such an account went through dozens of seals of the whole storage before it said so.
fn within_limit(next: &mut Storage, mut seal: impl FnMut(&Storage) -> Result<Vec<u8>>) -> Result<Vec<u8>> {
    let mut tried = false;
    loop {
        if let Ok(data) = seal(next) {
            return Ok(data);
        }
        if !std::mem::replace(&mut tried, true) {
            let mut least = next.clone();
            least.keys.clear();
            least.groups.retain(|_, g| !g.removed.value);
            least.friends.retain(|_, f| !f.removed.value || f.blocked.value);
            if seal(&least).is_err() {
                return Err(Error::Protocol("storage full"));
            }
        }
        if !next.keys.is_empty() {
            let drop = (next.keys.len() / 8).max(1);
            let mut by_age: Vec<(u64, String)> = next.keys.iter().map(|(u, f)| (f.at, u.clone())).collect();
            by_age.sort_unstable();
            for (_, user) in by_age.into_iter().take(drop) {
                next.keys.remove(&user);
            }
            continue;
        }
        let left = next.groups.iter().filter(|(_, g)| g.removed.value).min_by_key(|(_, g)| g.removed.at);
        if let Some(id) = left.map(|(id, _)| id.clone()) {
            next.groups.remove(&id);
            continue;
        }
        let oldest = next
            .friends
            .iter()
            .filter(|(_, f)| f.removed.value && !f.blocked.value)
            .min_by_key(|(_, f)| f.removed.at)
            .map(|(user, _)| user.clone())
            .ok_or(Error::Protocol("storage full"))?;
        next.friends.remove(&oldest);
    }
}

impl<C: AppContent> Client<C> {
    /// `sync_storage` where it is a side matter: "not now" waits for the next call, a refusal is noted.
    pub(crate) fn sync_storage_quietly(&mut self) -> Result<()> {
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
            c.state.storage.friends.insert("ab".repeat(16), Friend::default());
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
            c.state.storage.friends.insert(friend.clone(), Friend::default());
            c.state.storage.keys.entry(keyed.clone()).or_default().set(Some(oyip::b64(&[7; 32])), 1);
            c.apply_storage();
            assert_eq!(c.state.contacts.contains_key(&friend), !stateless, "a friend, stateless {stateless}");
            assert_eq!(c.state.contacts.contains_key(&keyed), !stateless, "a key, stateless {stateless}");
        }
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

    /// A bot's storage: more friends than any seal holds. Said at once, not after a seal per drop.
    #[test]
    fn a_storage_that_can_never_fit_is_full_after_two_tries() {
        let mut storage = Storage::default();
        friends(&mut storage, 0, 1500, false, false);
        friends(&mut storage, 1500, 300, true, false);
        keys(&mut storage, 700);
        let tries = std::cell::Cell::new(0);
        let before = storage.clone();
        let full = within_limit(&mut storage, sealer(60 * 1024, &tries));
        assert!(matches!(full, Err(Error::Protocol("storage full"))));
        assert_eq!(tries.get(), 2);
        assert_eq!(storage, before);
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
