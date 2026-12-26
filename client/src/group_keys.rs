//! A group's messages encrypted once for all of its members (spec 3.4), with Signal's Sender Keys: who reads them, and
//! the keys. Each device says of itself that it reads them, over the sessions, so the hub neither sees nor forges it.

use crate::state::{hex, OwnChain, Reads};
use crate::{decode, encode, signal, AppContent, Client, Key, Message, Result};
use oyip::seal::control::{self, Control, Epoch, GroupTag};
use oyip::seal::envelope::Plain;
use std::collections::BTreeSet;

/// In place of its epoch: a device that may have a sender key, but is not known to.
pub(crate) const MAY_HAVE: Epoch = [0; 8];

impl<C: AppContent> Client<C> {
    /// This device's epoch, made when first asked for: saved with what names it. A new one, and none of its own chains
    /// any more, in a state copied or put back from one: that may have used them further since.
    pub(crate) fn epoch(&mut self) -> Result<Epoch> {
        let file = self.store.as_ref().and_then(|(store, _)| store.file());
        if let (Some(file), Some(was)) = (&file, &self.state.chains_in) {
            if file != was {
                self.state.own_chains.clear();
                self.state.chains_given.clear();
                self.state.sent_once.clear();
                self.state.epoch = Some(crate::identity::random());
            }
        }
        if file.is_some() && file != self.state.chains_in {
            self.state.chains_in = file;
        }
        if let Some(epoch) = self.state.epoch {
            return Ok(epoch);
        }
        // None yet, or a build of before dropped it: whatever that left of this device's own chains, a copy may have it.
        self.state.own_chains.clear();
        self.state.chains_given.clear();
        self.state.sent_once.clear();
        self.records.waiting.forget_all()?;
        self.state.waiting.clear();
        // Others' only read: what waits at the hub since. Of who may still write now, whatever changed under that build.
        let theirs = self.chains_now();
        self.records.sender_keys.keep(|chain| theirs.contains(chain))?;
        Ok(*self.state.epoch.insert(crate::identity::random()))
    }

    /// The names of the chains others may have: a group's members' who are not blocked, of each device listed.
    fn chains_now(&self) -> BTreeSet<String> {
        let mut names = BTreeSet::new();
        for (id, group) in self.state.groups.iter().filter(|(_, group)| !group.left) {
            for user in group.members.iter().filter(|user| !self.blocked(user)) {
                let devices = self.devices_of(user);
                let listed = devices.iter().filter(|device| self.vouched(user, &device.key));
                names.extend(listed.map(|device| signal::chain_name(id, user, &device.key)));
            }
        }
        names
    }

    /// This device's chain for a group, made if there is none.
    pub(crate) fn own_chain(&mut self, group: &str) -> Result<&mut OwnChain> {
        // First, whether those here are still its own.
        self.epoch()?;
        if !self.state.own_chains.contains_key(group) {
            let (record, _) = signal::new_chain(signal::distribution(group, &self.state.device_key))?;
            let chain = OwnChain { record, since: (self.clock)(), used: 0 };
            self.state.own_chains.insert(group.to_owned(), chain);
            self.state.chains_given.remove(group);
        }
        Ok(self.state.own_chains.get_mut(group).expect("made"))
    }

    /// Members who are not in a group any more: the sender keys of their devices go, and this device's own once it is
    /// out itself (`left`). What waited from a member before their removal stays while this device is still in the group.
    pub(crate) fn members_out(&mut self, group: &str, members: &[String], left: bool) {
        for user in members {
            let gone = self.state.gone_devices.iter().filter(|g| g.user == *user).map(|g| g.device.key);
            let devices: Vec<Key> = self.devices_of(user).iter().map(|d| d.key).chain(gone).collect();
            for device in devices {
                self.records.sender_keys.forget(&signal::chain_name(group, user, &device));
            }
            if !left {
                self.waits_no_more(|w| hex(&w.group) == group && w.was_member == 0 && hex(&w.user) == *user);
            }
        }
        if left {
            self.waits_no_more(|w| hex(&w.group) == group);
            if self.state.own_chains.contains_key(group) {
                self.state.own_chains.remove(group);
                self.state.chains_given.remove(group);
            }
        }
    }

    /// The sender keys of a device that is gone, in every group. What waited from it while it was listed stays.
    pub(crate) fn forget_chains(&mut self, user: &str, device: &Key) {
        let groups: Vec<String> = self.state.groups.keys().cloned().collect();
        for group in &groups {
            self.records.sender_keys.forget(&signal::chain_name(group, user, device));
        }
        self.waits_no_more(|w| w.device == *device && w.was_device == 0 && hex(&w.user) == user);
    }

    /// Whether a message from `user`'s `device` in `group`, taken in while both were valid, waits for its key here.
    pub(crate) fn waits_for_chain(&self, group: &str, user: &str, device: &Key) -> bool {
        !self.blocked(user)
            && self.state.waiting.iter().any(|w| {
                w.was_member != 0
                    && w.was_device != 0
                    && w.device == *device
                    && hex(&w.group) == group
                    && hex(&w.user) == user
            })
    }

    /// Whether `user`'s `device` may keep a sender key in `group` past `retry_waiting`.
    pub(crate) fn may_keep_chain(&self, group: &str, user: &str, device: &Key) -> bool {
        let in_group = self
            .state
            .groups
            .get(group)
            .is_some_and(|g| !g.left && (g.revision < g.named || g.members.iter().any(|m| m == user)));
        let listed = self.devices_of(user).iter().any(|d| d.key == *device && self.vouched(user, device))
            || self
                .state
                .gone_devices
                .iter()
                .any(|g| g.user == user && g.device.key == *device && self.is_gone(user, &g.device));
        in_group && !self.blocked(user) && listed
    }

    /// The sender key a group's message carries is kept, once the group is known here: its device's next messages may
    /// come encrypted with it, or one that waited from before a removal opens with it. Also from someone blocked while
    /// they are a member: their sessions go on too.
    pub(crate) fn take_sender_key(
        &mut self,
        user: &str,
        device: &Key,
        plaintext: &[u8],
        group: Option<GroupTag>,
        sent_at: u64,
    ) {
        #[cfg(any(test, feature = "test-support"))]
        if self.says_no_reads {
            return;
        }
        let Some((tag, key)) = group.zip(control::sender_key_in(plaintext)) else { return };
        let id = crate::groups::group_id_of(&tag.key);
        let waits = self.waits_for_chain(&id, user, device);
        let theirs = |g: &crate::state::Group| {
            // One added since may write first; one removed since may still open what waited from before.
            !g.left && (g.revision < tag.revision || g.members.iter().any(|m| m == user) || waits)
        };
        if !self.state.groups.get(&id).is_some_and(theirs) {
            return;
        }
        let (chain, name) = (signal::chain_name(&id, user, device), signal::distribution(&id, device));
        // Of a clock ahead no later than the hub took it, or what was sent after it would count as older.
        let at = sent_at.min(self.received_ms.unwrap_or_else(|| (self.clock)()));
        // First, whether this device says it holds any.
        let taken = self.epoch().and_then(|_| self.records.sender_keys.take(&chain, name, &key, at));
        if let Err(error) = taken {
            self.note(format!("a sender key: {error}"));
        }
    }

    /// A device says it cannot open what was encrypted with this device's sender keys: it needs each anew. It may have
    /// them all the same, so once it is gone there are new ones.
    pub(crate) fn lost_chains(&mut self, device: &Key) {
        if self.state.chains_given.values().any(|given| given.0.contains_key(device)) {
            let given = self.state.chains_given.values_mut().filter_map(|given| given.0.get_mut(device));
            given.for_each(|epoch| *epoch = MAY_HAVE);
        }
    }

    /// A message to a group, saying that this device reads the ones encrypted once. An app's whose body carries no
    /// attachments goes as it is.
    pub(crate) fn saying_reads(&mut self, message: Vec<u8>) -> Result<Vec<u8>> {
        #[cfg(any(test, feature = "test-support"))]
        if self.says_no_reads {
            return Ok(message);
        }
        let epoch = self.epoch()?;
        Ok(control::with_reads(&message, &epoch).unwrap_or(message))
    }

    /// A receipt (`Plain`) as it goes to the devices that read them (`reads`), saying the same: a device that only
    /// reads says it so. None for anything else.
    pub(crate) fn reads_told(&mut self, plain: &[u8]) -> Result<Option<Vec<u8>>> {
        #[cfg(any(test, feature = "test-support"))]
        if self.says_no_reads {
            return Ok(None);
        }
        let Ok(plain) = decode::<Plain>(plain) else { return Ok(None) };
        let Ok(message) = Message::<C>::decode(plain.content.as_slice()) else { return Ok(None) };
        if !matches!(message.content.control(), Some(Control::Receipt)) {
            return Ok(None);
        }
        let content = control::with_reads(plain.content.as_slice(), &self.epoch()?);
        Ok(content.map(|content| encode(&Plain { content: content.into(), ..plain })))
    }

    /// The epoch of a device of `user` that reads a group's messages encrypted once.
    pub(crate) fn reads(&self, user: &str, device: &Key) -> Option<Epoch> {
        self.state.contacts.get(user)?.reads.iter().find(|r| r.device == *device)?.epoch
    }

    /// Notes what a message of `user`'s `device` says of it. One to a group that names no epoch is from a build that
    /// does not read them (any more): what the hub may keep from it since goes to it again.
    pub(crate) fn note_reads(
        &mut self,
        user: &str,
        device: &Key,
        plaintext: &[u8],
        message: &Message<C>,
    ) -> Result<()> {
        let said = control::reads_in(plaintext);
        if said.is_none() && message.group.is_none() {
            return Ok(());
        }
        let Some(contact) = self.state.contacts.get(user) else { return Ok(()) };
        let noted = contact.reads.iter().find(|r| r.device == *device);
        // The same epoch again is not written: a build of before between the two would have lost it.
        if noted.is_some_and(|r| message.sent_at_ms <= r.at || (said.is_some() && said == r.epoch))
            || !contact.devices.iter().any(|d| d.key == *device)
        {
            return Ok(());
        }
        let read = noted.filter(|r| r.epoch.is_some()).map(|r| r.at);
        let at = message.sent_at_ms.min((self.clock)());
        let Some(contact) = self.state.contacts.get_mut(user) else { return Ok(()) };
        contact.reads.retain(|r| r.device != *device);
        contact.reads.push(Reads { device: *device, epoch: said, at });
        match read.filter(|_| said.is_none()) {
            Some(since) => self.again_since(user, since, Some(*device)),
            None => Ok(()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo::Demo;
    use crate::device_tests::{phone, rostered};
    use crate::state::{Given, Group, SendOnce};
    use crate::statedb::{DbStore, Loaded, StateDb};
    use std::sync::Arc;

    const KEY: [u8; 32] = [4; 32];
    type Client = crate::Client<Demo>;

    struct Dir(std::path::PathBuf);

    impl Dir {
        fn new(name: &str) -> Dir {
            let dir =
                std::env::temp_dir().join(format!("oy-keys-{name}-{}", crate::hex(&crate::identity::random::<8>())));
            std::fs::create_dir_all(&dir).unwrap();
            Dir(dir)
        }
    }

    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn db(path: &std::path::Path) -> Arc<StateDb> {
        Arc::new(StateDb::open_fresh(path, KEY, Arc::new(|_| {})).unwrap())
    }

    /// The state at `path` as a process opens it.
    fn opened(path: &std::path::Path) -> Client {
        let db = db(path);
        let Loaded::Newer { word, state, records } = db.load::<Demo>(None, &KEY).unwrap() else { panic!("a state") };
        let records = crate::signal::Records::from_entries(records, &state.account_secret, 100).unwrap();
        let mut c = Client::with(Arc::new(crate::device_tests::NoNetwork), records, *state);
        c.keep_in(Arc::new(DbStore::new(db, Some(word), None)), KEY);
        c
    }

    fn chains(c: &mut Client) -> (Epoch, Vec<u8>) {
        (c.epoch().unwrap(), c.own_chain("aa").unwrap().record.clone())
    }

    /// A state copied, or put back from a copy, begins its own chains anew and says so: the one it was copied from may
    /// have used them further. The same file never does, whoever opens it and whatever SQLite does with it.
    #[test]
    fn a_copied_state_never_goes_on_with_the_chains_it_was_copied_with() {
        let dir = Dir::new("copy");
        let path = dir.0.join("state.sqlite");
        let mut c = phone(1, 1);
        c.persist_to(Arc::new(DbStore::new(db(&path), None, None)), KEY).unwrap();
        let first = chains(&mut c);
        c.state.chains_given.insert("aa".into(), Given([([1; 32], [2; 8])].into()));
        c.persist().unwrap();
        assert_eq!(chains(&mut c), first);
        // Beside it, as an extension's process; and after a restart.
        assert_eq!(chains(&mut opened(&path)), first);
        drop(c);
        let sql = rusqlite::Connection::open(&path).unwrap();
        sql.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); VACUUM; PRAGMA wal_checkpoint(TRUNCATE)").unwrap();
        drop(sql);
        let mut again = opened(&path);
        assert_eq!(chains(&mut again), first);
        assert_eq!(again.state.chains_given["aa"].0.len(), 1);
        drop(again);
        let moved = dir.0.join("moved.sqlite");
        std::fs::rename(&path, &moved).unwrap();
        assert_eq!(chains(&mut opened(&moved)), first, "moved");
        let copy = dir.0.join("copy.sqlite");
        std::fs::copy(&moved, &copy).unwrap();
        let mut copied = opened(&copy);
        let anew = chains(&mut copied);
        assert!(anew.0 != first.0 && anew.1 != first.1);
        assert!(copied.state.chains_given.is_empty());
        copied.persist().unwrap();
        drop(copied);
        assert_eq!(chains(&mut opened(&copy)), anew, "once");
    }

    /// A state copied after the hub took this account's key and before it was read whether another device told it of one
    /// since: the copy begins its own chains anew and still has that to read.
    #[test]
    fn a_copy_keeps_what_is_to_be_read_of_the_accounts_key() {
        let dir = Dir::new("unread");
        let path = dir.0.join("state.sqlite");
        let mut c = phone(1, 1);
        c.persist_to(Arc::new(DbStore::new(db(&path), None, None)), KEY).unwrap();
        let first = chains(&mut c);
        let unread = Some(([3; 32], true, 5));
        c.state.access_key_unread = unread;
        c.persist().unwrap();
        drop(c);
        let mut again = opened(&path);
        assert_eq!((chains(&mut again), again.state.access_key_unread), (first.clone(), unread));
        drop(again);
        let copy = dir.0.join("copy.sqlite");
        std::fs::copy(&path, &copy).unwrap();
        let mut copied = opened(&copy);
        let anew = chains(&mut copied);
        assert!(anew.0 != first.0 && anew.1 != first.1);
        assert_eq!(copied.state.access_key_unread, unread);
    }

    /// Without an epoch this device's own chains begin anew, whatever else a build of before left of them: a copy made
    /// meanwhile has them too, and nothing here would tell.
    #[test]
    fn without_an_epoch_no_own_chain_goes_on() {
        let mut c = phone(1, 1);
        let first = chains(&mut c);
        c.state.chains_given.entry("aa".into()).or_default().0.insert([3; 32], [2; 8]);
        c.state.sent_once.push(SendOnce {
            group: "aa".into(),
            sent_at: 1,
            key_commit: [0; 32],
            message: vec![1],
            entries: vec![1],
        });
        (c.state.epoch, c.state.chains_in) = (None, None);
        let epoch = c.epoch().unwrap();
        assert!(c.state.own_chains.is_empty() && c.state.chains_given.is_empty() && c.state.sent_once.is_empty());
        assert!(epoch != first.0 && chains(&mut c).1 != first.1);
    }

    /// The keys of who leaves a group go for that group, those of a device removed for all, once what it sent before is
    /// no longer read; this device's own when it is out itself. A step that failed takes nothing away.
    #[test]
    fn the_keys_of_who_is_gone_go() {
        let mut c = phone(1, 1);
        let (them, other) = (phone(7, 17), phone(7, 18));
        let (user, account) = (them.user_id().to_owned(), them.my_account_key());
        c.take_devices(&user, account, &[rostered(&them), rostered(&other)], None).unwrap();
        for group in ["aa", "bb"] {
            let members = vec![c.user_id().to_owned(), user.clone()];
            c.state.groups.insert(group.into(), Group { revision: 1, members, ..Default::default() });
            c.own_chain(group).unwrap();
            for device in [&them, &other] {
                let device = device.state.device_key;
                let name = signal::distribution(group, &device);
                let key = signal::new_chain(name).unwrap().1;
                c.records.sender_keys.take(&signal::chain_name(group, &user, &device), name, &key, 1).unwrap();
            }
        }
        let has = |c: &Client| {
            let has = |group, d: &Client| {
                c.records
                    .sender_keys
                    .stand(&signal::chain_name(group, &user, &d.state.device_key))
                    .map(|key| key.is_some())
            };
            [("aa", &them), ("aa", &other), ("bb", &them), ("bb", &other)].map(|(g, d)| has(g, d).unwrap())
        };
        let failed: Result<()> = c.atomic(|c| {
            c.members_out("aa", std::slice::from_ref(&user), true);
            c.forget_chains(&user, &them.state.device_key);
            Err(crate::Error::GroupEmpty)
        });
        assert!(failed.is_err());
        assert_eq!((has(&c), c.state.own_chains.len()), ([true; 4], 2));
        c.members_out("aa", std::slice::from_ref(&user), false);
        assert_eq!((has(&c), c.state.own_chains.len()), ([false, false, true, true], 2));
        // No session with it: nothing of it is still to be read.
        c.take_devices(&user, account, &[rostered(&them)], None).unwrap();
        assert_eq!(has(&c), [false, false, true, false]);
        c.members_out("bb", std::slice::from_ref(&user), true);
        assert_eq!((has(&c), c.state.own_chains.contains_key("bb")), ([false; 4], false));
    }
}
